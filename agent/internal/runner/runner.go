package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"time"

	k8sutiluuid "k8s.io/apimachinery/pkg/util/uuid"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/state"
	"kordex.local/api/protocol"
)

type Collector interface {
	ClusterUID(context.Context) (string, error)
	Collect(context.Context) (protocol.Report, error)
}

var errRegistrationRecovery = errors.New("registration recovery")

type OperationBridge interface {
	Sync(context.Context, ed25519.PrivateKey) error
}
type RegistrationRecoveryBridge interface {
	RecoverRegistration(context.Context, ed25519.PrivateKey) (bool, error)
}
type CycleObserver interface {
	RecordCycle(error)
}
type IdentityLifecycleObserver interface {
	RecordIdentityLifecycle(expiresAt, lastRotatedAt, lastFailureAt *time.Time, failureCode string, renewalWindow time.Duration)
}
type Runner struct {
	Operations                 OperationBridge
	Recovery                   RegistrationRecoveryBridge
	Logs                       OperationBridge
	Observer                   CycleObserver
	Client                     *client.Client
	TransferClient             *client.Client
	Store                      state.Store
	Collector                  Collector
	EnrollmentToken            string
	Logger                     *slog.Logger
	Interval                   time.Duration
	RenewalWindow              time.Duration
	RenewalTrustRotationWindow time.Duration
	Clock                      func() time.Time
}

const maximumRetryBackoff = 5 * time.Minute
const identityFailurePersistInterval = 15 * time.Minute

func (r *Runner) renewalWindow() time.Duration {
	if r.RenewalWindow <= 0 {
		return protocol.KeyRotationInterval
	}
	return r.RenewalWindow
}

func (r *Runner) now() time.Time {
	if r.Clock != nil {
		return r.Clock().UTC()
	}
	return time.Now().UTC()
}

func (r *Runner) renewalTrustRotationWindow() time.Duration {
	if r.RenewalTrustRotationWindow <= 0 {
		return protocol.RenewalTrustRotationWindow
	}
	return r.RenewalTrustRotationWindow
}

func (r *Runner) ensureRenewalTrust(ctx context.Context, s *state.State, communicationKey ed25519.PrivateKey) error {
	if s.RenewalTrustExpiresAt != nil && !s.RenewalTrustExpiresAt.After(r.now()) {
		return fmt.Errorf("renewal authorization expired; audited registration recovery is required")
	}
	rotating := len(s.RenewalPrivateKey) != 0
	if rotating && (s.RenewalTrustExpiresAt == nil || !s.RenewalTrustExpiresAt.After(r.now())) {
		return fmt.Errorf("renewal authorization is missing or expired")
	}
	if rotating && s.PendingRenewalPrivateKey == nil && s.RenewalTrustExpiresAt.Sub(r.now()) > r.renewalTrustRotationWindow() {
		return nil
	}
	if len(s.PendingRenewalPrivateKey) == 0 {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		s.PendingRenewalPrivateKey = key
		if err = r.Store.Save(ctx, s); err != nil {
			return fmt.Errorf("persist pending renewal trust key: %w", err)
		}
	}
	newKey := ed25519.PrivateKey(s.PendingRenewalPrivateKey)
	public := newKey.Public().(ed25519.PublicKey)
	encoded := protocol.EncodeKey(public)
	input := protocol.RenewalTrustRegistration{KeyID: protocol.KeyID(public), PublicKey: encoded}
	input.Proof = protocol.Proof(newKey, protocol.RenewalTrustMessage(s.ManagedClusterID, s.ClusterID, s.ClusterUID, input.KeyID, encoded))
	if rotating {
		oldKey := ed25519.PrivateKey(s.RenewalPrivateKey)
		input.PreviousKeyID = protocol.KeyID(oldKey.Public().(ed25519.PublicKey))
		input.PreviousProof = protocol.Proof(oldKey, protocol.RenewalTrustRotationMessage(s.ManagedClusterID, s.ClusterID, s.ClusterUID, input.PreviousKeyID, input.KeyID, encoded))
	}
	expiresAt, err := r.Client.RegisterRenewalTrust(ctx, input, communicationKey)
	if err != nil {
		return err
	}
	if !expiresAt.After(r.now()) || expiresAt.Sub(r.now()) > protocol.MaxRenewalTrustLifetime {
		return fmt.Errorf("management returned an invalid renewal authorization expiry")
	}
	s.RenewalPrivateKey = s.PendingRenewalPrivateKey
	s.PendingRenewalPrivateKey = nil
	s.RenewalTrustExpiresAt = timePtr(expiresAt.UTC())
	if err = r.Store.Save(ctx, s); err != nil {
		return fmt.Errorf("persist renewal trust lifecycle: %w", err)
	}
	return nil
}

func (r *Runner) renewCommunicationIdentity(ctx context.Context, s *state.State) (protocol.Identity, error) {
	if len(s.RenewalPrivateKey) != ed25519.PrivateKeySize || s.RenewalTrustExpiresAt == nil || !s.RenewalTrustExpiresAt.After(r.now()) {
		return protocol.Identity{}, fmt.Errorf("renewal authorization is missing, expired, or revoked")
	}
	for attempt := 0; attempt < 2; attempt++ {
		if len(s.PendingKey) == 0 {
			_, next, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return protocol.Identity{}, err
			}
			s.PendingKey = next
			s.RenewalRequestID = string(k8sutiluuid.NewUUID())
			if err = r.Store.Save(ctx, s); err != nil {
				return protocol.Identity{}, fmt.Errorf("persist pending communication identity: %w", err)
			}
		} else if s.RenewalRequestID == "" {
			s.RenewalRequestID = string(k8sutiluuid.NewUUID())
			if err := r.Store.Save(ctx, s); err != nil {
				return protocol.Identity{}, fmt.Errorf("persist identity renewal request: %w", err)
			}
		}
		next := ed25519.PrivateKey(s.PendingKey)
		encoded := protocol.EncodeKey(next.Public().(ed25519.PublicKey))
		keyID := protocol.KeyID(next.Public().(ed25519.PublicKey))
		expectedCurrentKeyID := protocol.KeyID(ed25519.PrivateKey(s.PrivateKey).Public().(ed25519.PublicKey))
		input := protocol.IdentityRenewalRequest{RequestID: s.RenewalRequestID, ClusterUID: s.ClusterUID, ExpectedCurrentKey: expectedCurrentKeyID, PublicKey: encoded}
		trustKeyID := protocol.KeyID(ed25519.PrivateKey(s.RenewalPrivateKey).Public().(ed25519.PublicKey))
		input.Proof = protocol.Proof(next, protocol.IdentityRenewalMessage(s.ManagedClusterID, s.ClusterID, s.ClusterUID, trustKeyID, expectedCurrentKeyID, input.RequestID, keyID, encoded))
		result, err := r.Client.RenewIdentity(ctx, input, ed25519.PrivateKey(s.RenewalPrivateKey))
		if err != nil {
			return protocol.Identity{}, err
		}
		if result.KeyID != keyID || result.RegistrationID != "" && result.RegistrationID != s.ClusterID || result.ManagedClusterID != "" && result.ManagedClusterID != s.ManagedClusterID {
			return protocol.Identity{}, fmt.Errorf("renewed identity response does not match persisted cluster state")
		}
		if !result.ExpiresAt.After(r.now()) {
			if attempt == 1 {
				return protocol.Identity{}, fmt.Errorf("renewal replay returned an expired communication identity")
			}
			// The previous response may have been lost and its exact idempotent
			// result may itself now be expired. Retire that pending key and issue a
			// fresh signed request; key history on the Hub rejects reuse.
			s.PendingKey = nil
			s.RenewalRequestID = ""
			if err = r.Store.Save(ctx, s); err != nil {
				return protocol.Identity{}, err
			}
			continue
		}
		s.PrivateKey = s.PendingKey
		s.PendingKey = nil
		s.RenewalRequestID = ""
		s.IdentityExpiresAt = timePtr(result.ExpiresAt.UTC())
		now := r.now()
		s.IdentityLastRotatedAt = &now
		s.IdentityLastRenewalFailureAt = nil
		s.IdentityLastRenewalFailureCode = ""
		if err = r.Store.Save(ctx, s); err != nil {
			return protocol.Identity{}, fmt.Errorf("persist renewed communication identity: %w", err)
		}
		return result, nil
	}
	return protocol.Identity{}, fmt.Errorf("identity renewal did not complete")
}

// ParseRenewalWindow accepts an optional operator override while ensuring a
// rotation window cannot exceed the current 24-hour registration lifetime.
func ParseRenewalWindow(value string) (time.Duration, error) {
	if value == "" {
		return protocol.KeyRotationInterval, nil
	}
	window, err := time.ParseDuration(value)
	if err != nil || window < time.Minute || window >= 24*time.Hour {
		return 0, fmt.Errorf("identity renewal window must be at least 1m and less than 24h")
	}
	return window, nil
}

func ParseRenewalTrustRotationWindow(value string) (time.Duration, error) {
	if value == "" {
		return protocol.RenewalTrustRotationWindow, nil
	}
	window, err := time.ParseDuration(value)
	if err != nil || window < time.Hour || window > protocol.RenewalTrustRotationWindow {
		return 0, fmt.Errorf("renewal trust rotation window must be between 1h and 168h")
	}
	return window, nil
}

func nextRetryBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return time.Second
	}
	if current >= maximumRetryBackoff/2 {
		return maximumRetryBackoff
	}
	return current * 2
}

func jitteredRetryDelay(backoff time.Duration, randomByte byte) time.Duration {
	if backoff <= 0 {
		return 0
	}
	if backoff > maximumRetryBackoff {
		backoff = maximumRetryBackoff
	}
	minimum := backoff * 3 / 4
	span := backoff / 2
	delay := minimum + time.Duration(randomByte)*span/255
	if delay > maximumRetryBackoff {
		return maximumRetryBackoff
	}
	return delay
}

func capRegistrationRecoveryDelay(delay time.Duration, recoveryFailure bool) time.Duration {
	if recoveryFailure && delay > 60*time.Second {
		return 60 * time.Second
	}
	return delay
}

func authorizationDenied(err error) bool {
	var e *client.APIError
	return errors.As(err, &e) && (e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden)
}

func forbidden(err error) bool {
	var e *client.APIError
	return errors.As(err, &e) && e.Status == http.StatusForbidden
}

type stepFailure struct {
	code  string
	cause error
}

func (e *stepFailure) Error() string       { return e.cause.Error() }
func (e *stepFailure) Unwrap() error       { return e.cause }
func (e *stepFailure) FailureCode() string { return e.code }

func safeStepFailureCode(stage string, err error) string {
	if stage != "inventory_report_upload" {
		return stage
	}
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return stage
	}
	if apiErr.Code == "invalid_report" {
		switch apiErr.Reason {
		case "report_header", "policy_catalog", "cluster_capabilities", "workload_inventory",
			"workload_inventory_events", "workload_inventory_pods", "workload_inventory_metrics",
			"workload_inventory_resource_versions", "workload_inventory_storage",
			"workload_inventory_node_safety", "workload_inventory_header", "workload_inventory_other",
			"node_labels", "node_details", "node_lifecycle", "node_identity", "node_metadata", "node_metric_usage":
			return "inventory_report_invalid_" + apiErr.Reason
		}
	}
	switch apiErr.Code {
	case "invalid_report":
		return "inventory_report_invalid"
	case "stale_report":
		return "inventory_report_stale"
	case "report_too_large":
		return "inventory_report_too_large"
	case "unauthorized":
		return "inventory_report_unauthorized"
	}
	switch {
	case apiErr.Status == http.StatusTooManyRequests:
		return "inventory_report_rate_limited"
	case apiErr.Status >= 500:
		return "inventory_report_server_error"
	default:
		return "inventory_report_rejected"
	}
}

// Step is restart-safe: persist keys and monotonically increasing versions before sending.
func (r *Runner) Step(ctx context.Context) (stepErr error) {
	stage := "agent_state_load"
	defer func() {
		if stepErr != nil {
			stepErr = &stepFailure{code: safeStepFailureCode(stage, stepErr), cause: stepErr}
		}
	}()
	s, err := r.Store.Load(ctx)
	if err != nil {
		return fmt.Errorf("load durable agent state: %w", err)
	}
	if err = restorePersistedHubTransferTransport(r.Client, r.TransferClient, s); err != nil {
		return err
	}
	r.observeIdentity(&s)
	stage = "cluster_identity_read"
	uid, err := r.Collector.ClusterUID(ctx)
	if err != nil {
		return fmt.Errorf("read cluster identity: %w", err)
	}
	stage = "local_identity_validation"
	configuredID := r.Client.ClusterID
	if s.ClusterID != "" {
		if s.ConfiguredRegistrationID == "" {
			// Upgrade existing protected state once while its deployment ID still
			// matches. The anchor lets a recovered identity survive restart without
			// requiring operators to edit an identity field in the manifest.
			if s.ClusterID != configuredID {
				return fmt.Errorf("stored identity belongs to a different cluster; explicit administrator recovery required")
			}
			s.ConfiguredRegistrationID = configuredID
			stage = "identity_state_write"
			if err = r.Store.Save(ctx, &s); err != nil {
				return fmt.Errorf("persist deployment identity binding: %w", err)
			}
		}
		if configuredID != s.ConfiguredRegistrationID && configuredID != s.ClusterID {
			return fmt.Errorf("stored identity belongs to a different cluster; explicit administrator recovery required")
		}
		// After recovery, the durable Agent state selects the active registration;
		// the deployment ID remains the stable comparison anchor.
		r.Client.ClusterID = s.ClusterID
	}
	if s.ClusterUID != "" && s.ClusterUID != uid {
		return fmt.Errorf("stored identity belongs to a different cluster; explicit administrator recovery required")
	}
	if len(s.PrivateKey) == 0 {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		s.PrivateKey = key
		s.ClusterID = r.Client.ClusterID
		s.ConfiguredRegistrationID = r.Client.ClusterID
		s.ClusterUID = uid
		s.EnrollmentPending = true
		s.IdentityRenewalWindowSeconds = int64(r.renewalWindow().Seconds())
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return err
		}
	} else if s.IdentityRenewalWindowSeconds != int64(r.renewalWindow().Seconds()) {
		s.IdentityRenewalWindowSeconds = int64(r.renewalWindow().Seconds())
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return fmt.Errorf("persist agent identity renewal window: %w", err)
		}
	}
	trustedOfflineRenewal := len(s.RenewalPrivateKey) == ed25519.PrivateKeySize && s.RenewalTrustExpiresAt != nil && r.now().Before(*s.RenewalTrustExpiresAt)
	if !s.RecoveryPending && !s.EnrollmentPending && s.IdentityExpiresAt != nil && r.now().After(s.IdentityExpiresAt.Add(protocol.ClockSkew)) && !trustedOfflineRenewal {
		recovery := r.registrationRecovery()
		if recovery != nil {
			// A known-expired registration cannot authenticate normal renewal. Save
			// a one-time new registration ID and key before network activity, and
			// discard the expired private key rather than trying it on recovery
			// endpoints. The local Operator still verifies Lease, fencing,
			// quiescence, and the human-authorized recovery envelope.
			oldID := s.ClusterID
			_, nextKey, keyErr := ed25519.GenerateKey(rand.Reader)
			if keyErr != nil {
				return keyErr
			}
			candidateID := string(k8sutiluuid.NewUUID())
			if !protocol.ValidUUID(candidateID) || candidateID == oldID {
				return fmt.Errorf("could not create a distinct recovery registration identity")
			}
			now := r.now()
			s.ClusterID = candidateID
			s.PrivateKey = nextKey
			s.PendingKey = nil
			s.RenewalPrivateKey = nil
			s.PendingRenewalPrivateKey = nil
			s.RenewalTrustExpiresAt = nil
			s.RenewalRequestID = ""
			s.IdentityExpiresAt = nil
			s.EnrollmentPending = false
			s.RecoveryPending = true
			s.RecoveryOldRegistrationID = oldID
			s.RecoveryStartedAt = &now
			s.IdentityLastRenewalFailureAt = &now
			s.IdentityLastRenewalFailureCode = "identity_expired"
			stage = "identity_state_write"
			if err = r.Store.Save(ctx, &s); err != nil {
				return fmt.Errorf("persist registration recovery candidate: %w", err)
			}
			r.Client.ClusterID = candidateID
		}
	}
	// A rotation response may have been lost. Probe the pending key before falling back.
	if len(s.PendingKey) > 0 {
		stage = "hub_identity_read"
		if pendingIdentity, pendingErr := r.Client.Identity(ctx, ed25519.PrivateKey(s.PendingKey)); pendingErr == nil {
			s.PrivateKey = s.PendingKey
			s.PendingKey = nil
			s.IdentityExpiresAt = timePtr(pendingIdentity.ExpiresAt.UTC())
			rotatedAt := r.now()
			s.IdentityLastRotatedAt = &rotatedAt
			s.IdentityLastRenewalFailureAt = nil
			s.IdentityLastRenewalFailureCode = ""
			s.RenewalRequestID = ""
			stage = "identity_state_write"
			if err = r.Store.Save(ctx, &s); err != nil {
				return err
			}
		} else if !authorizationDenied(pendingErr) {
			return pendingErr
		}
	}
	private := ed25519.PrivateKey(s.PrivateKey)
	stage = "hub_identity_read"
	var identity protocol.Identity
	renewalAttempted := false
	if trustedOfflineRenewal && s.IdentityExpiresAt != nil && r.now().After(s.IdentityExpiresAt.Add(protocol.ClockSkew)) {
		stage = "identity_renewal"
		renewalAttempted = true
		identity, err = r.renewCommunicationIdentity(ctx, &s)
		if err == nil {
			private = ed25519.PrivateKey(s.PrivateKey)
		}
	} else {
		identity, err = r.Client.Identity(ctx, private)
	}
	// A crash after saving renewal trust but before saving communication-key
	// expiry can leave a valid trust key paired with no local expiry timestamp.
	// If the Hub then rejects the old communication key, use only the dedicated
	// renewal endpoint; its durable registration, UID, expiry, replay, and CAS
	// checks remain authoritative. A rejected renewal can still enter the normal
	// audited recovery path below.
	if !renewalAttempted && trustedOfflineRenewal && authorizationDenied(err) {
		stage = "identity_renewal"
		renewalAttempted = true
		identity, err = r.renewCommunicationIdentity(ctx, &s)
		if err == nil {
			private = ed25519.PrivateKey(s.PrivateKey)
		}
	}
	recoveryAttempted := false
	if authorizationDenied(err) || s.RecoveryPending {
		recovery := r.registrationRecovery()
		if recovery != nil {
			stage = "registration_recovery"
			attempted, recoveryErr := recovery.RecoverRegistration(ctx, private)
			if attempted {
				consumed, consumedCandidate := recoveryCandidateConsumed(recoveryErr)
				if consumedCandidate {
					// A supported cancellation consumes the pending candidate to prevent
					// replay. Older state may still call this pending enrollment; the
					// typed bridge response proves the local Lease and Hub both recognize
					// this as recovery and supplies the old registration anchor.
					previousCandidateID := s.ClusterID
					if err = r.rotateConsumedRecoveryCandidate(ctx, &s, previousCandidateID, consumed.OldRegistrationID); err != nil {
						return fmt.Errorf("persist replacement recovery candidate: %w", err)
					}
					private = ed25519.PrivateKey(s.PrivateKey)
					stage = "registration_recovery"
					attempted, recoveryErr = recovery.RecoverRegistration(ctx, private)
				}
			}
			if recoveryErr != nil {
				return fmt.Errorf("%w: %w", errRegistrationRecovery, recoveryErr)
			}
			if attempted {
				recoveryAttempted = true
				// Recovery may durably select a destination Hub transport. Refresh
				// the Agent state and CAS revision before the remainder of this cycle
				// saves inventory, so a stale in-memory copy cannot undo that choice.
				refreshed, refreshErr := r.Store.Load(ctx)
				if refreshErr != nil {
					return fmt.Errorf("reload Agent state after registration recovery: %w", refreshErr)
				}
				if refreshed.ClusterID != r.Client.ClusterID || refreshed.ClusterUID != uid {
					return fmt.Errorf("Agent identity changed unexpectedly during registration recovery")
				}
				s = refreshed
				private = ed25519.PrivateKey(s.PrivateKey)
				r.observeIdentity(&s)
				identity, err = r.Client.Identity(ctx, private)
			}
		}
	}
	if trustedOfflineRenewal && authorizationDenied(err) && !recoveryAttempted {
		r.recordIdentityFailure(ctx, &s, renewalFailureCode(err))
		return fmt.Errorf("Hub rejected bounded renewal authorization; audited registration recovery is required")
	}
	if authorizationDenied(err) {
		if recoveryAttempted {
			r.recordIdentityFailure(ctx, &s, identityRejectionCode(&s))
			return fmt.Errorf("identity remains unauthorized after local registration recovery")
		}
		// A relay recovery-only mapping deliberately returns 403 for ordinary
		// identity and enrollment routes. Never send a mounted bootstrap token
		// after that explicit denial; recovery must use the signed, scoped routes.
		if forbidden(err) {
			r.recordIdentityFailure(ctx, &s, identityRejectionCode(&s))
			return fmt.Errorf("identity access forbidden; bootstrap enrollment is not attempted")
		}
		if !s.EnrollmentPending {
			r.recordIdentityFailure(ctx, &s, identityRejectionCode(&s))
			return fmt.Errorf("identity rejected; supported registration recovery required")
		}
		if r.EnrollmentToken == "" {
			r.recordIdentityFailure(ctx, &s, identityRejectionCode(&s))
			return fmt.Errorf("initial enrollment requires an enrollment token")
		}
		stage = "initial_enrollment"
		identity, err = r.Client.Enroll(ctx, uid, r.EnrollmentToken, private)
		if err != nil {
			// Enrollment may have committed before its response was lost; never reuse a consumed token as a new identity.
			if recovered, recoveryErr := r.Client.Identity(ctx, private); recoveryErr == nil {
				identity = recovered
				err = nil
			}
		}
	}
	if err != nil {
		if trustedOfflineRenewal {
			r.recordIdentityFailure(ctx, &s, renewalFailureCode(err))
		} else if s.IdentityExpiresAt != nil && !r.now().Before(*s.IdentityExpiresAt) {
			r.recordIdentityFailure(ctx, &s, "identity_expired")
		} else if authorizationDenied(err) {
			r.recordIdentityFailure(ctx, &s, "identity_rejected")
		} else if len(s.PendingKey) > 0 || (s.IdentityExpiresAt != nil && s.IdentityExpiresAt.Sub(r.now()) < r.renewalWindow()) {
			r.recordIdentityFailure(ctx, &s, identityFailureCode(err, len(s.PendingKey) > 0))
		}
		return err
	}
	stage = "identity_contract_validation"
	registrationID := identity.RegistrationID
	if registrationID == "" {
		registrationID = identity.ClusterID
	}
	if registrationID != s.ClusterID || identity.KeyID != protocol.KeyID(private.Public().(ed25519.PublicKey)) {
		return fmt.Errorf("management identity response mismatch")
	}
	if s.RecoveryPending {
		s.RecoveryPending = false
		s.RecoveryOldRegistrationID = ""
		s.RecoveryStartedAt = nil
		now := r.now()
		s.IdentityLastRotatedAt = &now
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return fmt.Errorf("persist completed registration recovery: %w", err)
		}
	}
	enrollmentCompleted := s.EnrollmentPending
	s.EnrollmentPending = false
	if identity.ManagedClusterID != "" {
		if s.ManagedClusterID != "" && s.ManagedClusterID != identity.ManagedClusterID {
			return fmt.Errorf("management identity belongs to a different permanent cluster")
		}
		s.ManagedClusterID = identity.ManagedClusterID
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return err
		}
	}
	if identity.RenewalTrustEnabled {
		stage = "renewal_trust"
		if err = r.ensureRenewalTrust(ctx, &s, private); err != nil {
			r.recordIdentityFailure(ctx, &s, renewalFailureCode(err))
			return fmt.Errorf("renewal authorization is unavailable; audited registration recovery is required: %w", err)
		}
	}
	identityChanged := s.IdentityExpiresAt == nil || !s.IdentityExpiresAt.Equal(identity.ExpiresAt)
	s.IdentityExpiresAt = timePtr(identity.ExpiresAt.UTC())
	clearFailure := s.IdentityLastRenewalFailureAt != nil && identity.ExpiresAt.Sub(r.now()) >= r.renewalWindow()
	if clearFailure {
		s.IdentityLastRenewalFailureAt = nil
		s.IdentityLastRenewalFailureCode = ""
	}
	if identityChanged || clearFailure || enrollmentCompleted {
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return fmt.Errorf("persist agent identity expiry: %w", err)
		}
	}
	r.observeIdentity(&s)
	// A replacement registration inherits the permanent cluster's inventory
	// history, while its local identity file starts with a fresh sequence. Raise
	// the durable checkpoint to the server's committed high-water mark before
	// the next report so the first post-recovery snapshot is accepted.
	if identity.SnapshotVersion > s.Version {
		s.Version = identity.SnapshotVersion
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return err
		}
	}
	if identity.ExpiresAt.Sub(r.now()) < r.renewalWindow() {
		if len(s.PendingKey) == 0 {
			stage = "identity_renewal"
			_, next, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			s.PendingKey = next
			stage = "identity_state_write"
			if err = r.Store.Save(ctx, &s); err != nil {
				return err
			}
		}
		next := ed25519.PrivateKey(s.PendingKey)
		encoded := protocol.EncodeKey(next.Public().(ed25519.PublicKey))
		input := protocol.Rotation{PublicKey: encoded, Proof: protocol.Proof(next, protocol.RotationMessage(s.ClusterID, identity.KeyID, encoded))}
		var rotated protocol.Identity
		stage = "identity_renewal"
		if err = r.Client.Call(ctx, "POST", "/v1/agent/rotate", input, &rotated, private); err != nil {
			r.recordIdentityFailure(ctx, &s, identityFailureCode(err, true))
			return err
		}
		if rotated.KeyID != protocol.KeyID(next.Public().(ed25519.PublicKey)) {
			return fmt.Errorf("rotated identity response mismatch")
		}
		if !rotated.ExpiresAt.After(r.now()) {
			r.recordIdentityFailure(ctx, &s, "rotation_rejected")
			return fmt.Errorf("rotated identity response is expired")
		}
		if rotated.ManagedClusterID != "" {
			if s.ManagedClusterID != "" && s.ManagedClusterID != rotated.ManagedClusterID {
				return fmt.Errorf("rotated identity changed permanent cluster")
			}
			s.ManagedClusterID = rotated.ManagedClusterID
		}
		s.PrivateKey = s.PendingKey
		s.PendingKey = nil
		s.IdentityExpiresAt = timePtr(rotated.ExpiresAt.UTC())
		now := r.now()
		s.IdentityLastRotatedAt = &now
		s.IdentityLastRenewalFailureAt = nil
		s.IdentityLastRenewalFailureCode = ""
		stage = "identity_state_write"
		if err = r.Store.Save(ctx, &s); err != nil {
			return err
		}
		r.observeIdentity(&s)
		private = ed25519.PrivateKey(s.PrivateKey)
	}
	if r.Logs != nil {
		if logErr := r.Logs.Sync(ctx, private); logErr != nil && r.Logger != nil {
			// Optional log access must not interrupt inventory or maintenance
			// synchronization. The bridge never includes returned log content in
			// this diagnostic.
			r.Logger.Warn("on-demand pod log synchronization unavailable", "reason", logErr.Error())
		}
	}
	if r.Operations != nil {
		stage = "maintenance_sync"
		if err = r.Operations.Sync(ctx, private); err != nil {
			return fmt.Errorf("maintenance synchronization: %w", err)
		}
	}
	stage = "inventory_collection"
	report, err := r.Collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("collect inventory: %w", err)
	}
	if report.ClusterUID != uid {
		return fmt.Errorf("cluster identity changed during collection")
	}
	if s.Version == math.MaxInt64 {
		return fmt.Errorf("inventory version exhausted")
	}
	s.Version++
	report.Version = s.Version
	stage = "inventory_checkpoint_write"
	if err = r.Store.Save(ctx, &s); err != nil {
		return err
	}
	stage = "inventory_report_upload"
	return r.Client.Call(ctx, "POST", "/v1/agent/report", report, nil, private)
}

func restorePersistedHubTransferTransport(remote, transferRemote *client.Client, saved state.State) error {
	if !saved.HubTransferTransport {
		return nil
	}
	if remote == nil || transferRemote == nil || !protocol.ValidUUID(saved.ClusterID) ||
		!protocol.ValidUUID(saved.ManagedClusterID) ||
		(remote.ClusterID != saved.ConfiguredRegistrationID && remote.ClusterID != saved.ClusterID) {
		return fmt.Errorf("persisted Hub transfer transport is inconsistent; refusing source Hub fallback")
	}
	remote.ClusterID = saved.ClusterID
	transferRemote.ClusterID = saved.ClusterID
	if err := remote.AdoptTransport(transferRemote); err != nil {
		return fmt.Errorf("restore persisted destination Hub transport: %w", err)
	}
	return nil
}

func recoveryCandidateConsumed(err error) (*client.RecoveryCandidateConsumedError, bool) {
	var consumed *client.RecoveryCandidateConsumedError
	var apiErr *client.APIError
	if !errors.As(err, &consumed) || !protocol.ValidUUID(consumed.OldRegistrationID) || !errors.As(err, &apiErr) {
		return nil, false
	}
	return consumed, apiErr.Status == http.StatusConflict && apiErr.Code == client.ErrorRecoveryCandidateConsumed
}

func (r *Runner) rotateConsumedRecoveryCandidate(ctx context.Context, s *state.State, previousCandidateID, oldRegistrationID string) error {
	if s.RecoveryPending && s.RecoveryOldRegistrationID != oldRegistrationID {
		return fmt.Errorf("recovery Lease registration does not match the persisted recovery anchor")
	}
	var candidateID string
	for i := 0; i < 4; i++ {
		candidateID = string(k8sutiluuid.NewUUID())
		if protocol.ValidUUID(candidateID) && candidateID != previousCandidateID && candidateID != oldRegistrationID && candidateID != s.RecoveryOldRegistrationID && candidateID != s.ConfiguredRegistrationID && candidateID != s.ManagedClusterID {
			break
		}
		candidateID = ""
	}
	if candidateID == "" {
		return fmt.Errorf("could not create a distinct recovery registration identity")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := r.now()
	s.ClusterID = candidateID
	s.PrivateKey = key
	s.PendingKey = nil
	s.RenewalPrivateKey = nil
	s.PendingRenewalPrivateKey = nil
	s.RenewalTrustExpiresAt = nil
	s.RenewalRequestID = ""
	s.IdentityExpiresAt = nil
	s.EnrollmentPending = false
	s.RecoveryPending = true
	s.RecoveryOldRegistrationID = oldRegistrationID
	s.RecoveryStartedAt = &now
	if err = r.Store.Save(ctx, s); err != nil {
		return err
	}
	r.Client.ClusterID = candidateID
	return nil
}

func (r *Runner) registrationRecovery() RegistrationRecoveryBridge {
	if r.Recovery != nil {
		return r.Recovery
	}
	if recovery, ok := r.Operations.(RegistrationRecoveryBridge); ok {
		return recovery
	}
	return nil
}

func timePtr(value time.Time) *time.Time { return &value }

func identityRejectionCode(s *state.State) string {
	if s != nil && s.IdentityExpiresAt != nil && !time.Now().Before(*s.IdentityExpiresAt) {
		return "identity_expired"
	}
	return "identity_rejected"
}

func identityFailureCode(err error, rotation bool) string {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Status >= http.StatusInternalServerError || apiErr.Status == http.StatusTooManyRequests {
			return "hub_unavailable"
		}
		if rotation {
			return "rotation_rejected"
		}
		return "identity_rejected"
	}
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "hub_unavailable"
	}
	if rotation {
		return "rotation_rejected"
	}
	return "identity_rejected"
}

func renewalFailureCode(err error) string {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Status >= http.StatusInternalServerError || apiErr.Status == http.StatusTooManyRequests {
			return "hub_unavailable"
		}
		return "renewal_rejected"
	}
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "hub_unavailable"
	}
	return "renewal_rejected"
}

func (r *Runner) recordIdentityFailure(ctx context.Context, s *state.State, code string) {
	now := r.now()
	if s.IdentityLastRenewalFailureAt != nil && s.IdentityLastRenewalFailureCode == code && now.Sub(*s.IdentityLastRenewalFailureAt) < identityFailurePersistInterval {
		return
	}
	s.IdentityLastRenewalFailureAt = &now
	s.IdentityLastRenewalFailureCode = code
	if err := r.Store.Save(ctx, s); err != nil {
		if r.Logger != nil {
			r.Logger.Warn("agent identity lifecycle status could not be persisted", "reason", "state_write_failed")
		}
		return
	}
	r.observeIdentity(s)
}

func (r *Runner) observeIdentity(s *state.State) {
	observer, ok := r.Observer.(IdentityLifecycleObserver)
	if !ok || s == nil {
		return
	}
	observer.RecordIdentityLifecycle(s.IdentityExpiresAt, s.IdentityLastRotatedAt, s.IdentityLastRenewalFailureAt, s.IdentityLastRenewalFailureCode, r.renewalWindow())
}
func (r *Runner) Run(ctx context.Context) error {
	interval := r.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	backoff := interval
	for {
		step, cancel := context.WithTimeout(ctx, 60*time.Second)
		err := r.Step(step)
		recoveryFailure := errors.Is(err, errRegistrationRecovery)
		cancel()
		if r.Observer != nil {
			r.Observer.RecordCycle(err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			r.Logger.Warn("agent cycle failed", "error", err.Error())
			backoff = nextRetryBackoff(backoff)
		} else {
			r.Logger.Info("inventory synchronized")
			backoff = interval
		}
		// Cryptographic random jitter prevents synchronized reconnect storms.
		b := make([]byte, 1)
		if _, err = rand.Read(b); err != nil {
			return err
		}
		delay := jitteredRetryDelay(backoff, b[0])
		delay = capRegistrationRecoveryDelay(delay, recoveryFailure)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
