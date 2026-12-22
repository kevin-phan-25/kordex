package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/protocol"
)

type RenewalTrustKey struct {
	ClusterID      string
	RegistrationID string
	KeyID          string
	PublicKey      ed25519.PublicKey
	ExpiresAt      time.Time
}

func (s *Store) renewalTrustLifetime() time.Duration {
	if s.AgentRenewalTrustLifetime == 0 {
		return protocol.RenewalTrustLifetime
	}
	return s.AgentRenewalTrustLifetime
}

// AgentRenewalTrust returns only the key used by the renewal endpoint. It is
// intentionally separate from AgentIdentity and must never be used to
// authorize ordinary Agent routes.
func (s *Store) AgentRenewalTrust(ctx context.Context, registrationID string) (RenewalTrustKey, error) {
	var key RenewalTrustKey
	var public []byte
	err := s.Pool.QueryRow(ctx, `SELECT t.cluster_id,t.registration_id,t.key_id,t.public_key,t.expires_at
FROM public.agent_renewal_trust t
JOIN public.agent_identities a ON a.cluster_id=t.cluster_id AND a.registration_id=t.registration_id
JOIN public.clusters c ON c.id=t.cluster_id
WHERE t.registration_id=$1 AND t.revoked_at IS NULL AND t.expires_at>$2
  AND a.revoked_at IS NULL AND c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL`, registrationID, s.now()).Scan(&key.ClusterID, &key.RegistrationID, &key.KeyID, &public, &key.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return key, ErrUnauthorized
	}
	key.PublicKey = ed25519.PublicKey(public)
	return key, err
}

// RegisterAgentRenewalTrust installs or rotates a bounded renewal-only key.
// The current communication key authenticates the endpoint; the new trust key
// proves possession, and rotation additionally requires the old trust key.
func (s *Store) RegisterAgentRenewalTrust(ctx context.Context, cluster, registration, communicationKey, nonce string, input protocol.RenewalTrustRegistration, request string) (time.Time, error) {
	public, err := protocol.DecodeKey(input.PublicKey)
	if err != nil || protocol.KeyID(public) != input.KeyID {
		return time.Time{}, ErrUnauthorized
	}
	// The proof includes the cluster UID, which is loaded from durable Hub state
	// below; the Agent cannot choose or override that identity.
	tx, org, err := s.beginAgent(ctx, cluster, communicationKey, nonce)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback(ctx)
	var uid *string
	var currentRegistration string
	err = tx.QueryRow(ctx, `SELECT c.cluster_uid,a.registration_id FROM public.clusters c
JOIN public.agent_identities a ON a.cluster_id=c.id
WHERE c.id=$1 AND a.registration_id=$2 AND a.revoked_at IS NULL
  AND c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL FOR UPDATE OF c,a`, cluster, registration).Scan(&uid, &currentRegistration)
	if errors.Is(err, pgx.ErrNoRows) || uid == nil || *uid == "" {
		return time.Time{}, ErrUnauthorized
	}
	if err != nil {
		return time.Time{}, err
	}
	if !protocol.VerifyProof(public, protocol.RenewalTrustMessage(cluster, registration, *uid, input.KeyID, input.PublicKey), input.Proof) {
		return time.Time{}, ErrUnauthorized
	}
	now := s.now()
	if s.Clock == nil {
		// Use the same PostgreSQL transaction clock enforced by migration 041's
		// database-side maximum. Beginning the transaction can precede this code
		// by a small amount, so a full 90-day configured lifetime must be based
		// on transaction_timestamp rather than a later application timestamp.
		if err = tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&now); err != nil {
			return time.Time{}, err
		}
	}
	now = now.Truncate(time.Microsecond)
	expiresAt := now.Add(s.renewalTrustLifetime())
	var oldKeyID string
	var oldPublic []byte
	var oldExpires time.Time
	var oldRevoked *time.Time
	err = tx.QueryRow(ctx, `SELECT key_id,public_key,expires_at,revoked_at FROM public.agent_renewal_trust WHERE cluster_id=$1 FOR UPDATE`, cluster).Scan(&oldKeyID, &oldPublic, &oldExpires, &oldRevoked)
	if errors.Is(err, pgx.ErrNoRows) {
		if input.PreviousKeyID != "" || input.PreviousProof != "" {
			return time.Time{}, ErrUnauthorized
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.agent_renewal_trust(cluster_id,registration_id,key_id,public_key,expires_at)
VALUES($1,$2,$3,$4,$5)`, cluster, registration, input.KeyID, []byte(public), expiresAt)
	} else if err == nil {
		if oldRevoked != nil {
			return time.Time{}, ErrUnauthorized
		}
		if oldKeyID == input.KeyID && string(oldPublic) == string(public) && oldExpires.After(now) {
			expiresAt = oldExpires // exact retry after a lost response is idempotent
			if err = audit(ctx, tx, org, "agent:"+communicationKey, "agent.renewal_trust.confirmed", cluster, request); err != nil {
				return time.Time{}, err
			}
			return expiresAt, tx.Commit(ctx)
		}
		oldKey := ed25519.PublicKey(oldPublic)
		rotationMessage := protocol.RenewalTrustRotationMessage(cluster, registration, *uid, oldKeyID, input.KeyID, input.PublicKey)
		if input.PreviousKeyID != oldKeyID || !oldExpires.After(now) || !protocol.VerifyProof(oldKey, rotationMessage, input.PreviousProof) {
			return time.Time{}, ErrUnauthorized
		}
		_, err = tx.Exec(ctx, `UPDATE public.agent_renewal_trust SET registration_id=$2,key_id=$3,public_key=$4,expires_at=$5
WHERE cluster_id=$1 AND revoked_at IS NULL`, cluster, registration, input.KeyID, []byte(public), expiresAt)
	} else {
		return time.Time{}, err
	}
	if err != nil {
		return time.Time{}, classify(err)
	}
	if err = audit(ctx, tx, org, "agent:"+communicationKey, "agent.renewal_trust.rotated", cluster, request); err != nil {
		return time.Time{}, err
	}
	return expiresAt, tx.Commit(ctx)
}

// RenewAgentIdentity accepts a proof from the current bounded renewal-trust
// key even if the communication key expired. The row lock, registration check,
// UID binding, idempotency ledger, and identity rotation commit atomically.
func (s *Store) RenewAgentIdentity(ctx context.Context, cluster, registration, trustKeyID, nonce string, input protocol.IdentityRenewalRequest, request string) (protocol.Identity, error) {
	result := protocol.Identity{ClusterID: registration, RegistrationID: registration, ManagedClusterID: cluster}
	if !protocol.ValidUUID(input.RequestID) || !protocol.ValidUUID(input.ClusterUID) || !protocol.ValidSHA256Digest(input.ExpectedCurrentKey) {
		return result, ErrUnauthorized
	}
	public, err := protocol.DecodeKey(input.PublicKey)
	if err != nil {
		return result, ErrUnauthorized
	}
	newKeyID := protocol.KeyID(public)
	message := protocol.IdentityRenewalMessage(cluster, registration, input.ClusterUID, trustKeyID, input.ExpectedCurrentKey, input.RequestID, newKeyID, input.PublicKey)
	if !protocol.VerifyProof(public, message, input.Proof) {
		return result, ErrUnauthorized
	}
	digest := sha256.Sum256([]byte(cluster + "\n" + registration + "\n" + input.RequestID + "\n" + input.ClusterUID + "\n" + input.ExpectedCurrentKey + "\n" + newKeyID + "\n" + input.PublicKey + "\n" + input.Proof))
	now := s.now().Truncate(time.Microsecond)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	var org string
	var uid *string
	err = tx.QueryRow(ctx, `SELECT organization_id,cluster_uid FROM public.clusters
WHERE id=$1 AND registration_retired_at IS NULL AND registration_abandoned_at IS NULL FOR UPDATE`, cluster).Scan(&org, &uid)
	if errors.Is(err, pgx.ErrNoRows) || uid == nil || *uid != input.ClusterUID {
		return result, ErrUnauthorized
	}
	if err != nil {
		return result, err
	}
	var activeRegistration, activeKeyID string
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `SELECT registration_id,key_id,revoked_at FROM public.agent_identities WHERE cluster_id=$1 FOR UPDATE`, cluster).Scan(&activeRegistration, &activeKeyID, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) || activeRegistration != registration || revokedAt != nil {
		return result, ErrUnauthorized
	}
	if err != nil {
		return result, err
	}
	var actualTrustKey string
	var trustExpiry time.Time
	var trustRevoked *time.Time
	err = tx.QueryRow(ctx, `SELECT key_id,expires_at,revoked_at FROM public.agent_renewal_trust
WHERE cluster_id=$1 AND registration_id=$2 FOR UPDATE`, cluster, registration).Scan(&actualTrustKey, &trustExpiry, &trustRevoked)
	if errors.Is(err, pgx.ErrNoRows) || actualTrustKey != trustKeyID || trustRevoked != nil || !trustExpiry.After(now) {
		return result, ErrUnauthorized
	}
	if err != nil {
		return result, err
	}
	var savedRegistration, savedTrustKey string
	var savedDigest, savedPublic []byte
	var savedKeyID string
	var savedExpires time.Time
	err = tx.QueryRow(ctx, `SELECT registration_id,renewal_key_id,request_digest,new_agent_key_id,new_agent_public_key,identity_expires_at
FROM public.agent_renewal_requests WHERE cluster_id=$1 AND request_id=$2`, cluster, input.RequestID).Scan(&savedRegistration, &savedTrustKey, &savedDigest, &savedKeyID, &savedPublic, &savedExpires)
	if err == nil {
		if savedRegistration != registration || savedTrustKey != trustKeyID || string(savedDigest) != string(digest[:]) || savedKeyID != newKeyID || string(savedPublic) != string(public) {
			return result, ErrConflict
		}
		result.KeyID, result.ExpiresAt = savedKeyID, savedExpires
		result.RenewalTrustExpiresAt = &trustExpiry
		result.RenewalTrustEnabled = true
		return result, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return result, err
	}
	// Compare-and-swap the communication identity. The renewal key authorizes
	// renewal but two distinct concurrent requests based on the same old
	// identity must not both succeed and strand one caller with a superseded key.
	if activeKeyID != input.ExpectedCurrentKey {
		return result, ErrConflict
	}
	// Keep idempotency records for as long as the renewal key that authorized
	// them remains valid. Otherwise an exact signed retry could be treated as a
	// fresh renewal after the shorter request retention window elapsed.
	if _, err = tx.Exec(ctx, `DELETE FROM public.agent_renewal_requests r
WHERE r.cluster_id=$1 AND r.expires_at<=$2 AND NOT EXISTS (
  SELECT 1 FROM public.agent_renewal_trust t
  WHERE t.cluster_id=r.cluster_id AND t.key_id=r.renewal_key_id
    AND t.revoked_at IS NULL AND t.expires_at>transaction_timestamp()
)`, cluster, now); err != nil {
		return result, err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM public.agent_nonces WHERE cluster_id=$1 AND expires_at<=$2`, cluster, now); err != nil {
		return result, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.agent_nonces(cluster_id,nonce,expires_at) VALUES($1,$2,$3)`, cluster, nonce, now.Add(5*time.Minute)); err != nil {
		if errors.Is(classify(err), ErrConflict) {
			return result, ErrUnauthorized
		}
		return result, err
	}
	if newKeyID == "" || newKeyID == trustKeyID {
		return result, ErrConflict
	}
	expires := now.Add(protocol.KeyLifetime)
	if _, err = tx.Exec(ctx, `UPDATE public.agent_identities SET key_id=$3,public_key=$4,expires_at=$5
WHERE cluster_id=$1 AND registration_id=$2 AND revoked_at IS NULL`, cluster, registration, newKeyID, []byte(public), expires); err != nil {
		return result, classify(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.agent_renewal_requests(cluster_id,request_id,registration_id,renewal_key_id,request_digest,new_agent_key_id,new_agent_public_key,identity_expires_at,created_at,expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, cluster, input.RequestID, registration, trustKeyID, digest[:], newKeyID, []byte(public), expires, now, now.Add(protocol.RenewalRequestRetention)); err != nil {
		return result, classify(err)
	}
	if err = audit(ctx, tx, org, "agent:"+trustKeyID, "agent.identity.renewed", cluster, request); err != nil {
		return result, err
	}
	result.KeyID, result.ExpiresAt = newKeyID, expires
	result.RenewalTrustExpiresAt = &trustExpiry
	result.RenewalTrustEnabled = true
	return result, tx.Commit(ctx)
}

func ValidateRenewalTrustLifetime(lifetime time.Duration) error {
	if lifetime < protocol.MinRenewalTrustLifetime || lifetime > protocol.MaxRenewalTrustLifetime {
		return fmt.Errorf("renewal trust lifetime must be between 8 days and 90 days")
	}
	return nil
}
