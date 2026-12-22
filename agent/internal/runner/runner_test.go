package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/state"
	"kordex.local/api/protocol"
)

type collector struct{}

type renewalCollector struct{ uid string }

func (c renewalCollector) ClusterUID(context.Context) (string, error) { return c.uid, nil }
func (c renewalCollector) Collect(context.Context) (protocol.Report, error) {
	return protocol.Report{ClusterUID: c.uid, ObservedAt: time.Now().UTC(), KubernetesVersion: "v1.35.0", Nodes: []protocol.Node{}}, nil
}

func TestExpiredCommunicationIdentityRenewsWithBoundedClusterTrust(t *testing.T) {
	for _, outage := range []time.Duration{25 * time.Hour, 72 * time.Hour, 7 * 24 * time.Hour} {
		t.Run(outage.String(), func(t *testing.T) {
			const registrationID = "80bd80f9-f097-4474-86f4-b80986fd5423"
			const managedID = "55555555-5555-4555-8555-555555555555"
			const clusterUID = "f5555555-5555-4555-8555-555555555555"
			_, communication, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			trustPublic, trustPrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			clock := time.Now().UTC().Truncate(time.Second)
			commExpired := clock.Add(-outage)
			localCommExpiry := &commExpired
			expectedIdentityCalls := int32(0)
			if outage == 72*time.Hour {
				// Models a process stop after renewal trust was durably saved but
				// before the updated communication-key expiry reached disk.
				localCommExpiry = nil
				expectedIdentityCalls = 1
			}
			trustExpires := clock.Add(20 * 24 * time.Hour)
			var renewedPublic ed25519.PublicKey
			var renewalCalls, identityCalls, reportCalls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				body, readErr := io.ReadAll(req.Body)
				if readErr != nil {
					t.Error(readErr)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if req.Header.Get("X-Kordex-Cluster") != registrationID {
					t.Errorf("renewal used wrong registration identity %q", req.Header.Get("X-Kordex-Cluster"))
				}
				switch req.URL.Path {
				case "/v1/agent/identity":
					identityCalls.Add(1)
					if len(renewedPublic) == 0 || !protocol.Verify(req, renewedPublic, body, time.Now()) {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: registrationID, RegistrationID: registrationID, ManagedClusterID: managedID, KeyID: protocol.KeyID(renewedPublic), ExpiresAt: clock.Add(24 * time.Hour), RenewalTrustEnabled: true, RenewalTrustExpiresAt: &trustExpires})
				case "/v1/agent/renew":
					renewalCalls.Add(1)
					if !protocol.Verify(req, trustPublic, body, time.Now()) {
						t.Error("renewal endpoint did not authenticate the separate renewal key")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					var input protocol.IdentityRenewalRequest
					if json.Unmarshal(body, &input) != nil || input.ClusterUID != clusterUID || !protocol.ValidUUID(input.RequestID) || input.ExpectedCurrentKey != protocol.KeyID(communication.Public().(ed25519.PublicKey)) {
						t.Errorf("invalid cluster-bound renewal request: %+v", input)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					newPublic, decodeErr := protocol.DecodeKey(input.PublicKey)
					if decodeErr != nil || !protocol.VerifyProof(newPublic, protocol.IdentityRenewalMessage(managedID, registrationID, clusterUID, protocol.KeyID(trustPublic), input.ExpectedCurrentKey, input.RequestID, protocol.KeyID(newPublic), input.PublicKey), input.Proof) {
						t.Error("renewal request did not prove possession of the next communication key")
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					renewedPublic = newPublic
					_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: registrationID, RegistrationID: registrationID, ManagedClusterID: managedID, KeyID: protocol.KeyID(newPublic), ExpiresAt: clock.Add(24 * time.Hour), RenewalTrustEnabled: true, RenewalTrustExpiresAt: &trustExpires})
				case "/v1/agent/report":
					if len(renewedPublic) == 0 || !protocol.Verify(req, renewedPublic, body, time.Now()) {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					reportCalls.Add(1)
					w.WriteHeader(http.StatusAccepted)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			remote, err := client.New(server.URL, registrationID, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			remote.HTTP = server.Client()
			stateStore := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
			initial := state.State{
				ClusterID: registrationID, ConfiguredRegistrationID: registrationID, ManagedClusterID: managedID,
				ClusterUID: clusterUID, PrivateKey: communication, RenewalPrivateKey: trustPrivate,
				RenewalTrustExpiresAt: &trustExpires, IdentityExpiresAt: localCommExpiry,
			}
			if err = stateStore.Save(context.Background(), &initial); err != nil {
				t.Fatal(err)
			}
			worker := Runner{Client: remote, Store: stateStore, Collector: renewalCollector{uid: clusterUID}, Clock: func() time.Time { return clock }, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
			if err = worker.Step(context.Background()); err != nil {
				t.Fatalf("expired communication key did not renew through bounded cluster trust: %v", err)
			}
			saved, err := stateStore.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if renewalCalls.Load() != 1 || identityCalls.Load() != expectedIdentityCalls || reportCalls.Load() != 1 {
				t.Fatalf("unexpected renewal lifecycle: renew=%d ordinaryIdentity=%d expectedIdentity=%d reports=%d", renewalCalls.Load(), identityCalls.Load(), expectedIdentityCalls, reportCalls.Load())
			}
			if len(saved.PendingKey) != 0 || saved.RenewalRequestID != "" || string(saved.PrivateKey) == string(communication) || string(saved.RenewalPrivateKey) != string(trustPrivate) || saved.IdentityExpiresAt == nil || !saved.IdentityExpiresAt.After(clock) {
				t.Fatalf("renewal did not durably replace only the communication identity: pending=%t requestIDPresent=%t commRotated=%t trustRetained=%t expiryFuture=%t", len(saved.PendingKey) != 0, saved.RenewalRequestID != "", string(saved.PrivateKey) != string(communication), string(saved.RenewalPrivateKey) == string(trustPrivate), saved.IdentityExpiresAt != nil && saved.IdentityExpiresAt.After(clock))
			}
			if _, err = remote.Identity(context.Background(), trustPrivate); err == nil {
				t.Fatal("renewal trust key authenticated an ordinary identity API route")
			}
		})
	}
}

func TestPreRenewalAgentStateBootstrapsTrustWithoutChangingRegistration(t *testing.T) {
	const registrationID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	const managedID = "55555555-5555-4555-8555-555555555555"
	const clusterUID = "f5555555-5555-4555-8555-555555555555"
	_, communication, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now().UTC().Truncate(time.Second)
	identityExpiry := clock.Add(18 * time.Hour)
	trustExpiry := clock.Add(protocol.RenewalTrustLifetime)
	var registeredTrustKey ed25519.PublicKey
	var trustRegistrations, reports atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, readErr := io.ReadAll(req.Body)
		if readErr != nil {
			t.Error(readErr)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.URL.Path {
		case "/v1/agent/identity":
			if !protocol.Verify(req, communication.Public().(ed25519.PublicKey), body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.Identity{
				ClusterID: registrationID, RegistrationID: registrationID, ManagedClusterID: managedID,
				KeyID: protocol.KeyID(communication.Public().(ed25519.PublicKey)), ExpiresAt: identityExpiry,
				RenewalTrustEnabled: true,
			})
		case "/v1/agent/renewal-trust":
			if !protocol.Verify(req, communication.Public().(ed25519.PublicKey), body, time.Now()) {
				t.Error("legacy communication identity did not authenticate renewal-trust provisioning")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var input protocol.RenewalTrustRegistration
			if json.Unmarshal(body, &input) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			public, decodeErr := protocol.DecodeKey(input.PublicKey)
			if decodeErr != nil || input.KeyID != protocol.KeyID(public) || !protocol.VerifyProof(public, protocol.RenewalTrustMessage(managedID, registrationID, clusterUID, input.KeyID, input.PublicKey), input.Proof) {
				t.Error("renewal trust was not bound to the existing permanent cluster, registration, and Kubernetes UID")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			registeredTrustKey = public
			trustRegistrations.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]time.Time{"expiresAt": trustExpiry})
		case "/v1/agent/report":
			if registeredTrustKey == nil || !protocol.Verify(req, communication.Public().(ed25519.PublicKey), body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			reports.Add(1)
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	stateStore := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	legacyState := state.State{
		ClusterID: registrationID, ConfiguredRegistrationID: registrationID, ManagedClusterID: managedID,
		ClusterUID: clusterUID, PrivateKey: communication, IdentityExpiresAt: &identityExpiry,
	}
	if err = stateStore.Save(context.Background(), &legacyState); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: stateStore, Collector: renewalCollector{uid: clusterUID}, Clock: func() time.Time { return clock }}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatalf("active pre-renewal Agent did not upgrade its renewal trust: %v", err)
	}
	saved, err := stateStore.Load(context.Background())
	if err != nil || trustRegistrations.Load() != 1 || reports.Load() != 1 {
		t.Fatalf("legacy registration did not provision bounded trust and synchronize: trustRegistrations=%d reports=%d err=%v", trustRegistrations.Load(), reports.Load(), err)
	}
	if saved.ClusterID != registrationID || saved.ConfiguredRegistrationID != registrationID || saved.ManagedClusterID != managedID || saved.ClusterUID != clusterUID || string(saved.PrivateKey) != string(communication) || len(saved.RenewalPrivateKey) != ed25519.PrivateKeySize || saved.RenewalTrustExpiresAt == nil || !saved.RenewalTrustExpiresAt.Equal(trustExpiry) {
		t.Fatal("renewal-trust upgrade changed the existing registration or failed to persist distinct bounded trust")
	}
}

func TestExpiredRenewalAuthorizationRequiresAuditedRecovery(t *testing.T) {
	const registrationID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	_, communication, _ := ed25519.GenerateKey(rand.Reader)
	_, trust, _ := ed25519.GenerateKey(rand.Reader)
	clock := time.Now().UTC()
	commExpiry, trustExpiry := clock.Add(-time.Hour), clock.Add(-time.Minute)
	var renewals atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/agent/renew" {
			renewals.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	stateStore := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: registrationID, ConfiguredRegistrationID: registrationID, ClusterUID: "33333333-3333-4333-8333-333333333333", PrivateKey: communication, RenewalPrivateKey: trust, RenewalTrustExpiresAt: &trustExpiry, IdentityExpiresAt: &commExpiry}
	if err = stateStore.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: stateStore, Collector: renewalCollector{uid: initial.ClusterUID}, Clock: func() time.Time { return clock }}
	if err = worker.Step(context.Background()); err == nil || !strings.Contains(err.Error(), "supported registration recovery required") {
		t.Fatalf("expired renewal authorization did not fail closed into guided recovery: error=%t", err != nil)
	}
	if renewals.Load() != 0 {
		t.Fatal("expired renewal credential was used")
	}
}

func TestRejectedRenewalAuthorizationIsRecordedInsteadOfMisreportedAsOrdinaryExpiry(t *testing.T) {
	const registrationID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	const clusterUID = "33333333-3333-4333-8333-333333333333"
	_, communication, _ := ed25519.GenerateKey(rand.Reader)
	_, trust, _ := ed25519.GenerateKey(rand.Reader)
	clock := time.Now().UTC()
	commExpiry, trustExpiry := clock.Add(-time.Hour), clock.Add(24*time.Hour)
	var renewals atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/agent/renew" {
			renewals.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: registrationID, ConfiguredRegistrationID: registrationID, ClusterUID: clusterUID, PrivateKey: communication, RenewalPrivateKey: trust, RenewalTrustExpiresAt: &trustExpiry, IdentityExpiresAt: &commExpiry}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: store, Collector: renewalCollector{uid: clusterUID}, Clock: func() time.Time { return clock }}
	if err = worker.Step(context.Background()); err == nil {
		t.Fatal("rejected renewal unexpectedly succeeded")
	}
	saved, err := store.Load(context.Background())
	if err != nil || renewals.Load() != 1 || saved.IdentityLastRenewalFailureCode != "renewal_rejected" || saved.IdentityLastRenewalFailureAt == nil {
		t.Fatalf("rejected bounded renewal credential was misclassified or lost: failureCode=%q failureTimePresent=%t requests=%d loadError=%t", saved.IdentityLastRenewalFailureCode, saved.IdentityLastRenewalFailureAt != nil, renewals.Load(), err != nil)
	}
}

func TestSafeStepFailureCodeClassifiesReportRejectionsWithoutReflectingServerText(t *testing.T) {
	tests := []struct {
		name  string
		stage string
		err   error
		want  string
	}{
		{name: "invalid report", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusBadRequest, Code: "invalid_report"}, want: "inventory_report_invalid"},
		{name: "invalid report category", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusBadRequest, Code: "invalid_report", Reason: "node_labels"}, want: "inventory_report_invalid_node_labels"},
		{name: "workload inventory category", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusBadRequest, Code: "invalid_report", Reason: "workload_inventory_pods"}, want: "inventory_report_invalid_workload_inventory_pods"},
		{name: "untrusted report category", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusBadRequest, Code: "invalid_report", Reason: "synthetic-private-value"}, want: "inventory_report_invalid"},
		{name: "stale report", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusConflict, Code: "stale_report"}, want: "inventory_report_stale"},
		{name: "unknown code", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusBadRequest, Code: "synthetic-private-value"}, want: "inventory_report_rejected"},
		{name: "server error", stage: "inventory_report_upload", err: &client.APIError{Status: http.StatusServiceUnavailable, Code: "internal"}, want: "inventory_report_server_error"},
		{name: "non report stage", stage: "maintenance_sync", err: &client.APIError{Status: http.StatusBadRequest, Code: "invalid_report"}, want: "maintenance_sync"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := safeStepFailureCode(test.stage, test.err)
			if got != test.want {
				t.Fatalf("safeStepFailureCode() = %q, want %q", got, test.want)
			}
			if strings.Contains(got, "synthetic-private-value") {
				t.Fatalf("error text was reflected into diagnostic: %q", got)
			}
		})
	}
}

func (collector) ClusterUID(context.Context) (string, error) { return "kube-system-uid", nil }
func (collector) Collect(context.Context) (protocol.Report, error) {
	return protocol.Report{ClusterUID: "kube-system-uid", ObservedAt: time.Now(), KubernetesVersion: "v1.35.0", Nodes: []protocol.Node{}}, nil
}

type identityStatusObserver struct {
	expiresAt, rotatedAt, failedAt *time.Time
	failureCode                    string
	window                         time.Duration
}

func (*identityStatusObserver) RecordCycle(error) {}
func (o *identityStatusObserver) RecordIdentityLifecycle(expiresAt, rotatedAt, failedAt *time.Time, failureCode string, window time.Duration) {
	o.expiresAt, o.rotatedAt, o.failedAt, o.failureCode, o.window = expiresAt, rotatedAt, failedAt, failureCode, window
}

type pendingRecoveryRecorder struct {
	calls int
	key   ed25519.PrivateKey
	err   error
	errs  []error
	keys  []ed25519.PrivateKey
}

func (r *pendingRecoveryRecorder) RecoverRegistration(_ context.Context, key ed25519.PrivateKey) (bool, error) {
	r.calls++
	r.key = append(ed25519.PrivateKey(nil), key...)
	r.keys = append(r.keys, append(ed25519.PrivateKey(nil), key...))
	if r.calls <= len(r.errs) {
		return true, r.errs[r.calls-1]
	}
	return true, r.err
}

func TestConfiguredRenewalWindowRotatesBeforeDefaultThresholdAndPersistsStatus(t *testing.T) {
	const clusterID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var rotations atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/agent/identity":
			if !protocol.Verify(r, public, body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: clusterID, RegistrationID: clusterID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(13 * time.Hour)})
		case "/v1/agent/rotate":
			if !protocol.Verify(r, public, body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var request protocol.Rotation
			if json.Unmarshal(body, &request) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			next, decodeErr := protocol.DecodeKey(request.PublicKey)
			if decodeErr != nil || !protocol.VerifyProof(next, protocol.RotationMessage(clusterID, protocol.KeyID(public), request.PublicKey), request.Proof) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			rotations.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: clusterID, RegistrationID: clusterID, KeyID: protocol.KeyID(next), ExpiresAt: time.Now().Add(24 * time.Hour)})
		case "/v1/agent/report":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: clusterID, ClusterUID: "kube-system-uid", PrivateKey: private}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	observer := &identityStatusObserver{}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), Observer: observer, RenewalWindow: 18 * time.Hour}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rotations.Load() != 1 {
		t.Fatalf("configured 18-hour renewal window did not rotate a 13-hour identity: rotations=%d", rotations.Load())
	}
	saved, err := store.Load(context.Background())
	if err != nil || saved.IdentityExpiresAt == nil || saved.IdentityLastRotatedAt == nil || saved.IdentityLastRenewalFailureAt != nil || saved.IdentityLastRenewalFailureCode != "" {
		t.Fatalf("renewal status not persisted cleanly: state=%+v err=%v", saved, err)
	}
	if observer.expiresAt == nil || observer.rotatedAt == nil || observer.failedAt != nil || observer.window != 18*time.Hour {
		t.Fatalf("readiness observer missed identity renewal status: %+v", observer)
	}
}

func TestRenewalFailureIsPersistedWithoutRawErrorAndSurvivesRestart(t *testing.T) {
	const clusterID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/agent/identity" {
			if !protocol.Verify(r, public, body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: clusterID, RegistrationID: clusterID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(2 * time.Hour)})
			return
		}
		if r.URL.Path == "/v1/agent/rotate" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"upstream_unavailable"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: clusterID, ClusterUID: "kube-system-uid", PrivateKey: private}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), RenewalWindow: 18 * time.Hour}
	if err = worker.Step(context.Background()); err == nil {
		t.Fatal("renewal unexpectedly succeeded during Hub outage")
	}
	saved, err := store.Load(context.Background())
	if err != nil || saved.IdentityLastRenewalFailureCode != "hub_unavailable" || saved.IdentityLastRenewalFailureAt == nil || len(saved.PendingKey) == 0 {
		t.Fatalf("renewal outage state was not safely persisted: state=%+v err=%v", saved, err)
	}
	data, err := os.ReadFile(store.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "upstream_unavailable") || strings.Contains(string(data), "management API status") {
		t.Fatal("raw Hub error was persisted in Agent identity state")
	}
	restarted, err := (state.FileStore{Path: store.Path}).Load(context.Background())
	if err != nil || restarted.IdentityLastRenewalFailureCode != "hub_unavailable" || restarted.IdentityLastRenewalFailureAt == nil {
		t.Fatalf("renewal failure did not survive restart: state=%+v err=%v", restarted, err)
	}
}

func TestTransientHubOutageDuringRenewalRetriesPersistedKeyAfterRestart(t *testing.T) {
	const clusterID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var currentPublic = public
	var outage = true
	var rotationAttempts, enrollmentAttempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		respond := func(value any) {
			w.Header().Set("Content-Type", "application/json")
			if encodeErr := json.NewEncoder(w).Encode(value); encodeErr != nil {
				t.Error(encodeErr)
			}
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			if !protocol.Verify(r, currentPublic, body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				respond(map[string]string{"error": "unauthorized"})
				return
			}
			respond(protocol.Identity{ClusterID: clusterID, RegistrationID: clusterID, KeyID: protocol.KeyID(currentPublic), ExpiresAt: time.Now().Add(2 * time.Hour)})
		case "/v1/agent/rotate":
			if !protocol.Verify(r, currentPublic, body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			rotationAttempts.Add(1)
			var rotation protocol.Rotation
			if decodeErr := json.Unmarshal(body, &rotation); decodeErr != nil {
				t.Errorf("decode rotation: %v", decodeErr)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			nextPublic, decodeErr := protocol.DecodeKey(rotation.PublicKey)
			if decodeErr != nil || !protocol.VerifyProof(nextPublic, protocol.RotationMessage(clusterID, protocol.KeyID(currentPublic), rotation.PublicKey), rotation.Proof) {
				t.Errorf("rotation proof invalid: %v", decodeErr)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if outage {
				w.WriteHeader(http.StatusServiceUnavailable)
				respond(map[string]string{"error": "temporary_hub_outage"})
				return
			}
			currentPublic = nextPublic
			respond(protocol.Identity{ClusterID: clusterID, RegistrationID: clusterID, KeyID: protocol.KeyID(currentPublic), ExpiresAt: time.Now().Add(24 * time.Hour)})
		case "/v1/agent/enroll":
			enrollmentAttempts.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		case "/v1/agent/report":
			if !protocol.Verify(r, currentPublic, body, time.Now()) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	statePath := filepath.Join(t.TempDir(), "identity.json")
	store := state.FileStore{Path: statePath}
	initial := state.State{ClusterID: clusterID, ClusterUID: "kube-system-uid", PrivateKey: private}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, EnrollmentToken: "mounted-but-not-a-recovery-credential", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), RenewalWindow: 18 * time.Hour}
	if err = worker.Step(context.Background()); err == nil {
		t.Fatal("renewal unexpectedly succeeded during simulated Hub outage")
	}
	afterOutage, err := store.Load(context.Background())
	if err != nil || len(afterOutage.PendingKey) != ed25519.PrivateKeySize || afterOutage.IdentityLastRenewalFailureCode != "hub_unavailable" {
		t.Fatalf("failed renewal did not retain a retryable pending key and safe diagnostic: state=%+v err=%v", afterOutage, err)
	}

	// Simulate process restart and Hub recovery. The pending key probe is denied
	// because the first rotation did not commit; the still-valid identity then
	// retries the same persisted key through the ordinary authenticated route.
	outage = false
	restarted := Runner{Client: remote, Store: state.FileStore{Path: statePath}, Collector: collector{}, EnrollmentToken: worker.EnrollmentToken, Logger: worker.Logger, RenewalWindow: worker.RenewalWindow}
	if err = restarted.Step(context.Background()); err != nil {
		t.Fatalf("valid Agent did not renew automatically after Hub recovery: %v", err)
	}
	afterRecovery, err := (state.FileStore{Path: statePath}).Load(context.Background())
	if err != nil || len(afterRecovery.PendingKey) != 0 || afterRecovery.IdentityLastRotatedAt == nil || afterRecovery.IdentityLastRenewalFailureAt != nil || afterRecovery.IdentityLastRenewalFailureCode != "" {
		t.Fatalf("successful reconnect did not finalize rotation state: state=%+v err=%v", afterRecovery, err)
	}
	if rotationAttempts.Load() != 2 {
		t.Fatalf("rotation attempts=%d, want initial failed attempt and one retry", rotationAttempts.Load())
	}
	if enrollmentAttempts.Load() != 0 {
		t.Fatal("registered Agent incorrectly used its bootstrap token during renewal recovery")
	}
}

func TestExpiredIdentityFailsClosedAndPersistsRecoveryGuidanceCode(t *testing.T) {
	const clusterID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nonIdentityCalls atomic.Int32
	var enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agent/identity" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
		}
		nonIdentityCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	expires := time.Now().Add(-time.Hour).UTC()
	initial := state.State{ClusterID: clusterID, ClusterUID: "kube-system-uid", PrivateKey: private, IdentityExpiresAt: &expires, IdentityRenewalWindowSeconds: int64((12 * time.Hour).Seconds())}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, EnrollmentToken: "still-mounted-bootstrap-token", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil {
		t.Fatal("expired Agent identity was accepted")
	}
	saved, loadErr := store.Load(context.Background())
	if loadErr != nil || saved.IdentityLastRenewalFailureCode != "identity_expired" || saved.IdentityLastRenewalFailureAt == nil {
		t.Fatalf("expired identity recovery status was not persisted: state=%+v err=%v", saved, loadErr)
	}
	if nonIdentityCalls.Load() != 0 {
		t.Fatal("expired identity reached inventory or maintenance routes")
	}
	if enrollmentCalls.Load() != 0 {
		t.Fatal("expired identity fell back to bootstrap enrollment instead of authorized recovery")
	}
}

func TestRecoveryOnlyForbiddenIdentityUsesRecoveryBridgeWithoutBootstrap(t *testing.T) {
	const clusterID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: clusterID, ConfiguredRegistrationID: clusterID, ClusterUID: "kube-system-uid", PrivateKey: private, EnrollmentPending: true}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	recoveryErr := errors.New("awaiting owner-authorized registration recovery")
	recorder := &pendingRecoveryRecorder{err: recoveryErr}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Recovery: recorder, EnrollmentToken: "exposed-token-must-not-be-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil || !strings.Contains(err.Error(), recoveryErr.Error()) {
		t.Fatalf("forbidden normal identity route did not enter the recovery bridge: %v", err)
	}
	if recorder.calls != 1 {
		t.Fatalf("recovery bridge calls=%d, want 1", recorder.calls)
	}
	if enrollmentCalls.Load() != 0 {
		t.Fatal("403 from a recovery-only relay mapping caused bootstrap token submission")
	}
}

func TestForbiddenIdentityNeverFallsBackToBootstrapEnrollment(t *testing.T) {
	const clusterID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: clusterID, ConfiguredRegistrationID: clusterID, ClusterUID: "kube-system-uid", PrivateKey: private, EnrollmentPending: true}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, EnrollmentToken: "exposed-token-must-not-be-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil || !strings.Contains(err.Error(), "bootstrap enrollment is not attempted") {
		t.Fatalf("forbidden identity access did not fail closed: %v", err)
	}
	if enrollmentCalls.Load() != 0 {
		t.Fatal("forbidden identity access caused bootstrap token submission")
	}
}

func TestExpiredIdentityCreatesDurableFreshRecoveryCandidateWithoutBootstrap(t *testing.T) {
	const oldID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	_, oldKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var identityCalls, enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identityCalls.Add(1)
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, oldID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	expires := time.Now().Add(-time.Hour).UTC()
	initial := state.State{ClusterID: oldID, ClusterUID: "kube-system-uid", ManagedClusterID: "55555555-5555-4555-8555-555555555555", PrivateKey: oldKey, IdentityExpiresAt: &expires}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	recorder := &pendingRecoveryRecorder{err: errors.New("awaiting owner-authorized recovery")}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Recovery: recorder, EnrollmentToken: "mounted-but-never-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil || !strings.Contains(err.Error(), "owner-authorized recovery") {
		t.Fatalf("expired identity should remain pending recovery, got %v", err)
	}
	saved, loadErr := store.Load(context.Background())
	if loadErr != nil || !saved.RecoveryPending || saved.RecoveryOldRegistrationID != oldID || saved.ClusterID == oldID || saved.RecoveryStartedAt == nil || saved.EnrollmentPending {
		t.Fatalf("fresh recovery candidate was not durably staged: state=%+v err=%v", saved, loadErr)
	}
	if len(saved.PrivateKey) != ed25519.PrivateKeySize || string(saved.PrivateKey) == string(oldKey) || string(recorder.key) != string(saved.PrivateKey) {
		t.Fatal("recovery candidate did not replace and discard the expired Agent key")
	}
	if remote.ClusterID != saved.ClusterID || identityCalls.Load() != 1 || enrollmentCalls.Load() != 0 {
		t.Fatalf("candidate request binding or enrollment fallback is unsafe: cluster=%s calls=%d enrollments=%d", remote.ClusterID, identityCalls.Load(), enrollmentCalls.Load())
	}

	// A process restart must retry the same candidate pair, not mint a new key
	// or registration and invalidate already-recorded recovery evidence.
	restartedClient, err := client.New(server.URL, oldID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	restartedClient.HTTP = server.Client()
	restartedRecorder := &pendingRecoveryRecorder{err: recorder.err}
	restarted := Runner{Client: restartedClient, Store: state.FileStore{Path: store.Path}, Collector: collector{}, Recovery: restartedRecorder, EnrollmentToken: "mounted-but-never-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = restarted.Step(context.Background()); err == nil {
		t.Fatal("restart unexpectedly bypassed pending owner authorization")
	}
	reloaded, loadErr := store.Load(context.Background())
	if loadErr != nil || !reloaded.RecoveryPending || reloaded.ClusterID != saved.ClusterID || string(restartedRecorder.key) != string(saved.PrivateKey) || restartedClient.ClusterID != saved.ClusterID {
		t.Fatalf("restart changed the durable candidate: state=%+v err=%v", reloaded, loadErr)
	}
	if enrollmentCalls.Load() != 0 {
		t.Fatal("expired identity used the mounted enrollment token")
	}
}

func TestConsumedRecoveryCandidateIsReplacedAndRetriedOnce(t *testing.T) {
	const oldID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	const consumedCandidateID = "a43c70e8-5555-4555-8555-b3334cc02201"
	const managedID = "55555555-5555-4555-8555-555555555555"
	_, priorKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var identityCalls, enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agent/identity" {
			identityCalls.Add(1)
		}
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	remote, err := client.New(server.URL, consumedCandidateID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{
		ClusterID: consumedCandidateID, ConfiguredRegistrationID: consumedCandidateID, ManagedClusterID: managedID,
		ClusterUID: "kube-system-uid", PrivateKey: priorKey, EnrollmentPending: true,
	}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	recorder := &pendingRecoveryRecorder{errs: []error{
		&client.RecoveryCandidateConsumedError{OldRegistrationID: oldID, Cause: &client.APIError{Status: http.StatusConflict, Code: client.ErrorRecoveryCandidateConsumed}},
		errors.New("awaiting owner-authorized recovery"),
	}}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Recovery: recorder, EnrollmentToken: "must-not-be-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil || !strings.Contains(err.Error(), "owner-authorized recovery") {
		t.Fatalf("replacement candidate should remain pending human authorization, got %v", err)
	}
	saved, loadErr := store.Load(context.Background())
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if recorder.calls != 2 || len(recorder.keys) != 2 {
		t.Fatalf("consumed candidate was not retried exactly once: calls=%d", recorder.calls)
	}
	if saved.ClusterID == consumedCandidateID || saved.ClusterID == oldID || saved.ClusterID == managedID || remote.ClusterID != saved.ClusterID {
		t.Fatalf("replacement candidate identity was not rebound safely: stored=%q client=%q", saved.ClusterID, remote.ClusterID)
	}
	if string(recorder.keys[0]) == string(recorder.keys[1]) || string(saved.PrivateKey) != string(recorder.keys[1]) {
		t.Fatal("replacement recovery key was not fresh and durably persisted before retry")
	}
	if !saved.RecoveryPending || saved.RecoveryOldRegistrationID != oldID || saved.ManagedClusterID != managedID || saved.ClusterUID != "kube-system-uid" || saved.ConfiguredRegistrationID != consumedCandidateID || saved.EnrollmentPending {
		t.Fatalf("candidate rotation changed permanent recovery anchors: %+v", saved)
	}
	if enrollmentCalls.Load() != 0 || identityCalls.Load() != 1 {
		t.Fatalf("candidate rotation fell back to enrollment or repeated identity auth: identity=%d enrollment=%d", identityCalls.Load(), enrollmentCalls.Load())
	}
}

func TestGenericRecoveryConflictDoesNotRotateCandidate(t *testing.T) {
	const oldID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	const candidateID = "a43c70e8-5555-4555-8555-b3334cc02201"
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer server.Close()
	remote, err := client.New(server.URL, oldID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	started := time.Now().UTC()
	initial := state.State{ClusterID: candidateID, ConfiguredRegistrationID: oldID, ClusterUID: "kube-system-uid", PrivateKey: key, RecoveryPending: true, RecoveryOldRegistrationID: oldID, RecoveryStartedAt: &started}
	if err = store.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	recorder := &pendingRecoveryRecorder{err: &client.APIError{Status: http.StatusConflict, Code: "already_exists"}}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Recovery: recorder, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil || !strings.Contains(err.Error(), "already_exists") {
		t.Fatalf("generic recovery conflict was not preserved: %v", err)
	}
	saved, loadErr := store.Load(context.Background())
	if loadErr != nil || recorder.calls != 1 || saved.ClusterID != candidateID || string(saved.PrivateKey) != string(key) || remote.ClusterID != candidateID {
		t.Fatalf("generic conflict rotated or lost the pending candidate: calls=%d state=%+v err=%v", recorder.calls, saved, loadErr)
	}
}

func TestCompletedRecoverySurvivesRestartWithOriginalDeploymentID(t *testing.T) {
	const oldID = "80bd80f9-f097-4474-86f4-b80986fd5423"
	const managedID = "55555555-5555-4555-8555-555555555555"
	public, candidateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	candidateID := "a43c70e8-5555-4555-8555-b3334cc02201"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil || !protocol.Verify(r, public, body, time.Now()) || r.Header.Get("X-Kordex-Cluster") != candidateID {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: candidateID, RegistrationID: candidateID, ManagedClusterID: managedID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(24 * time.Hour), SnapshotVersion: 7})
		case "/v1/agent/report":
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, oldID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	started := time.Now().UTC()
	candidate := state.State{
		ClusterID: candidateID, ConfiguredRegistrationID: oldID, ManagedClusterID: managedID,
		ClusterUID: "kube-system-uid", PrivateKey: candidateKey, RecoveryPending: true,
		RecoveryOldRegistrationID: oldID, RecoveryStartedAt: &started,
	}
	if err = store.Save(context.Background(), &candidate); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: store, Collector: collector{}, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatalf("authorized candidate identity could not finish local activation: %v", err)
	}
	completed, err := store.Load(context.Background())
	if err != nil || completed.RecoveryPending || completed.RecoveryOldRegistrationID != "" || completed.RecoveryStartedAt != nil || completed.ClusterID != candidateID || completed.ConfiguredRegistrationID != oldID || completed.Version != 8 {
		t.Fatalf("recovery completion was not durably recorded: state=%+v err=%v", completed, err)
	}

	// The original deployment setting remains a safe anchor after restart, but
	// all protocol traffic uses the active, recovered registration ID.
	restarted, err := client.New(server.URL, oldID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	restarted.HTTP = server.Client()
	worker = Runner{Client: restarted, Store: store, Collector: collector{}, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatalf("recovered identity did not survive restart: %v", err)
	}
	if restarted.ClusterID != candidateID {
		t.Fatalf("restart used deployment ID %q instead of active recovered ID", restarted.ClusterID)
	}
}

func TestParseRenewalWindowBounds(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
		bad   bool
	}{{"", protocol.KeyRotationInterval, false}, {"18h", 18 * time.Hour, false}, {"30s", 0, true}, {"24h", 0, true}, {"not-a-duration", 0, true}} {
		got, err := ParseRenewalWindow(tc.value)
		if (err != nil) != tc.bad || (!tc.bad && got != tc.want) {
			t.Errorf("ParseRenewalWindow(%q) = %s, %v; want %s, bad=%v", tc.value, got, err, tc.want, tc.bad)
		}
	}
}

func TestLostRotationResponseAndRestart(t *testing.T) {
	var public ed25519.PublicKey
	var lastVersion int64
	failRotation := true
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		respond := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		if r.URL.Path == "/v1/agent/enroll" {
			var e protocol.Enrollment
			if err := json.Unmarshal(body, &e); err != nil {
				t.Error(err)
			}
			var err error
			public, err = protocol.DecodeKey(e.PublicKey)
			if err != nil || !protocol.VerifyProof(public, protocol.EnrollmentMessage(e), e.Proof) {
				t.Error("invalid enrollment")
			}
			respond(protocol.Identity{ClusterID: e.ClusterID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(time.Hour)})
			return
		}
		if len(public) == 0 || !protocol.Verify(r, public, body, time.Now()) {
			w.WriteHeader(401)
			respond(map[string]string{"error": "unauthorized"})
			return
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			respond(protocol.Identity{ClusterID: r.Header.Get("X-Kordex-Cluster"), KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(24 * time.Hour)})
		case "/v1/agent/rotate":
			var rotation protocol.Rotation
			if err := json.Unmarshal(body, &rotation); err != nil {
				t.Error(err)
			}
			next, err := protocol.DecodeKey(rotation.PublicKey)
			if err != nil || !protocol.VerifyProof(next, protocol.RotationMessage(r.Header.Get("X-Kordex-Cluster"), protocol.KeyID(public), rotation.PublicKey), rotation.Proof) {
				t.Error("invalid rotation")
			}
			public = next
			if failRotation {
				failRotation = false
				w.WriteHeader(503)
				respond(map[string]string{"error": "lost_response"})
				return
			}
			respond(protocol.Identity{KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(24 * time.Hour)})
		case "/v1/agent/report":
			var report protocol.Report
			if err := json.Unmarshal(body, &report); err != nil {
				t.Error(err)
			}
			if report.Version <= lastVersion {
				t.Error("replayed inventory version")
			}
			lastVersion = report.Version
			respond(map[string]string{"status": "accepted"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, "80bd80f9-f097-4474-86f4-b80986fd5423", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	durable := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	worker := Runner{Client: remote, Store: durable, Collector: collector{}, EnrollmentToken: "single-use-test-token", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err == nil {
		t.Fatal("expected lost rotation response")
	}
	saved, err := durable.Load(context.Background())
	if err != nil || len(saved.PendingKey) == 0 {
		t.Fatal("pending rotation not persisted")
	}
	restarted := worker
	restarted.EnrollmentToken = ""
	if err = restarted.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = restarted.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved, err = durable.Load(context.Background())
	if err != nil || len(saved.PendingKey) != 0 || saved.Version != 2 || lastVersion != 2 {
		t.Fatal("rotation/restart state did not recover")
	}
	if saved.IdentityExpiresAt == nil || saved.IdentityLastRotatedAt == nil || saved.IdentityLastRenewalFailureAt != nil || saved.IdentityLastRenewalFailureCode != "" {
		t.Fatalf("recovered pending rotation lifecycle was not persisted: state=%+v", saved)
	}
}

type recoverableOperations struct {
	recovered  atomic.Bool
	recoveries atomic.Int32
	syncs      atomic.Int32
}

func (o *recoverableOperations) RecoverRegistration(context.Context, ed25519.PrivateKey) (bool, error) {
	o.recoveries.Add(1)
	o.recovered.Store(true)
	return true, nil
}
func (o *recoverableOperations) Sync(context.Context, ed25519.PrivateKey) error {
	o.syncs.Add(1)
	return nil
}

func TestReplacementRegistrationRunsRecoveryBeforeEnrollment(t *testing.T) {
	const registrationID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	const managedClusterID = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operations := &recoverableOperations{}
	var enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !protocol.Verify(r, public, body, time.Now()) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			if !operations.recovered.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: registrationID, RegistrationID: registrationID, ManagedClusterID: managedClusterID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(48 * time.Hour)})
		case "/v1/agent/report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	remoteClient, err := client.New(server.URL, registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteClient.HTTP = server.Client()
	durable := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	stateValue := state.State{ClusterID: registrationID, ClusterUID: "kube-system-uid", PrivateKey: private}
	if err = durable.Save(context.Background(), &stateValue); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remoteClient, Store: durable, Collector: collector{}, Operations: operations, EnrollmentToken: "must-not-be-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved, err := durable.Load(context.Background())
	if err != nil || saved.ManagedClusterID != managedClusterID || operations.recoveries.Load() != 1 || operations.syncs.Load() != 1 || enrollmentCalls.Load() != 0 {
		t.Fatalf("replacement identity was not recovered through the restricted bridge: state=%+v recoveries=%d syncs=%d enrollments=%d err=%v", saved, operations.recoveries.Load(), operations.syncs.Load(), enrollmentCalls.Load(), err)
	}
}

func TestReplacementRegistrationRecoveryRunsWithMaintenanceDisabled(t *testing.T) {
	const registrationID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	const managedClusterID = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recovery := &recoverableOperations{}
	var enrollmentCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/v1/agent/enroll" {
			enrollmentCalls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !protocol.Verify(r, public, body, time.Now()) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			if !recovery.recovered.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: registrationID, RegistrationID: registrationID, ManagedClusterID: managedClusterID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(48 * time.Hour)})
		case "/v1/agent/report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	durable := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	stateValue := state.State{ClusterID: registrationID, ClusterUID: "kube-system-uid", PrivateKey: private}
	if err = durable.Save(context.Background(), &stateValue); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: durable, Collector: collector{}, Recovery: recovery, EnrollmentToken: "must-not-be-used", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved, err := durable.Load(context.Background())
	if err != nil || saved.ManagedClusterID != managedClusterID || recovery.recoveries.Load() != 1 || recovery.syncs.Load() != 0 || enrollmentCalls.Load() != 0 {
		t.Fatalf("recovery must be available without enabling maintenance: state=%+v recoveries=%d maintenanceSyncs=%d enrollments=%d err=%v", saved, recovery.recoveries.Load(), recovery.syncs.Load(), enrollmentCalls.Load(), err)
	}
}

func TestReplacementRegistrationResumesPermanentClusterSnapshotVersion(t *testing.T) {
	const registrationID = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	const managedClusterID = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var reportedVersion int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !protocol.Verify(r, public, body, time.Now()) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			_ = json.NewEncoder(w).Encode(protocol.Identity{ClusterID: registrationID, RegistrationID: registrationID,
				ManagedClusterID: managedClusterID, SnapshotVersion: 42, KeyID: protocol.KeyID(public),
				ExpiresAt: time.Now().Add(24 * time.Hour)})
		case "/v1/agent/report":
			var report protocol.Report
			if err := json.Unmarshal(body, &report); err != nil {
				t.Error(err)
			}
			reportedVersion = report.Version
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	remote, err := client.New(server.URL, registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	durable := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	initial := state.State{ClusterID: registrationID, ManagedClusterID: managedClusterID,
		ClusterUID: "kube-system-uid", PrivateKey: private, Version: 1}
	if err = durable.Save(context.Background(), &initial); err != nil {
		t.Fatal(err)
	}
	worker := Runner{Client: remote, Store: durable, Collector: collector{},
		Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved, err := durable.Load(context.Background())
	if err != nil || reportedVersion != 43 || saved.Version != 43 {
		t.Fatalf("replacement report did not resume above permanent snapshot version: report=%d saved=%d err=%v", reportedVersion, saved.Version, err)
	}
}

func TestLostEnrollmentResponseRecoversPersistedKey(t *testing.T) {
	var public ed25519.PublicKey
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		respond := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		if r.URL.Path == "/v1/agent/enroll" {
			var e protocol.Enrollment
			if err := json.Unmarshal(body, &e); err != nil {
				t.Error(err)
			}
			var err error
			public, err = protocol.DecodeKey(e.PublicKey)
			if err != nil {
				t.Error(err)
			}
			w.WriteHeader(503)
			respond(map[string]string{"error": "lost_enrollment_response"})
			return
		}
		if len(public) == 0 || !protocol.Verify(r, public, body, time.Now()) {
			w.WriteHeader(401)
			respond(map[string]string{"error": "unauthorized"})
			return
		}
		if r.URL.Path == "/v1/agent/identity" {
			respond(protocol.Identity{ClusterID: r.Header.Get("X-Kordex-Cluster"), KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(24 * time.Hour)})
			return
		}
		respond(map[string]string{"status": "accepted"})
	}))
	defer server.Close()
	c, err := client.New(server.URL, "80bd80f9-f097-4474-86f4-b80986fd5423", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = server.Client()
	durable := state.FileStore{Path: filepath.Join(t.TempDir(), "state.json")}
	r := Runner{Client: c, Store: durable, Collector: collector{}, EnrollmentToken: "test", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	if err = r.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved, err := durable.Load(context.Background())
	if err != nil || saved.Version != 1 || saved.EnrollmentPending {
		t.Fatal("enrollment response recovery failed")
	}
}

type cancelCycleObserver struct {
	cancelOnError bool
	cancel        context.CancelFunc
}

func (o cancelCycleObserver) RecordCycle(err error) {
	if o.cancelOnError && err != nil || !o.cancelOnError && err == nil {
		o.cancel()
	}
}

type cycleFailureSignal chan error

func (s cycleFailureSignal) RecordCycle(err error) {
	if err != nil {
		select {
		case s <- err:
		default:
		}
	}
}

func TestRunRetriesTransientManagementOutageWithIncreasingInventoryVersion(t *testing.T) {
	server, attempts, versions := retryTestServer(t)
	defer server.Close()
	remote, err := client.New(server.URL, "80bd80f9-f097-4474-86f4-b80986fd5423", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	worker := Runner{
		Client: remote, Store: state.FileStore{Path: filepath.Join(t.TempDir(), "retry-state.json")},
		Collector: collector{}, EnrollmentToken: "retry-test-token", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Interval: 2 * time.Millisecond,
	}
	worker.Observer = cancelCycleObserver{cancel: cancel}
	if err := worker.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error=%v, want cancellation after successful retry", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("report attempts=%d, want one failed attempt and one successful retry", got)
	}
	if first, second := <-versions, <-versions; first != 1 || second != 2 {
		t.Fatalf("report versions=(%d, %d), want monotonic versions (1, 2)", first, second)
	}
}

func TestRunCancellationStopsRetryLoopAfterCurrentFailedCycle(t *testing.T) {
	server, attempts, _ := retryTestServer(t)
	defer server.Close()
	remote, err := client.New(server.URL, "80bd80f9-f097-4474-86f4-b80986fd5423", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote.HTTP = server.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	failures := make(cycleFailureSignal, 1)
	worker := Runner{
		Client: remote, Store: state.FileStore{Path: filepath.Join(t.TempDir(), "cancel-state.json")},
		Collector: collector{}, EnrollmentToken: "retry-test-token", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Interval: time.Second,
	}
	worker.Observer = failures
	go func() {
		<-failures
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	started := time.Now()
	if err := worker.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error=%v, want cancellation after failed cycle", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("cancellation took %s while retry timer was active", elapsed)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("report attempts=%d after cancellation, want 1", got)
	}
}

func TestRegistrationRecoveryRetryDelayCapAppliesAfterJitter(t *testing.T) {
	tests := []struct {
		name           string
		delay          time.Duration
		recoveryFailed bool
		want           time.Duration
	}{
		{name: "recovery retry capped after jitter", delay: 72 * time.Second, recoveryFailed: true, want: 60 * time.Second},
		{name: "recovery retry below cap preserved", delay: 45 * time.Second, recoveryFailed: true, want: 45 * time.Second},
		{name: "ordinary retry uses normal backoff", delay: 5 * time.Minute, recoveryFailed: false, want: 5 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := capRegistrationRecoveryDelay(tt.delay, tt.recoveryFailed); got != tt.want {
				t.Fatalf("capRegistrationRecoveryDelay(%s, %t) = %s, want %s", tt.delay, tt.recoveryFailed, got, tt.want)
			}
		})
	}
}

func TestRetryBackoffAndJitterStayBounded(t *testing.T) {
	cases := []struct {
		current time.Duration
		want    time.Duration
	}{
		{current: 500 * time.Millisecond, want: time.Second},
		{current: 15 * time.Second, want: 30 * time.Second},
		{current: 2 * time.Minute, want: 4 * time.Minute},
		{current: 3 * time.Minute, want: maximumRetryBackoff},
		{current: maximumRetryBackoff, want: maximumRetryBackoff},
		{current: time.Duration(1<<63 - 1), want: maximumRetryBackoff},
	}
	for _, test := range cases {
		if got := nextRetryBackoff(test.current); got != test.want {
			t.Errorf("nextRetryBackoff(%s)=%s, want %s", test.current, got, test.want)
		}
	}
	if got := nextRetryBackoff(0); got <= 0 {
		t.Fatalf("nextRetryBackoff(0)=%s, must remain positive", got)
	}
	minimum := jitteredRetryDelay(maximumRetryBackoff, 0)
	maximum := jitteredRetryDelay(maximumRetryBackoff, 255)
	if minimum != maximumRetryBackoff*3/4 || maximum != maximumRetryBackoff {
		t.Fatalf("jitter bounds are invalid: min=%s max=%s", minimum, maximum)
	}
	if got := jitteredRetryDelay(time.Duration(1<<63-1), 255); got > maximumRetryBackoff {
		t.Fatalf("unbounded input produced excessive retry delay: %s", got)
	}
	for _, base := range []time.Duration{time.Second, 30 * time.Second, 2 * time.Minute, maximumRetryBackoff} {
		for _, entropy := range []byte{0, 127, 255} {
			if got := jitteredRetryDelay(base, entropy); got <= 0 || got > maximumRetryBackoff {
				t.Errorf("jitteredRetryDelay(%s,%d)=%s is outside (0,%s]", base, entropy, got, maximumRetryBackoff)
			}
		}
	}
}

func retryTestServer(t *testing.T) (*httptest.Server, *atomic.Int32, chan int64) {
	t.Helper()
	var public ed25519.PublicKey
	var reports atomic.Int32
	versions := make(chan int64, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		respond := func(value any) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(value); err != nil {
				t.Error(err)
			}
		}
		if r.URL.Path == "/v1/agent/enroll" {
			var enrollment protocol.Enrollment
			if err := json.Unmarshal(body, &enrollment); err != nil {
				t.Error(err)
			}
			var err error
			public, err = protocol.DecodeKey(enrollment.PublicKey)
			if err != nil {
				t.Error(err)
			}
			respond(protocol.Identity{ClusterID: enrollment.ClusterID, KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(24 * time.Hour)})
			return
		}
		if len(public) == 0 || !protocol.Verify(r, public, body, time.Now()) {
			w.WriteHeader(http.StatusUnauthorized)
			respond(map[string]string{"error": "unauthorized"})
			return
		}
		switch r.URL.Path {
		case "/v1/agent/identity":
			respond(protocol.Identity{ClusterID: r.Header.Get("X-Kordex-Cluster"), KeyID: protocol.KeyID(public), ExpiresAt: time.Now().Add(24 * time.Hour)})
		case "/v1/agent/report":
			var report protocol.Report
			if err := json.Unmarshal(body, &report); err != nil {
				t.Error(err)
			}
			versions <- report.Version
			attempt := reports.Add(1)
			if attempt == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				respond(map[string]string{"error": "temporary_unavailable"})
				return
			}
			respond(map[string]string{"status": "accepted"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return server, &reports, versions
}
