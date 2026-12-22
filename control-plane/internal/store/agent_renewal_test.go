package store_test

import (
	"bytes"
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
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/httpapi"
	"kordex.local/control-plane/internal/store"
)

func TestAgentRenewalTrustRuntimeExpiryReplayRevocationAndRouteIsolation(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("KORDEX_TEST_DATABASE_URL is required in CI")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	// Use the upper supported policy bound so the idempotency ledger's shorter
	// nominal retention cannot outlive a still-valid renewal authority.
	db.AgentRenewalTrustLifetime = 90 * 24 * time.Hour
	request := store.NewID()
	org, err := db.CreateOrganization(ctx, "agent-renewal-"+store.NewID(), "test", request)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "region", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "test", request)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "renewal", Provider: "self-managed"}, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "test", request)
	if err != nil {
		t.Fatal(err)
	}
	commPublic, commPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clusterUID := store.NewID()
	enrollmentRequest := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: clusterUID, Token: enrollment.Token, PublicKey: protocol.EncodeKey(commPublic)}
	enrollmentRequest.Proof = protocol.Proof(commPrivate, protocol.EnrollmentMessage(enrollmentRequest))
	if _, err = db.EnrollAgent(ctx, enrollmentRequest, store.NewID()); err != nil {
		t.Fatal(err)
	}
	var apiLogs bytes.Buffer
	server := httptest.NewTLSServer(httpapi.NewWithOptions(db, "unused-bootstrap-token-with-more-than-32-bytes", "Kordex", slog.New(slog.NewJSONHandler(&apiLogs, nil)), httpapi.Options{}))
	defer func() { server.Close() }()
	apiClient := server.Client()
	call := func(method, path string, value any, key ed25519.PrivateKey, output any) (int, error) {
		t.Helper()
		var body []byte
		if value != nil {
			body, err = json.Marshal(value)
			if err != nil {
				return 0, err
			}
		}
		req, requestErr := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(body))
		if requestErr != nil {
			return 0, requestErr
		}
		req.Header.Set("Content-Type", "application/json")
		protocol.Sign(req, cluster.ID, key, body, time.Now())
		response, requestErr := apiClient.Do(req)
		if requestErr != nil {
			return 0, requestErr
		}
		defer response.Body.Close()
		data, requestErr := io.ReadAll(response.Body)
		if requestErr != nil {
			return response.StatusCode, requestErr
		}
		if output != nil && response.StatusCode >= 200 && response.StatusCode < 300 {
			requestErr = json.Unmarshal(data, output)
		} else if output != nil {
			requestErr = errors.New(string(data))
		}
		return response.StatusCode, requestErr
	}
	trustPublic, trustPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trustID := protocol.KeyID(trustPublic)
	trustEncoded := protocol.EncodeKey(trustPublic)
	wrongAuthority := store.NewID()
	wrongAuthorityRegistration := protocol.RenewalTrustRegistration{KeyID: trustID, PublicKey: trustEncoded}
	wrongAuthorityRegistration.Proof = protocol.Proof(trustPrivate, protocol.RenewalTrustMessage(wrongAuthority, cluster.ID, clusterUID, trustID, trustEncoded))
	if status, err := call(http.MethodPost, "/v1/agent/renewal-trust", wrongAuthorityRegistration, commPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("renewal authority proof for another permanent Hub cluster was accepted")
	}
	wrongRegistration := protocol.RenewalTrustRegistration{KeyID: trustID, PublicKey: trustEncoded}
	wrongRegistration.Proof = protocol.Proof(trustPrivate, protocol.RenewalTrustMessage(cluster.ID, store.NewID(), clusterUID, trustID, trustEncoded))
	if status, err := call(http.MethodPost, "/v1/agent/renewal-trust", wrongRegistration, commPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("renewal authority proof for another active registration was accepted")
	}
	trustRegistration := protocol.RenewalTrustRegistration{KeyID: trustID, PublicKey: trustEncoded}
	trustRegistration.Proof = protocol.Proof(trustPrivate, protocol.RenewalTrustMessage(cluster.ID, cluster.ID, clusterUID, trustID, trustEncoded))
	var trustResponse struct {
		ExpiresAt time.Time `json:"expiresAt"`
	}
	status, err := call(http.MethodPost, "/v1/agent/renewal-trust", trustRegistration, commPrivate, &trustResponse)
	trustExpiry := trustResponse.ExpiresAt
	if err != nil || status != http.StatusOK || !trustExpiry.After(time.Now()) || trustExpiry.Sub(time.Now()) > 90*24*time.Hour+time.Minute {
		t.Fatalf("renewal-only trust was not registered with bounded expiry: status=%d expiry=%s err=%v logs=%s", status, trustExpiry, err, apiLogs.String())
	}
	clusters, err := db.ListClusters(ctx, org.ID, 10, 0)
	if err != nil || len(clusters) != 1 || clusters[0].AgentRenewalStatus != "Valid" {
		t.Fatalf("fresh bounded renewal authority was not reported accurately: clusters=%+v err=%v", clusters, err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE agent_renewal_trust SET expires_at=now()+interval '1 day' WHERE cluster_id=$1`, cluster.ID); err == nil {
		t.Fatal("renewal trust validity could be extended without rotating to a fresh key")
	}
	tooLongPublic, _, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE agent_renewal_trust SET expires_at=now()+interval '91 days',key_id=$2,public_key=$3 WHERE cluster_id=$1`, cluster.ID, protocol.KeyID(tooLongPublic), []byte(tooLongPublic)); err == nil {
		t.Fatal("renewal trust accepted validity beyond the hard maximum")
	}
	var current protocol.Identity
	status, err = call(http.MethodGet, "/v1/agent/identity", nil, commPrivate, &current)
	if err != nil || status != http.StatusOK || !current.RenewalTrustEnabled || current.RenewalTrustExpiresAt == nil {
		t.Fatalf("Agent identity endpoint did not expose renewal capability status: %+v err=%v", current, err)
	}
	if status, err = call(http.MethodGet, "/v1/agent/identity", nil, trustPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("renewal trust key authenticated an ordinary identity route")
	}
	if status, err = call(http.MethodPost, "/v1/agent/operations/sync", protocol.OperationSync{}, trustPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("renewal trust key authorized maintenance operation synchronization")
	}
	if status, err = call(http.MethodGet, "/v1/agent/hub-registration-transfer/release", nil, trustPrivate, nil); err != nil || status != http.StatusNotFound {
		t.Fatal("renewal trust key authorized a Hub registration transfer")
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE agent_identities SET expires_at=now()-interval '1 minute' WHERE cluster_id=$1`, cluster.ID); err != nil {
		t.Fatal(err)
	}
	clusters, err = db.ListClusters(ctx, org.ID, 10, 0)
	if err != nil || len(clusters) != 1 || clusters[0].AgentIdentityStatus != "Expired" || clusters[0].AgentRenewalStatus != "RenewalPending" {
		t.Fatalf("expired communication identity with valid renewal authority was not reported as pending: clusters=%+v err=%v", clusters, err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	requestID := store.NewID()
	encodedNew := protocol.EncodeKey(newPublic)
	newKeyID := protocol.KeyID(newPublic)
	expectedCurrentKey := protocol.KeyID(commPublic)
	renewal := protocol.IdentityRenewalRequest{RequestID: requestID, ClusterUID: clusterUID, ExpectedCurrentKey: expectedCurrentKey, PublicKey: encodedNew}
	renewal.Proof = protocol.Proof(newPrivate, protocol.IdentityRenewalMessage(cluster.ID, cluster.ID, clusterUID, trustID, expectedCurrentKey, requestID, newKeyID, encodedNew))
	var identity protocol.Identity
	status, err = call(http.MethodPost, "/v1/agent/renew", renewal, trustPrivate, &identity)
	if err != nil || status != http.StatusOK || identity.KeyID != newKeyID || !identity.ExpiresAt.After(time.Now()) || identity.RenewalTrustExpiresAt == nil {
		t.Fatalf("expired communication identity did not recover using valid trust: %+v err=%v", identity, err)
	}
	var duplicate protocol.Identity
	status, err = call(http.MethodPost, "/v1/agent/renew", renewal, trustPrivate, &duplicate)
	if err != nil || status != http.StatusOK || duplicate.KeyID != identity.KeyID || !duplicate.ExpiresAt.Equal(identity.ExpiresAt) {
		t.Fatalf("lost acknowledgment retry was not idempotent: first=%+v duplicate=%+v err=%v", identity, duplicate, err)
	}
	future := time.Now().UTC().Add(31 * 24 * time.Hour)
	db.Clock = func() time.Time { return future }
	retained, retainErr := db.RenewAgentIdentity(ctx, cluster.ID, cluster.ID, trustID, store.NewID(), renewal, store.NewID())
	if retainErr != nil || retained.KeyID != identity.KeyID || !retained.ExpiresAt.Equal(identity.ExpiresAt) {
		t.Fatalf("renewal request was re-executed after request retention elapsed while its authority remained valid: retained=%+v original=%+v err=%v", retained, identity, retainErr)
	}
	db.Clock = nil
	if status, err = call(http.MethodGet, "/v1/agent/identity", nil, commPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("obsolete communication credential remained valid after renewal")
	}
	if status, err = call(http.MethodGet, "/v1/agent/identity", nil, newPrivate, &current); err != nil || status != http.StatusOK {
		t.Fatalf("replacement communication credential was rejected: %v", err)
	}
	otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherEncoded := protocol.EncodeKey(otherPublic)
	otherID := protocol.KeyID(otherPublic)
	changed := protocol.IdentityRenewalRequest{RequestID: requestID, ClusterUID: clusterUID, ExpectedCurrentKey: expectedCurrentKey, PublicKey: otherEncoded}
	changed.Proof = protocol.Proof(otherPrivate, protocol.IdentityRenewalMessage(cluster.ID, cluster.ID, clusterUID, trustID, expectedCurrentKey, requestID, otherID, otherEncoded))
	if status, err = call(http.MethodPost, "/v1/agent/renew", changed, trustPrivate, nil); err != nil || status != http.StatusConflict {
		t.Fatal("request ID replay with a different target identity was accepted")
	}
	wrongUIDRequest := store.NewID()
	wrongUID := "44444444-4444-4444-8444-444444444444"
	wrongRequest := protocol.IdentityRenewalRequest{RequestID: wrongUIDRequest, ClusterUID: wrongUID, ExpectedCurrentKey: newKeyID, PublicKey: otherEncoded}
	wrongRequest.Proof = protocol.Proof(otherPrivate, protocol.IdentityRenewalMessage(cluster.ID, cluster.ID, wrongUID, trustID, newKeyID, wrongUIDRequest, otherID, otherEncoded))
	if status, err = call(http.MethodPost, "/v1/agent/renew", wrongRequest, trustPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("renewal proof for a different Kubernetes UID was accepted")
	}
	nextTrustPublic, nextTrustPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nextTrustID := protocol.KeyID(nextTrustPublic)
	nextTrustEncoded := protocol.EncodeKey(nextTrustPublic)
	trustRotation := protocol.RenewalTrustRegistration{KeyID: nextTrustID, PublicKey: nextTrustEncoded, PreviousKeyID: trustID}
	trustRotation.Proof = protocol.Proof(nextTrustPrivate, protocol.RenewalTrustMessage(cluster.ID, cluster.ID, clusterUID, nextTrustID, nextTrustEncoded))
	trustRotation.PreviousProof = protocol.Proof(trustPrivate, protocol.RenewalTrustRotationMessage(cluster.ID, cluster.ID, clusterUID, trustID, nextTrustID, nextTrustEncoded))
	var rotatedTrust struct {
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if status, err = call(http.MethodPost, "/v1/agent/renewal-trust", trustRotation, newPrivate, &rotatedTrust); err != nil || status != http.StatusOK || !rotatedTrust.ExpiresAt.After(time.Now()) {
		t.Fatalf("authorized renewal trust rotation failed: status=%d expiry=%s err=%v", status, rotatedTrust.ExpiresAt, err)
	}
	if status, err = call(http.MethodPost, "/v1/agent/renew", renewal, trustPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("replaced renewal trust credential remained valid")
	}
	secondPublic, secondPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondRequestID := store.NewID()
	secondEncoded := protocol.EncodeKey(secondPublic)
	secondKeyID := protocol.KeyID(secondPublic)
	secondRenewal := protocol.IdentityRenewalRequest{RequestID: secondRequestID, ClusterUID: clusterUID, ExpectedCurrentKey: newKeyID, PublicKey: secondEncoded}
	secondRenewal.Proof = protocol.Proof(secondPrivate, protocol.IdentityRenewalMessage(cluster.ID, cluster.ID, clusterUID, nextTrustID, newKeyID, secondRequestID, secondKeyID, secondEncoded))
	var secondIdentity protocol.Identity
	if status, err = call(http.MethodPost, "/v1/agent/renew", secondRenewal, nextTrustPrivate, &secondIdentity); err != nil || status != http.StatusOK || secondIdentity.KeyID != secondKeyID {
		t.Fatalf("new renewal trust key was not usable: status=%d response=%+v err=%v", status, secondIdentity, err)
	}
	// Concurrent distinct requests based on the same communication key must
	// have one winner. Otherwise one caller can persist an identity which is
	// immediately superseded by the other caller's independent rotation.
	type renewalResult struct {
		identity protocol.Identity
		err      error
	}
	start := make(chan struct{})
	results := make(chan renewalResult, 2)
	for i := 0; i < 2; i++ {
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		concurrentID := store.NewID()
		encoded := protocol.EncodeKey(public)
		keyID := protocol.KeyID(public)
		concurrent := protocol.IdentityRenewalRequest{RequestID: concurrentID, ClusterUID: clusterUID, ExpectedCurrentKey: secondKeyID, PublicKey: encoded}
		concurrent.Proof = protocol.Proof(private, protocol.IdentityRenewalMessage(cluster.ID, cluster.ID, clusterUID, nextTrustID, secondKeyID, concurrentID, keyID, encoded))
		go func(request protocol.IdentityRenewalRequest) {
			<-start
			identity, renewErr := db.RenewAgentIdentity(ctx, cluster.ID, cluster.ID, nextTrustID, store.NewID(), request, store.NewID())
			results <- renewalResult{identity: identity, err: renewErr}
		}(concurrent)
	}
	close(start)
	successes := 0
	conflicts := 0
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err == nil && result.identity.KeyID != secondKeyID {
			successes++
			continue
		}
		if errors.Is(result.err, store.ErrConflict) {
			conflicts++
			continue
		}
		t.Fatalf("concurrent renewal returned an unexpected result: identity=%+v err=%v", result.identity, result.err)
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent renewal must have exactly one winner: successes=%d conflicts=%d", successes, conflicts)
	}
	if status, err = call(http.MethodGet, "/v1/agent/identity", nil, nextTrustPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("current renewal trust key authenticated an ordinary API route")
	}
	// Restart both the disposable Hub API process and its database pool. The
	// exact in-flight renewal must still resolve to its durable committed result.
	server.Close()
	db.Close()
	db, err = store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	server = httptest.NewTLSServer(httpapi.NewWithOptions(db, "unused-bootstrap-token-with-more-than-32-bytes", "Kordex", slog.New(slog.NewJSONHandler(&apiLogs, nil)), httpapi.Options{}))
	apiClient = server.Client()
	var afterRestart protocol.Identity
	status, err = call(http.MethodPost, "/v1/agent/renew", secondRenewal, nextTrustPrivate, &afterRestart)
	if err != nil || status != http.StatusOK || afterRestart.KeyID != secondIdentity.KeyID || !afterRestart.ExpiresAt.Equal(secondIdentity.ExpiresAt) {
		t.Fatalf("Hub restart lost durable identity-renewal state: status=%d before=%+v after=%+v err=%v", status, secondIdentity, afterRestart, err)
	}
	if err = db.RevokeAgent(ctx, org.ID, cluster.ID, "test", store.NewID()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.AgentRenewalTrust(ctx, cluster.ID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("revoked registration still exposes renewal trust: %v", err)
	}
	clusters, err = db.ListClusters(ctx, org.ID, 10, 0)
	if err != nil || len(clusters) != 1 || clusters[0].AgentRenewalStatus != "RenewalRejected" {
		t.Fatalf("revoked renewal credential was not distinguished from communication identity state: clusters=%+v err=%v", clusters, err)
	}
	// A renewal key cannot regain access through ordinary API signature headers,
	// even though it is a valid Ed25519 key for the dedicated renewal route.
	if status, err = call(http.MethodGet, "/v1/agent/identity", nil, nextTrustPrivate, nil); err != nil || status != http.StatusUnauthorized {
		t.Fatal("revoked renewal key authenticated ordinary API after registration revocation")
	}
}
