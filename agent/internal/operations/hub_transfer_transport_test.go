package operations

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/state"
	"kordex.local/api/protocol"
)

func TestHubTransferTransportIsDurableAndRegistrationBound(t *testing.T) {
	const registrationID = "5b455813-b34a-4e34-8f96-f04edc9d14ab"
	const oldRegistrationID = "4c946960-872b-49ed-bbff-53c24217c591"
	const managedClusterID = "53348880-0478-4a9a-b20b-429097df0a5a"
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, renewalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pendingRenewalKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pendingCommunicationKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewalExpires := time.Now().UTC().Add(30 * 24 * time.Hour)
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	saved := state.State{
		ClusterID: registrationID, ConfiguredRegistrationID: oldRegistrationID,
		ManagedClusterID: managedClusterID, ClusterUID: "immutable-kubernetes-uid", PrivateKey: privateKey,
		PendingKey:        pendingCommunicationKey,
		RenewalPrivateKey: renewalKey, PendingRenewalPrivateKey: pendingRenewalKey,
		RenewalTrustExpiresAt: &renewalExpires, RenewalRequestID: "22222222-2222-4222-8222-222222222222",
	}
	if err = store.Save(context.Background(), &saved); err != nil {
		t.Fatal(err)
	}
	if err = persistHubTransferTransport(context.Background(), store, registrationID, managedClusterID); err != nil {
		t.Fatal(err)
	}
	restarted, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.HubTransferTransport || restarted.ClusterID != registrationID || restarted.ManagedClusterID != managedClusterID || restarted.ConfiguredRegistrationID != oldRegistrationID || len(restarted.RenewalPrivateKey) != 0 || len(restarted.PendingRenewalPrivateKey) != 0 || restarted.RenewalTrustExpiresAt != nil || restarted.RenewalRequestID != "" {
		t.Fatalf("durable transfer transport changed registration anchors: %+v", restarted)
	}
	if err = persistHubTransferTransport(context.Background(), store, registrationID, managedClusterID); err != nil {
		t.Fatalf("idempotent transfer completion failed: %v", err)
	}
	if err = persistHubTransferTransport(context.Background(), store, oldRegistrationID, managedClusterID); err == nil {
		t.Fatal("transfer transport was persisted for an obsolete registration")
	}
}

func TestTransferCompletionFailureKeepsDurableDestinationSelection(t *testing.T) {
	const oldRegistrationID = "4c946960-872b-49ed-bbff-53c24217c591"
	const registrationID = "5b455813-b34a-4e34-8f96-f04edc9d14ab"
	const managedClusterID = "53348880-0478-4a9a-b20b-429097df0a5a"
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := state.FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	saved := state.State{
		ClusterID: registrationID, ConfiguredRegistrationID: oldRegistrationID,
		ManagedClusterID: managedClusterID, ClusterUID: "immutable-kubernetes-uid", PrivateKey: privateKey,
	}
	if err = store.Save(context.Background(), &saved); err != nil {
		t.Fatal(err)
	}
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"code":"temporarily_unavailable"}`, http.StatusServiceUnavailable)
	}))
	defer destination.Close()
	sourceClient, err := client.New("http://127.0.0.1:1", registrationID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	destinationClient, err := client.New(destination.URL, registrationID, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	bridge := &Bridge{Remote: sourceClient, TransferRemote: destinationClient, StateStore: store, ManagedClusterID: managedClusterID}
	err = bridge.completeAtDestination(context.Background(), privateKey, protocol.SignedRegistrationTransferOperatorReceipt{})
	if err == nil {
		t.Fatal("expected destination completion failure")
	}
	restarted, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.HubTransferTransport || sourceClient.BaseURL != "http://127.0.0.1:1" {
		t.Fatalf("destination transport choice was not durably recorded before API completion: marker=%v source=%q", restarted.HubTransferTransport, sourceClient.BaseURL)
	}
}
