package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/state"
)

func TestSyncCycleRestoresPersistedDestinationTransportAfterRetry(t *testing.T) {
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
		ManagedClusterID: managedClusterID, ClusterUID: "immutable-kubernetes-uid",
		PrivateKey: privateKey, HubTransferTransport: true,
	}
	if err = store.Save(context.Background(), &saved); err != nil {
		t.Fatal(err)
	}
	remote, err := client.New("https://source-hub.example:443", oldRegistrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := client.New("https://agent-api.example:18447", registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		stored, loadErr := store.Load(context.Background())
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if err = restorePersistedHubTransferTransport(remote, destination, stored); err != nil {
			t.Fatal(err)
		}
		if remote.BaseURL != destination.BaseURL || remote.ClusterID != registrationID {
			t.Fatalf("retry %d did not restore destination transport: url=%q registration=%q", attempt+1, remote.BaseURL, remote.ClusterID)
		}
		// A failed network completion can leave the current process using its
		// prior handle; each new sync cycle must reapply the durable decision.
		remote.BaseURL = "https://source-hub.example:443"
	}
}

func TestPersistedHubTransferTransportFailsClosedWhenUnavailable(t *testing.T) {
	const registrationID = "5b455813-b34a-4e34-8f96-f04edc9d14ab"
	const managedClusterID = "53348880-0478-4a9a-b20b-429097df0a5a"
	remote, err := client.New("https://source-hub.example:443", registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	saved := state.State{ClusterID: registrationID, ConfiguredRegistrationID: registrationID, ManagedClusterID: managedClusterID, HubTransferTransport: true}
	if err = restorePersistedHubTransferTransport(remote, nil, saved); err == nil {
		t.Fatal("Agent accepted a missing destination transport after transfer")
	}
	if remote.BaseURL != "https://source-hub.example:443" {
		t.Fatal("failed destination restore modified the source transport")
	}
}
