package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/state"
)

func TestRestartRestoresOnlyPersistedDestinationTransport(t *testing.T) {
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
	restarted, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	source, err := client.New("https://source-hub.example:443", oldRegistrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := client.New("https://agent-api.example:18447", registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = adoptPersistedHubTransferTransport(source, destination, restarted); err != nil {
		t.Fatal(err)
	}
	if source.BaseURL != destination.BaseURL || source.ClusterID != registrationID {
		t.Fatalf("restart did not restore the destination transport: url=%q registration=%q", source.BaseURL, source.ClusterID)
	}
}

func TestRestartFailsClosedWhenPersistedTransferTransportIsUnavailable(t *testing.T) {
	const registrationID = "5b455813-b34a-4e34-8f96-f04edc9d14ab"
	const managedClusterID = "53348880-0478-4a9a-b20b-429097df0a5a"
	source, err := client.New("https://source-hub.example:443", registrationID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	saved := state.State{ClusterID: registrationID, ConfiguredRegistrationID: registrationID, ManagedClusterID: managedClusterID, HubTransferTransport: true}
	if err = adoptPersistedHubTransferTransport(source, nil, saved); err == nil {
		t.Fatal("restart fell back to the source Hub when the approved destination transport was unavailable")
	}
	if source.BaseURL != "https://source-hub.example:443" {
		t.Fatal("failed destination restore modified the source transport")
	}
}
