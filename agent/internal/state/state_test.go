package state

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

func TestFileRestartAndPermissions(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.json")
	store := FileStore{Path: path}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	original := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 42}
	if err := store.Save(ctx, &original); err != nil {
		t.Fatal(err)
	}
	loaded, err := (FileStore{Path: path}).Load(ctx)
	if err != nil || loaded.Version != 42 || string(loaded.PrivateKey) != string(key) {
		t.Fatal("state not durable")
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("private identity has unsafe permissions")
	}
}

func TestIdentityLifecycleMetadataPersistsWithoutExposingKeyFields(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "identity.json")
	store := FileStore{Path: path}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	state := State{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key,
		IdentityExpiresAt:              &[]time.Time{now.Add(6 * time.Hour)}[0],
		IdentityLastRotatedAt:          &[]time.Time{now.Add(-18 * time.Hour)}[0],
		IdentityLastRenewalFailureAt:   &[]time.Time{now.Add(-time.Minute)}[0],
		IdentityLastRenewalFailureCode: "hub_unavailable",
	}
	if err = store.Save(ctx, &state); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("PRIVATE-KEY-CANARY")) {
		t.Fatal("unexpected private-key canary in diagnostic metadata")
	}
	loaded, err := (FileStore{Path: path}).Load(ctx)
	if err != nil || loaded.IdentityExpiresAt == nil || !loaded.IdentityExpiresAt.Equal(now.Add(6*time.Hour)) || loaded.IdentityLastRotatedAt == nil || loaded.IdentityLastRenewalFailureCode != "hub_unavailable" {
		t.Fatalf("identity lifecycle metadata did not survive restart: state=%+v err=%v", loaded, err)
	}
}

func TestRenewalTrustIsDurableAndDistinctFromCommunicationIdentity(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "identity.json")
	store := FileStore{Path: path}
	_, communication, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, renewal, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	saved := State{
		ClusterID: "11111111-1111-4111-8111-111111111111", ManagedClusterID: "22222222-2222-4222-8222-222222222222",
		ClusterUID: "33333333-3333-4333-8333-333333333333", PrivateKey: communication,
		RenewalPrivateKey: renewal, RenewalTrustExpiresAt: &[]time.Time{now.Add(30 * 24 * time.Hour)}[0],
	}
	if err = store.Save(ctx, &saved); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(ctx)
	if err != nil || string(loaded.RenewalPrivateKey) != string(renewal) || loaded.RenewalTrustExpiresAt == nil || !loaded.RenewalTrustExpiresAt.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("renewal trust did not survive a protected-state restart: %+v err=%v", loaded, err)
	}
	loaded.RenewalPrivateKey = append([]byte(nil), loaded.PrivateKey...)
	if err = loaded.Validate(); err == nil {
		t.Fatal("accepted the communication key as renewal trust")
	}
}

func TestFileStoreRejectsInsecureStateFilesAndDirectories(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "identity.json")
	store := FileStore{Path: path}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key}
	if err = store.Save(ctx, &state); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(ctx); err == nil {
		t.Fatal("accepted group/world-readable identity state")
	}
	if err = store.Save(ctx, &state); err == nil {
		t.Fatal("overwrote group/world-readable identity state")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "identity-link.json")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = (FileStore{Path: link}).Load(ctx); err == nil {
		t.Fatal("accepted symlinked identity state")
	}
	if err = (FileStore{Path: link}).Save(ctx, &state); err == nil {
		t.Fatal("overwrote symlinked identity state")
	}
	privateDir := filepath.Join(root, "private-dir")
	if err = os.Mkdir(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(root, "private-dir-link")
	if err = os.Symlink(privateDir, dirLink); err != nil {
		t.Fatal(err)
	}
	dirStore := FileStore{Path: filepath.Join(dirLink, "other.json")}
	if _, err = dirStore.Load(ctx); err == nil {
		t.Fatal("accepted a symlinked state directory")
	}
	if err = dirStore.Save(ctx, &state); err == nil {
		t.Fatal("created state through a symlinked state directory")
	}
	if err = os.Chmod(root, 0770); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(ctx); err == nil {
		t.Fatal("accepted identity state in a group-writable directory")
	}
	if err = store.Save(ctx, &state); err == nil {
		t.Fatal("saved identity state in a group-writable directory")
	}
}

func TestFileStoreInitializesMissingPrivateDirectory(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "private", "identity.json")
	store := FileStore{Path: path}
	if _, err := store.Load(ctx); err != nil {
		t.Fatalf("missing initial state should be empty: %v", err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key}
	if err = store.Save(ctx, &state); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(ctx); err != nil {
		t.Fatalf("saved state did not reload: %v", err)
	}
}

func TestValidateRejectsPartialOrResettingIdentityState(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pending, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 1}
	if err = valid.Validate(); err != nil {
		t.Fatalf("valid initialized state rejected: %v", err)
	}
	if err = (State{}).Validate(); err != nil {
		t.Fatalf("empty first-run state rejected: %v", err)
	}
	for name, state := range map[string]State{
		"cluster ID without key":              {ClusterID: valid.ClusterID, ClusterUID: valid.ClusterUID},
		"UID without key":                     {ClusterUID: valid.ClusterUID},
		"key without cluster ID":              {ClusterUID: valid.ClusterUID, PrivateKey: key},
		"key without cluster UID":             {ClusterID: valid.ClusterID, PrivateKey: key},
		"version without identity":            {Version: 1},
		"transfer transport without identity": {HubTransferTransport: true},
		"pending key without current key":     {PendingKey: pending},
		"duplicate rotation key":              {ClusterID: valid.ClusterID, ClusterUID: valid.ClusterUID, PrivateKey: key, PendingKey: key},
		"inconsistent current key bytes":      {ClusterID: valid.ClusterID, ClusterUID: valid.ClusterUID, PrivateKey: make([]byte, ed25519.PrivateKeySize)},
		"inconsistent pending key bytes":      {ClusterID: valid.ClusterID, ClusterUID: valid.ClusterUID, PrivateKey: key, PendingKey: make([]byte, ed25519.PrivateKeySize)},
	} {
		t.Run(name, func(t *testing.T) {
			if err := state.Validate(); err == nil {
				t.Fatal("accepted incomplete or identity-reset state")
			}
		})
	}
	valid.PendingKey = pending
	if err = valid.Validate(); err != nil {
		t.Fatalf("valid pending key rotation rejected: %v", err)
	}
}

func TestFileStoreRejectsPartiallyInitializedStateOnRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(path, []byte(`{"clusterId":"11111111-1111-4111-8111-111111111111","clusterUid":"uid","version":0}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileStore{Path: path}).Load(context.Background()); err == nil {
		t.Fatal("treated partial persisted identity as a fresh installation")
	}
}

func TestFileStoreDoesNotClearAppliedHubTransferTransport(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := FileStore{Path: filepath.Join(t.TempDir(), "identity.json")}
	current := State{
		ClusterID: "5b455813-b34a-4e34-8f96-f04edc9d14ab", ConfiguredRegistrationID: "4c946960-872b-49ed-bbff-53c24217c591",
		ManagedClusterID: "53348880-0478-4a9a-b20b-429097df0a5a", ClusterUID: "immutable-kubernetes-uid",
		PrivateKey: key, HubTransferTransport: true,
	}
	if err = store.Save(context.Background(), &current); err != nil {
		t.Fatal(err)
	}
	stale := current
	stale.HubTransferTransport = false
	if err = store.Save(context.Background(), &stale); err == nil {
		t.Fatal("stale state cleared the applied destination Hub transport")
	}
	reloaded, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.HubTransferTransport {
		t.Fatal("applied destination Hub transport was not durable")
	}
}
func TestProjectedSecretStoreLoadsAuthoritativeSecretAndPatchesWithCAS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	versioned := filepath.Join(dir, "..2026_11_19_00_00_00.000000001")
	if err := os.Mkdir(versioned, 0755); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	original := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 7}
	stateJSON, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	versionedFile := filepath.Join(versioned, "state.json")
	if err = os.WriteFile(versionedFile, stateJSON, 0400); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Base(versioned), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	projectedPath := filepath.Join(dir, "state.json")
	if err = os.Symlink(filepath.Join("..data", "state.json"), projectedPath); err != nil {
		t.Fatal(err)
	}
	initialData := base64.StdEncoding.EncodeToString(stateJSON)
	kube := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "test"},
		Data:       map[string][]byte{"state.json": stateJSON},
	})
	store := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: projectedPath}
	loaded, err := store.Load(ctx)
	if err != nil || loaded.Version != original.Version || string(loaded.PrivateKey) != string(key) {
		t.Fatalf("projected identity failed to load: state=%+v err=%v", loaded, err)
	}
	if loaded.Revision != "v1:"+initialData {
		t.Fatal("projected revision did not capture the current state for compare-and-swap")
	}
	loaded.Version++
	stale := loaded
	stale.Version++
	if err = store.Save(ctx, &loaded); err != nil {
		t.Fatal(err)
	}
	if err = store.Save(ctx, &stale); err == nil {
		t.Fatal("accepted a stale projected identity writer")
	}
	var patchAction interface {
		GetVerb() string
		GetPatchType() types.PatchType
		GetPatch() []byte
	}
	var sawNamedGet bool
	for _, action := range kube.Actions() {
		if action.GetVerb() == "get" && action.GetResource().Resource == "secrets" && action.GetNamespace() == "test" {
			if getAction, ok := action.(interface{ GetName() string }); ok && getAction.GetName() == "identity" {
				sawNamedGet = true
			}
		}
		if candidate, ok := action.(interface {
			GetVerb() string
			GetPatchType() types.PatchType
			GetPatch() []byte
		}); ok && candidate.GetVerb() == "patch" && patchAction == nil {
			patchAction = candidate
		}
	}
	if !sawNamedGet {
		t.Fatal("agent did not read the authoritative, exactly named identity Secret")
	}
	if patchAction == nil || patchAction.GetPatchType() != types.JSONPatchType || !bytes.Contains(patchAction.GetPatch(), []byte("state.json")) {
		t.Fatal("identity persistence did not use a state-key JSON Patch")
	}
	var operations []map[string]any
	if err := json.Unmarshal(patchAction.GetPatch(), &operations); err != nil || len(operations) != 2 || operations[0]["op"] != "test" || operations[1]["op"] != "replace" {
		t.Fatalf("identity update did not retain atomic JSON Patch test/replace: %#v err=%v", operations, err)
	}
}

func TestProjectedSecretStoreRetainsSuccessfulCASStateAcrossProjectionLag(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	versioned := filepath.Join(dir, "..2026_12_01_00_00_00.000000001")
	if err := os.Mkdir(versioned, 0755); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	original := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 41}
	originalJSON, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	versionedFile := filepath.Join(versioned, "state.json")
	if err = os.WriteFile(versionedFile, originalJSON, 0400); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Base(versioned), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	projectedPath := filepath.Join(dir, "state.json")
	if err = os.Symlink(filepath.Join("..data", "state.json"), projectedPath); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "test"},
		Data:       map[string][]byte{"state.json": originalJSON},
	})
	store := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: projectedPath}
	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	loaded.Version++
	if err = store.Save(ctx, &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Revision != "v1:"+base64.StdEncoding.EncodeToString(mustMarshalState(t, loaded)) {
		t.Fatal("successful compare-and-swap did not advance the in-memory revision")
	}

	// Kubernetes updates projected Secret volumes asynchronously. Recreate the
	// previous projection after the successful API write to model that window.
	if err = os.Chmod(versionedFile, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(versionedFile, originalJSON, 0400); err != nil {
		t.Fatal(err)
	}
	// Restart with the projected volume deliberately left at the old bytes.
	// A new process must use the current API Secret, not the lagging projection.
	restarted := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: projectedPath}
	reloaded, err := restarted.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Version != original.Version+1 || reloaded.Revision != loaded.Revision || string(reloaded.PrivateKey) != string(key) {
		t.Fatal("agent restart loaded stale projected bytes instead of authoritative CAS state")
	}
}

func TestProjectedSecretStoreUsesAuthoritativeStateAcrossSyncCyclesAndRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staleProjection := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 10}
	authoritative := staleProjection
	authoritative.Version++
	staleBytes, err := json.Marshal(staleProjection)
	if err != nil {
		t.Fatal(err)
	}
	authoritativeBytes, err := json.Marshal(authoritative)
	if err != nil {
		t.Fatal(err)
	}
	projectionPath := filepath.Join(dir, "state.json")
	if err = os.WriteFile(projectionPath, staleBytes, 0400); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "test"},
		Data:       map[string][]byte{"state.json": authoritativeBytes},
	})
	store := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: projectionPath}
	for cycle := 0; cycle < 8; cycle++ {
		if cycle == 4 {
			// A process restart clears all in-memory state while the mounted file
			// remains stale. Subsequent reads must still begin at API state.
			store = &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: projectionPath}
		}
		state, loadErr := store.Load(ctx)
		if loadErr != nil {
			t.Fatalf("cycle %d authoritative read failed: %v", cycle, loadErr)
		}
		wantVersion := authoritative.Version + int64(cycle)
		if state.Version != wantVersion {
			t.Fatalf("cycle %d loaded version %d from stale projection; want %d", cycle, state.Version, wantVersion)
		}
		state.Version++
		if saveErr := store.Save(ctx, &state); saveErr != nil {
			t.Fatalf("cycle %d compare-and-swap failed: %v", cycle, saveErr)
		}
	}
	secret, err := kube.CoreV1().Secrets("test").Get(ctx, "identity", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var persisted State
	if err = json.Unmarshal(secret.Data["state.json"], &persisted); err != nil || persisted.Version != authoritative.Version+8 {
		t.Fatalf("authoritative state did not advance through stale projection cycles: version=%d err=%v", persisted.Version, err)
	}
}

func TestProjectedSecretStoreRecoversLostPatchAcknowledgmentFromAuthoritativeSecret(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	initial := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 20}
	initialBytes, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "state.json"), initialBytes, 0400); err != nil {
		t.Fatal(err)
	}
	wantCommit := initial
	wantCommit.Version++
	committedBytes, err := json.Marshal(wantCommit)
	if err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "test"}, Data: map[string][]byte{"state.json": initialBytes}})
	firstPatch := true
	kube.PrependReactor("patch", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
		if !firstPatch {
			return false, nil, nil
		}
		firstPatch = false
		secret, getErr := kube.Tracker().Get(corev1.SchemeGroupVersion.WithResource("secrets"), "test", "identity")
		if getErr != nil {
			return true, nil, getErr
		}
		updated := secret.(*corev1.Secret).DeepCopy()
		updated.Data["state.json"] = append([]byte(nil), committedBytes...)
		if updateErr := kube.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), updated, "test"); updateErr != nil {
			return true, nil, updateErr
		}
		return true, nil, errors.New("simulated lost PATCH response after API commit")
	})
	store := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: filepath.Join(dir, "state.json")}
	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	loaded.Version++
	if err = store.Save(ctx, &loaded); err == nil {
		t.Fatal("expected the committed PATCH response to be reported as ambiguous")
	}
	reconciled, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("authoritative read did not reconcile lost PATCH acknowledgment: %v", err)
	}
	if reconciled.Version != wantCommit.Version || reconciled.Revision != "v1:"+base64.StdEncoding.EncodeToString(committedBytes) || string(reconciled.PrivateKey) != string(key) {
		t.Fatalf("lost acknowledgment left the agent stale: %+v", reconciled)
	}
	reconciled.Version++
	if err = store.Save(ctx, &reconciled); err != nil {
		t.Fatalf("subsequent CAS remained stranded after reconciliation: %v", err)
	}
}

func mustMarshalState(t *testing.T, s State) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProjectedSecretStoreFailsClosedWhenCASSeedIsMissing(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	kube := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "test"}})
	store := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: filepath.Join(dir, "state.json")}
	state, err := store.Load(ctx)
	if err != nil || state.Revision != "absent" {
		t.Fatalf("empty projected Secret was not treated as a new identity: state=%+v err=%v", state, err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state.ClusterID = "11111111-1111-4111-8111-111111111111"
	state.ClusterUID = "uid"
	state.PrivateKey = key
	if err = store.Save(ctx, &state); err == nil {
		t.Fatal("accepted a blind write when the initial Secret state was not seeded for CAS")
	}
	for _, action := range kube.Actions() {
		if action.GetVerb() == "patch" {
			t.Fatal("attempted an API write without an initial compare-and-swap value")
		}
	}
}

func TestProjectedSecretStoreDoesNotFallBackToProjectionWhenSecretReadFails(t *testing.T) {
	ctx := context.Background()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	projected := State{ClusterID: "11111111-1111-4111-8111-111111111111", ClusterUID: "uid", PrivateKey: key, Version: 9}
	projectedBytes, err := json.Marshal(projected)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err = os.WriteFile(path, projectedBytes, 0400); err != nil {
		t.Fatal(err)
	}
	store := &ProjectedSecretStore{Client: fake.NewClientset(), Namespace: "test", Name: "identity", Path: path}
	if state, loadErr := store.Load(ctx); loadErr == nil {
		t.Fatalf("accepted projected state after authoritative Secret read failed: %+v", state)
	}
}

func TestProjectedSecretStoreInitialCASRejectsStaleEmptyProjection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	versioned := filepath.Join(dir, "..2026_11_25_00_00_00.000000001")
	if err := os.Mkdir(versioned, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versioned, "state.json"), []byte(`{}`), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(versioned), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	projectedPath := filepath.Join(dir, "state.json")
	if err := os.Symlink(filepath.Join("..data", "state.json"), projectedPath); err != nil {
		t.Fatal(err)
	}
	kube := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "identity", Namespace: "test"},
		Data:       map[string][]byte{"state.json": []byte(`{}`)},
	})
	store := &ProjectedSecretStore{Client: kube, Namespace: "test", Name: "identity", Path: projectedPath}
	first, err := store.Load(ctx)
	if err != nil || first.Revision != "v1:e30=" {
		t.Fatalf("CAS seed did not load as the exact empty-state revision: state=%+v err=%v", first, err)
	}
	stale, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, firstKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	first.ClusterID, first.ClusterUID, first.PrivateKey = "11111111-1111-4111-8111-111111111111", "uid", firstKey
	if err = store.Save(ctx, &first); err != nil {
		t.Fatalf("first CAS writer failed: %v", err)
	}
	_, staleKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stale.ClusterID, stale.ClusterUID, stale.PrivateKey = "22222222-2222-4222-8222-222222222222", "other-uid", staleKey
	if err = store.Save(ctx, &stale); err == nil {
		t.Fatal("two stale empty projections both initialized the shared identity Secret")
	}
	secret, err := kube.CoreV1().Secrets("test").Get(ctx, "identity", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var persisted State
	if err = json.Unmarshal(secret.Data["state.json"], &persisted); err != nil || persisted.ClusterID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("the winning initial identity was not retained: state=%+v err=%v", persisted, err)
	}
}

func TestProjectedSecretStoreRejectsSymlinkEscapeAndBroadPermissions(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "state.json")
	if err := os.WriteFile(outsideFile, []byte(`{}`), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "state.json")
	if err := os.Symlink(filepath.Join("..data", "state.json"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := readProjectedState(path); err == nil {
		t.Fatal("accepted an identity file outside its projected Secret volume")
	}

	if err := os.Remove(filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	widePath := filepath.Join(root, "state.json")
	if err := os.WriteFile(widePath, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readProjectedState(widePath); err == nil {
		t.Fatal("accepted identity state readable by other users")
	}
}

func TestProjectedIdentityOpenRejectsSwappedSymlinkComponentAndNonRegularTarget(t *testing.T) {
	root := t.TempDir()
	versioned := filepath.Join(root, "..2026_11_25_00_00_00.000000001")
	if err := os.Mkdir(versioned, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(versioned, "state.json"), []byte(`{}`), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(versioned), filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	if file, err := openProjectedFile(root, filepath.Join("..data", "state.json")); err == nil {
		_ = file.Close()
		t.Fatal("opened a symlink component after path resolution")
	}
	if err := os.Remove(filepath.Join(root, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "state.json"), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := readProjectedState(filepath.Join(root, "state.json")); err == nil {
		t.Fatal("accepted a non-regular projected identity target")
	}
}
