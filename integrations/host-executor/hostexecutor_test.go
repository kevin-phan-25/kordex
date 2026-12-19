package hostexecutor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"kordex.local/api/protocol"
)

const (
	testOrg     = "11111111-1111-4111-8111-111111111111"
	testClus    = "22222222-2222-4222-8222-222222222222"
	testOp      = "33333333-3333-4333-8333-333333333333"
	testNode    = "worker-1"
	testUID     = "node-uid-1"
	testMachine = "0123456789abcdef0123456789abcdef"
)

func TestRootOwnedHelperAllowsOnlySignedPinnedPackageInstall(t *testing.T) {
	fx := newFixture(t)
	if err := os.MkdirAll(fx.engine.markerRoot(), 0700); err != nil {
		t.Fatal(err)
	}
	staleFinalPath := filepath.Join(fx.engine.markerRoot(), testOp+".json.final")
	if err := os.WriteFile(staleFinalPath, []byte("stale temporary from an older helper"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := fx.engine.Run(output)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "packages-installed" || result.Packages["dbus-session-bus-common"] != "1.16.6-0+deb13u1" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.MachineID != testMachine || result.BootIDBefore != result.BootIDAfter || result.ActionMarker == nil || result.ActionMarker.Validate() != nil {
		t.Fatalf("result lacks verified machine identity or durable marker evidence: %+v", result)
	}
	want := [][]string{
		{"/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Status}\t${Version}", "--", "dbus-session-bus-common"},
		{"/usr/bin/dpkg", "--compare-versions", "1.16.2-2", "lt", "1.16.6-0+deb13u1"},
		{"/usr/bin/dpkg-deb", "--field", filepath.Join(fx.artifacts, fx.digest+".deb"), "Package"},
		{"/usr/bin/dpkg-deb", "--field", filepath.Join(fx.artifacts, fx.digest+".deb"), "Version"},
		{"/usr/bin/dpkg-deb", "--field", filepath.Join(fx.artifacts, fx.digest+".deb"), "Architecture"},
		{"/usr/bin/dpkg", "--install", filepath.Join(fx.artifacts, fx.digest+".deb")},
		{"/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Status}\t${Version}", "--", "dbus-session-bus-common"},
	}
	if !reflect.DeepEqual(fx.calls, want) {
		t.Fatalf("privileged commands differ\n got: %#v\nwant: %#v", fx.calls, want)
	}
	if _, err := os.Stat(filepath.Join(fx.state, "operations.jsonl")); err != nil {
		t.Fatalf("durable operation audit missing: %v", err)
	}
	markerPath := filepath.Join(fx.engine.markerRoot(), testOp+".json")
	markerBytes, err := os.ReadFile(markerPath)
	markerSum := sha256.Sum256(markerBytes)
	if err != nil || result.ActionMarker.SHA256 != hex.EncodeToString(markerSum[:]) {
		t.Fatal("durable action marker missing")
	}
	if err := os.Remove(staleFinalPath); err != nil {
		t.Fatal(err)
	}
	leftovers, err := filepath.Glob(filepath.Join(fx.engine.markerRoot(), "."+testOp+".final-*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("atomic marker staging left temporary files behind: %v, %v", leftovers, err)
	}
}

func TestRestrictedAnsiblePlaybookStdinContractRunsWithBoundBootID(t *testing.T) {
	playbook, err := os.ReadFile(filepath.Join("..", "ansible-ee", "upgrade-debian-restricted.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(playbook), "'expectedBootId': kordex_request.node.bootId") {
		t.Fatal("restricted Ansible helper request no longer forwards the observed boot identity")
	}
	fx := newFixture(t)
	stdin, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := fx.engine.RunContext(context.Background(), stdin)
	if err != nil {
		t.Fatalf("playbook-shaped helper stdin failed the restricted apply contract: %v", err)
	}
	if result.BootIDBefore != fx.request.ExpectedBootID || result.BootIDAfter != fx.request.ExpectedBootID {
		t.Fatalf("execution receipt did not bind the operation's observed boot identity: %+v", result)
	}
}

func TestHostExecutorSeparatesMaintenancePolicyNameFromUpgradePolicyID(t *testing.T) {
	fx := newFixture(t)
	permit, err := protocol.DecodeMaintenance(fx.request.Command, map[string]ed25519.PublicKey{
		protocol.KeyID(fx.private.Public().(ed25519.PublicKey)): fx.private.Public().(ed25519.PublicKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	permit.Policy.Name = "debian13-maintenance"
	fx.request.Command, err = protocol.SignMaintenance(permit, fx.private)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	result, err := fx.engine.Run(encoded)
	if err != nil {
		t.Fatalf("valid signed campaign with distinct maintenance policy name and upgrade ID was rejected: %v", err)
	}
	if result.Outcome != "packages-installed" || result.PolicyName != "debian13-maintenance" {
		t.Fatalf("execution result is not bound to the signed MaintenancePolicy: %+v", result)
	}
}

func TestHostExecutorRejectsApplyWhenOperationBootIdentityIsStale(t *testing.T) {
	fx := newFixture(t)
	fx.request.ExpectedBootID = "44444444-4444-4444-8444-444444444444"
	encoded, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "boot identity differs") {
		t.Fatalf("stale preflight boot identity was accepted for apply: %v", err)
	}
	if len(fx.calls) != 0 {
		t.Fatalf("stale boot identity reached package commands: %#v", fx.calls)
	}
}

func TestInstalledPackageVersionRequiresFullyInstalledDpkgState(t *testing.T) {
	for _, state := range []string{"unpacked", "half-configured", "half-installed", "config-files", "not-installed"} {
		t.Run(state, func(t *testing.T) {
			engine := &Engine{Runner: func(name string, args ...string) ([]byte, error) {
				if name != "/usr/bin/dpkg-query" || len(args) < 2 || !strings.Contains(args[1], "${db:Status-Status}") || !strings.Contains(args[1], "${Version}") {
					t.Fatalf("unexpected package-state query: %q %#v", name, args)
				}
				return []byte(state + "\t1.16.6-0+deb13u1\n"), nil
			}}
			if _, err := engine.installedPackageVersion(context.Background(), "dbus-session-bus-common"); err == nil {
				t.Fatalf("dpkg state %q was treated as installed", state)
			}
		})
	}
}

func TestInterruptedHalfConfiguredPackageCannotBeAcceptedByRecoveryInspection(t *testing.T) {
	fx := newFixture(t)
	baseRunner := fx.engine.Runner
	fx.engine.ContextRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "/usr/bin/dpkg" && len(args) > 0 && args[0] == "--install" {
			fx.currentVersion = "1.16.6-0+deb13u1"
			fx.packageStatus = "half-configured"
			return nil, errors.New("synthetic interruption during package configuration")
		}
		return baseRunner(name, args...)
	}
	encoded, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.engine.Run(encoded); err == nil {
		t.Fatal("interrupted package configuration was reported as a successful installation")
	}
	fx.request.Phase = "inspect"
	encoded, err = json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := fx.engine.Run(encoded); err == nil || result.Outcome == "inspection-verified" {
		t.Fatalf("half-configured package passed recovery verification: result=%+v error=%v", result, err)
	}
}

func TestHostCommandEnvironmentDisablesInteractiveDebconf(t *testing.T) {
	want := "DEBIAN_FRONTEND=noninteractive"
	for _, value := range hostCommandEnvironment() {
		if value == want {
			return
		}
	}
	t.Fatalf("host package command environment lacks %q", want)
}

func TestHostExecutorRejectsArgumentAndCommandInjectionBeforeExecution(t *testing.T) {
	fx := newFixture(t)
	if code := RunCLI([]string{"/bin/sh"}, "/does/not/matter", strings.NewReader(""), &strings.Builder{}, &strings.Builder{}); code != 2 {
		t.Fatalf("helper accepted caller arguments, exit=%d", code)
	}
	fx.request.Policy.Packages[0].Name = "dbus-session-bus-common;touch /tmp/pwned"
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil {
		t.Fatal("command-shaped package name accepted")
	}
	if len(fx.calls) != 0 {
		t.Fatalf("rejected command executed privileged commands: %#v", fx.calls)
	}
}

func TestHostExecutorRejectsUnauthorizedPackageAndArgumentManipulation(t *testing.T) {
	fx := newFixture(t)
	fx.request.Policy.Packages[0].Name = "openssh-server"
	fx.resign(t)
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil {
		t.Fatal("package outside root-owned allowlist accepted")
	}
	if len(fx.calls) != 0 {
		t.Fatalf("unauthorized package reached a privileged command: %#v", fx.calls)
	}

	fx = newFixture(t)
	fx.request.Policy.Packages[0].ArtifactSHA256 = strings.Repeat("a", 64)
	fx.resign(t)
	encoded, _ = json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil {
		t.Fatal("modified artifact selection accepted")
	}
	if len(fx.calls) != 0 {
		t.Fatalf("modified artifact reached a privileged command: %#v", fx.calls)
	}

	fx = newFixture(t)
	fx.request.Policy.Packages[0].Version = "1.16.7-1"
	fx.resign(t)
	encoded, _ = json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil {
		t.Fatal("package version outside root-approved artifact pin accepted")
	}
	if len(fx.calls) != 0 {
		t.Fatalf("unauthorized package version reached a privileged command: %#v", fx.calls)
	}
}

func TestSudoProfileContainsOnlyNoArgumentRootOwnedHelper(t *testing.T) {
	data, err := os.ReadFile("sudoers/kordex-host-executor")
	if err != nil {
		t.Fatal(err)
	}
	var active []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			active = append(active, line)
		}
	}
	text := strings.Join(active, "\n")
	want := `kordex-maintenance ALL=(root) NOPASSWD: /usr/local/libexec/kordex-host-executor ""`
	if !strings.Contains(text, want) {
		t.Fatalf("no-argument helper rule missing: %s", text)
	}
	for _, forbidden := range []string{"/bin/sh", "/usr/bin/python", "dpkg", "apt", "ansible", "ALL=(ALL)", "!authenticate"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("broad privilege rule found (%q)", forbidden)
		}
	}
}

func TestHostExecutorRejectsInvalidSignatureExpiredAuthorityAndWrongHost(t *testing.T) {
	tests := map[string]func(*fixture){
		"signature": func(f *fixture) { f.request.Command.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64)) },
		"expired": func(f *fixture) {
			f.engine.Now = func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }
		},
		"wrong cluster": func(f *fixture) { f.engine.Config.ClusterUID = "other-cluster" },
		"stale fencing": func(f *fixture) { f.engine.Config.MinimumFencingGeneration = 9 },
		"wrong node":    func(f *fixture) { f.engine.Config.NodeUID = "other-node" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fx := newFixture(t)
			mutate(fx)
			encoded, _ := json.Marshal(fx.request)
			if _, err := fx.engine.Run(encoded); err == nil {
				t.Fatal("invalid authorization or host binding accepted")
			}
			if len(fx.calls) != 0 {
				t.Fatalf("rejected request executed commands: %#v", fx.calls)
			}
		})
	}
}

func TestHostExecutorConsumesOperationBeforeMutationAndRejectsReplay(t *testing.T) {
	fx := newFixture(t)
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err != nil {
		t.Fatal(err)
	}
	firstCalls := len(fx.calls)
	if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "already consumed") {
		t.Fatalf("replay was not rejected: %v", err)
	}
	if len(fx.calls) != firstCalls {
		t.Fatal("replay invoked privileged commands")
	}
}

func TestHostExecutorRecoveryInspectionVerifiesTargetStateWithoutReapplying(t *testing.T) {
	fx := newFixture(t)
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err != nil {
		t.Fatal(err)
	}
	publicKey := fx.private.Public().(ed25519.PublicKey)
	permit, err := protocol.DecodeMaintenance(fx.request.Command, map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey})
	if err != nil {
		t.Fatal(err)
	}
	permit.IssuedAt = permit.IssuedAt.Add(30 * time.Second)
	permit.NotBefore = permit.IssuedAt
	permit.ExpiresAt = permit.NotBefore.Add(5 * time.Minute)
	fx.request.Command, err = protocol.SignMaintenance(permit, fx.private)
	if err != nil {
		t.Fatal(err)
	}
	fx.request.Phase = "inspect"
	fx.request.ExpectedBootID = "33333333-3333-4333-8333-333333333333"
	encoded, _ = json.Marshal(fx.request)
	result, err := fx.engine.Run(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "inspection-verified" || result.ActionMarker == nil || result.ActionMarker.Phase != "packages-verified" || result.Packages["dbus-session-bus-common"] != "1.16.6-0+deb13u1" {
		t.Fatalf("unexpected recovery inspection: %+v", result)
	}
	installCalls := 0
	for _, call := range fx.calls {
		if len(call) > 1 && call[0] == "/usr/bin/dpkg" && call[1] == "--install" {
			installCalls++
		}
	}
	if installCalls != 1 {
		t.Fatalf("inspection repeated package mutation %d times", installCalls)
	}
	journalPath := filepath.Join(fx.state, "operations.jsonl")
	before, err := os.Stat(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.engine.Run(encoded); err != nil {
		t.Fatalf("repeated recovery inspection failed: %v", err)
	}
	after, err := os.Stat(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("repeated inspection grew the audit journal: %d -> %d", before.Size(), after.Size())
	}
}

func TestHostExecutorRecoveryInspectionRejectsDifferentAuthorizationLineage(t *testing.T) {
	mutations := map[string]func(*protocol.MaintenancePermit){
		"campaign":          func(p *protocol.MaintenancePermit) { p.CampaignID = "55555555-5555-4555-8555-555555555555" },
		"snapshot":          func(p *protocol.MaintenancePermit) { p.SnapshotDigest = strings.Repeat("f", 64) },
		"policy-uid":        func(p *protocol.MaintenancePermit) { p.Policy.UID = "different-policy" },
		"policy-generation": func(p *protocol.MaintenancePermit) { p.Policy.Generation++ },
		"node":              func(p *protocol.MaintenancePermit) { p.NodeUID = "different-node" },
		"fencing":           func(p *protocol.MaintenancePermit) { p.FencingGeneration++ },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			fx := newFixture(t)
			requestBytes, _ := json.Marshal(fx.request)
			if _, err := fx.engine.Run(requestBytes); err != nil {
				t.Fatal(err)
			}
			permit, err := protocol.DecodeMaintenance(fx.request.Command, map[string]ed25519.PublicKey{protocol.KeyID(fx.private.Public().(ed25519.PublicKey)): fx.private.Public().(ed25519.PublicKey)})
			if err != nil {
				t.Fatal(err)
			}
			mutate(&permit)
			fx.request.Command, err = protocol.SignMaintenance(permit, fx.private)
			if err != nil {
				t.Fatal(err)
			}
			fx.request.Phase = "inspect"
			fx.request.ExpectedBootID = "33333333-3333-4333-8333-333333333333"
			requestBytes, _ = json.Marshal(fx.request)
			if _, err := fx.engine.Run(requestBytes); err == nil {
				t.Fatal("recovery inspection accepted a different signed authorization lineage")
			}
			installs := 0
			for _, call := range fx.calls {
				if len(call) > 1 && call[0] == "/usr/bin/dpkg" && call[1] == "--install" {
					installs++
				}
			}
			if installs != 1 {
				t.Fatalf("recovery inspection performed package mutation again: installs=%d", installs)
			}
		})
	}
}

func TestHostExecutorSerializesDistinctOperationsAcrossPackageMutation(t *testing.T) {
	fx := newFixture(t)
	installEntered := make(chan struct{})
	releaseInstall := make(chan struct{})
	originalRunner := fx.engine.Runner
	fx.engine.Runner = func(name string, args ...string) ([]byte, error) {
		if name == "/usr/bin/dpkg" && len(args) > 0 && args[0] == "--install" {
			close(installEntered)
			<-releaseInstall
		}
		return originalRunner(name, args...)
	}
	firstRequest, _ := json.Marshal(fx.request)
	firstResult := make(chan error, 1)
	go func() {
		_, err := fx.engine.Run(firstRequest)
		firstResult <- err
	}()
	select {
	case <-installEntered:
	case <-time.After(time.Second):
		t.Fatal("first operation did not reach package mutation")
	}

	second := fx.request
	pub, err := base64.StdEncoding.DecodeString(fx.engine.Config.TrustedKeys[protocol.KeyID(fx.private.Public().(ed25519.PublicKey))])
	if err != nil {
		t.Fatal(err)
	}
	permit, err := protocol.DecodeMaintenance(second.Command, map[string]ed25519.PublicKey{protocol.KeyID(ed25519.PublicKey(pub)): ed25519.PublicKey(pub)})
	if err != nil {
		t.Fatal(err)
	}
	permit.OperationID = "55555555-5555-4555-8555-555555555555"
	permit.FencingGeneration = 5
	permit.Attempt = 2
	second.Command, err = protocol.SignMaintenance(permit, fx.private)
	if err != nil {
		t.Fatal(err)
	}
	secondRequest, _ := json.Marshal(second)
	secondResult := make(chan error, 1)
	go func() {
		_, err := fx.engine.Run(secondRequest)
		secondResult <- err
	}()
	select {
	case err := <-secondResult:
		t.Fatalf("second operation passed the host execution lock while first mutation was active: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	close(releaseInstall)
	if err := <-firstResult; err != nil {
		t.Fatalf("first operation failed: %v", err)
	}
	if err := <-secondResult; err == nil || !strings.Contains(err.Error(), "downgrade-or-noop-rejected") {
		t.Fatalf("second operation did not observe the serialized post-upgrade package state: %v", err)
	}
}

func TestHostExecutorFencingFloorSurvivesEngineRestart(t *testing.T) {
	fx := newFixture(t)
	const newerOperation = "55555555-5555-4555-8555-555555555555"
	const campaign = "66666666-6666-4666-8666-666666666666"
	digest, err := fx.request.Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.engine.reserve(newerOperation, campaign, digest, testUID, 9); err != nil {
		t.Fatal(err)
	}
	// A new Engine instance simulates process restart while preserving the
	// root-only host journal and the provisioned identity configuration.
	restarted := &Engine{
		Config: fx.engine.Config, Runner: fx.engine.Runner,
		MachineIDPath: fx.engine.MachineIDPath, OSReleasePath: fx.engine.OSReleasePath,
		DebianVersionPath: fx.engine.DebianVersionPath, ArtifactRoot: fx.engine.ArtifactRoot,
		BootIDPath: fx.engine.BootIDPath, KernelVersionPath: fx.engine.KernelVersionPath,
		RebootRequiredPath: fx.engine.RebootRequiredPath, MarkerRoot: fx.engine.MarkerRoot,
		StateRoot: fx.engine.StateRoot, RequiredOwnerID: fx.engine.RequiredOwnerID, Now: fx.engine.Now,
	}
	encoded, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Run(encoded); err == nil || !strings.Contains(err.Error(), "fencing generation is stale") {
		t.Fatalf("lower fencing generation accepted after helper restart: %v", err)
	}
	if len(fx.calls) != 0 {
		t.Fatalf("stale fencing authorization reached package commands: %#v", fx.calls)
	}
	data, err := os.ReadFile(filepath.Join(fx.state, "operations.jsonl"))
	if err != nil || !strings.Contains(string(data), `"outcome":"stale-fencing-rejected"`) {
		t.Fatal("stale fencing decision was not durably audited")
	}
}

func TestHostExecutorCancellationConsumesOperationAndRejectsReplay(t *testing.T) {
	fx := newFixture(t)
	encoded, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	installStarted := make(chan struct{})
	fx.engine.ContextRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "/usr/bin/dpkg" && len(args) > 0 && args[0] == "--install" {
			fx.calls = append(fx.calls, append([]string{name}, args...))
			close(installStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return fx.engine.Runner(name, args...)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, runErr := fx.engine.RunContext(ctx, encoded)
		done <- runErr
	}()
	<-installStarted
	cancel()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "package-install-interrupted") {
		t.Fatalf("cancelled package action did not fail closed with an auditable interruption: %v", err)
	}
	if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "already consumed") {
		t.Fatalf("interrupted operation ID was replayed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(fx.state, "operations.jsonl"))
	if err != nil || !strings.Contains(string(data), `"outcome":"package-install-interrupted"`) {
		t.Fatal("interrupted package operation was not durably audited")
	}
	markerPath := filepath.Join(fx.engine.markerRoot(), testOp+".json")
	markerData, err := os.ReadFile(markerPath)
	var marker durableActionMarker
	if err != nil || json.Unmarshal(markerData, &marker) != nil || marker.Phase != "apply-intent" || marker.Sequence != 1 || marker.OperationID != testOp {
		t.Fatal("interrupted operation did not preserve its durable apply intent")
	}
	if _, err := os.Stat(markerPath + ".final"); !os.IsNotExist(err) {
		t.Fatal("interrupted operation unexpectedly left a final marker")
	}
}

func TestHostExecutorRejectsDowngradeNoopAndInvalidArtifact(t *testing.T) {
	for _, current := range []string{"1.16.6-0+deb13u1", "1.16.7-1"} {
		t.Run(current, func(t *testing.T) {
			fx := newFixture(t)
			fx.currentVersion = current
			encoded, _ := json.Marshal(fx.request)
			if _, err := fx.engine.Run(encoded); err == nil {
				t.Fatal("downgrade or no-op accepted")
			}
			for _, call := range fx.calls {
				if call[0] == "/usr/bin/dpkg" && len(call) > 1 && call[1] == "--install" {
					t.Fatal("package was installed after downgrade rejection")
				}
			}
		})
	}
	fx := newFixture(t)
	_ = os.WriteFile(filepath.Join(fx.artifacts, fx.digest+".deb"), []byte("tampered"), 0644)
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil {
		t.Fatal("modified artifact accepted")
	}
}

type fixture struct {
	engine                   *Engine
	request                  Request
	calls                    [][]string
	artifacts, state, digest string
	packageName              string
	baselineVersion          string
	currentVersion           string
	targetVersion            string
	rebootBootID             string
	rebootKernel             string
	packageStatus            string
	private                  ed25519.PrivateKey
}

type testExitStatusError int

func (e testExitStatusError) Error() string { return "test command exit status" }
func (e testExitStatusError) ExitCode() int { return int(e) }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	artifacts, state := filepath.Join(dir, "artifacts"), filepath.Join(dir, "state")
	if err := os.Mkdir(artifacts, 0755); err != nil {
		t.Fatal(err)
	}
	body := []byte("fixture Debian package; runner metadata is isolated")
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(artifacts, digest+".deb"), body, 0644); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point := time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	policy := protocol.UpgradePolicy{SchemaVersion: 2, ID: "debian13-dbus", OSFamily: "debian", OSID: "debian", OSMajor: "13", OSPointRelease: "13.8", ArtifactMode: "OfflineArtifacts", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1, PlaybookCatalogID: protocol.DebianRestrictedCatalogID, ExecutionEnvironment: "registry.example/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64), PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64), Packages: []protocol.PackagePin{{Name: "dbus-session-bus-common", Version: "1.16.6-0+deb13u1", ArtifactSHA256: digest}}, Channel: "stable", Reboot: protocol.RebootNever, ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1}
	planDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	permit := protocol.MaintenancePermit{OrganizationID: testOrg, ClusterID: testClus, ClusterUID: "cluster-uid", FencingGeneration: 4, MaintenanceRequest: protocol.MaintenanceRequest{OperationID: testOp, NodeName: testNode, NodeUID: testUID, Policy: protocol.PolicyReference{Name: "debian13-dbus", UID: "policy-uid", Generation: 1}, Action: protocol.UpgradePackages, PlanDigest: planDigest}, CampaignID: "44444444-4444-4444-8444-444444444444", CampaignStage: 1, CampaignPlanGeneration: 1, SnapshotDigest: strings.Repeat("e", 64), Attempt: 1, IssuedAt: point, NotBefore: point, ExpiresAt: point.Add(5 * time.Minute)}
	command, err := protocol.SignMaintenance(permit, priv)
	if err != nil {
		t.Fatal(err)
	}
	approvedArtifacts := append([]protocol.PackagePin(nil), policy.Packages...)
	config := Config{SchemaVersion: 1, OrganizationID: testOrg, ClusterID: testClus, ClusterUID: "cluster-uid", NodeName: testNode, NodeUID: testUID, MachineID: testMachine, MinimumFencingGeneration: 4, AllowedDebianArtifacts: approvedArtifacts, TrustedKeys: map[string]string{protocol.KeyID(pub): base64.StdEncoding.EncodeToString(pub)}}
	machine := filepath.Join(dir, "machine-id")
	if err := os.WriteFile(machine, []byte(testMachine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	osRelease := filepath.Join(dir, "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=debian\nVERSION_ID=13\n"), 0600); err != nil {
		t.Fatal(err)
	}
	debianVersion := filepath.Join(dir, "debian-version")
	if err := os.WriteFile(debianVersion, []byte("13.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bootID := filepath.Join(dir, "boot-id")
	if err := os.WriteFile(bootID, []byte("33333333-3333-4333-8333-333333333333\n"), 0600); err != nil {
		t.Fatal(err)
	}
	kernelVersion := filepath.Join(dir, "kernel-version")
	if err := os.WriteFile(kernelVersion, []byte("6.12.0-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	markerRoot := filepath.Join(dir, "operations")
	rebootRequired := filepath.Join(dir, "reboot-required")
	fx := &fixture{artifacts: artifacts, state: state, digest: digest, packageName: "dbus-session-bus-common", baselineVersion: "1.16.2-2", currentVersion: "1.16.2-2", targetVersion: "1.16.6-0+deb13u1", packageStatus: "installed", private: priv}
	fx.engine = &Engine{Config: config, Now: func() time.Time { return point.Add(time.Minute) }, MachineIDPath: machine, OSReleasePath: osRelease, DebianVersionPath: debianVersion, BootIDPath: bootID, KernelVersionPath: kernelVersion, RebootRequiredPath: rebootRequired, EFIDirectoryPath: filepath.Join(dir, "efi"), SecureBootVarPath: filepath.Join(dir, "efi", "SecureBoot"), ArtifactRoot: artifacts, StateRoot: state, MarkerRoot: markerRoot, RequiredOwnerID: uint32(os.Getuid())}
	fx.engine.Runner = func(name string, args ...string) ([]byte, error) {
		call := append([]string{name}, args...)
		fx.calls = append(fx.calls, call)
		switch name {
		case "/usr/bin/dpkg-query":
			if fx.packageStatus == "absent" {
				return nil, testExitStatusError(1)
			}
			return []byte(fx.packageStatus + "\t" + fx.currentVersion + "\n"), nil
		case "/usr/bin/dpkg":
			if len(args) > 0 && args[0] == "--compare-versions" {
				if args[1] == fx.baselineVersion && args[3] == fx.targetVersion {
					return nil, nil
				}
				return nil, os.ErrInvalid
			}
			if len(args) > 0 && args[0] == "--install" {
				fx.currentVersion = fx.targetVersion
				fx.packageStatus = "installed"
			}
			return []byte("ok"), nil
		case "/usr/bin/dpkg-deb":
			switch args[len(args)-1] {
			case "Package":
				return []byte(fx.packageName + "\n"), nil
			case "Version":
				return []byte(fx.targetVersion + "\n"), nil
			case "Architecture":
				return []byte("all\n"), nil
			}
			return nil, os.ErrInvalid
		case "/usr/bin/grub-script-check":
			return nil, nil
		case "/usr/bin/systemctl":
			if len(args) != 2 || args[0] != "reboot" || args[1] != "--no-block" {
				return nil, os.ErrInvalid
			}
			if fx.rebootBootID != "" {
				if err := os.WriteFile(fx.engine.bootIDPath(), []byte(fx.rebootBootID+"\n"), 0600); err != nil {
					return nil, err
				}
			}
			if fx.rebootKernel != "" {
				if err := os.WriteFile(fx.engine.kernelVersionPath(), []byte(fx.rebootKernel+"\n"), 0600); err != nil {
					return nil, err
				}
			}
			return nil, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	fx.request = Request{Phase: "apply", ExpectedBootID: "33333333-3333-4333-8333-333333333333", Command: command, Policy: policy}
	return fx
}

func (f *fixture) resign(t *testing.T) {
	t.Helper()
	digest, err := f.request.Policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := f.private.Public().(ed25519.PublicKey)
	permit, err := protocol.DecodeMaintenance(f.request.Command, map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey})
	if err != nil {
		t.Fatal(err)
	}
	permit.PlanDigest = digest
	command, err := protocol.SignMaintenance(permit, f.private)
	if err != nil {
		t.Fatal(err)
	}
	f.request.Command = command
}

func restrictedKernelFixture(t *testing.T) *fixture {
	t.Helper()
	fx := newFixture(t)
	const expectedKernel = "6.12.1-test"
	fx.packageName = "linux-image-" + expectedKernel
	fx.baselineVersion = "6.12.0-1"
	fx.currentVersion = ""
	fx.packageStatus = "absent"
	fx.targetVersion = "6.12.1-1"
	fx.request.Policy.PlaybookCatalogID = protocol.DebianRestrictedKernelCatalogID
	fx.request.Policy.Reboot = protocol.RebootRequired
	fx.request.Policy.ExpectedKernelVersion = expectedKernel
	fx.request.Policy.Packages = []protocol.PackagePin{{Name: fx.packageName, Version: fx.targetVersion, ArtifactSHA256: fx.digest}}
	fx.engine.Config.AllowedDebianArtifacts = append([]protocol.PackagePin(nil), fx.request.Policy.Packages...)
	fx.request.Phase = "apply"
	if err := os.WriteFile(fx.engine.KernelVersionPath, []byte("6.12.0-test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	boot := filepath.Join(filepath.Dir(fx.engine.KernelVersionPath), "boot")
	grub := filepath.Join(boot, "grub")
	if err := os.MkdirAll(grub, 0755); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"vmlinuz-6.12.0-test", "initrd.img-6.12.0-test", "vmlinuz-" + expectedKernel, "initrd.img-" + expectedKernel} {
		if err := os.WriteFile(filepath.Join(boot, file), []byte("verified test boot artifact"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	grubConfig := "menuentry 'Kordex old kernel' { linux /vmlinuz-6.12.0-test; initrd /initrd.img-6.12.0-test }\n" +
		"menuentry 'Kordex target kernel' { linux /vmlinuz-" + expectedKernel + "; initrd /initrd.img-" + expectedKernel + " }\n"
	grubConfigPath := filepath.Join(grub, "grub.cfg")
	if err := os.WriteFile(grubConfigPath, []byte(grubConfig), 0600); err != nil {
		t.Fatal(err)
	}
	pid1 := filepath.Join(filepath.Dir(fx.engine.KernelVersionPath), "pid1-comm")
	if err := os.WriteFile(pid1, []byte("systemd\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fx.engine.BootDirectory = boot
	fx.engine.GrubConfigPath = grubConfigPath
	fx.engine.PID1CommPath = pid1
	fx.rebootBootID = "44444444-4444-4444-8444-444444444444"
	fx.rebootKernel = expectedKernel
	fx.resign(t)
	return fx
}

func TestRestrictedDebianKernelLifecycleUsesSignedPackageOperationAndDurableReboot(t *testing.T) {
	fx := restrictedKernelFixture(t)
	if err := os.MkdirAll(fx.engine.EFIDirectoryPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.engine.SecureBootVarPath, []byte{7, 0, 0, 0, 0}, 0600); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(fx.request)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := fx.engine.Run(encoded)
	if err != nil {
		t.Fatalf("restricted kernel package apply failed: %v", err)
	}
	if installed.Outcome != "packages-installed" || !installed.RebootRequired || installed.Rebooted || installed.ExpectedKernelVersion != "6.12.1-test" || installed.ActionMarker == nil || installed.ActionMarker.Phase != "packages-verified" || installed.ActionMarker.Sequence != 2 {
		t.Fatalf("kernel apply did not leave the required durable checkpoint: %+v", installed)
	}

	publicKey := fx.private.Public().(ed25519.PublicKey)
	permit, err := protocol.DecodeMaintenance(fx.request.Command, map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey})
	if err != nil {
		t.Fatal(err)
	}
	expiredAt := permit.ExpiresAt.Add(time.Second)
	fx.engine.Now = func() time.Time { return expiredAt }
	fx.request.Phase = "reboot"
	fx.request.RebootAuthorized = true
	encoded, _ = json.Marshal(fx.request)
	rebooted, err := fx.engine.Run(encoded)
	if err != nil {
		t.Fatalf("explicitly authorized reboot continuation failed: %v", err)
	}
	if rebooted.Outcome != "kernel-reboot-requested" || rebooted.ActionMarker == nil || rebooted.ActionMarker.Phase != "reboot-intent" || rebooted.ActionMarker.Sequence != 3 {
		t.Fatalf("reboot did not persist its intent before execution: %+v", rebooted)
	}

	fx.request.Phase = "verify-reboot"
	encoded, _ = json.Marshal(fx.request)
	verified, err := fx.engine.Run(encoded)
	if err != nil {
		t.Fatalf("post-reboot verification failed: %v", err)
	}
	if verified.Outcome != "kernel-reboot-verified" || !verified.Rebooted || !verified.RebootRequired || verified.BootIDAfter != fx.rebootBootID || verified.BootIDAfter == verified.BootIDBefore || verified.KernelVersion != "6.12.1-test" || verified.ActionMarker == nil || verified.ActionMarker.Phase != "reboot-verified" || verified.ActionMarker.Sequence != 4 {
		t.Fatalf("post-reboot receipt lacks the expected boot, kernel, or checkpoint evidence: %+v", verified)
	}
	for _, call := range fx.calls {
		if call[0] == "/usr/bin/systemctl" && !reflect.DeepEqual(call, []string{"/usr/bin/systemctl", "reboot", "--no-block"}) {
			t.Fatalf("helper invoked an unexpected reboot command: %#v", call)
		}
	}
}

func TestRestrictedDebianKernelRebootRequiresExactAcceptedPermitAndCurrentFence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fixture)
	}{
		{name: "changed signed operation attempt", mutate: func(fx *fixture) {
			publicKey := fx.private.Public().(ed25519.PublicKey)
			permit, err := protocol.DecodeMaintenance(fx.request.Command, map[string]ed25519.PublicKey{protocol.KeyID(publicKey): publicKey})
			if err != nil {
				t.Fatal(err)
			}
			permit.Attempt++
			fx.request.Command, err = protocol.SignMaintenance(permit, fx.private)
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "advanced local fencing floor", mutate: func(fx *fixture) { fx.engine.Config.MinimumFencingGeneration++ }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fx := restrictedKernelFixture(t)
			encoded, _ := json.Marshal(fx.request)
			if _, err := fx.engine.Run(encoded); err != nil {
				t.Fatal(err)
			}
			fx.request.Phase = "reboot"
			fx.request.RebootAuthorized = true
			test.mutate(fx)
			encoded, _ = json.Marshal(fx.request)
			if _, err := fx.engine.Run(encoded); err == nil {
				t.Fatal("reboot continued with changed authorization or stale fencing")
			}
			for _, call := range fx.calls {
				if call[0] == "/usr/bin/systemctl" {
					t.Fatal("rejected reboot request reached systemctl")
				}
			}
		})
	}
}

func TestRestrictedDebianKernelProfileRejectsMissingRebootAuthorization(t *testing.T) {
	fx := restrictedKernelFixture(t)
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err != nil {
		t.Fatal(err)
	}
	fx.request.Phase = "reboot"
	fx.request.RebootAuthorized = false
	encoded, _ = json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "authorization is invalid") {
		t.Fatalf("reboot without explicit operator authorization was accepted: %v", err)
	}
	for _, call := range fx.calls {
		if call[0] == "/usr/bin/systemctl" {
			t.Fatal("unauthorized reboot reached systemctl")
		}
	}
}

func TestRestrictedDebianKernelProfileFailsClosedWithoutBootloaderOrSystemd(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fixture)
	}{
		{name: "invalid grub config", mutate: func(fx *fixture) { _ = os.WriteFile(fx.engine.GrubConfigPath, []byte("no target entry\n"), 0600) }},
		{name: "non-systemd pid1", mutate: func(fx *fixture) { _ = os.WriteFile(fx.engine.PID1CommPath, []byte("bash\n"), 0600) }},
		{name: "secure boot enabled", mutate: func(fx *fixture) {
			if err := os.MkdirAll(fx.engine.EFIDirectoryPath, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fx.engine.SecureBootVarPath, []byte{7, 0, 0, 0, 1}, 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unknown secure boot state", mutate: func(fx *fixture) {
			if err := os.MkdirAll(fx.engine.EFIDirectoryPath, 0700); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := restrictedKernelFixture(t)
			tt.mutate(fx)
			encoded, _ := json.Marshal(fx.request)
			if _, err := fx.engine.Run(encoded); err == nil {
				t.Fatal("kernel package operation passed an unsafe boot profile")
			}
			for _, call := range fx.calls {
				if len(call) > 1 && call[0] == "/usr/bin/dpkg" && call[1] == "--install" {
					t.Fatal("unsafe boot profile reached package installation")
				}
			}
		})
	}
	t.Run("missing target initramfs leaves package intent fenced", func(t *testing.T) {
		fx := restrictedKernelFixture(t)
		if err := os.Remove(filepath.Join(fx.engine.BootDirectory, "initrd.img-6.12.1-test")); err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(fx.request)
		if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "kernel-boot-artifacts-invalid") {
			t.Fatalf("operation without a target initramfs did not fail closed: %v", err)
		}
		marker, err := fx.engine.readActionMarker(testOp)
		if err != nil || marker.Phase != "apply-intent" || marker.Sequence != 1 {
			t.Fatalf("partial package operation was not left in its durable fenced intent: marker=%+v err=%v", marker, err)
		}
		fx.request.Phase = "reboot"
		fx.request.RebootAuthorized = true
		encoded, _ = json.Marshal(fx.request)
		if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "durable package checkpoint") {
			t.Fatalf("incomplete kernel apply intent authorized reboot: %v", err)
		}
		for _, call := range fx.calls {
			if call[0] == "/usr/bin/systemctl" {
				t.Fatal("missing target initramfs unexpectedly authorized reboot")
			}
		}
	})
}

func TestRestrictedDebianKernelProfileDoesNotAllowOtherAbsentPackages(t *testing.T) {
	fx := restrictedKernelFixture(t)
	fx.request.Policy.Packages = append(fx.request.Policy.Packages, protocol.PackagePin{
		Name: "initramfs-tools", Version: "0.142+deb13u1", ArtifactSHA256: fx.digest,
	})
	fx.engine.Config.AllowedDebianArtifacts = append([]protocol.PackagePin(nil), fx.request.Policy.Packages...)
	fx.resign(t)
	encoded, _ := json.Marshal(fx.request)
	if _, err := fx.engine.Run(encoded); err == nil || !strings.Contains(err.Error(), "installed-version-unavailable") {
		t.Fatalf("restricted kernel profile accepted an absent non-kernel package: %v", err)
	}
	for _, call := range fx.calls {
		if len(call) > 1 && call[0] == "/usr/bin/dpkg" && call[1] == "--install" {
			t.Fatal("absent non-kernel package reached installation")
		}
	}
}
