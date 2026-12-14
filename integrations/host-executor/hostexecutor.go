// Package hostexecutor implements the deliberately narrow Debian package
// execution profile used by the root-owned Kordex host entrypoint.
//
// It is not a general Ansible become layer: the only mutation is installing
// digest-pinned Debian packages named by a fresh, Hub-signed UpgradePackages
// permit. The helper does not accept executable paths, shell fragments,
// repository settings, environment variables, or arbitrary package-manager
// arguments from its caller.
package hostexecutor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"kordex.local/api/protocol"
)

const (
	MaxRequestBytes = 64 << 10
	MaxConfigBytes  = 16 << 10
	DefaultConfig   = "/etc/kordex/host-executor.json"
	ArtifactDir     = "/var/cache/kordex/artifacts"
	StateDir        = "/var/lib/kordex/host-executor"
)

var (
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	version     = regexp.MustCompile(`^([0-9]+:)?[0-9][A-Za-z0-9.+:~_-]{0,127}$`)
	machineID   = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

// Config is provisioned by the host administrator, is root-owned, and is not
// writable by the SSH service identity. TrustedKeys contain public keys only.
type Config struct {
	SchemaVersion            int                   `json:"schemaVersion"`
	OrganizationID           string                `json:"organizationId"`
	ClusterID                string                `json:"clusterId"`
	ClusterUID               string                `json:"clusterUid"`
	NodeName                 string                `json:"nodeName"`
	NodeUID                  string                `json:"nodeUid"`
	MachineID                string                `json:"machineId"`
	MinimumFencingGeneration int64                 `json:"minimumFencingGeneration"`
	AllowedDebianArtifacts   []protocol.PackagePin `json:"allowedDebianArtifacts"`
	TrustedKeys              map[string]string     `json:"trustedKeys"`
}

type Request struct {
	Command protocol.MaintenanceCommand `json:"command"`
	Policy  protocol.UpgradePolicy      `json:"policy"`
}

type Result struct {
	OperationID       string                         `json:"operationId"`
	CampaignID        string                         `json:"campaignId"`
	PlanDigest        string                         `json:"planDigest"`
	NodeUID           string                         `json:"nodeUid"`
	FencingGeneration int64                          `json:"fencingGeneration"`
	MachineID         string                         `json:"machineId,omitempty"`
	BootIDBefore      string                         `json:"bootIdBefore,omitempty"`
	BootIDAfter       string                         `json:"bootIdAfter,omitempty"`
	KernelVersion     string                         `json:"kernelVersion,omitempty"`
	Outcome           string                         `json:"outcome"`
	Packages          map[string]string              `json:"packages,omitempty"`
	ActionMarker      *protocol.ActionMarkerEvidence `json:"actionMarker,omitempty"`
	CompletedAt       time.Time                      `json:"completedAt"`
}

// Runner is injectable so tests can prove that rejected requests execute no
// privileged command. The production CLI supplies exec.CommandContext.
type Runner func(name string, args ...string) ([]byte, error)
type ContextRunner func(context.Context, string, ...string) ([]byte, error)

type Engine struct {
	Config             Config
	Runner             Runner
	ContextRunner      ContextRunner
	Now                func() time.Time
	MachineIDPath      string
	OSReleasePath      string
	DebianVersionPath  string
	BootIDPath         string
	KernelVersionPath  string
	RebootRequiredPath string
	ArtifactRoot       string
	StateRoot          string
	MarkerRoot         string
	RequiredOwnerID    uint32
}

type auditEvent struct {
	OperationID       string    `json:"operationId"`
	CampaignID        string    `json:"campaignId"`
	PlanDigest        string    `json:"planDigest"`
	NodeUID           string    `json:"nodeUid"`
	FencingGeneration int64     `json:"fencingGeneration,omitempty"`
	Action            string    `json:"action"`
	Outcome           string    `json:"outcome"`
	Time              time.Time `json:"time"`
}

type durableActionMarker struct {
	Version      int                   `json:"version"`
	OperationID  string                `json:"operationId"`
	ActionDigest string                `json:"actionDigest"`
	NodeUID      string                `json:"nodeUid"`
	MachineID    string                `json:"machineId"`
	BootID       string                `json:"bootId"`
	Phase        string                `json:"phase"`
	Sequence     int64                 `json:"sequence"`
	Packages     []protocol.PackagePin `json:"packages"`
	UpdatedAt    time.Time             `json:"updatedAt"`
}

func DecodeConfig(r io.Reader) (Config, error) {
	var c Config
	data, err := io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))
	if err != nil || len(data) == 0 || len(data) > MaxConfigBytes {
		return c, errors.New("invalid host executor configuration size")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil || d.Decode(new(any)) != io.EOF {
		return c, errors.New("invalid host executor configuration")
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

func (c Config) Validate() error {
	if c.SchemaVersion != 1 || !protocol.ValidUUID(c.OrganizationID) || !protocol.ValidUUID(c.ClusterID) ||
		c.ClusterUID == "" || len(c.ClusterUID) > 128 || !protocol.ValidDNS1123Subdomain(c.NodeName) ||
		c.NodeUID == "" || len(c.NodeUID) > 128 || !machineID.MatchString(c.MachineID) ||
		c.MinimumFencingGeneration < 0 || len(c.AllowedDebianArtifacts) == 0 || len(c.AllowedDebianArtifacts) > 128 ||
		len(c.TrustedKeys) == 0 || len(c.TrustedKeys) > 32 {
		return errors.New("invalid host executor identity or trust configuration")
	}
	seen := map[string]bool{}
	for _, pin := range c.AllowedDebianArtifacts {
		if !packageName.MatchString(pin.Name) || !version.MatchString(pin.Version) || !protocol.ValidSHA256Digest(pin.ArtifactSHA256) || seen[pin.Name] {
			return errors.New("invalid or duplicate root-approved Debian artifact pin")
		}
		seen[pin.Name] = true
	}
	for id, encoded := range c.TrustedKeys {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != ed25519.PublicKeySize || protocol.KeyID(ed25519.PublicKey(key)) != id {
			return errors.New("invalid host executor signing trust key")
		}
	}
	return nil
}

// Run validates the signed operation, reserves its ID durably before any
// mutation, verifies every local package artifact, then invokes only fixed
// dpkg-deb and dpkg command forms. Failed or interrupted operation IDs remain
// consumed; recovery is inspection/replacement, never blind replay.
func (e *Engine) Run(input []byte) (Result, error) {
	return e.RunContext(context.Background(), input)
}

// RunContext executes only within the signed policy timeout and caller
// cancellation boundary. A cancelled package-manager subprocess consumes the
// operation ID and leaves recovery to Kordex; the helper never retries it.
func (e *Engine) RunContext(parent context.Context, input []byte) (Result, error) {
	var result Result
	if e.Runner == nil && e.ContextRunner == nil {
		return result, errors.New("host executor command runner unavailable")
	}
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return result, errors.New("host executor request cancelled before validation")
	}
	if len(input) == 0 || len(input) > MaxRequestBytes {
		return result, errors.New("invalid host executor request size")
	}
	var req Request
	d := json.NewDecoder(bytes.NewReader(input))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil || d.Decode(new(any)) != io.EOF {
		return result, errors.New("invalid host executor request")
	}
	keys, err := e.publicKeys()
	if err != nil {
		return result, err
	}
	permit, err := protocol.DecodeMaintenance(req.Command, keys)
	if err != nil || !permit.Fresh(e.now()) {
		return result, errors.New("maintenance authorization is invalid or expired")
	}
	// Host execution is campaign-only. This preserves Kordex's existing
	// campaign authorization and separation-of-duties boundary; the helper
	// does not mint or accept an independent maintenance permit.
	if permit.CampaignID == "" || permit.CampaignPlanGeneration < 1 || permit.Attempt < 1 {
		return result, errors.New("host execution requires a campaign-bound authorization")
	}
	c := e.Config
	if permit.OrganizationID != c.OrganizationID || permit.ClusterID != c.ClusterID || permit.ClusterUID != c.ClusterUID ||
		permit.FencingGeneration < c.MinimumFencingGeneration || permit.NodeName != c.NodeName || permit.NodeUID != c.NodeUID ||
		permit.Action != protocol.UpgradePackages {
		return result, errors.New("maintenance authorization is outside this host profile")
	}
	if err := req.Policy.Validate(); err != nil || req.Policy.OSFamily != "debian" || req.Policy.OSID != "debian" ||
		req.Policy.OSMajor != "13" || req.Policy.SchemaVersion != 2 || req.Policy.ArtifactMode != "OfflineArtifacts" {
		return result, errors.New("host profile accepts only digest-pinned offline Debian 13 packages")
	}
	ctx, cancel := context.WithTimeout(parent, req.Policy.ExecutionTimeout)
	defer cancel()
	planDigest, err := req.Policy.Digest()
	if err != nil || planDigest != permit.PlanDigest {
		return result, errors.New("package policy differs from signed authorization")
	}
	actualMachineID, err := os.ReadFile(e.machinePath())
	if err != nil || strings.TrimSpace(string(actualMachineID)) != c.MachineID {
		return result, errors.New("host machine identity differs from provisioned identity")
	}
	if err := e.verifyDebianIdentity(req.Policy.OSPointRelease); err != nil {
		return result, err
	}
	bootID, err := os.ReadFile(e.bootIDPath())
	if err != nil || !protocol.ValidUUID(strings.TrimSpace(string(bootID))) {
		return result, errors.New("host boot identity unavailable")
	}
	kernel, err := os.ReadFile(e.kernelVersionPath())
	if err != nil || strings.TrimSpace(string(kernel)) == "" {
		return result, errors.New("host kernel identity unavailable")
	}
	result = Result{OperationID: permit.OperationID, CampaignID: permit.CampaignID, PlanDigest: planDigest, NodeUID: permit.NodeUID, FencingGeneration: permit.FencingGeneration, MachineID: c.MachineID, BootIDBefore: strings.TrimSpace(string(bootID)), BootIDAfter: strings.TrimSpace(string(bootID)), KernelVersion: strings.TrimSpace(string(kernel)), Outcome: "reserved", Packages: map[string]string{}}
	if err := e.reserve(permit.OperationID, permit.CampaignID, planDigest, permit.NodeUID, permit.FencingGeneration); err != nil {
		return result, err
	}
	allowed := make(map[string]protocol.PackagePin, len(c.AllowedDebianArtifacts))
	for _, pin := range c.AllowedDebianArtifacts {
		allowed[pin.Name] = pin
	}
	paths := make([]string, 0, len(req.Policy.Packages))
	for _, pin := range req.Policy.Packages {
		baseName := strings.SplitN(pin.Name, ":", 2)[0]
		approved, ok := allowed[baseName]
		if !ok || !version.MatchString(pin.Version) || approved.Version != pin.Version || approved.ArtifactSHA256 != pin.ArtifactSHA256 {
			return e.reject(result, "rejected-package")
		}
		path := filepath.Join(e.artifactRoot(), pin.ArtifactSHA256+".deb")
		if err := e.verifyArtifact(path, pin.ArtifactSHA256); err != nil {
			return e.reject(result, "artifact-invalid")
		}
		installed, err := e.run(ctx, "/usr/bin/dpkg-query", "--show", "--showformat=${Version}", baseName)
		if err != nil || strings.TrimSpace(string(installed)) == "" {
			return e.reject(result, "installed-version-unavailable")
		}
		// Only a strict forward upgrade is accepted by this profile. This is
		// defense in depth; the campaign policy continues to enforce the same
		// invariant before the request reaches the host.
		if _, err := e.run(ctx, "/usr/bin/dpkg", "--compare-versions", strings.TrimSpace(string(installed)), "lt", pin.Version); err != nil {
			return e.reject(result, "downgrade-or-noop-rejected")
		}
		packageValue, err := e.run(ctx, "/usr/bin/dpkg-deb", "--field", path, "Package")
		if err != nil {
			return e.reject(result, "artifact-invalid")
		}
		versionValue, err := e.run(ctx, "/usr/bin/dpkg-deb", "--field", path, "Version")
		if err != nil {
			return e.reject(result, "artifact-invalid")
		}
		architectureValue, err := e.run(ctx, "/usr/bin/dpkg-deb", "--field", path, "Architecture")
		if err != nil {
			return e.reject(result, "artifact-invalid")
		}
		packageValue = []byte(strings.TrimSpace(string(packageValue)))
		versionValue = []byte(strings.TrimSpace(string(versionValue)))
		architectureValue = []byte(strings.TrimSpace(string(architectureValue)))
		if string(packageValue) != baseName || string(versionValue) != pin.Version || string(architectureValue) == "" {
			return e.reject(result, "artifact-identity-mismatch")
		}
		if strings.Contains(pin.Name, ":") && string(architectureValue) != strings.SplitN(pin.Name, ":", 2)[1] {
			return e.reject(result, "artifact-architecture-mismatch")
		}
		paths = append(paths, path)
		result.Packages[pin.Name] = pin.Version
	}
	if len(paths) == 0 {
		return e.reject(result, "empty-package-set")
	}
	if _, err := e.writeActionMarker(result.OperationID, planDigest, result.NodeUID, result.MachineID, result.BootIDBefore, req.Policy.Packages, e.now(), "apply-intent", 1); err != nil {
		return e.reject(result, "action-intent-persistence-failed")
	}
	args := append([]string{"--install"}, paths...)
	if _, err := e.run(ctx, "/usr/bin/dpkg", args...); err != nil {
		outcome := "package-install-failed"
		if ctx.Err() != nil {
			outcome = "package-install-interrupted"
		}
		return e.reject(result, outcome)
	}
	for _, pin := range req.Policy.Packages {
		baseName := strings.SplitN(pin.Name, ":", 2)[0]
		installed, err := e.run(ctx, "/usr/bin/dpkg-query", "--show", "--showformat=${Version}", baseName)
		if err != nil || strings.TrimSpace(string(installed)) != pin.Version {
			return e.reject(result, "installed-version-verification-failed")
		}
	}
	bootAfter, err := os.ReadFile(e.bootIDPath())
	if err != nil || strings.TrimSpace(string(bootAfter)) != result.BootIDBefore {
		return e.reject(result, "unexpected-reboot-during-package-operation")
	}
	kernelAfter, err := os.ReadFile(e.kernelVersionPath())
	if err != nil || strings.TrimSpace(string(kernelAfter)) != result.KernelVersion {
		return e.reject(result, "kernel-changed-during-package-operation")
	}
	if _, err := os.Lstat(e.rebootRequiredPath()); err == nil {
		return e.reject(result, "reboot-required-but-not-authorized-by-host-profile")
	} else if !errors.Is(err, os.ErrNotExist) {
		return e.reject(result, "reboot-requirement-unavailable")
	}
	result.Outcome = "packages-installed"
	result.CompletedAt = e.now().UTC()
	marker, err := e.writeActionMarker(result.OperationID, planDigest, result.NodeUID, result.MachineID, result.BootIDBefore, req.Policy.Packages, result.CompletedAt, "packages-verified", 2)
	if err != nil {
		return e.reject(result, "action-marker-persistence-failed")
	}
	result.ActionMarker = marker
	if err := e.appendAudit(auditEvent{OperationID: result.OperationID, CampaignID: result.CampaignID, PlanDigest: planDigest, NodeUID: result.NodeUID, FencingGeneration: result.FencingGeneration, Action: protocol.UpgradePackages, Outcome: result.Outcome, Time: result.CompletedAt}); err != nil {
		return Result{}, errors.New("package operation completed but audit persistence failed; keep node fenced")
	}
	return result, nil
}

func (e *Engine) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e.ContextRunner != nil {
		return e.ContextRunner(ctx, name, args...)
	}
	return e.Runner(name, args...)
}

func (e *Engine) publicKeys() (map[string]ed25519.PublicKey, error) {
	if err := e.Config.Validate(); err != nil {
		return nil, err
	}
	keys := make(map[string]ed25519.PublicKey, len(e.Config.TrustedKeys))
	for id, encoded := range e.Config.TrustedKeys {
		key, _ := base64.StdEncoding.DecodeString(encoded)
		keys[id] = ed25519.PublicKey(key)
	}
	return keys, nil
}

func (e *Engine) reserve(id, campaignID, digest, nodeUID string, fencingGeneration int64) error {
	if err := e.ensureStateDir(); err != nil {
		return err
	}
	path := filepath.Join(e.stateRoot(), "operations.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("host replay journal unavailable")
	}
	defer f.Close()
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		return errors.New("host replay journal permissions are unsafe")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return errors.New("host replay journal lock unavailable")
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	stat, err := f.Stat()
	if err != nil || stat.Size() > 4<<20 {
		return errors.New("host replay journal exceeds its safe verification bound")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errors.New("host replay journal unreadable")
	}
	scanner := bufio.NewScanner(io.LimitReader(f, 4<<20))
	scanner.Buffer(make([]byte, 1024), 16<<10)
	highestFencingGeneration := e.Config.MinimumFencingGeneration
	for scanner.Scan() {
		var event auditEvent
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.OperationID == "" {
			return errors.New("host replay journal is corrupt; execution refused")
		}
		if event.FencingGeneration > highestFencingGeneration {
			highestFencingGeneration = event.FencingGeneration
		}
		if event.OperationID == id {
			return errors.New("maintenance operation was already consumed")
		}
	}
	if scanner.Err() != nil {
		return errors.New("host replay journal is unreadable")
	}
	if fencingGeneration < highestFencingGeneration {
		event, _ := json.Marshal(auditEvent{OperationID: id, CampaignID: campaignID, PlanDigest: digest, NodeUID: nodeUID, FencingGeneration: fencingGeneration, Action: protocol.UpgradePackages, Outcome: "stale-fencing-rejected", Time: e.now().UTC()})
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			return errors.New("stale fencing decision could not be audited")
		}
		if _, err := f.Write(append(event, '\n')); err != nil || f.Sync() != nil {
			return errors.New("stale fencing decision could not be audited")
		}
		return errors.New("maintenance authorization fencing generation is stale")
	}
	event, _ := json.Marshal(auditEvent{OperationID: id, CampaignID: campaignID, PlanDigest: digest, NodeUID: nodeUID, FencingGeneration: fencingGeneration, Action: protocol.UpgradePackages, Outcome: "accepted-intent", Time: e.now().UTC()})
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return errors.New("host replay journal append unavailable")
	}
	if _, err := f.Write(append(event, '\n')); err != nil || f.Sync() != nil {
		return errors.New("host replay intent could not be made durable")
	}
	if dir, err := os.Open(e.stateRoot()); err == nil {
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			return errors.New("host replay journal directory sync failed")
		}
	} else {
		return errors.New("host replay journal directory sync failed")
	}
	return nil
}

func (e *Engine) appendAudit(event auditEvent) error {
	path := filepath.Join(e.stateRoot(), "operations.jsonl")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	data, _ := json.Marshal(event)
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func (e *Engine) writeActionMarker(operationID, planDigest, nodeUID, hostMachineID, bootID string, packages []protocol.PackagePin, at time.Time, phase string, sequence int64) (*protocol.ActionMarkerEvidence, error) {
	directory := e.markerRoot()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, errors.New("host action marker directory unavailable")
	}
	dirInfo, err := os.Lstat(directory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || checkInfoOwnerMode(dirInfo, e.ownerID(), 0700) != nil {
		return nil, errors.New("host action marker directory permissions are unsafe")
	}
	marker := durableActionMarker{Version: 1, OperationID: operationID, ActionDigest: planDigest, NodeUID: nodeUID, MachineID: hostMachineID, BootID: bootID, Phase: phase, Sequence: sequence, Packages: packages, UpdatedAt: at.UTC()}
	data, err := json.Marshal(marker)
	if err != nil {
		return nil, errors.New("host action marker encoding failed")
	}
	path := filepath.Join(directory, operationID+".json")
	if phase == "apply-intent" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_SYNC, 0600)
		if err != nil {
			return nil, errors.New("host action marker already exists or cannot be created")
		}
		if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
			_ = f.Close()
			return nil, errors.New("host action marker ownership or mode is unsafe")
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return nil, errors.New("host action marker write failed; keep node fenced")
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return nil, errors.New("host action marker flush failed; keep node fenced")
		}
		if err := f.Close(); err != nil {
			return nil, errors.New("host action marker close failed; keep node fenced")
		}
	} else {
		if err := e.replaceVerifiedIntent(path, marker); err != nil {
			return nil, err
		}
	}
	dir, err := os.Open(directory)
	if err != nil {
		return nil, errors.New("host action marker directory flush unavailable")
	}
	err = dir.Sync()
	_ = dir.Close()
	if err != nil {
		return nil, errors.New("host action marker directory flush failed; keep node fenced")
	}
	digest := sha256.Sum256(data)
	evidence := &protocol.ActionMarkerEvidence{Version: 1, OperationID: operationID, ActionDigest: planDigest, NodeUID: nodeUID, MachineID: hostMachineID, BootID: bootID, Phase: marker.Phase, Sequence: marker.Sequence, SHA256: hex.EncodeToString(digest[:])}
	if evidence.Validate() != nil {
		return nil, errors.New("host action marker evidence failed validation")
	}
	return evidence, nil
}

func (e *Engine) replaceVerifiedIntent(path string, final durableActionMarker) error {
	currentFile, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("host apply-intent marker unavailable")
	}
	if err := checkOwnerMode(currentFile, e.ownerID(), 0600); err != nil {
		_ = currentFile.Close()
		return errors.New("host apply-intent marker permissions are unsafe")
	}
	data, readErr := io.ReadAll(io.LimitReader(currentFile, 64<<10))
	_ = currentFile.Close()
	var intent durableActionMarker
	if readErr != nil || json.Unmarshal(data, &intent) != nil || intent.OperationID != final.OperationID || intent.ActionDigest != final.ActionDigest || intent.NodeUID != final.NodeUID || intent.MachineID != final.MachineID || intent.BootID != final.BootID || intent.Phase != "apply-intent" || intent.Sequence != 1 || !samePackagePins(intent.Packages, final.Packages) {
		return errors.New("host apply-intent marker identity is invalid")
	}
	encoded, err := json.Marshal(final)
	if err != nil {
		return errors.New("host action marker encoding failed")
	}
	tmp := path + ".final"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_SYNC, 0600)
	if err != nil {
		return errors.New("host final action marker staging failed")
	}
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		_ = f.Close()
		return errors.New("host final action marker staging permissions are unsafe")
	}
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		return errors.New("host final action marker write failed; keep node fenced")
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return errors.New("host final action marker flush failed; keep node fenced")
	}
	if err := f.Close(); err != nil {
		return errors.New("host final action marker close failed; keep node fenced")
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.New("host final action marker atomic replacement failed; keep node fenced")
	}
	return nil
}

func samePackagePins(left, right []protocol.PackagePin) bool {
	if len(left) != len(right) {
		return false
	}
	byName := make(map[string]protocol.PackagePin, len(left))
	for _, pin := range left {
		if _, exists := byName[pin.Name]; exists {
			return false
		}
		byName[pin.Name] = pin
	}
	for _, pin := range right {
		if byName[pin.Name] != pin {
			return false
		}
	}
	return true
}

func (e *Engine) verifyArtifact(path, expected string) error {
	dir, err := os.Lstat(e.artifactRoot())
	if err != nil || !dir.IsDir() || dir.Mode()&os.ModeSymlink != 0 || checkInfoOwnerMode(dir, e.ownerID(), 0755) != nil {
		return errors.New("artifact directory is not a protected root-owned directory")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("artifact is not a regular file")
	}
	if err := checkInfoOwnerMode(info, e.ownerID(), 0644); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := checkOwnerMode(f, e.ownerID(), 0644); err != nil {
		return errors.New("artifact ownership or mode changed during validation")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 1<<30)); err != nil || hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("artifact digest mismatch")
	}
	return nil
}

func (e *Engine) reject(result Result, outcome string) (Result, error) {
	if err := e.appendAudit(auditEvent{OperationID: result.OperationID, CampaignID: result.CampaignID, PlanDigest: result.PlanDigest, NodeUID: result.NodeUID, FencingGeneration: result.FencingGeneration, Action: protocol.UpgradePackages, Outcome: outcome, Time: e.now().UTC()}); err != nil {
		return result, errors.New("operation rejected and rejection could not be audited; keep node fenced")
	}
	return result, fmt.Errorf("host operation rejected: %s", outcome)
}

func (e *Engine) ensureStateDir() error {
	path := e.stateRoot()
	if err := os.MkdirAll(path, 0700); err != nil {
		return errors.New("host replay journal directory unavailable")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || checkInfoOwnerMode(info, e.ownerID(), 0700) != nil {
		return errors.New("host replay journal directory permissions are unsafe")
	}
	return nil
}

func (e *Engine) verifyDebianIdentity(expectedPoint string) error {
	data, err := os.ReadFile(e.osReleasePath())
	if err != nil {
		return errors.New("host operating system identity unavailable")
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	if values["ID"] != "debian" || values["VERSION_ID"] != "13" {
		return errors.New("host is not Debian 13")
	}
	point, err := os.ReadFile(e.debianVersionPath())
	if err != nil || strings.TrimSpace(string(point)) != expectedPoint {
		return errors.New("Debian point release differs from signed policy")
	}
	return nil
}

func (e *Engine) machinePath() string {
	if e.MachineIDPath != "" {
		return e.MachineIDPath
	}
	return "/etc/machine-id"
}
func (e *Engine) osReleasePath() string {
	if e.OSReleasePath != "" {
		return e.OSReleasePath
	}
	return "/etc/os-release"
}
func (e *Engine) debianVersionPath() string {
	if e.DebianVersionPath != "" {
		return e.DebianVersionPath
	}
	return "/etc/debian_version"
}
func (e *Engine) bootIDPath() string {
	if e.BootIDPath != "" {
		return e.BootIDPath
	}
	return "/proc/sys/kernel/random/boot_id"
}
func (e *Engine) kernelVersionPath() string {
	if e.KernelVersionPath != "" {
		return e.KernelVersionPath
	}
	return "/proc/sys/kernel/osrelease"
}
func (e *Engine) rebootRequiredPath() string {
	if e.RebootRequiredPath != "" {
		return e.RebootRequiredPath
	}
	return "/var/run/reboot-required"
}
func (e *Engine) artifactRoot() string {
	if e.ArtifactRoot != "" {
		return e.ArtifactRoot
	}
	return ArtifactDir
}
func (e *Engine) stateRoot() string {
	if e.StateRoot != "" {
		return e.StateRoot
	}
	return StateDir
}
func (e *Engine) markerRoot() string {
	if e.MarkerRoot != "" {
		return e.MarkerRoot
	}
	return "/var/lib/kordex/operations"
}
func (e *Engine) ownerID() uint32 { return e.RequiredOwnerID }
func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func checkOwnerMode(f *os.File, uid uint32, mode os.FileMode) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return checkInfoOwnerMode(info, uid, mode)
}

func checkInfoOwnerMode(info os.FileInfo, uid uint32, mode os.FileMode) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid || info.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("owner or mode mismatch")
	}
	return nil
}

// RunCLI is the production entrypoint. The sudo rule must allow the absolute
// helper path with an empty argument list only; callers can provide only a
// bounded signed JSON request over stdin.
func RunCLI(args []string, configPath string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "host executor accepts no command-line arguments")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "host executor must be invoked through its root-owned sudo rule")
		return 2
	}
	f, err := os.OpenFile(configPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		fmt.Fprintln(stderr, "host executor configuration unavailable")
		return 2
	}
	defer f.Close()
	if err := checkOwnerMode(f, 0, 0600); err != nil {
		fmt.Fprintln(stderr, "host executor configuration permissions are unsafe")
		return 2
	}
	cfg, err := DecodeConfig(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		fmt.Fprintln(stderr, "host executor configuration invalid")
		return 2
	}
	input, err := io.ReadAll(io.LimitReader(stdin, MaxRequestBytes+1))
	if err != nil || len(input) > MaxRequestBytes {
		fmt.Fprintln(stderr, "host executor request invalid")
		return 2
	}
	engine := Engine{Config: cfg, ContextRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.WaitDelay = 6 * time.Second
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			pid := cmd.Process.Pid
			err := syscall.Kill(-pid, syscall.SIGTERM)
			if err != nil && !errors.Is(err, syscall.ESRCH) {
				return err
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if err := syscall.Kill(-pid, 0); errors.Is(err, syscall.ESRCH) {
					return nil
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err := syscall.Kill(-pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
				return nil
			} else {
				return err
			}
		}
		return cmd.CombinedOutput()
	}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := engine.RunContext(ctx, input)
	if err != nil {
		fmt.Fprintln(stderr, "host operation rejected: "+err.Error())
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, "host operation completed; result output failed; keep node fenced")
		return 1
	}
	return 0
}
