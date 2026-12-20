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
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9][a-z0-9-]{0,31})?$`)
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
	Phase            string                      `json:"phase"`
	ExpectedBootID   string                      `json:"expectedBootId,omitempty"`
	RebootAuthorized bool                        `json:"rebootAuthorized,omitempty"`
	Command          protocol.MaintenanceCommand `json:"command"`
	Policy           protocol.UpgradePolicy      `json:"policy"`
}

type Result struct {
	OperationID            string                         `json:"operationId"`
	OrganizationID         string                         `json:"organizationId"`
	ClusterID              string                         `json:"clusterId"`
	ClusterUID             string                         `json:"clusterUid"`
	CampaignID             string                         `json:"campaignId"`
	CampaignStage          int                            `json:"campaignStage"`
	CampaignPlanGeneration int64                          `json:"campaignPlanGeneration"`
	SnapshotDigest         string                         `json:"snapshotDigest"`
	Attempt                int                            `json:"attempt"`
	PolicyName             string                         `json:"policyName"`
	PolicyUID              string                         `json:"policyUid"`
	PolicyGeneration       int64                          `json:"policyGeneration"`
	PlanDigest             string                         `json:"planDigest"`
	NodeUID                string                         `json:"nodeUid"`
	FencingGeneration      int64                          `json:"fencingGeneration"`
	IssuedAt               time.Time                      `json:"issuedAt"`
	NotBefore              time.Time                      `json:"notBefore"`
	ExpiresAt              time.Time                      `json:"expiresAt"`
	AuthorizationKeyID     string                         `json:"authorizationKeyId"`
	SignedCommandDigest    string                         `json:"signedCommandDigest"`
	MachineID              string                         `json:"machineId,omitempty"`
	BootIDBefore           string                         `json:"bootIdBefore,omitempty"`
	BootIDAfter            string                         `json:"bootIdAfter,omitempty"`
	KernelVersion          string                         `json:"kernelVersion,omitempty"`
	ExpectedKernelVersion  string                         `json:"expectedKernelVersion,omitempty"`
	RebootRequired         bool                           `json:"rebootRequired,omitempty"`
	Rebooted               bool                           `json:"rebooted,omitempty"`
	Outcome                string                         `json:"outcome"`
	Packages               map[string]string              `json:"packages,omitempty"`
	ActionMarker           *protocol.ActionMarkerEvidence `json:"actionMarker,omitempty"`
	CompletedAt            time.Time                      `json:"completedAt"`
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
	BootDirectory      string
	GrubConfigPath     string
	GrubCheckPath      string
	PID1CommPath       string
	EFIDirectoryPath   string
	SecureBootVarPath  string
	SystemctlPath      string
	ArtifactRoot       string
	StateRoot          string
	MarkerRoot         string
	RequiredOwnerID    uint32
}

type auditEvent struct {
	OperationID            string    `json:"operationId"`
	OrganizationID         string    `json:"organizationId,omitempty"`
	ClusterID              string    `json:"clusterId,omitempty"`
	ClusterUID             string    `json:"clusterUid,omitempty"`
	CampaignID             string    `json:"campaignId"`
	CampaignStage          int       `json:"campaignStage,omitempty"`
	CampaignPlanGeneration int64     `json:"campaignPlanGeneration,omitempty"`
	SnapshotDigest         string    `json:"snapshotDigest,omitempty"`
	Attempt                int       `json:"attempt,omitempty"`
	PolicyName             string    `json:"policyName,omitempty"`
	PolicyUID              string    `json:"policyUid,omitempty"`
	PolicyGeneration       int64     `json:"policyGeneration,omitempty"`
	PlanDigest             string    `json:"planDigest"`
	NodeUID                string    `json:"nodeUid"`
	FencingGeneration      int64     `json:"fencingGeneration,omitempty"`
	IssuedAt               time.Time `json:"issuedAt,omitempty"`
	NotBefore              time.Time `json:"notBefore,omitempty"`
	ExpiresAt              time.Time `json:"expiresAt,omitempty"`
	AuthorizationKeyID     string    `json:"authorizationKeyId,omitempty"`
	SignedCommandDigest    string    `json:"signedCommandDigest,omitempty"`
	Action                 string    `json:"action"`
	Outcome                string    `json:"outcome"`
	Time                   time.Time `json:"time"`
}

type durableActionMarker struct {
	Version               int                   `json:"version"`
	OperationID           string                `json:"operationId"`
	ActionDigest          string                `json:"actionDigest"`
	NodeUID               string                `json:"nodeUid"`
	MachineID             string                `json:"machineId"`
	BootID                string                `json:"bootId"`
	BootIDAfter           string                `json:"bootIdAfter,omitempty"`
	ExpectedKernelVersion string                `json:"expectedKernelVersion,omitempty"`
	RebootRequired        bool                  `json:"rebootRequired,omitempty"`
	Phase                 string                `json:"phase"`
	Sequence              int64                 `json:"sequence"`
	Packages              []protocol.PackagePin `json:"packages"`
	UpdatedAt             time.Time             `json:"updatedAt"`
}

func (r Result) auditEvent(outcome string, at time.Time) auditEvent {
	return auditEvent{
		OperationID: r.OperationID, OrganizationID: r.OrganizationID, ClusterID: r.ClusterID, ClusterUID: r.ClusterUID,
		CampaignID: r.CampaignID, CampaignStage: r.CampaignStage, CampaignPlanGeneration: r.CampaignPlanGeneration, SnapshotDigest: r.SnapshotDigest,
		Attempt: r.Attempt, PolicyName: r.PolicyName, PolicyUID: r.PolicyUID, PolicyGeneration: r.PolicyGeneration,
		PlanDigest: r.PlanDigest, NodeUID: r.NodeUID, FencingGeneration: r.FencingGeneration,
		IssuedAt: r.IssuedAt, NotBefore: r.NotBefore, ExpiresAt: r.ExpiresAt, AuthorizationKeyID: r.AuthorizationKeyID, SignedCommandDigest: r.SignedCommandDigest,
		Action: protocol.UpgradePackages, Outcome: outcome, Time: at.UTC(),
	}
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
		parts := strings.SplitN(pin.Name, ":", 2)
		baseName := parts[0]
		if len(parts) == 2 && parts[1] != "amd64" {
			return errors.New("host executor accepts only Debian amd64 artifacts")
		}
		if !packageName.MatchString(pin.Name) || !version.MatchString(pin.Version) || !protocol.ValidSHA256Digest(pin.ArtifactSHA256) || seen[baseName] {
			return errors.New("invalid or duplicate root-approved Debian artifact pin")
		}
		seen[baseName] = true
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
	if err != nil {
		return result, errors.New("maintenance authorization is invalid")
	}
	now := e.now()
	if now.Before(permit.NotBefore) || permit.IssuedAt.After(now.Add(5*time.Second)) {
		return result, errors.New("maintenance authorization is not yet valid")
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
	kernelProfile := req.Policy.PlaybookCatalogID == protocol.DebianRestrictedKernelCatalogID
	if err := req.Policy.Validate(); err != nil || req.Policy.OSFamily != "debian" || req.Policy.OSID != "debian" ||
		req.Policy.OSMajor != "13" || req.Policy.SchemaVersion != 2 || req.Policy.ArtifactMode != "OfflineArtifacts" ||
		(req.Policy.PlaybookCatalogID != protocol.DebianRestrictedCatalogID && !kernelProfile) {
		return result, errors.New("host profile accepts only digest-pinned offline Debian 13 packages")
	}
	validPhase := req.Phase == "apply" || req.Phase == "inspect"
	if kernelProfile {
		validPhase = validPhase || req.Phase == "reboot" || req.Phase == "verify-reboot"
	}
	if !validPhase || !protocol.ValidUUID(req.ExpectedBootID) {
		return result, errors.New("host profile requires a supported phase bound to the observed boot identity")
	}
	if (!kernelProfile && req.Policy.Reboot != protocol.RebootNever) ||
		(kernelProfile && (req.Policy.Reboot != protocol.RebootRequired || !req.RebootAuthorized && (req.Phase == "reboot" || req.Phase == "verify-reboot"))) {
		return result, errors.New("restricted Debian host profile reboot policy or authorization is invalid")
	}
	continuation := kernelProfile && (req.Phase == "reboot" || req.Phase == "verify-reboot")
	if !permit.Fresh(now) && !continuation {
		return result, errors.New("maintenance authorization expired")
	}
	timeout := req.Policy.ExecutionTimeout
	if continuation {
		timeout = req.Policy.RebootTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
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
	actualBootID := strings.TrimSpace(string(bootID))
	if req.Phase == "verify-reboot" {
		if actualBootID == req.ExpectedBootID {
			return result, errors.New("host has not advanced its boot identity after the authorized reboot")
		}
	} else if actualBootID != req.ExpectedBootID {
		return result, errors.New("host boot identity differs from the operation checkpoint")
	}
	kernel, err := os.ReadFile(e.kernelVersionPath())
	if err != nil || strings.TrimSpace(string(kernel)) == "" {
		return result, errors.New("host kernel identity unavailable")
	}
	result = Result{OperationID: permit.OperationID, OrganizationID: permit.OrganizationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID, CampaignID: permit.CampaignID, CampaignStage: permit.CampaignStage, CampaignPlanGeneration: permit.CampaignPlanGeneration, SnapshotDigest: permit.SnapshotDigest, Attempt: permit.Attempt, PolicyName: permit.Policy.Name, PolicyUID: permit.Policy.UID, PolicyGeneration: permit.Policy.Generation, PlanDigest: planDigest, NodeUID: permit.NodeUID, FencingGeneration: permit.FencingGeneration, IssuedAt: permit.IssuedAt.UTC(), NotBefore: permit.NotBefore.UTC(), ExpiresAt: permit.ExpiresAt.UTC(), AuthorizationKeyID: permit.KeyID, SignedCommandDigest: req.Command.Digest(), MachineID: c.MachineID, BootIDBefore: req.ExpectedBootID, BootIDAfter: actualBootID, KernelVersion: strings.TrimSpace(string(kernel)), ExpectedKernelVersion: req.Policy.ExpectedKernelVersion, Outcome: "reserved", Packages: map[string]string{}}
	unlock, err := e.lockExecution(ctx)
	if err != nil {
		return result, err
	}
	defer unlock()
	currentBootID, err := os.ReadFile(e.bootIDPath())
	if err != nil || (req.Phase != "verify-reboot" && strings.TrimSpace(string(currentBootID)) != req.ExpectedBootID) || (req.Phase == "verify-reboot" && strings.TrimSpace(string(currentBootID)) == req.ExpectedBootID) {
		return result, errors.New("host boot identity changed unexpectedly before restricted execution")
	}
	if req.Phase == "inspect" {
		if result.BootIDBefore != req.ExpectedBootID {
			return result, errors.New("host boot identity differs from the recovery checkpoint")
		}
		return e.inspectAppliedPackage(ctx, result, req.Policy.Packages)
	}
	if req.Phase == "reboot" {
		return e.beginKernelReboot(ctx, result, req.Policy)
	}
	if req.Phase == "verify-reboot" {
		return e.verifyKernelReboot(ctx, result, req.Policy)
	}
	if !permit.Fresh(now) {
		return result, errors.New("expired authorization cannot start package installation")
	}
	if kernelProfile {
		if err := e.verifySystemdRebootProfile(); err != nil {
			return e.reject(result, "systemd-reboot-unavailable")
		}
		if err := e.verifyKernelBootProfile(ctx, result.KernelVersion); err != nil {
			return e.reject(result, "current-kernel-boot-profile-invalid")
		}
	}
	if err := e.reserveBound(result); err != nil {
		return result, err
	}
	allowed := make(map[string]protocol.PackagePin, len(c.AllowedDebianArtifacts))
	for _, pin := range c.AllowedDebianArtifacts {
		allowed[strings.SplitN(pin.Name, ":", 2)[0]] = pin
	}
	paths := make([]string, 0, len(req.Policy.Packages))
	for _, pin := range req.Policy.Packages {
		baseName := strings.SplitN(pin.Name, ":", 2)[0]
		approved, ok := allowed[baseName]
		if !ok || approved.Name != pin.Name || !version.MatchString(pin.Version) || approved.Version != pin.Version || approved.ArtifactSHA256 != pin.ArtifactSHA256 {
			return e.reject(result, "rejected-package")
		}
		path := filepath.Join(e.artifactRoot(), pin.ArtifactSHA256+".deb")
		if err := e.verifyArtifact(path, pin.ArtifactSHA256); err != nil {
			return e.reject(result, "artifact-invalid")
		}
		installed, absent, err := e.packageVersionState(ctx, baseName)
		kernelPackageAbsent := kernelProfile && pin.Name == "linux-image-"+req.Policy.ExpectedKernelVersion && absent
		if err != nil || absent && !kernelPackageAbsent {
			return e.reject(result, "installed-version-unavailable")
		}
		// Only a strict forward upgrade is accepted by this profile. This is
		// defense in depth; the campaign policy continues to enforce the same
		// invariant before the request reaches the host. The exact versioned
		// kernel package is the sole exception: a new Debian kernel release
		// uses a new package name that is normally absent before installation.
		if !kernelPackageAbsent {
			if _, err := e.run(ctx, "/usr/bin/dpkg", "--compare-versions", installed, "lt", pin.Version); err != nil {
				return e.reject(result, "downgrade-or-noop-rejected")
			}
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
		if string(packageValue) != baseName || string(versionValue) != pin.Version || (string(architectureValue) != "amd64" && string(architectureValue) != "all") {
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
	if kernelProfile && result.KernelVersion == req.Policy.ExpectedKernelVersion {
		return e.reject(result, "expected-kernel-already-running")
	}
	if _, err := e.writeActionMarker(result.OperationID, planDigest, result.NodeUID, result.MachineID, result.BootIDBefore, req.Policy.Packages, e.now(), "apply-intent", 1, req.Policy.ExpectedKernelVersion, kernelProfile, ""); err != nil {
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
		installed, err := e.installedPackageVersion(ctx, baseName)
		if err != nil || installed != pin.Version {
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
	if kernelProfile {
		if err := e.verifyKernelBootProfile(ctx, req.Policy.ExpectedKernelVersion); err != nil {
			return e.reject(result, "kernel-boot-artifacts-invalid")
		}
		if err := e.verifySystemdRebootProfile(); err != nil {
			return e.reject(result, "systemd-reboot-unavailable")
		}
		result.RebootRequired = true
	} else {
		if _, err := os.Lstat(e.rebootRequiredPath()); err == nil {
			return e.reject(result, "reboot-required-but-not-authorized-by-host-profile")
		} else if !errors.Is(err, os.ErrNotExist) {
			return e.reject(result, "reboot-requirement-unavailable")
		}
	}
	result.Outcome = "packages-installed"
	result.CompletedAt = e.now().UTC()
	marker, err := e.writeActionMarker(result.OperationID, planDigest, result.NodeUID, result.MachineID, result.BootIDBefore, req.Policy.Packages, result.CompletedAt, "packages-verified", 2, req.Policy.ExpectedKernelVersion, result.RebootRequired, "")
	if err != nil {
		return e.reject(result, "action-marker-persistence-failed")
	}
	result.ActionMarker = marker
	if err := e.appendAudit(result.auditEvent(result.Outcome, result.CompletedAt)); err != nil {
		return Result{}, errors.New("package operation completed but audit persistence failed; keep node fenced")
	}
	return result, nil
}

func (e *Engine) installedPackageVersion(ctx context.Context, packageName string) (string, error) {
	installed, absent, err := e.packageVersionState(ctx, packageName)
	if err != nil {
		return "", err
	}
	if absent {
		return "", errors.New("package is absent")
	}
	return installed, nil
}

func (e *Engine) packageVersionState(ctx context.Context, packageName string) (string, bool, error) {
	output, err := e.run(ctx, "/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Status}\t${Version}", "--", packageName)
	if err != nil {
		var exitError interface{ ExitCode() int }
		if len(bytes.TrimSpace(output)) == 0 && errors.As(err, &exitError) && exitError.ExitCode() == 1 {
			return "", true, nil
		}
		return "", false, errors.New("dpkg package state query failed")
	}
	fields := strings.Split(strings.TrimSuffix(string(output), "\n"), "\t")
	if len(fields) != 2 || fields[0] != "installed" || !version.MatchString(fields[1]) {
		return "", false, errors.New("package is not in the fully installed state")
	}
	return fields[1], false, nil
}

func (e *Engine) inspectAppliedPackage(ctx context.Context, result Result, packages []protocol.PackagePin) (Result, error) {
	if err := e.verifyAcceptedIntent(result, false); err != nil {
		return result, err
	}
	path := filepath.Join(e.markerRoot(), result.OperationID+".json")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return result, errors.New("durable package apply marker unavailable; keep node fenced")
	}
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		_ = f.Close()
		return result, errors.New("durable package apply marker permissions are unsafe")
	}
	markerBytes, readErr := io.ReadAll(io.LimitReader(f, 64<<10))
	_ = f.Close()
	var marker durableActionMarker
	if readErr != nil || json.Unmarshal(markerBytes, &marker) != nil || marker.OperationID != result.OperationID || marker.ActionDigest != result.PlanDigest || marker.NodeUID != result.NodeUID || marker.MachineID != result.MachineID || marker.BootID != result.BootIDBefore || marker.Sequence != int64(map[string]int{"apply-intent": 1, "packages-verified": 2}[marker.Phase]) || marker.Phase == "" || !samePackagePins(marker.Packages, packages) {
		return result, errors.New("durable package marker identity is invalid; keep node fenced")
	}
	for _, pin := range packages {
		baseName := strings.SplitN(pin.Name, ":", 2)[0]
		installed, err := e.installedPackageVersion(ctx, baseName)
		if err != nil || installed != pin.Version {
			return result, errors.New("package state does not match the authorized operation; keep node fenced")
		}
		result.Packages[pin.Name] = pin.Version
	}
	if marker.RebootRequired {
		if marker.ExpectedKernelVersion == "" || e.verifyKernelBootProfile(ctx, marker.ExpectedKernelVersion) != nil {
			return result, errors.New("expected kernel boot artifacts are not verified; keep node fenced")
		}
		result.RebootRequired = true
		result.ExpectedKernelVersion = marker.ExpectedKernelVersion
	} else if _, err := os.Lstat(e.rebootRequiredPath()); err == nil {
		return result, errors.New("package state requires an unauthorized reboot; keep node fenced")
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, errors.New("reboot requirement cannot be inspected; keep node fenced")
	}
	if marker.Phase == "apply-intent" {
		evidence, err := e.writeActionMarker(marker.OperationID, marker.ActionDigest, marker.NodeUID, marker.MachineID, marker.BootID, packages, e.now(), "packages-verified", 2, result.ExpectedKernelVersion, marker.RebootRequired, "")
		if err != nil {
			return result, errors.New("recovery marker could not be finalized; keep node fenced")
		}
		result.ActionMarker = evidence
	} else {
		digest := sha256.Sum256(markerBytes)
		result.ActionMarker = &protocol.ActionMarkerEvidence{Version: 1, OperationID: marker.OperationID, ActionDigest: marker.ActionDigest, NodeUID: marker.NodeUID, MachineID: marker.MachineID, BootID: marker.BootID, Phase: marker.Phase, Sequence: marker.Sequence, SHA256: hex.EncodeToString(digest[:])}
	}
	if result.ActionMarker == nil || result.ActionMarker.Validate() != nil {
		return result, errors.New("recovery action marker failed validation; keep node fenced")
	}
	result.Outcome = "inspection-verified"
	result.CompletedAt = e.now().UTC()
	if err := e.appendAudit(result.auditEvent(result.Outcome, result.CompletedAt)); err != nil {
		return Result{}, errors.New("recovery inspection completed but audit persistence failed; keep node fenced")
	}
	return result, nil
}

func (e *Engine) beginKernelReboot(ctx context.Context, result Result, policy protocol.UpgradePolicy) (Result, error) {
	if policy.PlaybookCatalogID != protocol.DebianRestrictedKernelCatalogID || policy.Reboot != protocol.RebootRequired || !protocol.ValidKernelVersion(policy.ExpectedKernelVersion) {
		return result, errors.New("host profile does not authorize a kernel reboot")
	}
	if err := e.verifyAcceptedIntent(result, true); err != nil {
		return result, err
	}
	marker, err := e.readActionMarker(result.OperationID)
	if err != nil || marker.ActionDigest != result.PlanDigest || marker.NodeUID != result.NodeUID || marker.MachineID != result.MachineID || marker.BootID != result.BootIDBefore || marker.Phase != "packages-verified" || marker.Sequence != 2 || !marker.RebootRequired || marker.ExpectedKernelVersion != policy.ExpectedKernelVersion || !samePackagePins(marker.Packages, policy.Packages) {
		return result, errors.New("kernel reboot requires the exact durable package checkpoint; keep node fenced")
	}
	if result.KernelVersion == policy.ExpectedKernelVersion {
		return result, errors.New("kernel reboot checkpoint unexpectedly already runs the target kernel")
	}
	if err := e.verifyInstalledPins(ctx, policy.Packages); err != nil {
		return result, err
	}
	if err := e.verifyKernelBootProfile(ctx, policy.ExpectedKernelVersion); err != nil {
		return result, errors.New("target kernel or bootloader configuration is not bootable; keep node fenced")
	}
	if err := e.verifySystemdRebootProfile(); err != nil {
		return result, err
	}
	intent, err := e.writeActionMarker(result.OperationID, result.PlanDigest, result.NodeUID, result.MachineID, result.BootIDBefore, policy.Packages, e.now(), "reboot-intent", 3, policy.ExpectedKernelVersion, true, "")
	if err != nil {
		return result, errors.New("durable reboot intent could not be written; keep node fenced")
	}
	result.ActionMarker = intent
	result.RebootRequired = true
	if err := e.appendAudit(result.auditEvent("kernel-reboot-intent", e.now().UTC())); err != nil {
		return result, errors.New("reboot intent was written but audit persistence failed; keep node fenced")
	}
	if _, err := e.run(ctx, e.systemctlPath(), "reboot", "--no-block"); err != nil {
		_ = e.appendAudit(result.auditEvent("kernel-reboot-request-failed", e.now().UTC()))
		return result, errors.New("authorized reboot request failed; durable reboot intent remains and node must stay fenced")
	}
	result.Outcome = "kernel-reboot-requested"
	result.CompletedAt = e.now().UTC()
	if err := e.appendAudit(result.auditEvent(result.Outcome, result.CompletedAt)); err != nil {
		return result, errors.New("reboot was requested but audit persistence failed; keep node fenced")
	}
	return result, nil
}

func (e *Engine) verifyKernelReboot(ctx context.Context, result Result, policy protocol.UpgradePolicy) (Result, error) {
	if policy.PlaybookCatalogID != protocol.DebianRestrictedKernelCatalogID || policy.Reboot != protocol.RebootRequired || !result.RebootAuthorizedForKernel(policy) {
		return result, errors.New("host profile does not authorize kernel reboot verification")
	}
	if err := e.verifyAcceptedIntent(result, true); err != nil {
		return result, err
	}
	marker, err := e.readActionMarker(result.OperationID)
	if err != nil || marker.ActionDigest != result.PlanDigest || marker.NodeUID != result.NodeUID || marker.MachineID != result.MachineID || marker.BootID != result.BootIDBefore || marker.ExpectedKernelVersion != policy.ExpectedKernelVersion || !marker.RebootRequired || !samePackagePins(marker.Packages, policy.Packages) {
		return result, errors.New("kernel reboot verification lacks its exact durable checkpoint; keep node fenced")
	}
	if marker.Phase != "reboot-intent" && marker.Phase != "reboot-verified" || marker.Sequence != 3 && marker.Sequence != 4 {
		return result, errors.New("kernel reboot checkpoint has an invalid phase; keep node fenced")
	}
	if marker.Phase == "reboot-verified" && marker.BootIDAfter != result.BootIDAfter {
		return result, errors.New("verified reboot identity differs from the durable checkpoint; keep node fenced")
	}
	if result.BootIDAfter == result.BootIDBefore || result.KernelVersion != policy.ExpectedKernelVersion {
		return result, errors.New("host did not return with the expected new boot identity and kernel; keep node fenced")
	}
	if err := e.verifyInstalledPins(ctx, policy.Packages); err != nil {
		return result, err
	}
	if err := e.verifyKernelBootProfile(ctx, policy.ExpectedKernelVersion); err != nil {
		return result, errors.New("running kernel boot artifacts or bootloader verification failed; keep node fenced")
	}
	if marker.Phase == "reboot-intent" {
		result.ActionMarker, err = e.writeActionMarker(result.OperationID, result.PlanDigest, result.NodeUID, result.MachineID, result.BootIDBefore, policy.Packages, e.now(), "reboot-verified", 4, policy.ExpectedKernelVersion, true, result.BootIDAfter)
		if err != nil {
			return result, errors.New("durable post-reboot evidence could not be written; keep node fenced")
		}
	} else {
		markerData, readErr := os.ReadFile(filepath.Join(e.markerRoot(), result.OperationID+".json"))
		if readErr != nil {
			return result, errors.New("verified reboot marker cannot be read; keep node fenced")
		}
		digest := sha256.Sum256(markerData)
		result.ActionMarker = &protocol.ActionMarkerEvidence{Version: 1, OperationID: marker.OperationID, ActionDigest: marker.ActionDigest, NodeUID: marker.NodeUID, MachineID: marker.MachineID, BootID: marker.BootIDAfter, Phase: marker.Phase, Sequence: marker.Sequence, SHA256: hex.EncodeToString(digest[:])}
	}
	if result.ActionMarker == nil || result.ActionMarker.Validate() != nil {
		return result, errors.New("post-reboot action marker failed validation; keep node fenced")
	}
	result.Outcome = "kernel-reboot-verified"
	result.RebootRequired = true
	result.Rebooted = true
	result.CompletedAt = e.now().UTC()
	if err := e.appendAudit(result.auditEvent(result.Outcome, result.CompletedAt)); err != nil {
		return result, errors.New("kernel reboot verified but audit persistence failed; keep node fenced")
	}
	return result, nil
}

func (r Result) RebootAuthorizedForKernel(policy protocol.UpgradePolicy) bool {
	return policy.Reboot == protocol.RebootRequired && policy.ExpectedKernelVersion != "" && r.ExpectedKernelVersion == policy.ExpectedKernelVersion
}

func (e *Engine) verifyInstalledPins(ctx context.Context, packages []protocol.PackagePin) error {
	for _, pin := range packages {
		installed, err := e.installedPackageVersion(ctx, strings.SplitN(pin.Name, ":", 2)[0])
		if err != nil || installed != pin.Version {
			return errors.New("installed package state differs from the signed operation; keep node fenced")
		}
	}
	return nil
}

func (e *Engine) verifyKernelBootProfile(ctx context.Context, version string) error {
	if !protocol.ValidKernelVersion(version) {
		return errors.New("expected kernel version is invalid")
	}
	if err := e.verifySecureBootProfile(); err != nil {
		return err
	}
	bootDir := e.bootDirectory()
	for _, directory := range []string{bootDir, filepath.Dir(e.grubConfigPath())} {
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !trustedOwner(info, e.ownerID()) {
			return errors.New("boot directory is not a protected root-owned directory")
		}
	}
	vmlinuz := filepath.Join(bootDir, "vmlinuz-"+version)
	initrd := filepath.Join(bootDir, "initrd.img-"+version)
	for _, path := range []string{vmlinuz, initrd} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() == 0 || !trustedOwner(info, e.ownerID()) {
			return errors.New("expected kernel or initramfs file is absent or unsafe")
		}
	}
	config, err := os.OpenFile(e.grubConfigPath(), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("GRUB configuration unavailable")
	}
	configInfo, statErr := config.Stat()
	if statErr != nil {
		_ = config.Close()
		return errors.New("GRUB configuration ownership is unsafe")
	}
	configOwner, ownerOK := configInfo.Sys().(*syscall.Stat_t)
	if !ownerOK || configOwner.Uid != e.ownerID() || !configInfo.Mode().IsRegular() || configInfo.Mode().Perm()&0022 != 0 {
		_ = config.Close()
		return errors.New("GRUB configuration ownership is unsafe")
	}
	configBytes, readErr := io.ReadAll(io.LimitReader(config, 4<<20))
	_ = config.Close()
	if readErr != nil || len(configBytes) == 0 || !bytes.Contains(configBytes, []byte("vmlinuz-"+version)) || !bytes.Contains(configBytes, []byte("initrd.img-"+version)) {
		return errors.New("GRUB does not contain the exact kernel and initramfs boot entry")
	}
	if _, err := e.run(ctx, e.grubCheckPath(), e.grubConfigPath()); err != nil {
		return errors.New("GRUB configuration syntax check failed")
	}
	return nil
}

func trustedOwner(info os.FileInfo, ownerID uint32) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == ownerID && info.Mode().Perm()&0022 == 0
}

func (e *Engine) verifySystemdRebootProfile() error {
	data, err := os.ReadFile(e.pid1CommPath())
	if err != nil || strings.TrimSpace(string(data)) != "systemd" {
		return errors.New("restricted kernel reboot requires systemd as PID 1")
	}
	return nil
}

// Secure Boot is accepted only when disabled. UEFI Secure Boot enabled is
// unsupported until the exact Debian image signing chain is verified.
func (e *Engine) verifySecureBootProfile() error {
	directory := e.efiDirectoryPath()
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("UEFI state is unavailable or unsafe")
	}
	f, err := os.OpenFile(e.secureBootVarPath(), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("UEFI Secure Boot state cannot be verified")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16))
	if err != nil || len(data) != 5 || data[4] != 0 {
		return errors.New("UEFI Secure Boot is enabled or its state is unknown; restricted kernel profile does not support this boot configuration")
	}
	return nil
}

func (e *Engine) verifyAcceptedIntent(result Result, requireExactAuthorization bool) error {
	path := filepath.Join(e.stateRoot(), "operations.jsonl")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("host operation journal unavailable; keep node fenced")
	}
	defer f.Close()
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		return errors.New("host operation journal permissions are unsafe")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		return errors.New("host operation journal cannot be locked")
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	stat, err := f.Stat()
	if err != nil || stat.Size() > 4<<20 {
		return errors.New("host operation journal exceeds its safe verification bound")
	}
	scanner := bufio.NewScanner(io.LimitReader(f, 4<<20))
	scanner.Buffer(make([]byte, 1024), 16<<10)
	accepted := false
	highestFencingGeneration := e.Config.MinimumFencingGeneration
	for scanner.Scan() {
		var event auditEvent
		if json.Unmarshal(scanner.Bytes(), &event) != nil {
			return errors.New("host operation journal is corrupt; keep node fenced")
		}
		if event.FencingGeneration > highestFencingGeneration {
			highestFencingGeneration = event.FencingGeneration
		}
		authorizationMatches := !requireExactAuthorization || event.SignedCommandDigest == result.SignedCommandDigest && event.AuthorizationKeyID == result.AuthorizationKeyID && event.IssuedAt.Equal(result.IssuedAt) && event.NotBefore.Equal(result.NotBefore) && event.ExpiresAt.Equal(result.ExpiresAt)
		if authorizationMatches && event.OperationID == result.OperationID && event.OrganizationID == result.OrganizationID && event.ClusterID == result.ClusterID && event.ClusterUID == result.ClusterUID &&
			event.CampaignID == result.CampaignID && event.CampaignStage == result.CampaignStage && event.CampaignPlanGeneration == result.CampaignPlanGeneration && event.SnapshotDigest == result.SnapshotDigest && event.Attempt == result.Attempt &&
			event.PolicyName == result.PolicyName && event.PolicyUID == result.PolicyUID && event.PolicyGeneration == result.PolicyGeneration &&
			event.PlanDigest == result.PlanDigest && event.NodeUID == result.NodeUID && event.FencingGeneration == result.FencingGeneration && event.Outcome == "accepted-intent" {
			accepted = true
		}
	}
	if scanner.Err() != nil || !accepted || highestFencingGeneration > result.FencingGeneration {
		return errors.New("host operation is unaccepted, fenced by newer state, or lacks current identity binding")
	}
	return nil
}

func (e *Engine) readActionMarker(operationID string) (durableActionMarker, error) {
	var marker durableActionMarker
	path := filepath.Join(e.markerRoot(), operationID+".json")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return marker, errors.New("durable host operation marker unavailable")
	}
	defer f.Close()
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		return marker, errors.New("durable host operation marker permissions are unsafe")
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil || json.Unmarshal(data, &marker) != nil || marker.OperationID != operationID {
		return durableActionMarker{}, errors.New("durable host operation marker is invalid")
	}
	return marker, nil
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
	return e.reserveEvent(auditEvent{OperationID: id, CampaignID: campaignID, PlanDigest: digest, NodeUID: nodeUID, FencingGeneration: fencingGeneration, Action: protocol.UpgradePackages})
}

// lockExecution serializes all helper operations on one host across process
// restarts. dpkg itself serializes package database writes, but it does not
// preserve Kordex's fencing and recovery ordering between distinct campaigns.
func (e *Engine) lockExecution(ctx context.Context) (func(), error) {
	if err := e.ensureStateDir(); err != nil {
		return nil, err
	}
	path := filepath.Join(e.stateRoot(), "execution.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errors.New("host execution lock unavailable")
	}
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		_ = f.Close()
		return nil, errors.New("host execution lock permissions are unsafe")
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, errors.New("host execution lock cannot be acquired")
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, errors.New("host execution lock acquisition timed out or was cancelled")
		case <-ticker.C:
		}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (e *Engine) reserveBound(result Result) error {
	return e.reserveEvent(result.auditEvent("", time.Time{}))
}

func (e *Engine) reserveEvent(intent auditEvent) error {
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
		if event.OperationID == intent.OperationID {
			return errors.New("maintenance operation was already consumed")
		}
	}
	if scanner.Err() != nil {
		return errors.New("host replay journal is unreadable")
	}
	if intent.FencingGeneration < highestFencingGeneration {
		intent.Outcome = "stale-fencing-rejected"
		intent.Time = e.now().UTC()
		event, _ := json.Marshal(intent)
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			return errors.New("stale fencing decision could not be audited")
		}
		if _, err := f.Write(append(event, '\n')); err != nil || f.Sync() != nil {
			return errors.New("stale fencing decision could not be audited")
		}
		return errors.New("maintenance authorization fencing generation is stale")
	}
	intent.Outcome = "accepted-intent"
	intent.Time = e.now().UTC()
	event, _ := json.Marshal(intent)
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
	if err := e.ensureStateDir(); err != nil {
		return err
	}
	path := filepath.Join(e.stateRoot(), "operations.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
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
	stat, err := f.Stat()
	if err != nil || stat.Size() > 4<<20 {
		return errors.New("host replay journal exceeds its safe verification bound")
	}
	if event.Outcome == "inspection-verified" || event.Outcome == "kernel-reboot-verified" {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return errors.New("host replay journal unreadable")
		}
		scanner := bufio.NewScanner(io.LimitReader(f, 4<<20))
		scanner.Buffer(make([]byte, 1024), 16<<10)
		for scanner.Scan() {
			var existing auditEvent
			if json.Unmarshal(scanner.Bytes(), &existing) != nil {
				return errors.New("host replay journal is corrupt; execution refused")
			}
			if existing.OperationID == event.OperationID && existing.SignedCommandDigest == event.SignedCommandDigest && existing.Outcome == event.Outcome {
				return nil
			}
		}
		if scanner.Err() != nil {
			return errors.New("host replay journal is unreadable")
		}
	}
	data, _ := json.Marshal(event)
	if stat.Size()+int64(len(data))+1 > 4<<20 {
		return errors.New("host replay journal has reached its safe size bound")
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func (e *Engine) writeActionMarker(operationID, planDigest, nodeUID, hostMachineID, bootID string, packages []protocol.PackagePin, at time.Time, phase string, sequence int64, expectedKernel string, rebootRequired bool, bootIDAfter string) (*protocol.ActionMarkerEvidence, error) {
	directory := e.markerRoot()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, errors.New("host action marker directory unavailable")
	}
	dirInfo, err := os.Lstat(directory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || checkInfoOwnerMode(dirInfo, e.ownerID(), 0700) != nil {
		return nil, errors.New("host action marker directory permissions are unsafe")
	}
	marker := durableActionMarker{Version: 1, OperationID: operationID, ActionDigest: planDigest, NodeUID: nodeUID, MachineID: hostMachineID, BootID: bootID, BootIDAfter: bootIDAfter, ExpectedKernelVersion: expectedKernel, RebootRequired: rebootRequired, Phase: phase, Sequence: sequence, Packages: packages, UpdatedAt: at.UTC()}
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
	evidenceBootID := bootID
	if phase == "reboot-verified" && bootIDAfter != "" {
		evidenceBootID = bootIDAfter
	}
	evidence := &protocol.ActionMarkerEvidence{Version: 1, OperationID: operationID, ActionDigest: planDigest, NodeUID: nodeUID, MachineID: hostMachineID, BootID: evidenceBootID, Phase: marker.Phase, Sequence: marker.Sequence, SHA256: hex.EncodeToString(digest[:])}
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
	if readErr != nil || json.Unmarshal(data, &intent) != nil || intent.OperationID != final.OperationID || intent.ActionDigest != final.ActionDigest || intent.NodeUID != final.NodeUID || intent.MachineID != final.MachineID || intent.ExpectedKernelVersion != final.ExpectedKernelVersion || intent.RebootRequired != final.RebootRequired || !samePackagePins(intent.Packages, final.Packages) {
		return errors.New("host apply-intent marker identity is invalid")
	}
	validTransition := intent.BootID == final.BootID && intent.BootIDAfter == final.BootIDAfter && intent.Phase == "apply-intent" && intent.Sequence == 1 && final.Phase == "packages-verified" && final.Sequence == 2
	validTransition = validTransition || intent.BootID == final.BootID && intent.BootIDAfter == "" && intent.Phase == "packages-verified" && intent.Sequence == 2 && final.Phase == "reboot-intent" && final.Sequence == 3
	validTransition = validTransition || intent.BootID == final.BootID && intent.Phase == "reboot-intent" && intent.Sequence == 3 && final.Phase == "reboot-verified" && final.Sequence == 4 && protocol.ValidUUID(final.BootIDAfter) && final.BootIDAfter != intent.BootID
	if !validTransition {
		return errors.New("host action marker transition is invalid")
	}
	encoded, err := json.Marshal(final)
	if err != nil {
		return errors.New("host action marker encoding failed")
	}
	directory := filepath.Dir(path)
	f, err := os.CreateTemp(directory, "."+final.OperationID+".final-*")
	if err != nil {
		return errors.New("host final action marker staging failed")
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		_ = f.Close()
		if !renamed {
			_ = os.Remove(tmp)
		}
	}()
	if err := checkOwnerMode(f, e.ownerID(), 0600); err != nil {
		return errors.New("host final action marker staging permissions are unsafe")
	}
	if _, err := f.Write(encoded); err != nil {
		return errors.New("host final action marker write failed; keep node fenced")
	}
	if err := f.Sync(); err != nil {
		return errors.New("host final action marker flush failed; keep node fenced")
	}
	if err := f.Close(); err != nil {
		return errors.New("host final action marker close failed; keep node fenced")
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.New("host final action marker atomic replacement failed; keep node fenced")
	}
	renamed = true
	dir, err := os.Open(directory)
	if err != nil {
		return errors.New("host action marker directory could not be opened after replacement; keep node fenced")
	}
	err = dir.Sync()
	_ = dir.Close()
	if err != nil {
		return errors.New("host action marker directory flush failed after replacement; keep node fenced")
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
	if err := e.appendAudit(result.auditEvent(outcome, e.now().UTC())); err != nil {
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
func (e *Engine) bootDirectory() string {
	if e.BootDirectory != "" {
		return e.BootDirectory
	}
	return "/boot"
}
func (e *Engine) grubConfigPath() string {
	if e.GrubConfigPath != "" {
		return e.GrubConfigPath
	}
	return "/boot/grub/grub.cfg"
}
func (e *Engine) grubCheckPath() string {
	if e.GrubCheckPath != "" {
		return e.GrubCheckPath
	}
	return "/usr/bin/grub-script-check"
}
func (e *Engine) pid1CommPath() string {
	if e.PID1CommPath != "" {
		return e.PID1CommPath
	}
	return "/proc/1/comm"
}
func (e *Engine) efiDirectoryPath() string {
	if e.EFIDirectoryPath != "" {
		return e.EFIDirectoryPath
	}
	return "/sys/firmware/efi"
}
func (e *Engine) secureBootVarPath() string {
	if e.SecureBootVarPath != "" {
		return e.SecureBootVarPath
	}
	return "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
}
func (e *Engine) systemctlPath() string {
	if e.SystemctlPath != "" {
		return e.SystemctlPath
	}
	return "/usr/bin/systemctl"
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
		cmd.Env = hostCommandEnvironment()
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

func hostCommandEnvironment() []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
}
