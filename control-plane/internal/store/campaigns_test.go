package store_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/jackc/pgx/v5"
	"io"
	"kordex.local/control-plane/internal/httpapi"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"kordex.local/api/campaign"
	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type campaignLab struct {
	t                            *testing.T
	ctx                          context.Context
	db                           *store.Store
	dsn                          string
	org                          string
	clusters                     []string
	keys                         []string
	agentPrivateKeys             []ed25519.PrivateKey
	operatorPrivateKeys          []ed25519.PrivateKey
	hub                          ed25519.PrivateKey
	spec                         campaign.Spec
	k3sPolicy                    *protocol.K3sUpgradePolicy
	skipK3sInventoryAfterSuccess bool
}

func newCampaignLab(t *testing.T, n int) *campaignLab {
	t.Helper()
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("database required")
		}
		t.Skip("disposable database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	admin, e := store.Open(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	// Migration 011's SECURITY DEFINER purge function is deliberately bound to
	// the production public schema. Initialize that shared test-database schema
	// before applying the rest of the migrations in the isolated per-test schema.
	// The isolated schema still owns each test's rows and is dropped in cleanup.
	if e = admin.Migrate(ctx); e != nil {
		admin.Close()
		t.Fatal(e)
	}
	schema := "campaign_test_" + strings.ReplaceAll(store.NewID(), "-", "")
	if _, e = admin.Pool.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); e != nil {
		admin.Close()
		t.Fatal(e)
	}
	parsed, e := url.Parse(dsn)
	if e != nil {
		t.Fatal(e)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	db, e := store.Open(ctx, parsed.String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		db.Close()
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, e := admin.Pool.Exec(cleanup, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); e != nil {
			t.Error(e)
		}
		admin.Close()
	})
	if e = db.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	org, e := db.CreateOrganization(ctx, "campaign-"+store.NewID(), "creator", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	if e = db.SetMembership(ctx, org.ID, "creator", "administrator", "test-fixture", store.NewID()); e != nil {
		t.Fatal(e)
	}
	l := &campaignLab{t: t, ctx: ctx, db: db, dsn: parsed.String(), org: org.ID, hub: key}
	t.Cleanup(func() {
		_, e := db.Pool.Exec(context.Background(), "UPDATE campaigns SET phase='Cancelled' WHERE organization_id=$1", org.ID)
		if e != nil {
			t.Error(e)
		}
	})
	site, e := db.CreateSite(ctx, org.ID, "lab", "local", "creator", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	fleet, e := db.CreateFleet(ctx, org.ID, "fleet", "creator", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	l.spec = campaign.Spec{Name: "rollout", Action: protocol.ValidateOnly, ApprovalMode: "AllStages", Selection: campaign.Selection{NodeSelector: "pool=worker"}, Windows: []campaign.Window{{Start: time.Now().UTC().Add(-time.Minute), End: time.Now().UTC().Add(time.Hour), TimeZone: "UTC"}}, Stages: []campaign.Stage{{Name: "Canary", Count: 1, BatchSize: 1}, {Name: "SmallBatch", Count: 1, BatchSize: 2}, {Name: "Expanded", Count: 1, BatchSize: 2}, {Name: "Remaining", BatchSize: 2}}}
	for i := 0; i < n; i++ {
		c, e := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: fmt.Sprintf("cluster-%d", i), Provider: "self-managed"}, "creator", store.NewID())
		if e != nil {
			t.Fatal(e)
		}
		token, e := db.IssueEnrollment(ctx, org.ID, c.ID, "creator", store.NewID())
		if e != nil {
			t.Fatal(e)
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		en := protocol.Enrollment{ClusterID: c.ID, ClusterUID: "kube-" + c.ID, Token: token.Token, PublicKey: protocol.EncodeKey(pub)}
		en.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(en))
		if _, e = db.EnrollAgent(ctx, en, store.NewID()); e != nil {
			t.Fatal(e)
		}
		recoveryPublic, recoveryPrivate, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		if e = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, c.ID, "creator", "creator", store.NewID(), recoveryPublic); e != nil {
			t.Fatal(e)
		}
		now := time.Now().UTC()
		policy := protocol.PolicyReference{Name: "safe", UID: "policy-" + c.ID, Generation: 1}
		catalog := &protocol.MaintenancePolicyCatalog{ObservedAt: now, Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.ValidateOnly, protocol.DrainAndVerify, protocol.UpgradePackages, protocol.UpgradeNodePool},
		}}}
		if e = db.AcceptReport(ctx, c.ID, protocol.KeyID(pub), store.NewID(), protocol.Report{ClusterUID: en.ClusterUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.37.0", Nodes: []protocol.Node{{Name: "worker", UID: "node-" + c.ID, Ready: true, Zone: fmt.Sprintf("zone-%d", i), Labels: map[string]string{"pool": "worker"}}}, PolicyCatalog: catalog, WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", Nodes: []protocol.NodeSafetyEvidence{{NodeName: "worker", NodeUID: "node-" + c.ID, StatelessOptIn: true, Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}}},
			StorageSystems: protocol.ClusterStorageSystems{RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"}, Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled"}},
		}}); e != nil {
			t.Fatal(e)
		}
		l.clusters = append(l.clusters, c.ID)
		l.keys = append(l.keys, protocol.KeyID(pub))
		l.agentPrivateKeys = append(l.agentPrivateKeys, priv)
		l.operatorPrivateKeys = append(l.operatorPrivateKeys, recoveryPrivate)
		l.spec.Selection.ClusterIDs = append(l.spec.Selection.ClusterIDs, c.ID)
		l.spec.Policies = append(l.spec.Policies, campaign.PolicyBinding{ClusterID: c.ID, Policy: protocol.PolicyReference{Name: "safe", UID: "policy-" + c.ID, Generation: 1}})
	}
	return l
}
func (l *campaignLab) create() store.Campaign {
	l.t.Helper()
	c, e := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if e != nil {
		l.t.Fatal(e)
	}
	c, e = l.db.StartCampaign(l.ctx, l.org, c.ID, c.Revision, "creator", store.NewID())
	if e != nil {
		l.t.Fatal(e)
	}
	return c
}
func (l *campaignLab) get(id string) store.Campaign {
	l.t.Helper()
	c, e := l.db.GetCampaign(l.ctx, l.org, id)
	if e != nil {
		l.t.Fatal(e)
	}
	return c
}

func TestSchedulerSnapshotReportsFleetFreshnessAndNodeReadiness(t *testing.T) {
	l := newCampaignLab(t, 1)
	snapshot, err := l.db.SchedulerSnapshot(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ClustersTotal != 1 || snapshot.ClustersConnected != 1 || snapshot.NodesTotal != 1 || snapshot.HealthyNodes != 1 || snapshot.UnhealthyNodes != 0 || snapshot.UnknownNodes != 0 {
		t.Fatalf("fresh ready fleet snapshot = %+v", snapshot)
	}
	if snapshot.OldestHeartbeatAge >= 90 || snapshot.OldestInventoryAge >= 90 {
		t.Fatalf("newly reported inventory unexpectedly stale: %+v", snapshot)
	}
	if snapshot.ActiveReservations != 0 || snapshot.OldestReservationAge != 0 {
		t.Fatalf("empty reservation snapshot = %+v", snapshot)
	}
	manual := protocol.MaintenanceRequest{OperationID: store.NewID(), NodeName: "worker", NodeUID: "node-" + l.clusters[0], Action: protocol.ValidateOnly, Policy: l.spec.Policies[0].Policy}
	op, err := l.db.CreateNodeOperation(l.ctx, l.org, l.clusters[0], manual, l.hub, "operator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE operation_reservations SET created_at=now()-interval '91 seconds' WHERE operation_id=$1`, op.ID); err != nil {
		t.Fatal(err)
	}
	snapshot, err = l.db.SchedulerSnapshot(l.ctx)
	if err != nil || snapshot.ActiveReservations != 1 || snapshot.OldestReservationAge < 90 {
		t.Fatalf("active reservation age snapshot = %+v, err=%v", snapshot, err)
	}

	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE nodes SET inventory=jsonb_set(inventory,'{ready}','false'::jsonb) WHERE cluster_id=$1`, l.clusters[0]); err != nil {
		t.Fatal(err)
	}
	snapshot, err = l.db.SchedulerSnapshot(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.HealthyNodes != 0 || snapshot.UnhealthyNodes != 1 || snapshot.UnknownNodes != 0 {
		t.Fatalf("fresh unready fleet snapshot = %+v", snapshot)
	}

	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE clusters SET last_heartbeat_at=now()-interval '3 minutes',observed_at=now()-interval '3 minutes' WHERE id=$1`, l.clusters[0]); err != nil {
		t.Fatal(err)
	}
	snapshot, err = l.db.SchedulerSnapshot(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ClustersConnected != 0 || snapshot.HealthyNodes != 0 || snapshot.UnhealthyNodes != 0 || snapshot.UnknownNodes != 1 || snapshot.OldestHeartbeatAge < 180 || snapshot.OldestInventoryAge < 180 {
		t.Fatalf("stale fleet snapshot = %+v", snapshot)
	}
}

func TestInventoryNodeUIDFilterIsExactAndOrganizationScoped(t *testing.T) {
	l := newCampaignLab(t, 2)
	uid := "node-" + l.clusters[0]
	items, err := l.db.ListInventoryNodes(l.ctx, l.org, store.InventoryFilter{ClusterID: l.clusters[0], NodeUID: uid}, 1, 0)
	if err != nil || len(items) != 1 || items[0].Node.UID != uid {
		t.Fatalf("exact node lookup returned %+v, err=%v", items, err)
	}
	items, err = l.db.ListInventoryNodes(l.ctx, l.org, store.InventoryFilter{ClusterID: l.clusters[0], NodeUID: "other-node"}, 1, 0)
	if err != nil || len(items) != 0 {
		t.Fatalf("nonmatching node lookup returned %+v, err=%v", items, err)
	}
	items, err = l.db.ListInventoryNodes(l.ctx, store.NewID(), store.InventoryFilter{ClusterID: l.clusters[0], NodeUID: uid}, 1, 0)
	if err != nil || len(items) != 0 {
		t.Fatalf("cross-organization node lookup returned %+v, err=%v", items, err)
	}
}

func TestDashboardPressureClassificationAndFilters(t *testing.T) {
	l := newCampaignLab(t, 1)
	setConditions := func(conditions string) {
		t.Helper()
		if _, err := l.db.Pool.Exec(l.ctx, `UPDATE nodes SET inventory=jsonb_set(inventory,'{conditions}',$2::jsonb) WHERE cluster_id=$1`, l.clusters[0], conditions); err != nil {
			t.Fatal(err)
		}
	}
	setConditions(`[{"type":"MemoryPressure","status":"False"},{"type":"DiskPressure","status":"False"},{"type":"PIDPressure","status":"False"}]`)
	assertCounts := func(healthy, degraded, unhealthy, unknown int) {
		t.Helper()
		summary, err := l.db.DashboardSummary(l.ctx, l.org)
		if err != nil || summary.HealthyNodes != healthy || summary.DegradedNodes != degraded || summary.UnhealthyNodes != unhealthy || summary.UnknownNodes != unknown {
			t.Fatalf("pressure summary = %+v, err=%v; want healthy=%d degraded=%d unhealthy=%d unknown=%d", summary, err, healthy, degraded, unhealthy, unknown)
		}
	}
	assertFilter := func(health string, expected int) {
		t.Helper()
		items, err := l.db.ListInventoryNodes(l.ctx, l.org, store.InventoryFilter{Health: health}, 10, 0)
		if err != nil || len(items) != expected {
			t.Fatalf("%s nodes = %d items, err=%v; want %d", health, len(items), err, expected)
		}
	}
	assertCounts(1, 0, 0, 0)
	assertFilter("healthy", 1)
	setConditions(`[{"type":"MemoryPressure","status":"True","reason":"KubeletHasInsufficientMemory"},{"type":"DiskPressure","status":"False"},{"type":"PIDPressure","status":"False"}]`)
	assertCounts(0, 1, 0, 0)
	assertFilter("degraded", 1)
	assertFilter("healthy", 0)
	setConditions(`[{"type":"MemoryPressure","status":"Unknown"},{"type":"DiskPressure","status":"False"},{"type":"PIDPressure","status":"False"}]`)
	assertCounts(0, 0, 0, 1)
	assertFilter("unknown", 1)
}

func (l *campaignLab) control(c store.Campaign, action, actor, role string) store.Campaign {
	l.t.Helper()
	c, e := l.db.ControlCampaign(l.ctx, l.org, c.ID, action, store.CampaignControl{Revision: c.Revision, AcknowledgedFailures: c.Progress.FailedAttempts}, actor, role, store.NewID(), l.hub)
	if e != nil {
		l.t.Fatal(action, e)
	}
	return c
}
func (l *campaignLab) tick() store.ScheduleResult {
	l.t.Helper()
	r, e := l.db.ScheduleOnce(l.ctx, l.hub, "test-worker", 0)
	if e != nil {
		l.t.Fatal(e)
	}
	return r
}
func (l *campaignLab) finish(id, phase, reason string) {
	l.t.Helper()
	var cluster string
	var requestData, commandData []byte
	if e := l.db.Pool.QueryRow(l.ctx, "SELECT cluster_id,request,command FROM node_operations WHERE id=$1", id).Scan(&cluster, &requestData, &commandData); e != nil {
		l.t.Fatal(e)
	}
	var request protocol.MaintenanceRequest
	if err := json.Unmarshal(requestData, &request); err != nil {
		l.t.Fatal(err)
	}
	idx := 0
	for i, c := range l.clusters {
		if c == cluster {
			idx = i
		}
	}
	if _, e := l.db.SyncNodeOperations(l.ctx, cluster, l.keys[idx], store.NewID(), protocol.OperationSync{}, store.NewID()); e != nil {
		l.t.Fatal(e)
	}
	phases := []string{"Pending", "Validating"}
	switch {
	case phase == "RecoveryRequired":
		phases = []string{"Pending", "Validating", "SafetyChecking", "Preflighting", "Cordoning", "Draining", "Executing", "RecoveryRequired"}
	case phase == "Cancelled":
		phases = []string{"Pending", "Cancelled"}
	case phase == "Failed":
		phases = []string{"Pending", "Validating", "SafetyChecking", "Failed"}
	case request.Action == protocol.ValidateOnly:
		phases = append(phases, "SafetyChecking", "Succeeded")
	case request.Action == protocol.DrainAndVerify:
		phases = append(phases, "SafetyChecking", "Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded")
	case request.Action == protocol.UpgradePackages:
		phases = append(phases, "SafetyChecking", "Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded")
	case request.Action == protocol.UpgradeNodePool:
		phases = append(phases, "SafetyChecking", "Executing", "VerifyingNode", "VerifyingWorkloads", "Succeeded")
	case request.Action == protocol.UpgradeK3s:
		phases = append(phases, "SafetyChecking", "Preflighting", "Cordoning", "Draining", "Executing", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded")
	default:
		l.t.Fatalf("test operation has unsupported lifecycle action %q", request.Action)
	}
	var command protocol.MaintenanceCommand
	if err := json.Unmarshal(commandData, &command); err != nil {
		l.t.Fatal(err)
	}
	var err error
	events := make([]protocol.PhaseEvent, 0, len(phases))
	// Keep the synthetic execution timeline in the past so the terminal local
	// safety verification is observed after the final reported phase. The Hub
	// correctly rejects evidence whose VerifiedAt predates that final event.
	startedAt := time.Now().UTC().Add(-time.Duration(len(phases)) * time.Second)
	for i, eventPhase := range phases {
		eventReason := "TestLifecycleProgress"
		if i == len(phases)-1 {
			eventReason = reason
		}
		events = append(events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: eventPhase, Reason: eventReason, Time: metav1.NewTime(startedAt.Add(time.Duration(i) * time.Second))})
	}
	last := events[len(events)-1]
	report := protocol.OperationReport{OperationID: id, Sequence: last.Sequence, Phase: phase, Reason: reason, Events: events}
	hasPhase := func(wanted string) bool {
		for _, event := range events {
			if event.Phase == wanted {
				return true
			}
		}
		return false
	}
	switch request.Action {
	case protocol.UpgradePackages:
		if hasPhase("Preflighting") {
			checkpointPhase := protocol.UpgradeFailed
			switch phase {
			case "Succeeded":
				checkpointPhase = protocol.UpgradeSucceeded
			case "Cancelled":
				checkpointPhase = protocol.UpgradeCancelled
			case "RecoveryRequired":
				checkpointPhase = protocol.UpgradeRecoveryRequired
			}
			checkpoint := &protocol.UpgradeCheckpoint{
				PlanDigest: request.PlanDigest, NodeUID: request.NodeUID, Phase: checkpointPhase,
				Sequence: 1, UpdatedAt: metav1.NewTime(startedAt.Add(time.Duration(len(events)) * time.Second)),
			}
			if phase == "Succeeded" {
				const machineID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				const bootID = "33333333-3333-4333-8333-333333333333"
				checkpoint.MachineID = machineID
				checkpoint.BootID = bootID
				checkpoint.Sequence = 9
				checkpoint.Outcome = "PackagesVerified"
				checkpoint.Receipts = []protocol.UpgradeReceiptEvidence{
					{Phase: "preflight", Reference: "kordex-test-preflight-receipt", Digest: strings.Repeat("c", 64), MachineID: machineID, BootIDBefore: bootID, BootIDAfter: bootID, KernelVersion: "6.8.0-1", CompletedAt: metav1.NewTime(startedAt.Add(time.Second))},
					{Phase: "apply", Reference: "kordex-test-apply-receipt", Digest: strings.Repeat("d", 64), MachineID: machineID, BootIDBefore: bootID, BootIDAfter: bootID, KernelVersion: "6.8.0-1", Packages: map[string]string{"curl": "8.5.0-1"}, ActionMarker: &protocol.ActionMarkerEvidence{Version: 1, OperationID: id, ActionDigest: request.PlanDigest, NodeUID: request.NodeUID, MachineID: machineID, BootID: bootID, Phase: "packages-verified", Sequence: 2, SHA256: strings.Repeat("e", 64)}, CompletedAt: metav1.NewTime(startedAt.Add(2 * time.Second))},
				}
			}
			report.UpgradeCheckpoint = checkpoint
		}
	case protocol.UpgradeNodePool:
		if hasPhase("Executing") {
			checkpointPhase := "Failed"
			switch phase {
			case "Succeeded":
				checkpointPhase = "Succeeded"
			case "Cancelled":
				checkpointPhase = "Cancelled"
			}
			report.ProviderUpgradeCheckpoint = &protocol.ProviderUpgradeCheckpoint{
				PlanDigest: request.PlanDigest, Resource: "projects/test/locations/us-central1/clusters/test/nodePools/test",
				InitialVersion: "1.36.4-gke.1", TargetVersion: "1.37.0-gke.1", Phase: checkpointPhase, Sequence: 1,
				UpdatedAt:                  metav1.NewTime(startedAt.Add(time.Duration(len(events)) * time.Second)),
				InitialNodeIdentityDigests: []string{strings.Repeat("a", 64)},
			}
		}
	case protocol.UpgradeK3s:
		if phase == "Succeeded" {
			if request.K3sTransition == nil || l.k3sPolicy == nil {
				l.t.Fatal("K3s fixture lacks its signed transition or policy")
			}
			running := request.K3sTransition.TargetVersion
			artifact := strings.TrimPrefix(l.k3sPolicy.UpgradeImage[strings.LastIndex(l.k3sPolicy.UpgradeImage, "sha256:"):], "sha256:")
			checkpoint := &protocol.K3sUpgradeCheckpoint{
				PlanDigest: request.PlanDigest, NodeUID: request.NodeUID, Phase: protocol.K3sCheckpointCompleted,
				Sequence: 1, UpdatedAt: metav1.NewTime(startedAt.Add(time.Duration(len(events)) * time.Second)),
				PlanName: "kordex-test-plan-" + strings.ReplaceAll(id, "-", ""), PlanUID: "44444444-4444-4444-8444-444444444444",
				JobName: "kordex-test-job-" + strings.ReplaceAll(id, "-", ""), JobUID: "55555555-5555-4555-8555-555555555555",
				TargetVersion: running, ArtifactDigest: artifact, SUCControllerUID: l.k3sPolicy.SUCControllerUID,
				MutationMayHaveStarted: true, RunningVersion: running, NodeReady: true, ControlPlaneHealthy: true,
				WorkloadsRecovered: true, CleanupCompleted: true,
			}
			report.K3sUpgradeCheckpoint = checkpoint
		}
	}
	if phase == "Succeeded" || phase == "Cancelled" || phase == "Failed" {
		permit, decodeErr := protocol.DecodeMaintenance(command, map[string]ed25519.PublicKey{protocol.KeyID(l.hub.Public().(ed25519.PublicKey)): l.hub.Public().(ed25519.PublicKey)})
		if decodeErr != nil {
			l.t.Fatal(decodeErr)
		}
		evidence := &protocol.OperationSafetyEvidence{
			OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID,
			TargetNodeName: permit.NodeName, TargetNodeUID: permit.NodeUID, Action: permit.Action,
			FencingGeneration: permit.FencingGeneration, Attempt: permit.Attempt, PermitDigest: command.Digest(),
			ReportSequence: report.Sequence, VerifiedAt: metav1.NewTime(time.Now().UTC()),
		}
		if permit.Attempt < 1 {
			evidence.Attempt = 1
		}
		switch {
		case phase == "Failed":
			for _, event := range events {
				switch event.Phase {
				case "Cordoning", "Draining", "Executing", "Rebooting", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "RecoveryRequired":
					l.t.Fatalf("test helper cannot attest failed operation %q as no-mutation after phase %s", id, event.Phase)
				}
			}
			evidence.Kind = protocol.OperationSafetyNoMutation
			evidence.Conditions = []string{"NoMutationObserved"}
		case phase == "Cancelled" && (len(phases) == 2 || !hasPhase("Cordoning")):
			evidence.Kind = protocol.OperationSafetyNoMutation
			evidence.Conditions = []string{"NoMutationObserved"}
		case phase == "Succeeded" && request.Action == protocol.ValidateOnly:
			evidence.Kind = protocol.OperationSafetyNoMutation
			evidence.Conditions = []string{"NoMutationObserved"}
		case request.Action == protocol.UpgradeNodePool:
			evidence.Kind = protocol.OperationSafetyProviderVerified
			evidence.Conditions = []string{"ProviderOperationTerminal", "ProviderVersionVerified", "WorkloadsRecovered"}
		default:
			evidence.Kind = protocol.OperationSafetyLocalRestored
			evidence.Conditions = []string{"CordonRestored", "NodeReady", "WorkloadsRecovered", "StorageHealthy", "QuorumHealthy"}
		}
		report.SafetyEvidence = evidence
		report, err = protocol.SignOperatorOperationReport(report, command.Digest(), l.operatorPrivateKeys[idx])
		if err != nil {
			l.t.Fatal(err)
		}
	}
	report, err = protocol.SignOperationReport(report, command.Digest(), l.agentPrivateKeys[idx])
	if err != nil {
		l.t.Fatal(err)
	}
	if _, e := l.db.SyncNodeOperations(l.ctx, cluster, l.keys[idx], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{report}}, store.NewID()); e != nil {
		l.t.Fatal(e)
	}
	if request.Action == protocol.UpgradeK3s && phase == "Succeeded" && !l.skipK3sInventoryAfterSuccess {
		l.advanceK3sInventory(cluster, request.NodeUID, request.K3sTransition.TargetVersion)
	}
}

func (l *campaignLab) advanceK3sInventory(clusterID, nodeUID, version string) {
	l.t.Helper()
	var clusterUID string
	var snapshot int64
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT cluster_uid,snapshot_version FROM clusters WHERE id=$1`, clusterID).Scan(&clusterUID, &snapshot); err != nil {
		l.t.Fatal(err)
	}
	rows, err := l.db.Pool.Query(l.ctx, `SELECT inventory FROM nodes WHERE cluster_id=$1 AND present ORDER BY name`, clusterID)
	if err != nil {
		l.t.Fatal(err)
	}
	nodes := []protocol.Node{}
	for rows.Next() {
		var raw []byte
		var node protocol.Node
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			l.t.Fatal(err)
		}
		if err = json.Unmarshal(raw, &node); err != nil {
			rows.Close()
			l.t.Fatal(err)
		}
		if node.UID == nodeUID {
			node.KubeletVersion = version
		}
		nodes = append(nodes, node)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		l.t.Fatal(err)
	}
	rows.Close()
	if len(nodes) == 0 {
		l.t.Fatal("K3s test inventory unexpectedly empty")
	}
	workloadNodes := make([]protocol.NodeSafetyEvidence, 0, len(nodes))
	for _, node := range nodes {
		workloadNodes = append(workloadNodes, protocol.NodeSafetyEvidence{NodeName: node.Name, NodeUID: node.UID, Ready: node.Ready, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}})
	}
	idx := 0
	for i, id := range l.clusters {
		if id == clusterID {
			idx = i
		}
	}
	now := time.Now().UTC()
	policy := l.spec.Policies[idx].Policy
	plan := *l.k3sPolicy
	digest, err := plan.Digest()
	if err != nil {
		l.t.Fatal(err)
	}
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, K3sUpgrade: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{Policy: policy, AllowedActions: []string{protocol.UpgradeK3s}, K3sUpgrade: &plan, K3sUpgradePlanDigest: digest}},
	}
	if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[idx], store.NewID(), protocol.Report{
		ClusterUID: clusterUID, Version: snapshot + 1, ObservedAt: now, KubernetesVersion: version,
		Nodes: nodes, PolicyCatalog: catalog,
		WorkloadInventory: &protocol.ClusterWorkloadInventory{ObservedAt: now, State: "Observed", Nodes: workloadNodes, StorageSystems: protocol.ClusterStorageSystems{RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"}, Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled"}}},
	}); err != nil {
		l.t.Fatal(err)
	}
}

func configureK3sCampaign(t *testing.T, l *campaignLab, controlPlanes int) {
	t.Helper()
	if len(l.clusters) != 1 || controlPlanes < 1 {
		t.Fatal("K3s campaign fixture requires one cluster and at least one server")
	}
	clusterID := l.clusters[0]
	var clusterUID string
	var snapshot int64
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT cluster_uid,snapshot_version FROM clusters WHERE id=$1`, clusterID).Scan(&clusterUID, &snapshot); err != nil {
		t.Fatal(err)
	}
	policy := l.spec.Policies[0].Policy
	k3sPolicy := protocol.K3sUpgradePolicy{
		SchemaVersion: 3, TargetVersion: "v1.37.1+k3s1",
		UpstreamImage: "ghcr.io/k3s-io/k3s-upgrade:v1.37.1-k3s1@sha256:" + strings.Repeat("a", 64),
		UpgradeImage:  "ghcr.io/k3s-io/k3s-upgrade:v1.37.1-k3s1@sha256:" + strings.Repeat("a", 64),
		SUCNamespace:  "system-upgrade", SUCControllerName: "system-upgrade-controller",
		SUCControllerUID: "11111111-1111-4111-8111-111111111111", SUCControllerImageDigest: "sha256:" + strings.Repeat("b", 64),
		SUCControllerConfigDigest: "sha256:" + strings.Repeat("c", 64), Timeout: 30 * time.Minute,
	}
	digest, err := k3sPolicy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, K3sUpgrade: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{Policy: policy, NodeSelector: metav1.LabelSelector{}, AllowedActions: []string{protocol.UpgradeK3s}, K3sUpgrade: &k3sPolicy, K3sUpgradePlanDigest: digest}},
	}
	nodes := make([]protocol.Node, 0, controlPlanes+1)
	for i := 0; i < controlPlanes; i++ {
		nodes = append(nodes, protocol.Node{Name: fmt.Sprintf("server-%d", i), UID: fmt.Sprintf("server-uid-%d", i), Ready: true, ControlPlane: true, KubeletVersion: "v1.37.0+k3s1", Labels: map[string]string{"kubernetes.io/hostname": fmt.Sprintf("server-%d", i)}})
	}
	nodes = append(nodes, protocol.Node{Name: "worker", UID: "worker-uid", Ready: true, KubeletVersion: "v1.37.0+k3s1", Labels: map[string]string{"kubernetes.io/hostname": "worker"}})
	workloadNodes := make([]protocol.NodeSafetyEvidence, 0, len(nodes))
	for _, node := range nodes {
		workloadNodes = append(workloadNodes, protocol.NodeSafetyEvidence{NodeName: node.Name, NodeUID: node.UID, Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}})
	}
	if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.Report{
		ClusterUID: clusterUID, Version: snapshot + 1, ObservedAt: now, KubernetesVersion: "v1.37.0+k3s1", Nodes: nodes, PolicyCatalog: catalog,
		WorkloadInventory: &protocol.ClusterWorkloadInventory{ObservedAt: now, State: "Observed", Nodes: workloadNodes, StorageSystems: protocol.ClusterStorageSystems{RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"}, Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled"}}},
	}); err != nil {
		t.Fatal(err)
	}
	l.spec.Action = protocol.UpgradeK3s
	l.spec.ApprovalMode = "BeforeStart"
	l.spec.Selection.NodeSelector = ""
	l.spec.Policies[0].PlanDigest = digest
	l.k3sPolicy = &k3sPolicy
}

func TestK3sCampaignIssuesServersBeforeWorkersAndRefreshesSignedTransition(t *testing.T) {
	l := newCampaignLab(t, 1)
	configureK3sCampaign(t, l, 2)
	campaignRecord := l.create()
	campaignRecord = l.control(campaignRecord, "approve", "independent-reviewer", "approver")
	// The manual one-off guard must not bypass the campaign's existing
	// operation-bound independent approval path.
	l.db.RequireIndependentManualMaintenanceApproval = true

	issueNext := func(wantNode, wantRole string, wantControlPlaneVersions []string) string {
		t.Helper()
		result := l.tick()
		if len(result.Operations) != 1 {
			t.Fatalf("scheduler emitted %d K3s operations, want one: %+v", len(result.Operations), result)
		}
		var requestData []byte
		if err := l.db.Pool.QueryRow(l.ctx, `SELECT request FROM node_operations WHERE id=$1`, result.Operations[0]).Scan(&requestData); err != nil {
			t.Fatal(err)
		}
		var operation protocol.MaintenanceRequest
		if err := json.Unmarshal(requestData, &operation); err != nil {
			t.Fatal(err)
		}
		if operation.Action != protocol.UpgradeK3s || operation.NodeName != wantNode || operation.K3sTransition == nil || operation.K3sTransition.NodeRole != wantRole {
			t.Fatalf("issued unexpected K3s operation: %+v", operation)
		}
		if strings.Join(operation.K3sTransition.ControlPlaneVersions, ",") != strings.Join(wantControlPlaneVersions, ",") {
			t.Fatalf("signed control-plane versions = %v, want %v", operation.K3sTransition.ControlPlaneVersions, wantControlPlaneVersions)
		}
		return operation.OperationID
	}

	first := issueNext("server-0", "server", []string{"v1.37.0+k3s1", "v1.37.0+k3s1"})
	l.finish(first, "Succeeded", "K3sUpgradeVerified")
	second := issueNext("server-1", "server", []string{"v1.37.1+k3s1", "v1.37.0+k3s1"})
	l.finish(second, "Succeeded", "K3sUpgradeVerified")
	worker := issueNext("worker", "agent", []string{"v1.37.1+k3s1", "v1.37.1+k3s1"})
	l.finish(worker, "Succeeded", "K3sUpgradeVerified")

	if got := l.get(campaignRecord.ID); got.Phase != "Running" && got.Phase != "Succeeded" {
		t.Fatalf("campaign left a safe running state after the final target: %+v", got)
	}
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("scheduler emitted a duplicate operation after all nodes completed: %+v", result)
	}
	if got := l.get(campaignRecord.ID); got.Phase != "Succeeded" || got.Progress.Succeeded != 3 {
		t.Fatalf("campaign did not reconcile all verified targets: %+v", got)
	}
}

func TestManualDisruptiveOperationRequiresConfiguredIndependentApproval(t *testing.T) {
	l := newCampaignLab(t, 1)
	l.db.RequireIndependentManualMaintenanceApproval = true
	cluster := l.clusters[0]
	requestID := store.NewID()
	disruptive := protocol.MaintenanceRequest{
		OperationID: store.NewID(), NodeName: "worker", NodeUID: "node-" + cluster,
		Action: protocol.DrainAndVerify, Policy: l.spec.Policies[0].Policy,
	}
	if _, err := l.db.CreateNodeOperation(l.ctx, l.org, cluster, disruptive, l.hub, "manual-operator", requestID); !errors.Is(err, store.ErrIndependentApprovalRequired) {
		t.Fatalf("configured policy allowed direct disruptive operation: %v", err)
	}
	var operations, reservations int
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM node_operations WHERE id=$1`, disruptive.OperationID).Scan(&operations); err != nil || operations != 0 {
		t.Fatalf("blocked operation was persisted: count=%d err=%v", operations, err)
	}
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM operation_reservations WHERE cluster_id=$1 AND node_uid=$2 AND released_at IS NULL`, cluster, disruptive.NodeUID).Scan(&reservations); err != nil || reservations != 0 {
		t.Fatalf("blocked operation created a reservation: count=%d err=%v", reservations, err)
	}
	var auditActor, auditAction, auditResource, auditRequest string
	var metadataJSON []byte
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT actor,action,resource_id,request_id,metadata FROM audit_events WHERE organization_id=$1 AND action='maintenance.manual_approval_required' AND resource_id=$2`, l.org, disruptive.OperationID).Scan(&auditActor, &auditAction, &auditResource, &auditRequest, &metadataJSON); err != nil {
		t.Fatal("approval denial was not durably audited:", err)
	}
	var metadata map[string]string
	if err := json.Unmarshal(metadataJSON, &metadata); err != nil {
		t.Fatal("decode approval denial audit metadata:", err)
	}
	if auditActor != "manual-operator" || auditAction != "maintenance.manual_approval_required" || auditResource != disruptive.OperationID || auditRequest != requestID || metadata["action"] != protocol.DrainAndVerify || metadata["approvalPath"] != "campaign" {
		t.Fatalf("approval denial audit is not bound to the request: actor=%q action=%q resource=%q request=%q metadata=%v", auditActor, auditAction, auditResource, auditRequest, metadata)
	}
	validateOnly := disruptive
	validateOnly.OperationID = store.NewID()
	validateOnly.Action = protocol.ValidateOnly
	if _, err := l.db.CreateNodeOperation(l.ctx, l.org, cluster, validateOnly, l.hub, "manual-operator", store.NewID()); err != nil {
		t.Fatalf("ValidateOnly was incorrectly made dependent on independent approval: %v", err)
	}
}

func TestK3sCampaignWaitsForInventoryAfterVerifiedServerOperation(t *testing.T) {
	l := newCampaignLab(t, 1)
	configureK3sCampaign(t, l, 2)
	campaignRecord := l.create()
	l.control(campaignRecord, "approve", "independent-reviewer", "approver")
	first := l.tick()
	if len(first.Operations) != 1 {
		t.Fatalf("scheduler emitted %d operations, want one server operation", len(first.Operations))
	}
	var operationData []byte
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT request FROM node_operations WHERE id=$1`, first.Operations[0]).Scan(&operationData); err != nil {
		t.Fatal(err)
	}
	var operation protocol.MaintenanceRequest
	if err := json.Unmarshal(operationData, &operation); err != nil {
		t.Fatal(err)
	}
	if operation.NodeName != "server-0" || operation.K3sTransition == nil {
		t.Fatalf("first operation was not the first server: %+v", operation)
	}
	l.skipK3sInventoryAfterSuccess = true
	l.finish(operation.OperationID, "Succeeded", "K3sUpgradeVerified")
	l.skipK3sInventoryAfterSuccess = false

	waiting := l.tick()
	if len(waiting.Operations) != 0 {
		t.Fatalf("campaign issued work before refreshed server inventory: %+v", waiting.Operations)
	}
	if got := l.get(campaignRecord.ID); got.Phase != "Running" {
		t.Fatalf("expected reporting lag to leave campaign running, got phase=%q reason=%q", got.Phase, got.Reason)
	}
	var succeeded int
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM campaign_targets WHERE campaign_id=$1 AND state='Succeeded'`, campaignRecord.ID).Scan(&succeeded); err != nil {
		t.Fatal(err)
	}
	if succeeded != 1 {
		t.Fatalf("verified operation state was lost while waiting for inventory; succeeded targets=%d", succeeded)
	}

	l.advanceK3sInventory(l.clusters[0], operation.NodeUID, operation.K3sTransition.TargetVersion)
	next := l.tick()
	if len(next.Operations) != 1 {
		t.Fatalf("scheduler did not continue after target inventory refresh: %+v", next)
	}
}

func TestK3sCampaignPausesBeforeDispatchOnOutOfBandVersionOrNodeIdentityChange(t *testing.T) {
	for _, scenario := range []string{"out-of-band-version", "recreated-node-uid"} {
		t.Run(scenario, func(t *testing.T) {
			l := newCampaignLab(t, 1)
			configureK3sCampaign(t, l, 1)
			campaignRecord := l.create()
			l.control(campaignRecord, "approve", "independent-reviewer", "approver")
			switch scenario {
			case "out-of-band-version":
				// The node reached the exact target without this target's operation
				// succeeding; the campaign must not adopt that mutation as its own.
				l.advanceK3sInventory(l.clusters[0], "worker-uid", "v1.37.1+k3s1")
			case "recreated-node-uid":
				if _, err := l.db.Pool.Exec(l.ctx, `UPDATE nodes SET uid='replacement-worker-uid', inventory=jsonb_set(inventory,'{uid}',to_jsonb('replacement-worker-uid'::text)), last_seen_at=now() WHERE cluster_id=$1 AND uid='worker-uid'`, l.clusters[0]); err != nil {
					t.Fatal(err)
				}
			}
			result := l.tick()
			if len(result.Operations) != 0 {
				t.Fatalf("unsafe changed target received a signed operation: %+v", result.Operations)
			}
			got := l.get(campaignRecord.ID)
			if got.Phase != "Paused" || got.Reason == "" {
				t.Fatalf("changed K3s target did not pause with a reason: %+v", got)
			}
			var issued int
			if err := l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM node_operations WHERE campaign_id=$1`, campaignRecord.ID).Scan(&issued); err != nil {
				t.Fatal(err)
			}
			if issued != 0 {
				t.Fatalf("K3s campaign created %d operations before detecting changed target", issued)
			}
		})
	}
}
func TestCampaignApprovalStagesAndIsolation(t *testing.T) {
	l := newCampaignLab(t, 4)
	c := l.create()
	if c.Phase != "AwaitingApproval" {
		t.Fatal(c.Phase)
	}
	if len(l.tick().Operations) != 0 {
		t.Fatal("unapproved work issued")
	}
	if _, e := l.db.ControlCampaign(l.ctx, l.org, c.ID, "approve", store.CampaignControl{Revision: c.Revision}, "creator", "administrator", store.NewID(), l.hub); !errors.Is(e, store.ErrForbidden) {
		t.Fatal("creator approved own plan", e)
	}
	if _, e := l.db.GetCampaign(l.ctx, store.NewID(), c.ID); !errors.Is(e, store.ErrNotFound) {
		t.Fatal("cross-tenant read", e)
	}
	for stage := 0; stage < 4; stage++ {
		c = l.get(c.ID)
		if c.Stage != stage || c.Phase != "AwaitingApproval" {
			t.Fatalf("stage gate: %+v", c)
		}
		c = l.control(c, "approve", "reviewer", "approver")
		r := l.tick()
		if len(r.Operations) != 1 {
			t.Fatalf("stage %d no operation: %+v", stage, r)
		}
		var encoded []byte
		if e := l.db.Pool.QueryRow(l.ctx, "SELECT command FROM node_operations WHERE id=$1", r.Operations[0]).Scan(&encoded); e != nil {
			t.Fatal(e)
		}
		l.finish(r.Operations[0], "Succeeded", "Verified")
		l.tick()
	}
	c = l.get(c.ID)
	if c.Phase != "Succeeded" || c.Progress.Succeeded != 4 {
		t.Fatalf("not complete: %+v", c)
	}
	approvals, e := l.db.ListCampaignApprovals(l.ctx, l.org, c.ID, 100, 0)
	if e != nil || len(approvals) != 4 {
		t.Fatal("missing approvals", e)
	}
	for stage, approval := range approvals {
		if approval.Stage != stage || approval.PlanGeneration != c.PlanGeneration || approval.Digest != c.SnapshotDigest || approval.Epoch != int64(stage+1) || !approval.ExpiresAt.After(approval.CreatedAt) {
			t.Fatalf("approval lost plan/stage/epoch/snapshot binding or expiry: stage=%d approval=%+v campaign=%+v", stage, approval, c)
		}
	}
	events, e := l.db.ListCampaignEvents(l.ctx, l.org, c.ID, 500, 0)
	if e != nil || len(events) < 16 {
		t.Fatal("missing durable history", e)
	}
}

func TestCampaignApprovalRejectsCreatorEditorAndStarter(t *testing.T) {
	l := newCampaignLab(t, 1)
	c, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	c, err = l.db.UpdateCampaign(l.ctx, l.org, c.ID, c.Revision, l.spec, "editor", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	c, err = l.db.StartCampaign(l.ctx, l.org, c.ID, c.Revision, "starter", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"creator", "editor", "starter"} {
		for _, role := range []string{"approver", "administrator"} {
			if _, err = l.db.ControlCampaign(l.ctx, l.org, c.ID, "approve", store.CampaignControl{Revision: c.Revision}, actor, role, store.NewID(), l.hub); !errors.Is(err, store.ErrForbidden) {
				t.Fatalf("participant %s with role %s approved the plan: %v", actor, role, err)
			}
		}
	}
	if _, err = l.db.ControlCampaign(l.ctx, l.org, c.ID, "approve", store.CampaignControl{Revision: c.Revision}, "independent", "operator", store.NewID(), l.hub); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("operator approved without approver role", err)
	}
	l.control(c, "approve", "independent", "approver")
}

func campaignApprovals(t *testing.T, l *campaignLab, id string) []store.Approval {
	t.Helper()
	items, err := l.db.ListCampaignApprovals(l.ctx, l.org, id, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func openCampaignStore(t *testing.T, l *campaignLab) *store.Store {
	t.Helper()
	restarted, err := store.Open(l.ctx, l.dsn)
	if err != nil {
		t.Fatal("open independent scheduler store", err)
	}
	t.Cleanup(restarted.Close)
	return restarted
}

// Wait for PostgreSQL to report the expected row-lock wait. This is a database
// barrier, not a timing assumption; the deadline only prevents a hung test.
func waitForCampaignLockWait(t *testing.T, l *campaignLab, queryFragment string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
	defer cancel()
	for {
		var waiting bool
		err := l.db.Pool.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_stat_activity
 WHERE datname=current_database() AND pid<>pg_backend_pid()
   AND wait_event_type='Lock' AND position($1 in query)>0)`, queryFragment).Scan(&waiting)
		if err != nil {
			t.Fatal("observe PostgreSQL lock barrier", err)
		}
		if waiting {
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("timed out waiting for PostgreSQL lock barrier on %q: %v", queryFragment, ctx.Err())
		}
		runtime.Gosched()
	}
}

func TestCompetingSchedulerInstancesAdmitEveryCampaignTargetOnce(t *testing.T) {
	l := newCampaignLab(t, 3)
	l.spec.ApprovalMode = "None"
	l.spec.Stages[0].Count = 3
	l.spec.Stages[0].BatchSize = 3
	limits := campaign.Limits{Organization: 3, Fleet: 3, Site: 3, Zone: 3, Cluster: 1, Node: 1, MaxUnavailablePerSite: 3}
	l.spec.Limits = limits
	policy, err := l.db.GetConcurrencyPolicy(l.ctx, l.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.SetConcurrencyPolicy(l.ctx, l.org, policy.Revision, limits, "admin", store.NewID()); err != nil {
		t.Fatal(err)
	}
	c := l.create()
	schedulers := []*store.Store{l.db, openCampaignStore(t, l), openCampaignStore(t, l)}
	start := make(chan struct{})
	results := make(chan store.ScheduleResult, len(schedulers))
	errorsFound := make(chan error, len(schedulers))
	var wg sync.WaitGroup
	for i, scheduler := range schedulers {
		worker := fmt.Sprintf("scheduler-instance-%d", i)
		wg.Go(func() {
			<-start
			result, err := scheduler.ScheduleOnce(l.ctx, l.hub, worker, 0)
			results <- result
			errorsFound <- err
		})
	}
	close(start)
	wg.Wait()
	close(results)
	close(errorsFound)
	var issued []string
	for err := range errorsFound {
		if err != nil {
			t.Fatal("competing scheduler failed", err)
		}
	}
	for result := range results {
		issued = append(issued, result.Operations...)
	}
	if len(issued) != 3 {
		t.Fatalf("three eligible targets admitted %d operations across scheduler instances: %v", len(issued), issued)
	}
	unique := map[string]bool{}
	for _, id := range issued {
		if unique[id] {
			t.Fatalf("scheduler instances returned duplicate operation ID %s", id)
		}
		unique[id] = true
	}
	var operations, reservations, activeTargets int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT
 (SELECT count(*) FROM node_operations WHERE campaign_id=$1),
 (SELECT count(*) FROM operation_reservations WHERE campaign_id=$1 AND released_at IS NULL),
 (SELECT count(*) FROM campaign_targets WHERE campaign_id=$1 AND state='Active')`, c.ID).Scan(&operations, &reservations, &activeTargets); err != nil {
		t.Fatal(err)
	}
	if operations != 3 || reservations != 3 || activeTargets != 3 {
		t.Fatalf("multi-instance admission was not one atomic operation/reservation per target: operations=%d reservations=%d activeTargets=%d", operations, reservations, activeTargets)
	}
	if next, err := openCampaignStore(t, l).ScheduleOnce(l.ctx, l.hub, "after-competing-schedulers", 0); err != nil || len(next.Operations) != 0 {
		t.Fatalf("restart re-admitted an active campaign target: result=%+v err=%v", next, err)
	}
}

func TestCampaignRestartBeforeDispatchAndAfterDispatchIsIdempotent(t *testing.T) {
	l := newCampaignLab(t, 1)
	l.spec.ApprovalMode = "None"
	c := l.create()
	issued := l.tick()
	if len(issued.Operations) != 1 {
		t.Fatalf("expected one committed operation/reservation before restart: %+v", issued)
	}
	operationID := issued.Operations[0]
	beforeDispatch := openCampaignStore(t, l)
	if result, err := beforeDispatch.ScheduleOnce(l.ctx, l.hub, "restart-before-dispatch", 0); err != nil || len(result.Operations) != 0 {
		t.Fatalf("restart before dispatch duplicated operation: result=%+v err=%v", result, err)
	}
	first, err := beforeDispatch.SyncNodeOperations(l.ctx, l.clusters[0], l.keys[0], store.NewID(), protocol.OperationSync{}, store.NewID())
	if err != nil || len(first.Commands) != 1 {
		t.Fatalf("durable undispatched operation was not delivered after restart: result=%+v err=%v", first, err)
	}
	hubPublic := l.hub.Public().(ed25519.PublicKey)
	verifiedFirst, decodeErr := protocol.DecodeMaintenance(first.Commands[0], map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if decodeErr != nil || verifiedFirst.OperationID != operationID {
		t.Fatalf("delivered command is not the persisted operation: permit=%+v err=%v", verifiedFirst, decodeErr)
	}
	var deliveredAt time.Time
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT delivered_at FROM node_operations WHERE id=$1", operationID).Scan(&deliveredAt); err != nil {
		t.Fatal(err)
	}
	afterDispatch := openCampaignStore(t, l)
	if result, err := afterDispatch.ScheduleOnce(l.ctx, l.hub, "restart-after-dispatch", 0); err != nil || len(result.Operations) != 0 {
		t.Fatalf("restart after dispatch duplicated operation: result=%+v err=%v", result, err)
	}
	replayed, err := afterDispatch.SyncNodeOperations(l.ctx, l.clusters[0], l.keys[0], store.NewID(), protocol.OperationSync{}, store.NewID())
	if err != nil || len(replayed.Commands) != 1 {
		t.Fatalf("unacknowledged dispatch was not replayed idempotently after restart: result=%+v err=%v", replayed, err)
	}
	replayedPermit, replayDecodeErr := protocol.DecodeMaintenance(replayed.Commands[0], map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if replayDecodeErr != nil || replayedPermit.OperationID != operationID || replayed.Commands[0].Digest() != first.Commands[0].Digest() {
		t.Fatalf("replayed command changed its operation identity or signature: permit=%+v err=%v", replayedPermit, replayDecodeErr)
	}
	var operationCount, reservationCount int
	var persistedDelivery *time.Time
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT
 (SELECT count(*) FROM node_operations WHERE campaign_id=$1),
 (SELECT count(*) FROM operation_reservations WHERE operation_id=$2 AND released_at IS NULL),
 (SELECT delivered_at FROM node_operations WHERE id=$2)`, c.ID, operationID).Scan(&operationCount, &reservationCount, &persistedDelivery); err != nil {
		t.Fatal(err)
	}
	if operationCount != 1 || reservationCount != 1 || persistedDelivery == nil || !persistedDelivery.Equal(deliveredAt) {
		t.Fatalf("restart lost durable operation delivery/reservation: count=%d reservation=%d delivered=%v prior=%v", operationCount, reservationCount, persistedDelivery, deliveredAt)
	}
}

func TestCampaignStageTransitionAndApprovalFenceSurviveSchedulerRestart(t *testing.T) {
	l := newCampaignLab(t, 4)
	c := l.control(l.create(), "approve", "stage-zero-reviewer", "approver")
	first := l.tick()
	if len(first.Operations) != 1 {
		t.Fatalf("stage zero did not admit its canary: %+v", first)
	}
	l.finish(first.Operations[0], "Succeeded", "Verified")
	if result := l.tick(); len(result.Operations) != 0 {
		t.Fatalf("stage transition unexpectedly admitted a later stage: %+v", result)
	}
	restarted := openCampaignStore(t, l)
	c, err := restarted.GetCampaign(l.ctx, l.org, c.ID)
	if err != nil || c.Stage != 1 || c.Phase != "AwaitingApproval" {
		t.Fatalf("committed stage transition was not durable across scheduler restart: campaign=%+v err=%v", c, err)
	}
	if result, err := restarted.ScheduleOnce(l.ctx, l.hub, "restarted-at-stage-boundary", 0); err != nil || len(result.Operations) != 0 {
		t.Fatalf("prior-stage approval authorized work after restart: result=%+v err=%v", result, err)
	}
	approvals, err := restarted.ListCampaignApprovals(l.ctx, l.org, c.ID, 100, 0)
	if err != nil || len(approvals) != 1 || approvals[0].Stage != 0 {
		t.Fatalf("stage transition did not preserve prior approval scope: approvals=%+v err=%v", approvals, err)
	}
}

func TestFailedStageTransitionRollsBackAndRestartAdvancesExactlyOnce(t *testing.T) {
	l := newCampaignLab(t, 4)
	c := l.control(l.create(), "approve", "stage-zero-reviewer", "approver")
	issued := l.tick()
	if len(issued.Operations) != 1 {
		t.Fatalf("stage zero did not admit its canary: %+v", issued)
	}
	l.finish(issued.Operations[0], "Succeeded", "Verified")
	if _, err := l.db.Pool.Exec(l.ctx, `CREATE FUNCTION fail_stage_advance() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN IF NEW.kind='stage_advanced' THEN RAISE EXCEPTION 'injected stage transition failure'; END IF; RETURN NEW; END $$;
 CREATE TRIGGER fail_stage_advance BEFORE INSERT ON campaign_events FOR EACH ROW EXECUTE FUNCTION fail_stage_advance()`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.db.ScheduleOnce(l.ctx, l.hub, "stage-transition-fault", 0); err == nil {
		t.Fatal("injected stage transition failure did not abort scheduler transaction")
	}
	var persistedStage int
	var operations, transitions int
	if err := l.db.Pool.QueryRow(l.ctx, "SELECT stage FROM campaigns WHERE id=$1", c.ID).Scan(&persistedStage); err != nil {
		t.Fatal(err)
	}
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT
 (SELECT count(*) FROM node_operations WHERE campaign_id=$1),
 (SELECT count(*) FROM campaign_events WHERE campaign_id=$1 AND kind='stage_advanced')`, c.ID).Scan(&operations, &transitions); err != nil {
		t.Fatal(err)
	}
	if persistedStage != 0 || operations != 1 || transitions != 0 {
		t.Fatalf("failed stage transition partially committed: stage=%d operations=%d transitions=%d", persistedStage, operations, transitions)
	}
	if _, err := l.db.Pool.Exec(l.ctx, "DROP TRIGGER fail_stage_advance ON campaign_events; DROP FUNCTION fail_stage_advance()"); err != nil {
		t.Fatal(err)
	}
	restarted := openCampaignStore(t, l)
	result, err := restarted.ScheduleOnce(l.ctx, l.hub, "restart-stage-transition", 0)
	if err != nil || len(result.Operations) != 0 {
		t.Fatalf("restart did not resume the committed terminal attempt without duplicate admission: result=%+v err=%v", result, err)
	}
	updated, err := restarted.GetCampaign(l.ctx, l.org, c.ID)
	if err != nil || updated.Stage != 1 || updated.Phase != "AwaitingApproval" {
		t.Fatalf("restart did not complete the durable stage transition and approval fence: campaign=%+v err=%v", updated, err)
	}
	if err = restarted.Pool.QueryRow(l.ctx, "SELECT count(*) FROM campaign_events WHERE campaign_id=$1 AND kind='stage_advanced'", c.ID).Scan(&transitions); err != nil || transitions != 1 {
		t.Fatalf("stage transition event count=%d err=%v, want exactly one", transitions, err)
	}
}

func TestPauseAndCancelCommittedBeforeSchedulerCannotAdmit(t *testing.T) {
	for _, action := range []string{"pause", "cancel"} {
		t.Run(action, func(t *testing.T) {
			l := newCampaignLab(t, 1)
			l.spec.ApprovalMode = "None"
			c := l.create()
			blocker, err := l.db.Pool.Begin(l.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Rollback(l.ctx)
			if err = blocker.QueryRow(l.ctx, "SELECT id FROM campaigns WHERE id=$1 FOR UPDATE", c.ID).Scan(&c.ID); err != nil {
				t.Fatal(err)
			}
			type controlResult struct {
				campaign store.Campaign
				err      error
			}
			controlDone := make(chan controlResult, 1)
			go func() {
				changed, controlErr := l.db.ControlCampaign(l.ctx, l.org, c.ID, action, store.CampaignControl{Revision: c.Revision}, "operator", "operator", store.NewID(), l.hub)
				controlDone <- controlResult{campaign: changed, err: controlErr}
			}()
			waitForCampaignLockWait(t, l, "FROM campaigns WHERE organization_id")
			scheduler := openCampaignStore(t, l)
			scheduleDone := make(chan struct {
				result store.ScheduleResult
				err    error
			}, 1)
			schedulerStarted := make(chan struct{})
			go func() {
				close(schedulerStarted)
				result, scheduleErr := scheduler.ScheduleOnce(l.ctx, l.hub, "queued-behind-control", 0)
				scheduleDone <- struct {
					result store.ScheduleResult
					err    error
				}{result, scheduleErr}
			}()
			<-schedulerStarted
			if err = blocker.Commit(l.ctx); err != nil {
				t.Fatal(err)
			}
			changed := <-controlDone
			if changed.err != nil {
				t.Fatal(action, changed.err)
			}
			scheduled := <-scheduleDone
			if scheduled.err != nil || len(scheduled.result.Operations) != 0 {
				t.Fatalf("scheduler admitted after committed %s: result=%+v err=%v", action, scheduled.result, scheduled.err)
			}
			wantPhase := "Paused"
			if action == "cancel" {
				wantPhase = "Cancelled"
			}
			if changed.campaign.Phase != wantPhase {
				t.Fatalf("%s phase=%s, want %s", action, changed.campaign.Phase, wantPhase)
			}
			var operations int
			if err = l.db.Pool.QueryRow(l.ctx, "SELECT count(*) FROM node_operations WHERE campaign_id=$1", c.ID).Scan(&operations); err != nil || operations != 0 {
				t.Fatalf("control-first race left %d operations: %v", operations, err)
			}
		})
	}
}

func TestPartialClusterFailureDoesNotCorruptSiblingProgress(t *testing.T) {
	l := newCampaignLab(t, 2)
	l.spec.ApprovalMode = "None"
	l.spec.Stages[0].Count = 2
	l.spec.Stages[0].BatchSize = 2
	l.spec.Failure = campaign.FailurePolicy{MaxFailedAttempts: 1, MaxFailurePercent: 100, MinimumSamples: 1, MaxConsecutiveFailures: 1}
	l.spec.Retry = campaign.RetryPolicy{MaxRetries: 1, BackoffSeconds: 30, Reasons: []string{"PDBBlocked"}}
	limits := campaign.Limits{Organization: 2, Fleet: 2, Site: 2, Zone: 2, Cluster: 1, Node: 1, MaxUnavailablePerSite: 2}
	l.spec.Limits = limits
	policy, err := l.db.GetConcurrencyPolicy(l.ctx, l.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.SetConcurrencyPolicy(l.ctx, l.org, policy.Revision, limits, "admin", store.NewID()); err != nil {
		t.Fatal(err)
	}
	c := l.create()
	firstBatch := l.tick()
	if len(firstBatch.Operations) != 2 {
		t.Fatalf("two clusters did not start independently: %+v", firstBatch)
	}
	var successful, failed, failedCluster string
	for _, id := range firstBatch.Operations {
		var cluster string
		if err = l.db.Pool.QueryRow(l.ctx, "SELECT cluster_id FROM node_operations WHERE id=$1", id).Scan(&cluster); err != nil {
			t.Fatal(err)
		}
		if cluster == l.clusters[0] {
			failed, failedCluster = id, cluster
		} else {
			successful = id
		}
	}
	if failed == "" || successful == "" {
		t.Fatalf("initial operations did not cover both clusters: %v", firstBatch.Operations)
	}
	l.finish(successful, "Succeeded", "Verified")
	l.finish(failed, "Failed", "PDBBlocked")
	if result := l.tick(); len(result.Operations) != 0 {
		t.Fatalf("retry was admitted before its persisted backoff became due: %+v", result)
	}
	if _, err = l.db.Pool.Exec(l.ctx, "UPDATE campaign_targets SET next_attempt_at=now() WHERE campaign_id=$1 AND state='RetryWaiting'", c.ID); err != nil {
		t.Fatal(err)
	}
	retry := l.tick()
	if len(retry.Operations) != 1 {
		t.Fatalf("partial failure did not retry exactly its eligible target: %+v", retry)
	}
	var retryCluster string
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT cluster_id FROM node_operations WHERE id=$1", retry.Operations[0]).Scan(&retryCluster); err != nil || retryCluster != failedCluster || retry.Operations[0] == failed {
		t.Fatalf("retry crossed cluster or reused operation identity: operation=%s cluster=%s wantCluster=%s err=%v", retry.Operations[0], retryCluster, failedCluster, err)
	}
	var successState, retryState string
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT state FROM campaign_targets WHERE campaign_id=$1 AND cluster_id=$2", c.ID, l.clusters[1]).Scan(&successState); err != nil {
		t.Fatal(err)
	}
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT state FROM campaign_targets WHERE campaign_id=$1 AND cluster_id=$2", c.ID, failedCluster).Scan(&retryState); err != nil {
		t.Fatal(err)
	}
	if successState != "Succeeded" || retryState != "Active" {
		t.Fatalf("partial cluster progress was corrupted: successfulCluster=%s failedCluster=%s states=%s/%s", l.clusters[1], failedCluster, successState, retryState)
	}
}

func TestCampaignApprovalExpiryBlocksNewAdmissionAndRequiresFreshStageApproval(t *testing.T) {
	l := newCampaignLab(t, 4)
	c := l.control(l.create(), "approve", "reviewer", "approver")
	items := campaignApprovals(t, l, c.ID)
	if len(items) != 1 || items[0].Status != "Active" {
		t.Fatalf("approval was not created active: %+v", items)
	}
	if delta := items[0].ExpiresAt.Sub(items[0].CreatedAt); delta < 24*time.Hour || delta > 24*time.Hour+time.Minute {
		t.Fatalf("default approval lifetime = %s, want approximately 24h", delta)
	}
	if _, err := l.db.Pool.Exec(l.ctx, "UPDATE campaign_approvals SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1", items[0].ID); err != nil {
		t.Fatal(err)
	}
	// A fresh scheduler worker models process restart; durable expiry must stop
	// dispatch without depending on process-local approval state.
	result, err := l.db.ScheduleOnce(l.ctx, l.hub, "restarted-scheduler", 0)
	if err != nil || len(result.Operations) != 0 {
		t.Fatalf("expired approval admitted work after scheduler restart: result=%+v err=%v", result, err)
	}
	c = l.get(c.ID)
	if c.Phase != "AwaitingApproval" || c.Reason != "ApprovalExpired" || !c.ApprovalRevalidationRequired {
		t.Fatalf("expired approval did not create a durable reapproval hold: %+v", c)
	}
	if got := campaignApprovals(t, l, c.ID)[0].Status; got != "Expired" {
		t.Fatalf("API approval status = %s, want Expired", got)
	}
	c = l.control(c, "approve", "reviewer-2", "approver")
	items = campaignApprovals(t, l, c.ID)
	if len(items) != 2 || items[1].Status != "Active" || items[1].Epoch != c.ApprovalEpoch {
		t.Fatalf("fresh approval was not bound to the new epoch: campaign=%+v approvals=%+v", c, items)
	}
	if result = l.tick(); len(result.Operations) != 1 {
		t.Fatalf("fresh approval did not resume admission: %+v", result)
	}
}

func TestCampaignAdmissionBeforeApprovalExpiry(t *testing.T) {
	l := newCampaignLab(t, 1)
	c := l.control(l.create(), "approve", "reviewer", "approver")
	if _, err := l.db.Pool.Exec(l.ctx, "UPDATE campaign_approvals SET expires_at=clock_timestamp()+interval '1 hour' WHERE campaign_id=$1", c.ID); err != nil {
		t.Fatal(err)
	}
	if result := l.tick(); len(result.Operations) != 1 {
		t.Fatalf("active unexpired approval did not authorize admission: %+v", result)
	}
}

func TestApprovalExpiryRacingAdmissionFailsClosedAtLockedApprovalRow(t *testing.T) {
	l := newCampaignLab(t, 1)
	c := l.control(l.create(), "approve", "expiry-race-reviewer", "approver")
	approval := campaignApprovals(t, l, c.ID)[0]
	blocker, err := l.db.Pool.Begin(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(l.ctx)
	var lockedID string
	if err = blocker.QueryRow(l.ctx, "SELECT id FROM campaign_approvals WHERE id=$1 FOR UPDATE", approval.ID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}
	type scheduleResult struct {
		result store.ScheduleResult
		err    error
	}
	scheduled := make(chan scheduleResult, 1)
	go func() {
		result, scheduleErr := l.db.ScheduleOnce(l.ctx, l.hub, "approval-expiry-race", 0)
		scheduled <- scheduleResult{result: result, err: scheduleErr}
	}()
	waitForCampaignLockWait(t, l, "FROM campaign_approvals WHERE campaign_id")
	if _, err = blocker.Exec(l.ctx, "UPDATE campaign_approvals SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1", lockedID); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(l.ctx); err != nil {
		t.Fatal(err)
	}
	result := <-scheduled
	if result.err != nil || len(result.result.Operations) != 0 {
		t.Fatalf("expired approval race admitted new work: result=%+v err=%v", result.result, result.err)
	}
	c = l.get(c.ID)
	if c.Phase != "AwaitingApproval" || c.Reason != "ApprovalExpired" || !c.ApprovalRevalidationRequired {
		t.Fatalf("expiry race did not persist the approval fence: %+v", c)
	}
	var operations, reservations int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT
 (SELECT count(*) FROM node_operations WHERE campaign_id=$1),
 (SELECT count(*) FROM operation_reservations WHERE campaign_id=$1 AND released_at IS NULL)`, c.ID).Scan(&operations, &reservations); err != nil || operations != 0 || reservations != 0 {
		t.Fatalf("expiry race left admitted state: operations=%d reservations=%d err=%v", operations, reservations, err)
	}
}

func TestCampaignApprovalRevocationIsAuditedAndLeavesAdmittedWorkIntact(t *testing.T) {
	l := newCampaignLab(t, 4)
	c := l.control(l.create(), "approve", "reviewer", "approver")
	items := campaignApprovals(t, l, c.ID)
	result := l.tick()
	if len(result.Operations) != 1 {
		t.Fatalf("expected one operation before revocation: %+v", result)
	}
	c = l.get(c.ID)
	input := store.CampaignControl{Revision: c.Revision, ApprovalID: items[0].ID, Reason: "change review withdrew authorization"}
	revoked, err := l.db.ControlCampaign(l.ctx, l.org, c.ID, "revoke-approval", input, "revoker", "approver", store.NewID(), l.hub)
	if err != nil {
		t.Fatal("revoke active approval", err)
	}
	if revoked.Phase != "AwaitingApproval" || revoked.Reason != "ApprovalRevoked" || !revoked.ApprovalRevalidationRequired {
		t.Fatalf("revocation did not fence future admissions: %+v", revoked)
	}
	if got := campaignApprovals(t, l, c.ID)[0]; got.Status != "Revoked" || got.RevokedBy != "revoker" || got.RevocationReason != input.Reason || got.RevokedAt == nil {
		t.Fatalf("revocation attribution/status missing: %+v", got)
	}
	var operationPhase string
	var cancelRequested *time.Time
	var released *time.Time
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT o.phase,o.cancel_requested_at,r.released_at FROM node_operations o JOIN operation_reservations r ON r.operation_id=o.id WHERE o.id=$1", result.Operations[0]).Scan(&operationPhase, &cancelRequested, &released); err != nil {
		t.Fatal(err)
	}
	if operationPhase == "Cancelled" || cancelRequested != nil || released != nil {
		t.Fatalf("revocation terminated or released already-admitted work: phase=%s cancel=%v released=%v", operationPhase, cancelRequested, released)
	}
	if later := l.tick(); len(later.Operations) != 0 {
		t.Fatalf("revoked approval admitted additional work: %+v", later)
	}
	if _, err = l.db.ControlCampaign(l.ctx, l.org, c.ID, "revoke-approval", store.CampaignControl{Revision: revoked.Revision, ApprovalID: items[0].ID, Reason: input.Reason}, "operator", "operator", store.NewID(), l.hub); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("unauthorized role revoked approval: %v", err)
	}
	otherOrg, err := l.db.CreateOrganization(l.ctx, "approval-revoke-other-"+store.NewID(), "test", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.ControlCampaign(l.ctx, otherOrg.ID, c.ID, "revoke-approval", store.CampaignControl{Revision: revoked.Revision, ApprovalID: items[0].ID, Reason: input.Reason}, "revoker", "approver", store.NewID(), l.hub); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-organization revocation revealed campaign: %v", err)
	}
	events, err := l.db.ListCampaignEvents(l.ctx, l.org, c.ID, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	var revocations int
	for _, event := range events {
		if event.Kind == "approval_revoked" {
			revocations++
			var details map[string]any
			if err = json.Unmarshal(event.Details, &details); err != nil || event.Actor != "revoker" || details["revocationReason"] != input.Reason {
				t.Fatalf("revocation audit attribution/reason missing: event=%+v details=%v err=%v", event, details, err)
			}
		}
	}
	if revocations != 1 {
		t.Fatalf("revocation audit event count = %d, want 1", revocations)
	}
	var auditActor, auditAction string
	var auditMetadata []byte
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT actor,action,metadata FROM audit_events
 WHERE organization_id=$1 AND resource_id=$2 AND action='campaign.approval_revoked'`, l.org, c.ID).Scan(&auditActor, &auditAction, &auditMetadata); err != nil {
		t.Fatal("load immutable revocation audit record", err)
	}
	var auditDetails map[string]any
	if err = json.Unmarshal(auditMetadata, &auditDetails); err != nil || auditActor != "revoker" || auditAction != "campaign.approval_revoked" || auditDetails["revocationReason"] != input.Reason || auditDetails["approvalId"] != items[0].ID {
		t.Fatalf("immutable revocation audit record lacks actor/reason/approval binding: actor=%s action=%s metadata=%s err=%v", auditActor, auditAction, auditMetadata, err)
	}
	// Retrying the same revocation after a lost response is a no-op and does
	// not duplicate audit history.
	repeated, err := l.db.ControlCampaign(l.ctx, l.org, c.ID, "revoke-approval", store.CampaignControl{Revision: c.Revision, ApprovalID: items[0].ID, Reason: input.Reason}, "revoker", "approver", store.NewID(), l.hub)
	if err != nil || repeated.Revision != revoked.Revision {
		t.Fatalf("repeated revocation was not idempotent: campaign=%+v err=%v", repeated, err)
	}
	events, err = l.db.ListCampaignEvents(l.ctx, l.org, c.ID, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	var repeatedRevocations int
	for _, event := range events {
		if event.Kind == "approval_revoked" {
			repeatedRevocations++
		}
	}
	if repeatedRevocations != 1 {
		t.Fatalf("repeated revocation changed audit history: event count=%d", repeatedRevocations)
	}
}

func TestConcurrentCampaignAdmissionAndApprovalRevocationSerialize(t *testing.T) {
	l := newCampaignLab(t, 4)
	c := l.control(l.create(), "approve", "reviewer", "approver")
	approval := campaignApprovals(t, l, c.ID)[0]
	start := make(chan struct{})
	var wg sync.WaitGroup
	var schedule store.ScheduleResult
	var scheduleErr, revokeErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		schedule, scheduleErr = l.db.ScheduleOnce(l.ctx, l.hub, "concurrent-worker", 0)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, revokeErr = l.db.ControlCampaign(l.ctx, l.org, c.ID, "revoke-approval", store.CampaignControl{Revision: c.Revision, ApprovalID: approval.ID, Reason: "concurrent approval withdrawal"}, "revoker", "approver", store.NewID(), l.hub)
	}()
	close(start)
	wg.Wait()
	if scheduleErr != nil {
		t.Fatal(scheduleErr)
	}
	if len(schedule.Operations) > 1 {
		t.Fatalf("serialized scheduler admitted more than the configured one-item stage batch: %+v", schedule)
	}
	if errors.Is(revokeErr, store.ErrConflict) {
		latest := l.get(c.ID)
		_, revokeErr = l.db.ControlCampaign(l.ctx, l.org, c.ID, "revoke-approval", store.CampaignControl{Revision: latest.Revision, ApprovalID: approval.ID, Reason: "concurrent approval withdrawal"}, "revoker", "approver", store.NewID(), l.hub)
	}
	if revokeErr != nil {
		t.Fatal("revocation after serialized scheduler admission", revokeErr)
	}
	var before int
	if err := l.db.Pool.QueryRow(l.ctx, "SELECT count(*) FROM node_operations WHERE campaign_id=$1", c.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before > 1 {
		t.Fatalf("concurrent scheduler admitted %d operations beyond the one-item batch", before)
	}
	if _, err := l.db.ScheduleOnce(l.ctx, l.hub, "restarted-after-revocation", 0); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := l.db.Pool.QueryRow(l.ctx, "SELECT count(*) FROM node_operations WHERE campaign_id=$1", c.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("new work was admitted after revocation committed: before=%d after=%d", before, after)
	}
	events, err := l.db.ListCampaignEvents(l.ctx, l.org, c.ID, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	var revokedAt int64
	for _, event := range events {
		if event.Kind == "approval_revoked" {
			revokedAt = event.ID
		}
	}
	for _, event := range events {
		if event.Kind == "operation_admitted" && revokedAt != 0 && event.ID > revokedAt {
			t.Fatalf("operation admitted after revocation audit event: %+v", event)
		}
	}
}
func TestConcurrentCampaignAdmissionPauseCancelAndCapacity(t *testing.T) {
	l := newCampaignLab(t, 3)
	l.spec.ApprovalMode = "None"
	l.spec.Stages[0].Count = 3
	l.spec.Stages[0].BatchSize = 3
	c := l.create()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Go(func() { _, e := l.db.ScheduleOnce(l.ctx, l.hub, store.NewID(), 0); errs <- e })
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	targets, e := l.db.ListCampaignTargets(l.ctx, l.org, c.ID, 100, 0)
	if e != nil {
		t.Fatal(e)
	}
	active := 0
	for _, target := range targets {
		if target.State == "Active" {
			active++
		}
	}
	if active != 1 {
		t.Fatal("global budget over-admitted", active)
	}
	c = l.control(l.get(c.ID), "pause", "operator", "operator")
	if len(l.tick().Operations) != 0 {
		t.Fatal("pause admitted work")
	}
	var op, cluster string
	if e = l.db.Pool.QueryRow(l.ctx, "SELECT id,cluster_id FROM node_operations WHERE campaign_id=$1", c.ID).Scan(&op, &cluster); e != nil {
		t.Fatal(e)
	}
	idx := 0
	for i, v := range l.clusters {
		if v == cluster {
			idx = i
		}
	}
	if _, e = l.db.SyncNodeOperations(l.ctx, cluster, l.keys[idx], store.NewID(), protocol.OperationSync{}, store.NewID()); e != nil {
		t.Fatal(e)
	}
	c = l.control(l.get(c.ID), "cancel", "operator", "operator")
	if c.Phase != "Cancelling" {
		t.Fatal("cancel released uncertain delivery")
	}
	response, e := l.db.SyncNodeOperations(l.ctx, cluster, l.keys[idx], store.NewID(), protocol.OperationSync{}, store.NewID())
	if e != nil || len(response.Controls) != 1 {
		t.Fatal("missing durable cancellation", e)
	}
	pub := l.hub.Public().(ed25519.PublicKey)
	if e = response.Controls[0].Verify(map[string]ed25519.PublicKey{protocol.KeyID(pub): pub}, op, cluster, response.Commands[0].Digest(), time.Now()); e != nil {
		t.Fatal(e)
	}
	l.tick()
	if l.get(c.ID).Phase != "Cancelling" {
		t.Fatal("unacknowledged cancel finalized")
	}
	l.finish(op, "Cancelled", "CancelledByHub")
	l.tick()
	if l.get(c.ID).Phase != "Cancelled" {
		t.Fatal("cancel did not finish")
	}
}
func TestCampaignFailureGateRetryAndRevision(t *testing.T) {
	l := newCampaignLab(t, 2)
	l.spec.ApprovalMode = "None"
	l.spec.Retry = campaign.RetryPolicy{MaxRetries: 1, BackoffSeconds: 1, Reasons: []string{"PDBBlocked"}}
	c := l.create()
	r := l.tick()
	if len(r.Operations) != 1 {
		t.Fatal("no canary")
	}
	l.finish(r.Operations[0], "Failed", "PDBBlocked")
	l.tick()
	c = l.get(c.ID)
	if c.Phase != "Paused" || c.Reason != "FailureThresholdBreached" {
		t.Fatalf("failure advanced: %+v", c)
	}
	if _, e := l.db.ControlCampaign(l.ctx, l.org, c.ID, "resume", store.CampaignControl{Revision: c.Revision, AcknowledgedFailures: 1}, "operator", "operator", store.NewID(), l.hub); !errors.Is(e, store.ErrForbidden) {
		t.Fatal("operator bypassed failure gate", e)
	}
	stale := c.Revision
	c = l.control(c, "resume", "reviewer", "approver")
	if _, e := l.db.ControlCampaign(l.ctx, l.org, c.ID, "pause", store.CampaignControl{Revision: stale}, "operator", "operator", store.NewID(), l.hub); !errors.Is(e, store.ErrConflict) {
		t.Fatal("stale revision accepted", e)
	}
	if _, e := l.db.Pool.Exec(l.ctx, "UPDATE campaign_targets SET next_attempt_at=now() WHERE campaign_id=$1", c.ID); e != nil {
		t.Fatal(e)
	}
	r = l.tick()
	if len(r.Operations) != 1 {
		t.Fatal("retry absent")
	}
	if r.Operations[0] == "" {
		t.Fatal("missing attempt identity")
	}
	l.finish(r.Operations[0], "Succeeded", "Verified")
	l.tick()
	c = l.get(c.ID)
	if c.Stage != 1 {
		t.Fatal("retry did not unblock stage")
	}
}
func TestUpgradeCampaignSafetyFailurePausesDespiteFailureTolerance(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	now := time.Now().UTC()
	plan := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "ubuntu-workers", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID:    "kordex.os-upgrade.debian.v2",
		ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest:       strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.PolicyReference{Name: "ubuntu-workers", UID: "policy-" + clusterID, Generation: 1}
	l.spec.Action = protocol.UpgradePackages
	l.spec.ApprovalMode = "BeforeStart"
	l.spec.Failure = campaign.FailurePolicy{MaxFailedAttempts: 100, MaxFailurePercent: 100, MinimumSamples: 1, MaxConsecutiveFailures: 100}
	l.spec.Policies[0] = campaign.PolicyBinding{ClusterID: clusterID, Policy: policy, PlanDigest: digest}
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.UpgradePackages},
			Upgrade:        &plan, UpgradePlanDigest: digest,
		}},
	}
	report := protocol.Report{
		ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, OSImage: "Ubuntu 24.04 LTS", Ready: true, Labels: map[string]string{"pool": "worker"}}},
		PolicyCatalog: catalog,
	}
	if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	c := l.create()
	c = l.control(c, "approve", "approver", "approver")
	issued := l.tick()
	if len(issued.Operations) != 1 {
		t.Fatalf("upgrade was not admitted after approval: %+v", issued)
	}
	l.finish(issued.Operations[0], "RecoveryRequired", "WorkloadRecoveryPending")
	var storedStatus, storedCommand []byte
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT status,command FROM node_operations WHERE id=$1", issued.Operations[0]).Scan(&storedStatus, &storedCommand); err != nil {
		t.Fatal(err)
	}
	var attested protocol.OperationReport
	var maintenanceCommand protocol.MaintenanceCommand
	if err = json.Unmarshal(storedStatus, &attested); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(storedCommand, &maintenanceCommand); err != nil {
		t.Fatal(err)
	}
	if attested.AgentAttestation == nil || !protocol.VerifyOperationReportAttestation(attested, maintenanceCommand.Digest(), l.agentPrivateKeys[0].Public().(ed25519.PublicKey)) {
		t.Fatal("durable campaign operation report has no valid Agent attestation")
	}
	if attested.OperatorAttestation != nil || attested.SafetyEvidence != nil {
		t.Fatal("unrestored RecoveryRequired operation acquired terminal safety evidence")
	}
	var phase string
	var reservationHeld bool
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT o.phase,r.released_at IS NULL FROM node_operations o JOIN operation_reservations r ON r.operation_id=o.id WHERE o.id=$1`, issued.Operations[0]).Scan(&phase, &reservationHeld); err != nil || phase != "RecoveryRequired" || !reservationHeld {
		t.Fatalf("recovery-required operation lost its fence: phase=%s reservationHeld=%t err=%v", phase, reservationHeld, err)
	}
	// A duplicate report is idempotent when delivered with a fresh transport
	// nonce. Reusing the transport nonce itself remains rejected by beginAgent.
	duplicateNonce := store.NewID()
	duplicate, syncErr := l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], duplicateNonce, protocol.OperationSync{Reports: []protocol.OperationReport{attested}}, store.NewID())
	if syncErr != nil || duplicate.Acknowledged[issued.Operations[0]] != attested.Sequence {
		t.Fatalf("unchanged signed report was not idempotently acknowledged: ack=%v err=%v", duplicate.Acknowledged, syncErr)
	}
	if _, syncErr = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], duplicateNonce, protocol.OperationSync{Reports: []protocol.OperationReport{attested}}, store.NewID()); !errors.Is(syncErr, store.ErrUnauthorized) {
		t.Fatalf("Agent transport nonce replay was accepted: %v", syncErr)
	}

	tampered := attested
	tampered.Reason = "ForgedEvidence"
	tampered.Events = append([]protocol.PhaseEvent(nil), attested.Events...)
	tampered.Events[len(tampered.Events)-1].Reason = tampered.Reason
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{tampered}}, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("tampered Agent-attested report was accepted: %v", err)
	}

	wrongPermit := attested
	wrongPermit.AgentAttestation = &protocol.OperationReportAttestation{}
	*wrongPermit.AgentAttestation = *attested.AgentAttestation
	wrongPermit.AgentAttestation.PermitDigest = strings.Repeat("0", 64)
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{wrongPermit}}, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("report signed for a different permit digest was accepted: %v", err)
	}

	_, wrongSigner, keyErr := ed25519.GenerateKey(rand.Reader)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	wrongIdentity, signErr := protocol.SignOperationReport(attested, maintenanceCommand.Digest(), wrongSigner)
	if signErr != nil {
		t.Fatal(signErr)
	}
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{wrongIdentity}}, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("report signed by an unregistered Agent identity was accepted: %v", err)
	}

	wrongNode := attested
	wrongNodeCheckpoint := *attested.UpgradeCheckpoint
	wrongNodeCheckpoint.NodeUID = "replacement-node"
	wrongNode.UpgradeCheckpoint = &wrongNodeCheckpoint
	wrongNode, signErr = protocol.SignOperationReport(wrongNode, maintenanceCommand.Digest(), l.agentPrivateKeys[0])
	if signErr != nil {
		t.Fatal(signErr)
	}
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{wrongNode}}, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("validly signed evidence for another node was accepted: %v", err)
	}

	wrongOperation := attested
	wrongOperation.OperationID = store.NewID()
	wrongOperation, signErr = protocol.SignOperationReport(wrongOperation, maintenanceCommand.Digest(), l.agentPrivateKeys[0])
	if signErr != nil {
		t.Fatal(signErr)
	}
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{wrongOperation}}, store.NewID()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("report for an unknown operation identity was accepted: %v", err)
	}

	hubPublic := l.hub.Public().(ed25519.PublicKey)
	permit, decodeErr := protocol.DecodeMaintenance(maintenanceCommand, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if permit.FencingGeneration > 0 {
		permit.FencingGeneration-- // stale generation relative to the issued permit
	} else {
		permit.FencingGeneration++ // initial generation has no older non-negative value
	}
	staleCommand, signErr := protocol.SignMaintenance(permit, l.hub)
	if signErr != nil {
		t.Fatal(signErr)
	}
	wrongFence, signErr := protocol.SignOperationReport(attested, staleCommand.Digest(), l.agentPrivateKeys[0])
	if signErr != nil {
		t.Fatal(signErr)
	}
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{wrongFence}}, store.NewID()); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("report attested against a different fencing generation was accepted: %v", err)
	}

	conflicting := attested
	conflicting.Reason = "ConflictingButSignedEvidence"
	conflicting.Events = append([]protocol.PhaseEvent(nil), attested.Events...)
	conflicting.Events[len(conflicting.Events)-1].Reason = conflicting.Reason
	conflicting, signErr = protocol.SignOperationReport(conflicting, maintenanceCommand.Digest(), l.agentPrivateKeys[0])
	if signErr != nil {
		t.Fatal(signErr)
	}
	if _, err = l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{conflicting}}, store.NewID()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("conflicting signed evidence at the same sequence was accepted: %v", err)
	}

	// Concurrent duplicate submissions serialize on the operation row and all
	// receive the same durable acknowledgement without duplicate audit events.
	var wg sync.WaitGroup
	concurrentErrors := make(chan error, 4)
	for i := 0; i < cap(concurrentErrors); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, syncErr := l.db.SyncNodeOperations(l.ctx, clusterID, l.keys[0], store.NewID(), protocol.OperationSync{Reports: []protocol.OperationReport{attested}}, store.NewID())
			if syncErr == nil && result.Acknowledged[issued.Operations[0]] != attested.Sequence {
				syncErr = errors.New("concurrent report acknowledgement sequence mismatch")
			}
			concurrentErrors <- syncErr
		}()
	}
	wg.Wait()
	close(concurrentErrors)
	for syncErr := range concurrentErrors {
		if syncErr != nil {
			t.Fatalf("concurrent duplicate report failed: %v", syncErr)
		}
	}

	var auditCount int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='maintenance.upgrade_checkpoint' AND resource_id=$2`, l.org, issued.Operations[0]).Scan(&auditCount); err != nil || auditCount == 0 {
		t.Fatalf("signed upgrade checkpoint audit was not persisted: count=%d err=%v", auditCount, err)
	}
	var auditMetadata []byte
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT metadata FROM audit_events WHERE organization_id=$1 AND action='maintenance.upgrade_checkpoint' AND resource_id=$2 ORDER BY id DESC LIMIT 1`, l.org, issued.Operations[0]).Scan(&auditMetadata); err != nil {
		t.Fatalf("read signed upgrade checkpoint audit metadata: %v", err)
	}
	var auditRecord map[string]json.RawMessage
	if err = json.Unmarshal(auditMetadata, &auditRecord); err != nil {
		t.Fatalf("decode signed upgrade checkpoint audit metadata: %v", err)
	}
	var auditedAttestation protocol.OperationReportAttestation
	if err = json.Unmarshal(auditRecord["agentAttestation"], &auditedAttestation); err != nil || auditedAttestation != *attested.AgentAttestation {
		t.Fatalf("checkpoint audit did not preserve the Agent signature: %v", err)
	}
	verifyOrganizationAuditExport(t, l.ctx, l.db, l.org)

	restarted := openCampaignStore(t, l)
	var restartedStatus []byte
	if err = restarted.Pool.QueryRow(l.ctx, "SELECT status FROM node_operations WHERE id=$1", issued.Operations[0]).Scan(&restartedStatus); err != nil {
		t.Fatalf("read signed report after store restart: %v", err)
	}
	var persisted protocol.OperationReport
	if err = json.Unmarshal(restartedStatus, &persisted); err != nil || !protocol.VerifyOperationReportAttestation(persisted, maintenanceCommand.Digest(), l.agentPrivateKeys[0].Public().(ed25519.PublicKey)) {
		t.Fatalf("persisted Agent attestation did not survive store restart: %v", err)
	}
	l.tick()
	updated := l.get(c.ID)
	if updated.Phase != "Paused" || updated.Reason != "SafetyBlocked" {
		t.Fatalf("ambiguous upgrade failure did not force safety pause despite tolerance: phase=%s reason=%s", updated.Phase, updated.Reason)
	}
}

func TestCampaignWindowAndSnapshotVeto(t *testing.T) {
	l := newCampaignLab(t, 1)
	l.spec.ApprovalMode = "None"
	l.spec.Windows[0].Start = time.Now().UTC().Add(time.Hour)
	l.spec.Windows[0].End = time.Now().UTC().Add(2 * time.Hour)
	c := l.create()
	if len(l.tick().Operations) != 0 || l.get(c.ID).Reason != "WaitingForWindow" {
		t.Fatal("outside window work issued")
	}
	c = l.control(l.get(c.ID), "cancel", "operator", "operator")
	if c.Phase != "Cancelled" {
		t.Fatal("empty campaign did not cancel")
	}
	l.spec.Windows[0].Start = time.Now().UTC().Add(-time.Minute)
	l.spec.Windows[0].End = time.Now().UTC().Add(time.Hour)
	c = l.create()
	if _, e := l.db.Pool.Exec(l.ctx, "UPDATE nodes SET inventory=jsonb_set(inventory,'{labels}','{\"pool\":\"other\"}') WHERE cluster_id=$1", l.clusters[0]); e != nil {
		t.Fatal(e)
	}
	result := l.tick()
	updated := l.get(c.ID)
	if len(result.Operations) != 0 || updated.Reason != "TargetSnapshotChanged" {
		t.Fatalf("changed selector target was not fenced as snapshot drift: issued=%v phase=%s reason=%s", result.Operations, updated.Phase, updated.Reason)
	}
}

func TestCampaignHTTPAuthorizationAndContract(t *testing.T) {
	l := newCampaignLab(t, 2)
	for _, role := range []string{"viewer", "operator", "approver", "administrator"} {
		if e := l.db.SetMembership(l.ctx, l.org, role, role, "test", store.NewID()); e != nil {
			t.Fatal(e)
		}
	}
	doc, e := openapi3.NewLoader().LoadFromFile("../../../api/openapi/v1.json")
	if e != nil {
		t.Fatal(e)
	}
	call := func(role, method, path string, input any, status int, schema string) []byte {
		t.Helper()
		body, e := json.Marshal(input)
		if e != nil {
			t.Fatal(e)
		}
		handler := httpapi.NewWithOptions(l.db, "", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), httpapi.Options{Verifier: subjectVerifier{Subject: role}, MaintenanceKey: l.hub})
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer viewer-token")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s role=%s: %d %s", method, path, role, w.Code, w.Body.String())
		}
		if schema != "" {
			var v any
			if e = json.Unmarshal(w.Body.Bytes(), &v); e != nil {
				t.Fatal(e)
			}
			if e = doc.Components.Schemas[schema].Value.VisitJSON(v); e != nil {
				t.Fatal(e)
			}
		}
		return w.Body.Bytes()
	}
	base := "/v1/organizations/" + l.org
	id := store.NewID()
	input := map[string]any{"id": id, "spec": l.spec}
	call("viewer", "POST", base+"/campaigns", input, 403, "Error")
	call("approver", "POST", base+"/campaigns", input, 403, "Error")
	var c store.Campaign
	data := call("operator", "POST", base+"/campaigns", input, 201, "Campaign")
	if e = json.Unmarshal(data, &c); e != nil {
		t.Fatal(e)
	}
	call("operator", "POST", base+"/campaigns", input, 201, "Campaign")
	data = call("operator", "POST", base+"/campaigns/"+id+"/start", map[string]any{"revision": c.Revision}, 200, "Campaign")
	if e = json.Unmarshal(data, &c); e != nil {
		t.Fatal(e)
	}
	call("viewer", "HEAD", base+"/campaigns/"+id, nil, 200, "Campaign")
	call("operator", "POST", base+"/campaigns/"+id+"/approve", map[string]any{"revision": c.Revision}, 403, "Error")
	data = call("approver", "POST", base+"/campaigns/"+id+"/approve", map[string]any{"revision": c.Revision}, 200, "Campaign")
	if e = json.Unmarshal(data, &c); e != nil {
		t.Fatal(e)
	}
	approvals, err := l.db.ListCampaignApprovals(l.ctx, l.org, id, 100, 0)
	if err != nil || len(approvals) != 1 {
		t.Fatalf("load API revocation test approval: count=%d err=%v", len(approvals), err)
	}
	revokePath := base + "/campaigns/" + id + "/approvals/" + approvals[0].ID + "/revoke"
	revokeInput := map[string]any{"revision": c.Revision, "reason": "review withdrawn"}
	call("operator", "POST", revokePath, revokeInput, 403, "Error")
	call("approver", "POST", revokePath, revokeInput, 200, "Campaign")
	for _, suffix := range []struct{ path, schema string }{{"/campaigns", "CampaignPage"}, {"/campaigns/" + id + "/targets", "CampaignTargetPage"}, {"/campaigns/" + id + "/events", "CampaignEventPage"}, {"/campaigns/" + id + "/approvals", "CampaignApprovalPage"}, {"/concurrency-policy", "ConcurrencyPolicy"}} {
		call("viewer", "GET", base+suffix.path, nil, 200, suffix.schema)
	}
	call("operator", "PUT", base+"/concurrency-policy", map[string]any{"revision": 1, "limits": campaign.DefaultLimits()}, 403, "Error")
	call("viewer", "GET", "/v1/organizations/"+store.NewID()+"/campaigns/"+id, nil, 403, "Error")
}

func TestCampaignManualBudgetAndUnknownSiteHealth(t *testing.T) {
	l := newCampaignLab(t, 3)
	l.spec.ApprovalMode = "None"
	l.spec.Selection.ClusterIDs = l.spec.Selection.ClusterIDs[1:]
	manual := protocol.MaintenanceRequest{OperationID: store.NewID(), NodeName: "worker", NodeUID: "node-" + l.clusters[0], Action: protocol.ValidateOnly, Policy: l.spec.Policies[0].Policy}
	op, e := l.db.CreateNodeOperation(l.ctx, l.org, l.clusters[0], manual, l.hub, "operator", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = l.db.SyncNodeOperations(l.ctx, l.clusters[0], l.keys[0], store.NewID(), protocol.OperationSync{}, store.NewID()); e != nil {
		t.Fatal(e)
	}
	if _, e = l.db.Pool.Exec(l.ctx, "UPDATE node_operations SET expires_at=now()-interval '1 minute' WHERE id=$1", op.ID); e != nil {
		t.Fatal(e)
	}
	c := l.create()
	if len(l.tick().Operations) != 0 {
		t.Fatal("campaign bypassed offered manual reservation after expiry")
	}
	if e = l.db.CancelNodeOperation(l.ctx, l.org, l.clusters[0], op.ID, l.hub, "operator", store.NewID()); e != nil {
		t.Fatal(e)
	}
	if len(l.tick().Operations) != 0 {
		t.Fatal("cancel request released manual capacity")
	}
	l.finish(op.ID, "Cancelled", "CancelledByHub")
	if _, e = l.db.Pool.Exec(l.ctx, "UPDATE clusters SET observed_at=now()-interval '3 minutes' WHERE id=$1", l.clusters[0]); e != nil {
		t.Fatal(e)
	}
	if len(l.tick().Operations) != 0 {
		t.Fatal("unknown site health admitted work")
	}
	if _, e = l.db.Pool.Exec(l.ctx, "UPDATE clusters SET observed_at=now(),last_heartbeat_at=now() WHERE id=$1", l.clusters[0]); e != nil {
		t.Fatal(e)
	}
	if len(l.tick().Operations) != 1 {
		t.Fatal("recovered site remained blocked")
	}
	if l.get(c.ID).Progress.Active != 1 {
		t.Fatal("durable progress incorrect")
	}
}

func TestSiteCapacityIgnoresRetiredAndUnboundRegistrationHistory(t *testing.T) {
	l := newCampaignLab(t, 2)
	request := store.NewID()
	retiredClusterID := l.clusters[1]
	if err := l.db.SetMembership(l.ctx, l.org, "creator", "administrator", "creator", request); err != nil {
		t.Fatal(err)
	}
	recoveryPublic := l.operatorPrivateKeys[1].Public().(ed25519.PublicKey)
	if err := l.db.RevokeAgent(l.ctx, l.org, retiredClusterID, "creator", request); err != nil {
		t.Fatal(err)
	}
	retirement, err := l.db.InitiateRegistrationRetirement(
		l.ctx, l.org, retiredClusterID, "kube-"+retiredClusterID,
		protocol.KeyID(recoveryPublic), "retire stale test registration", "creator", request,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.ApproveRegistrationRetirement(l.ctx, l.org, retiredClusterID, retirement.ID, "independent-approver", request); err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE clusters SET last_heartbeat_at=now()-interval '3 minutes',observed_at=now()-interval '3 minutes' WHERE id=$1`, retiredClusterID); err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE nodes SET inventory=jsonb_set(inventory,'{ready}','false'::jsonb) WHERE cluster_id=$1`, retiredClusterID); err != nil {
		t.Fatal(err)
	}

	var fleetID, siteID string
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT fleet_id,site_id FROM clusters WHERE id=$1`, l.clusters[0]).Scan(&fleetID, &siteID); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"never-bound-placeholder", "abandoned-placeholder"} {
		cluster, createErr := l.db.CreateCluster(l.ctx, store.Cluster{
			OrganizationID: l.org, FleetID: fleetID, SiteID: siteID, Name: name, Provider: "self-managed",
		}, "creator", store.NewID())
		if createErr != nil {
			t.Fatal(createErr)
		}
		if name == "abandoned-placeholder" {
			if _, createErr = l.db.AbandonNeverEnrolledRegistration(l.ctx, l.org, cluster.ID, "creator", "creator", store.NewID(), "unused qualification registration"); createErr != nil {
				t.Fatal(createErr)
			}
		}
	}

	l.spec.ApprovalMode = "None"
	l.spec.Selection.ClusterIDs = []string{l.clusters[0]}
	l.spec.Policies = l.spec.Policies[:1]
	c := l.create()
	result := l.tick()
	if len(result.Operations) != 1 || l.get(c.ID).Progress.Active != 1 {
		t.Fatalf("historical retired/unbound rows blocked healthy cluster admission: operations=%d campaign=%+v", len(result.Operations), l.get(c.ID).Progress)
	}
}

func TestSiteCapacityStillFailsClosedForStaleEnrolledSibling(t *testing.T) {
	l := newCampaignLab(t, 2)
	if _, err := l.db.Pool.Exec(l.ctx, `UPDATE clusters SET last_heartbeat_at=now()-interval '3 minutes',observed_at=now()-interval '3 minutes' WHERE id=$1`, l.clusters[1]); err != nil {
		t.Fatal(err)
	}
	l.spec.ApprovalMode = "None"
	l.spec.Selection.ClusterIDs = []string{l.clusters[0]}
	l.spec.Policies = l.spec.Policies[:1]
	c := l.create()
	if result := l.tick(); len(result.Operations) != 0 || l.get(c.ID).Progress.Active != 0 {
		t.Fatalf("stale enrolled sibling did not fail closed: operations=%d campaign=%+v", len(result.Operations), l.get(c.ID).Progress)
	}
}

func TestCampaignScopeBudgetsAndAtomicRollback(t *testing.T) {
	l := newCampaignLab(t, 3)
	l.spec.ApprovalMode = "None"
	l.spec.Stages[0].Count = 3
	l.spec.Stages[0].BatchSize = 3
	limits := campaign.Limits{Organization: 3, Fleet: 3, Site: 3, Zone: 3, Cluster: 1, Node: 1, MaxUnavailablePerSite: 3}
	l.spec.Limits = limits
	// Inject a database failure after command/reservation insertion to prove admission atomicity.
	if _, e := l.db.Pool.Exec(l.ctx, `CREATE FUNCTION fail_admission() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state='Active' THEN RAISE EXCEPTION 'injected admission failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fail_admission BEFORE UPDATE ON campaign_targets FOR EACH ROW EXECUTE FUNCTION fail_admission()`); e != nil {
		t.Fatal(e)
	}
	c := l.create()
	if _, e := l.db.ScheduleOnce(l.ctx, l.hub, "fault-test", 0); e == nil {
		t.Fatal("injected failure did not roll back")
	}
	var commands, reservations int
	if e := l.db.Pool.QueryRow(l.ctx, "SELECT (SELECT count(*) FROM node_operations WHERE campaign_id=$1),(SELECT count(*) FROM operation_reservations WHERE campaign_id=$1)", c.ID).Scan(&commands, &reservations); e != nil {
		t.Fatal(e)
	}
	if commands != 0 || reservations != 0 {
		t.Fatal("partial admission committed")
	}
	if _, e := l.db.Pool.Exec(l.ctx, "DROP TRIGGER fail_admission ON campaign_targets"); e != nil {
		t.Fatal(e)
	}
	limits.Fleet = 1
	p, e := l.db.SetConcurrencyPolicy(l.ctx, l.org, 1, limits, "admin", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	staleLimits := limits
	staleLimits.Fleet = 2
	if _, e = l.db.SetConcurrencyPolicy(l.ctx, l.org, 1, staleLimits, "admin", store.NewID()); !errors.Is(e, store.ErrConflict) {
		t.Fatalf("stale concurrency-policy revision was not rejected: %v", e)
	}
	persisted, e := l.db.GetConcurrencyPolicy(l.ctx, l.org)
	if e != nil || persisted.Revision != p.Revision || persisted.Limits != limits {
		t.Fatalf("stale update changed the policy: got=%+v err=%v, want=%+v", persisted, e, p)
	}
	var policyAuditCount int
	if e = l.db.Pool.QueryRow(l.ctx, "SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='concurrency.updated'", l.org).Scan(&policyAuditCount); e != nil || policyAuditCount != 1 {
		t.Fatalf("policy update audit count=%d err=%v; want one committed update", policyAuditCount, e)
	}
	if len(l.tick().Operations) != 1 {
		t.Fatal("fleet budget did not admit one")
	}
	limits.Fleet = 3
	limits.Site = 1
	p, e = l.db.SetConcurrencyPolicy(l.ctx, l.org, p.Revision, limits, "admin", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	if len(l.tick().Operations) != 0 {
		t.Fatal("site budget bypassed")
	}
	limits.Site = 3
	limits.MaxUnavailablePerSite = 1
	p, e = l.db.SetConcurrencyPolicy(l.ctx, l.org, p.Revision, limits, "admin", store.NewID())
	if e != nil {
		t.Fatal(e)
	}
	if len(l.tick().Operations) != 0 {
		t.Fatal("site availability bypassed")
	}
	limits.MaxUnavailablePerSite = 3
	if _, e = l.db.SetConcurrencyPolicy(l.ctx, l.org, p.Revision, limits, "admin", store.NewID()); e != nil {
		t.Fatal(e)
	}
	if len(l.tick().Operations) != 2 {
		t.Fatal("expanded budgets did not admit remaining targets")
	}
	if l.get(c.ID).Progress.Active != 3 {
		t.Fatal("active reservations lost")
	}
}

func TestCampaignZoneConcurrencyUsesFreshTargetTopology(t *testing.T) {
	for _, test := range []struct {
		name         string
		zones        []string
		organization int
		campaign     int
		wantActions  int
	}{
		{name: "distinct zones", zones: []string{"zone-a", "zone-b", "zone-c"}, organization: 1, campaign: 1, wantActions: 3},
		{name: "same zone", zones: []string{"zone-a", "zone-a", "zone-a"}, organization: 1, campaign: 1, wantActions: 1},
		{name: "unknown zone is wildcard", zones: []string{"", "", ""}, organization: 1, campaign: 1, wantActions: 1},
		{name: "organization zone budget", zones: []string{"zone-a", "zone-a", "zone-a"}, organization: 1, campaign: 3, wantActions: 1},
		{name: "campaign zone budget", zones: []string{"zone-a", "zone-a", "zone-a"}, organization: 3, campaign: 1, wantActions: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newCampaignLab(t, 3)
			l.spec.ApprovalMode = "None"
			l.spec.Stages[0].Count = 3
			l.spec.Stages[0].BatchSize = 3
			limits := campaign.Limits{Organization: 3, Fleet: 3, Site: 3, Zone: test.organization, Cluster: 1, Node: 1, MaxUnavailablePerSite: 3}
			l.spec.Limits = limits
			l.spec.Limits.Zone = test.campaign
			if _, err := l.db.SetConcurrencyPolicy(l.ctx, l.org, 1, limits, "admin", store.NewID()); err != nil {
				t.Fatal(err)
			}
			for i, clusterID := range l.clusters {
				if _, err := l.db.Pool.Exec(l.ctx, `UPDATE nodes SET inventory=jsonb_set(inventory,'{zone}',to_jsonb($2::text),true) WHERE cluster_id=$1`, clusterID, test.zones[i]); err != nil {
					t.Fatal(err)
				}
			}
			campaignRecord := l.create()
			result := l.tick()
			if len(result.Operations) != test.wantActions {
				t.Fatalf("scheduler issued %d operations, want %d (operations=%v campaignLimits=%+v)", len(result.Operations), test.wantActions, result.Operations, campaignRecord.Spec.Limits)
			}
		})
	}
}

func TestUpgradeCampaignSnapshotsExactFreshPlanDigestAcrossClusters(t *testing.T) {
	l := newCampaignLab(t, 2)
	now := time.Now().UTC()
	plan := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "ubuntu-workers", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID:    "kordex.os-upgrade.debian.v2",
		ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest:       strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	l.spec.Action = protocol.UpgradePackages
	for i, clusterID := range l.clusters {
		policy := protocol.PolicyReference{Name: "ubuntu-workers", UID: "policy-" + clusterID, Generation: 1}
		l.spec.Policies[i] = campaign.PolicyBinding{ClusterID: clusterID, Policy: policy, PlanDigest: digest}
		catalog := &protocol.MaintenancePolicyCatalog{
			ObservedAt:   now,
			Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: false},
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
				AllowedActions: []string{protocol.UpgradePackages},
				Upgrade:        &plan, UpgradePlanDigest: digest,
			}},
		}
		report := protocol.Report{
			ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
			Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, OSImage: "Ubuntu 24.04 LTS", Ready: true, Labels: map[string]string{"pool": "worker"}}},
			PolicyCatalog: catalog,
		}
		if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[i], store.NewID(), report); err != nil {
			t.Fatalf("publish fresh upgrade catalog for cluster %s: %v", clusterID, err)
		}
	}
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if preview.BlockedCount != 2 || preview.Nodes[0].Reason != "LocalUpgradeExecutorUnavailable" {
		t.Fatalf("campaign did not fail closed for disabled local executor: %+v", preview.Nodes)
	}
	for i, clusterID := range l.clusters {
		catalog := &protocol.MaintenancePolicyCatalog{
			ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: true},
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy: l.spec.Policies[i].Policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
				AllowedActions: []string{protocol.UpgradePackages},
				Upgrade:        &plan, UpgradePlanDigest: digest,
			}},
		}
		report := protocol.Report{ClusterUID: "kube-" + clusterID, Version: 3, ObservedAt: now.Add(time.Second), KubernetesVersion: "v1.37.0", Nodes: []protocol.Node{{Name: "worker", UID: "node-" + clusterID, OSImage: "Ubuntu 24.04 LTS", Ready: true, Labels: map[string]string{"pool": "worker"}}}, PolicyCatalog: catalog}
		if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[i], store.NewID(), report); err != nil {
			t.Fatalf("publish enabled executor capability for cluster %s: %v", clusterID, err)
		}
	}
	campaignRecord, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	campaignRecord, err = l.db.StartCampaign(l.ctx, l.org, campaignRecord.ID, campaignRecord.Revision, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if campaignRecord.Progress.Total != 2 {
		t.Fatalf("snapshotted %d upgrade targets, want 2", campaignRecord.Progress.Total)
	}
	var count int
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT count(*) FROM campaign_targets WHERE campaign_id=$1 AND snapshot->>'planDigest'=$2", campaignRecord.ID, digest).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("%d targets retained the exact upgrade plan digest, want 2", count)
	}
}

func TestUpgradeFleetCampaignSnapshotsOnPremAirGappedAndGKEHostTargetsTogether(t *testing.T) {
	l := newCampaignLab(t, 3)
	now := time.Now().UTC()
	selfManagedPlan := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "ubuntu-workers", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID:    "kordex.os-upgrade.debian.v2",
		ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest:       strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	selfManagedDigest, err := selfManagedPlan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	gkeClusterID := l.clusters[1]
	airGappedClusterID := l.clusters[2]
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE clusters SET provider='gke' WHERE id=$1`, gkeClusterID); err != nil {
		t.Fatal(err)
	}
	gkePlan := protocol.ProviderNodeUpgradePlan{
		SchemaVersion: 2, Provider: "gke",
		Resource:      "projects/test-project/locations/us-central1-a/clusters/cluster-1/nodePools/default-pool",
		TargetVersion: "1.37.1-gke.100", MaxSurge: 1, Timeout: 5 * time.Minute,
	}
	gkeDigest, err := gkePlan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	// An air-gapped, self-managed Amazon Linux 2023 cluster uses the
	// provider-neutral, digest-pinned host executor. Its OS image does not imply
	// an AWS API adapter or change campaign semantics.
	airGappedHostPlan := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "amazon-linux-airgapped", OSFamily: "rhel", OSID: "amzn", OSMajor: "2023", OSMinor: "", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID:    "kordex.os-upgrade.rhel.v1",
		ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("d", 64),
		PlaybookDigest:       strings.Repeat("e", 64), CollectionsDigest: strings.Repeat("f", 64),
		Packages: []protocol.PackagePin{{Name: "openssl-libs", Version: "1:3.0.7-27.amzn2023.0.1"}},
		Channel:  "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	airGappedHostDigest, err := airGappedHostPlan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	l.spec.Action = campaign.UpgradeFleet
	l.spec.Policies[0].Policy = protocol.PolicyReference{Name: "ubuntu-workers", UID: "policy-self-managed", Generation: 1}
	l.spec.Policies[1].Policy = protocol.PolicyReference{Name: "gke-workers", UID: "policy-gke", Generation: 1}
	l.spec.Policies[2].Policy = protocol.PolicyReference{Name: "amazon-linux-airgapped", UID: "policy-airgapped-host", Generation: 1}

	selfManagedCatalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy:         l.spec.Policies[0].Policy,
			NodeSelector:   metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.UpgradePackages},
			Upgrade:        &selfManagedPlan, UpgradePlanDigest: selfManagedDigest,
		}},
	}
	selfManagedReport := protocol.Report{
		ClusterUID: "kube-" + l.clusters[0], Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + l.clusters[0], OSImage: "Ubuntu 24.04 LTS", Ready: true, Labels: map[string]string{"pool": "worker"}}},
		PolicyCatalog: selfManagedCatalog,
	}
	if err = l.db.AcceptReport(l.ctx, l.clusters[0], l.keys[0], store.NewID(), selfManagedReport); err != nil {
		t.Fatalf("publish self-managed capability and plan: %v", err)
	}
	gkeCatalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, GKENodePoolUpgrade: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy:         l.spec.Policies[1].Policy,
			NodeSelector:   metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.UpgradePackages, protocol.UpgradeNodePool},
			// The GKE policy exposes both adapters. Its COS node cannot match
			// this host plan, so UpgradeFleet must choose the provider plan and
			// bind that plan's digest into the target snapshot.
			Upgrade: &selfManagedPlan, UpgradePlanDigest: selfManagedDigest,
			ProviderUpgrade: &gkePlan, ProviderPlanDigest: gkeDigest,
		}},
	}
	gkeNode := protocol.Node{
		Name: "worker", UID: "node-" + gkeClusterID, Ready: true, Zone: "us-central1-a", OSImage: "Container-Optimized OS from Google",
		ProviderID: "gce://test-project/us-central1-a/instance-1",
		Labels:     map[string]string{"pool": "worker", "cloud.google.com/gke-nodepool": "default-pool", "topology.kubernetes.io/zone": "us-central1-a"},
	}
	gkeReport := protocol.Report{
		ClusterUID: "kube-" + gkeClusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.36.4-gke.100",
		Nodes: []protocol.Node{gkeNode}, PolicyCatalog: gkeCatalog,
	}
	if err = l.db.AcceptReport(l.ctx, gkeClusterID, l.keys[1], store.NewID(), gkeReport); err != nil {
		t.Fatalf("publish GKE capability and plan: %v", err)
	}
	airGappedCatalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy:         l.spec.Policies[2].Policy,
			NodeSelector:   metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.UpgradePackages},
			Upgrade:        &airGappedHostPlan, UpgradePlanDigest: airGappedHostDigest,
		}},
	}
	airGappedReport := protocol.Report{
		ClusterUID: "kube-" + airGappedClusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes: []protocol.Node{{
			Name: "worker", UID: "node-" + airGappedClusterID, OSImage: "Amazon Linux 2023.7.20251020", Ready: true,
			Labels: map[string]string{"pool": "worker", "kordex.local/network-profile": "air-gapped"},
		}}, PolicyCatalog: airGappedCatalog,
	}
	if err = l.db.AcceptReport(l.ctx, airGappedClusterID, l.keys[2], store.NewID(), airGappedReport); err != nil {
		t.Fatalf("publish air-gapped host executor capability and plan: %v", err)
	}

	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.StartAllowed || preview.BlockedCount != 0 || len(preview.Targets) != 3 {
		t.Fatalf("mixed on-prem/GKE/air-gapped host campaign was not admitted: %+v", preview)
	}
	actions := make(map[string]string, len(preview.Targets))
	for _, target := range preview.Targets {
		actions[target.ClusterID] = target.Action
	}
	if actions[l.clusters[0]] != protocol.UpgradePackages || actions[gkeClusterID] != protocol.UpgradeNodePool || actions[airGappedClusterID] != protocol.UpgradePackages {
		t.Fatalf("campaign did not select the local executor per target: %#v", actions)
	}

	record, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	record, err = l.db.StartCampaign(l.ctx, l.org, record.ID, record.Revision, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if record.Progress.Total != 3 {
		t.Fatalf("snapshotted %d mixed upgrade targets, want 3", record.Progress.Total)
	}
	rows, err := l.db.Pool.Query(l.ctx, `SELECT cluster_id, snapshot->>'action', snapshot->>'planDigest' FROM campaign_targets WHERE campaign_id=$1`, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	snapshots := make(map[string][2]string)
	for rows.Next() {
		var clusterID, action, digest string
		if err = rows.Scan(&clusterID, &action, &digest); err != nil {
			t.Fatal(err)
		}
		snapshots[clusterID] = [2]string{action, digest}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if snapshots[l.clusters[0]] != [2]string{protocol.UpgradePackages, selfManagedDigest} || snapshots[gkeClusterID] != [2]string{protocol.UpgradeNodePool, gkeDigest} || snapshots[airGappedClusterID] != [2]string{protocol.UpgradePackages, airGappedHostDigest} {
		t.Fatalf("immutable mixed executor snapshot lost action or exact plan digest: %#v", snapshots)
	}

	// The campaign scheduler must preserve the immutable per-target executor
	// decision when it turns staged targets into signed operations. Preview and
	// snapshot assertions alone would miss a dispatch regression that sends the
	// campaign-level UpgradeFleet marker to a cluster.
	want := map[string][2]string{
		l.clusters[0]:      {protocol.UpgradePackages, selfManagedDigest},
		gkeClusterID:       {protocol.UpgradeNodePool, gkeDigest},
		airGappedClusterID: {protocol.UpgradePackages, airGappedHostDigest},
	}
	issued := make(map[string]bool, len(want))
	for len(issued) < len(want) {
		record = l.control(l.get(record.ID), "approve", "independent-reviewer", "approver")
		scheduled := l.tick()
		if len(scheduled.Operations) != 1 {
			t.Fatalf("mixed campaign stage admitted %d operations, want one: result=%+v campaign=%+v", len(scheduled.Operations), scheduled, l.get(record.ID))
		}
		operations, listErr := l.db.ListCampaignOperations(l.ctx, l.org, record.ID, 100, 0)
		if listErr != nil {
			t.Fatal(listErr)
		}
		var found *store.NodeOperation
		for i := range operations {
			if operations[i].ID == scheduled.Operations[0] {
				found = &operations[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("scheduler returned operation %s absent from campaign history", scheduled.Operations[0])
		}
		wantAction, exists := want[found.ClusterID]
		if !exists || issued[found.ClusterID] {
			t.Fatalf("scheduler issued an unexpected or duplicate mixed target: cluster=%s operation=%+v", found.ClusterID, found.Request)
		}
		if found.Request.Action != wantAction[0] || found.Request.PlanDigest != wantAction[1] {
			t.Fatalf("scheduler changed the target's pinned executor: cluster=%s got action=%s digest=%s want=%v", found.ClusterID, found.Request.Action, found.Request.PlanDigest, wantAction)
		}
		if found.Command.Authorization == "" || found.Command.Signature == "" {
			t.Fatalf("scheduler did not sign the mixed target operation: %+v", found.Command)
		}
		issued[found.ClusterID] = true
		l.finish(found.ID, "Succeeded", "Verified")
		l.tick() // Persist completion and advance to the next approval gate.
	}
}

func TestGKECampaignRequiresFreshLocalProviderCapability(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	if _, err := l.db.Pool.Exec(l.ctx, `UPDATE clusters SET provider='gke' WHERE id=$1`, clusterID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	plan := protocol.ProviderNodeUpgradePlan{SchemaVersion: 2, Provider: "gke", Resource: "projects/test-project/locations/us-central1-a/clusters/cluster-0/nodePools/default-pool", TargetVersion: "1.36.4-gke.100", MaxSurge: 1, Timeout: 5 * time.Minute}
	digest, err := plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.PolicyReference{Name: "gke-workers", UID: "policy-gke", Generation: 1}
	l.spec.Action = protocol.UpgradeNodePool
	l.spec.Policies = []campaign.PolicyBinding{{ClusterID: clusterID, Policy: policy, PlanDigest: digest}}
	node := protocol.Node{Name: "worker", UID: "node-" + clusterID, Ready: true, Zone: "us-central1-a", ProviderID: "gce://test-project/us-central1-a/instance-1", Labels: map[string]string{"pool": "worker", "cloud.google.com/gke-nodepool": "default-pool", "topology.kubernetes.io/zone": "us-central1-a"}}
	publish := func(version int64, enabled bool) {
		catalog := &protocol.MaintenancePolicyCatalog{ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, GKENodePoolUpgrade: enabled}, Items: []protocol.MaintenancePolicyCatalogEntry{{Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}}, AllowedActions: []string{protocol.UpgradeNodePool}, ProviderUpgrade: &plan, ProviderPlanDigest: digest}}}
		report := protocol.Report{ClusterUID: "kube-" + clusterID, Version: version, ObservedAt: now, KubernetesVersion: "v1.36.4-gke.100", Nodes: []protocol.Node{node}, PolicyCatalog: catalog}
		if publishErr := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); publishErr != nil {
			t.Fatalf("publish GKE report: %v", publishErr)
		}
	}
	publish(2, false)
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if preview.BlockedCount != 1 || len(preview.Nodes) != 1 || preview.Nodes[0].Reason != "LocalGKENodePoolAdapterUnavailable" {
		t.Fatalf("campaign should be blocked by disabled local GKE adapter: %+v", preview.Nodes)
	}
	publish(3, true)
	preview, err = l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.StartAllowed || len(preview.Targets) != 1 {
		t.Fatalf("fresh enabled GKE capability should admit one pool target: %+v", preview)
	}
}

func TestUpgradeCampaignPausesWhenAdmissionCatalogTurnsStale(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	now := time.Now().UTC()
	plan := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "ubuntu-workers", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID:    "kordex.os-upgrade.debian.v2",
		ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest:       strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.PolicyReference{Name: "ubuntu-workers", UID: "policy-" + clusterID, Generation: 1}
	l.spec.Action = protocol.UpgradePackages
	l.spec.Policies[0] = campaign.PolicyBinding{ClusterID: clusterID, Policy: policy, PlanDigest: digest}
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.UpgradePackages},
			Upgrade:        &plan, UpgradePlanDigest: digest,
		}},
	}
	report := protocol.Report{
		ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, OSImage: "Ubuntu 24.04 LTS", Ready: true, Labels: map[string]string{"pool": "worker"}}},
		PolicyCatalog: catalog,
	}
	if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	c := l.create()
	c = l.control(c, "approve", "reviewer", "approver")
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE clusters SET maintenance_policy_catalog_observed_at=now()-interval '2 minutes' WHERE id=$1`, clusterID); err != nil {
		t.Fatal(err)
	}
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("stale admission evidence issued operations: %v", result.Operations)
	}
	updated := l.get(c.ID)
	if updated.Phase != "Paused" || updated.Reason != "PolicyCatalogStaleAtAdmission" {
		t.Fatalf("campaign did not pause on stale upgrade catalog: phase=%s reason=%s", updated.Phase, updated.Reason)
	}
	var operations int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM node_operations WHERE campaign_id=$1`, c.ID).Scan(&operations); err != nil {
		t.Fatal(err)
	}
	if operations != 0 {
		t.Fatalf("created %d operation(s) after upgrade evidence went stale", operations)
	}
}

func TestUpgradeCampaignPausesWhenNodeOSChangesBeforeAdmission(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	now := time.Now().UTC()
	plan := protocol.UpgradePolicy{
		SchemaVersion: 1, ID: "ubuntu-workers", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04", ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1,
		PlaybookCatalogID: "kordex.os-upgrade.debian.v2", ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64),
		PlaybookDigest: strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
		Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
		ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
	}
	digest, err := plan.Digest()
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.PolicyReference{Name: "ubuntu-workers", UID: "policy-" + clusterID, Generation: 1}
	l.spec.Action = protocol.UpgradePackages
	l.spec.Policies[0] = campaign.PolicyBinding{ClusterID: clusterID, Policy: policy, PlanDigest: digest}
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, HostUpgrades: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions: []string{protocol.UpgradePackages},
			Upgrade:        &plan, UpgradePlanDigest: digest,
		}},
	}
	report := protocol.Report{
		ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, OSImage: "Ubuntu 24.04 LTS", Ready: true, Labels: map[string]string{"pool": "worker"}}},
		PolicyCatalog: catalog,
	}
	if err = l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	c := l.create()
	c = l.control(c, "approve", "reviewer", "approver")
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE nodes SET inventory=jsonb_set(inventory,'{osImage}',to_jsonb('Container-Optimized OS from Google'::text)) WHERE cluster_id=$1`, clusterID); err != nil {
		t.Fatal(err)
	}
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("scheduler issued a host-upgrade operation after the node OS changed: %v", result.Operations)
	}
	updated := l.get(c.ID)
	if updated.Phase != "Paused" || updated.Reason != "UpgradePlanOSIdentityMismatchAtAdmission" {
		t.Fatalf("campaign did not pause on changed host OS: phase=%s reason=%s", updated.Phase, updated.Reason)
	}
}

func TestCampaignPausesWhenPolicySelectorNoLongerMatchesAtAdmission(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	c := l.create()
	c = l.control(c, "approve", "reviewer", "approver")
	now := time.Now().UTC()
	policy := l.spec.Policies[0].Policy
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt:   now,
		Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "other"}},
			AllowedActions: []string{protocol.ValidateOnly, protocol.DrainAndVerify, protocol.UpgradePackages, protocol.UpgradeNodePool},
		}},
	}
	report := protocol.Report{
		ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, Ready: true, Zone: "zone-0", Labels: map[string]string{"pool": "worker"}}},
		PolicyCatalog: catalog,
	}
	if err := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("scheduler issued an operation after policy target mismatch: %v", result.Operations)
	}
	updated := l.get(c.ID)
	if updated.Phase != "Paused" || updated.Reason != "UpgradeTargetPolicyMismatchAtAdmission" {
		t.Fatalf("campaign did not pause on policy selector mismatch: phase=%s reason=%s", updated.Phase, updated.Reason)
	}
}

func TestCampaignPausesWhenTargetIsProtectedByPolicy(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	c := l.create()
	c = l.control(c, "approve", "reviewer", "approver")
	now := time.Now().UTC()
	policy := l.spec.Policies[0].Policy
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt: now,
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy:                policy,
			NodeSelector:          metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			ProtectedNodeSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
			AllowedActions:        []string{protocol.ValidateOnly, protocol.DrainAndVerify, protocol.UpgradePackages, protocol.UpgradeNodePool},
		}},
	}
	report := protocol.Report{
		ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0",
		Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, Ready: true, Zone: "zone-0", Labels: map[string]string{"pool": "worker"}}},
		PolicyCatalog: catalog,
	}
	if err := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("scheduler issued an operation for a protected target: %v", result.Operations)
	}
	updated := l.get(c.ID)
	if updated.Phase != "Paused" || updated.Reason != "ProtectedNodeAtAdmission" {
		t.Fatalf("campaign did not pause on protected target: phase=%s reason=%s", updated.Phase, updated.Reason)
	}
}

func TestCampaignPausesWhenActionAllowlistChangesBeforeAdmission(t *testing.T) {
	l := newCampaignLab(t, 1)
	l.spec.Action = protocol.DrainAndVerify
	clusterID := l.clusters[0]
	now := time.Now().UTC()
	publish := func(version int64, allowedActions []string) {
		catalog := &protocol.MaintenancePolicyCatalog{
			ObservedAt:   now,
			Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy: l.spec.Policies[0].Policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
				AllowedActions: allowedActions,
			}},
		}
		report := protocol.Report{
			ClusterUID: "kube-" + clusterID, Version: version, ObservedAt: now.Add(time.Duration(version-2) * time.Second), KubernetesVersion: "v1.37.0",
			Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, Ready: true, Zone: "zone-0", Labels: map[string]string{"pool": "worker"}}},
			PolicyCatalog: catalog,
		}
		if err := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
			t.Fatal(err)
		}
	}
	publish(2, []string{protocol.DrainAndVerify})
	c := l.create()
	c = l.control(c, "approve", "reviewer", "approver")
	publish(3, []string{protocol.ValidateOnly})
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("scheduler issued a now-disallowed operation: %v", result.Operations)
	}
	updated := l.get(c.ID)
	if updated.Phase != "Paused" || updated.Reason != "PolicyActionNotAllowedAtAdmission" {
		t.Fatalf("campaign did not pause on changed action allowlist: phase=%s reason=%s", updated.Phase, updated.Reason)
	}
}

func TestDrainCampaignPreviewRequiresFreshNodeMaintenanceCapability(t *testing.T) {
	l := newCampaignLab(t, 1)
	l.spec.Action = protocol.DrainAndVerify
	clusterID := l.clusters[0]
	now := time.Now().UTC()
	policy := l.spec.Policies[0].Policy
	publish := func(version int64, ready bool) {
		catalog := &protocol.MaintenancePolicyCatalog{
			ObservedAt:   now,
			Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: ready},
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
				AllowedActions: []string{protocol.DrainAndVerify},
			}},
		}
		report := protocol.Report{
			ClusterUID: "kube-" + clusterID, Version: version, ObservedAt: now.Add(time.Duration(version-2) * time.Second), KubernetesVersion: "v1.37.0",
			Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, Ready: true, Zone: "zone-0", Labels: map[string]string{"pool": "worker"}}},
			PolicyCatalog: catalog,
		}
		if err := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
			t.Fatalf("publish node-maintenance capability: %v", err)
		}
	}
	publish(2, false)
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if preview.StartAllowed || preview.BlockedCount != 1 || preview.Nodes[0].Reason != "LocalOperatorRBACIncomplete" {
		t.Fatalf("drain preview did not block incomplete operator RBAC: %+v", preview)
	}
	publish(3, true)
	preview, err = l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.StartAllowed || preview.BlockedCount != 0 {
		t.Fatalf("fresh complete operator RBAC did not clear the capability block: %+v", preview)
	}
	campaignRecord := l.create()
	campaignRecord = l.control(campaignRecord, "approve", "reviewer", "approver")
	publish(4, false)
	result := l.tick()
	if len(result.Operations) != 0 {
		t.Fatalf("scheduler issued drain after operator RBAC readiness was withdrawn: %v", result.Operations)
	}
	campaignRecord = l.get(campaignRecord.ID)
	if campaignRecord.Phase != "Paused" || campaignRecord.Reason != "LocalOperatorRBACIncompleteAtAdmission" {
		t.Fatalf("campaign did not stop when node-maintenance RBAC changed: phase=%s reason=%s", campaignRecord.Phase, campaignRecord.Reason)
	}
}

func TestDrainCampaignPreviewBlocksLocalDataReportedBySpoke(t *testing.T) {
	l := newCampaignLab(t, 1)
	l.spec.Action = protocol.DrainAndVerify
	clusterID := l.clusters[0]
	now := time.Now().UTC()
	policy := l.spec.Policies[0].Policy
	publish := func(version int64, localData bool) {
		catalog := &protocol.MaintenancePolicyCatalog{
			ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy: policy, NodeSelector: metav1.LabelSelector{MatchLabels: map[string]string{"pool": "worker"}},
				AllowedActions: []string{protocol.DrainAndVerify},
			}},
		}
		blockers := []string{}
		nodeBlockers := []protocol.SafetyBlockerEvidence{}
		if localData {
			blockers = []string{"LocalOrPersistentDataPresent"}
			nodeBlockers = []protocol.SafetyBlockerEvidence{{Code: "LocalOrPersistentDataPresent", Category: "storage", Resource: "demo/web-0", Explanation: "pod uses node-local ephemeral storage"}}
		}
		inventory := &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", Summary: protocol.WorkloadInventorySummary{Pods: 1},
			StorageSystems: protocol.ClusterStorageSystems{RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"}, Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled"}},
			Nodes:          []protocol.NodeSafetyEvidence{{NodeName: "worker", NodeUID: "node-" + clusterID, StatelessOptIn: true, Ready: true, PodCount: 1, Pods: []protocol.NodePodEvidence{{Namespace: "demo", Name: "web-0", OwnerKind: "Deployment", OwnerName: "web", Ready: true, EmptyDirOrEphemeral: localData, Blockers: blockers}}, Blockers: nodeBlockers}},
		}
		report := protocol.Report{
			ClusterUID: "kube-" + clusterID, Version: version, ObservedAt: now.Add(time.Duration(version-2) * time.Second), KubernetesVersion: "v1.37.0",
			Nodes:         []protocol.Node{{Name: "worker", UID: "node-" + clusterID, Ready: true, Zone: "zone-0", Labels: map[string]string{"pool": "worker"}}},
			PolicyCatalog: catalog, WorkloadInventory: inventory,
		}
		if err := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
			t.Fatalf("publish workload safety evidence: %v", err)
		}
	}
	publish(2, true)
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if preview.StartAllowed || preview.BlockedCount != 1 || len(preview.Nodes) != 1 || preview.Nodes[0].Reason != "LocalOrPersistentDataPresent" {
		t.Fatalf("drain preview hid a local operator safety veto: %+v", preview)
	}
	publish(3, false)
	preview, err = l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.StartAllowed || preview.BlockedCount != 0 {
		t.Fatalf("fresh clear workload evidence did not permit preview: %+v", preview)
	}
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE clusters SET workload_inventory_observed_at=now()-interval '2 minutes' WHERE id=$1`, clusterID); err != nil {
		t.Fatal(err)
	}
	preview, err = l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if preview.StartAllowed || preview.BlockedCount != 1 || preview.Nodes[0].Reason != "WorkloadInventoryStale" {
		t.Fatalf("drain preview allowed stale workload safety evidence: %+v", preview)
	}
}

func TestCampaignPreviewMatchesStartWithoutPersistingTargets(t *testing.T) {
	l := newCampaignLab(t, 3)
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Targets) != 3 || len(preview.Nodes) != 3 || preview.BlockedCount != 0 || !preview.StartAllowed || preview.StageCounts[0] != 1 || preview.StageCounts[1] != 1 || preview.StageCounts[2] != 1 {
		t.Fatalf("unexpected preview assessments: targets=%d nodes=%d blocked=%d allowed=%t stages=%v", len(preview.Targets), len(preview.Nodes), preview.BlockedCount, preview.StartAllowed, preview.StageCounts)
	}
	var persisted int
	if err = l.db.Pool.QueryRow(l.ctx, "SELECT count(*) FROM campaign_targets").Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("read-only preview persisted %d campaign targets", persisted)
	}
	campaignRecord := l.create()
	if campaignRecord.SnapshotDigest != preview.SnapshotDigest || campaignRecord.Progress.Total != len(preview.Targets) {
		t.Fatalf("preview diverged from started campaign: preview=%s started=%s count=%d", preview.SnapshotDigest, campaignRecord.SnapshotDigest, campaignRecord.Progress.Total)
	}
}

func TestSiteSelectedCampaignPreviewMatchesImmutableStartSnapshot(t *testing.T) {
	l := newCampaignLab(t, 3)
	var siteID string
	if err := l.db.Pool.QueryRow(l.ctx, `SELECT site_id::text FROM clusters WHERE id=$1`, l.clusters[0]).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	spec := l.spec
	spec.Selection.ClusterIDs = nil
	spec.Selection.SiteIDs = []string{siteID}
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.StartAllowed || preview.BlockedCount != 0 || len(preview.Targets) != len(l.clusters) {
		t.Fatalf("site selection did not resolve all expected clusters: allowed=%t blocked=%d targets=%d", preview.StartAllowed, preview.BlockedCount, len(preview.Targets))
	}
	previewClusters := make(map[string]bool, len(preview.Targets))
	for _, target := range preview.Targets {
		if target.SiteID != siteID {
			t.Fatalf("site-scoped preview included target from site %s, want %s", target.SiteID, siteID)
		}
		previewClusters[target.ClusterID] = true
	}
	for _, clusterID := range l.clusters {
		if !previewClusters[clusterID] {
			t.Fatalf("site-scoped preview omitted registered cluster %s", clusterID)
		}
	}
	var persisted int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM campaign_targets`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("site-scoped preview persisted %d targets", persisted)
	}
	campaignRecord, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	campaignRecord, err = l.db.StartCampaign(l.ctx, l.org, campaignRecord.ID, campaignRecord.Revision, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if campaignRecord.SnapshotDigest != preview.SnapshotDigest || campaignRecord.Progress.Total != len(preview.Targets) {
		t.Fatalf("site-scoped start diverged from preview: previewDigest=%s startedDigest=%s targets=%d", preview.SnapshotDigest, campaignRecord.SnapshotDigest, campaignRecord.Progress.Total)
	}
	rows, err := l.db.Pool.Query(l.ctx, `SELECT cluster_id::text,site_id::text FROM campaign_targets WHERE campaign_id=$1`, campaignRecord.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	started := make(map[string]bool, len(previewClusters))
	for rows.Next() {
		var clusterID, startedSite string
		if err = rows.Scan(&clusterID, &startedSite); err != nil {
			t.Fatal(err)
		}
		if startedSite != siteID || !previewClusters[clusterID] {
			t.Fatalf("immutable site snapshot contains an unexpected target: cluster=%s site=%s", clusterID, startedSite)
		}
		started[clusterID] = true
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(started) != len(previewClusters) {
		t.Fatalf("started %d site targets, preview contained %d", len(started), len(previewClusters))
	}
}

func TestCampaignOperationsIncludeLiveClusterEvidence(t *testing.T) {
	l := newCampaignLab(t, 1)
	c := l.create()
	c = l.control(c, "approve", "reviewer", "approver")
	if result := l.tick(); len(result.Operations) != 1 {
		t.Fatalf("scheduler admitted %d operations, want one", len(result.Operations))
	}
	items, err := l.db.ListCampaignOperations(l.ctx, l.org, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Evidence == nil || !items[0].Evidence.InventoryFresh || !items[0].Evidence.AgentConnected || items[0].Evidence.InventoryObservedAt == nil || items[0].Evidence.AgentLastSeenAt == nil {
		t.Fatalf("fresh cluster evidence missing from operation: %+v", items)
	}
	if _, err = l.db.Pool.Exec(l.ctx, `UPDATE clusters SET observed_at=now()-interval '2 minutes',last_heartbeat_at=now()-interval '2 minutes' WHERE id=$1`, l.clusters[0]); err != nil {
		t.Fatal(err)
	}
	items, err = l.db.ListCampaignOperations(l.ctx, l.org, c.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Evidence == nil || items[0].Evidence.InventoryFresh || items[0].Evidence.AgentConnected {
		t.Fatalf("stale cluster evidence was reported as current: %+v", items)
	}
}

func TestCampaignPreviewReportsPerClusterMissingInventoryAndBlocksStart(t *testing.T) {
	l := newCampaignLab(t, 2)
	clusterID := l.clusters[0]
	report := protocol.Report{ClusterUID: "kube-" + clusterID, Version: 2, ObservedAt: time.Now(), KubernetesVersion: "v1.37.0"}
	if err := l.db.AcceptReport(l.ctx, clusterID, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	preview, err := l.db.PreviewCampaign(l.ctx, l.org, l.spec)
	if err != nil {
		t.Fatal(err)
	}
	if preview.StartAllowed || preview.BlockedCount != 1 || len(preview.Targets) != 1 {
		t.Fatalf("expected one eligible target and one blocker, got allowed=%t blocked=%d targets=%d", preview.StartAllowed, preview.BlockedCount, len(preview.Targets))
	}
	var found bool
	for _, node := range preview.Nodes {
		if node.ClusterID == clusterID {
			found = node.Blocking && node.Reason == "NoNodesReported"
		}
	}
	if !found {
		t.Fatalf("preview did not report missing inventory for cluster %s: %+v", clusterID, preview.Nodes)
	}
	campaignRecord, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.db.StartCampaign(l.ctx, l.org, campaignRecord.ID, campaignRecord.Revision, "creator", store.NewID()); !errors.Is(err, store.ErrStale) {
		t.Fatalf("campaign start error = %v, want stale inventory", err)
	}
}

func TestRejectedCampaignStartReturnsActionableReasonsAndAuditsDecision(t *testing.T) {
	l := newCampaignLab(t, 2)
	missingInventoryCluster := l.clusters[0]
	report := protocol.Report{ClusterUID: "kube-" + missingInventoryCluster, Version: 2, ObservedAt: time.Now(), KubernetesVersion: "v1.37.0"}
	if err := l.db.AcceptReport(l.ctx, missingInventoryCluster, l.keys[0], store.NewID(), report); err != nil {
		t.Fatal(err)
	}
	campaignRecord, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}

	const apiToken = "test-campaign-rejection-token-at-least-32-characters"
	handler := httpapi.New(l.db, apiToken, "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)))
	path := "/v1/organizations/" + l.org + "/campaigns/" + campaignRecord.ID + "/start"
	start := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fmt.Sprintf(`{"revision":%d}`, campaignRecord.Revision)))
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	response := start()
	if response.Code != http.StatusConflict {
		t.Fatalf("blocked campaign start status=%d body=%s, want 409", response.Code, response.Body.String())
	}
	var body struct {
		Error          string                `json:"error"`
		Decision       string                `json:"decision"`
		Reasons        []store.SafetyFinding `json:"reasons"`
		OmittedReasons int                   `json:"omittedReasons"`
		AuditRecorded  bool                  `json:"auditRecorded"`
		RequestID      string                `json:"requestId"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode structured rejection: %v body=%s", err, response.Body.String())
	}
	if body.Error != "stale_report" || body.Decision != "Rejected" || !body.AuditRecorded || len(body.RequestID) != 36 {
		t.Fatalf("incomplete rejection response: %+v", body)
	}
	if len(body.Reasons) != 1 || body.Reasons[0].Code != "NoNodesReported" || body.Reasons[0].ClusterID != missingInventoryCluster || body.Reasons[0].Explanation == "" || body.Reasons[0].Remediation == "" {
		t.Fatalf("rejection reasons are not actionable and preview-consistent: %+v", body.Reasons)
	}

	rows, err := l.db.Pool.Query(l.ctx, `SELECT metadata::text FROM audit_events WHERE organization_id=$1 AND action='campaign.start_rejected' AND resource_id=$2 AND actor='bootstrap-admin' ORDER BY id`, l.org, campaignRecord.ID)
	if err != nil {
		t.Fatal(err)
	}
	var auditCount int
	var metadataRaw string
	for rows.Next() {
		auditCount++
		if err = rows.Scan(&metadataRaw); err != nil {
			rows.Close()
			t.Fatal(err)
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if auditCount != 1 {
		t.Fatalf("rejected-start audit count=%d, want one", auditCount)
	}
	var chained bool
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT event_hash IS NOT NULL FROM audit_events WHERE organization_id=$1 AND action='campaign.start_rejected' AND resource_id=$2 AND actor='bootstrap-admin'`, l.org, campaignRecord.ID).Scan(&chained); err != nil || !chained {
		t.Fatalf("rejected-start audit was not chained: chained=%t err=%v", chained, err)
	}
	var metadata map[string]any
	if err = json.Unmarshal([]byte(metadataRaw), &metadata); err != nil {
		t.Fatalf("decode audit metadata: %v", err)
	}
	if metadata["decision"] != "Rejected" || metadata["started"] != false || metadata["executed"] != false || metadata["campaignPhase"] != "Draft" || metadata["requestedAction"] != string(l.spec.Action) || metadata["campaignRevision"] != float64(campaignRecord.Revision) {
		t.Fatalf("audit does not describe the rejected draft revision: %s", metadataRaw)
	}
	if metadata["correlationId"] != body.RequestID {
		t.Fatalf("audit correlation does not match response request ID: response=%q metadata=%s", body.RequestID, metadataRaw)
	}
	if _, ok := metadata["reasons"].([]any); !ok {
		t.Fatalf("audit reasons missing or malformed: %s", metadataRaw)
	}
	var phase string
	var targetCount, operationCount int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT phase FROM campaigns WHERE organization_id=$1 AND id=$2`, l.org, campaignRecord.ID).Scan(&phase); err != nil {
		t.Fatal(err)
	}
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM campaign_targets WHERE organization_id=$1 AND campaign_id=$2`, l.org, campaignRecord.ID).Scan(&targetCount); err != nil {
		t.Fatal(err)
	}
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM node_operations WHERE organization_id=$1 AND campaign_id=$2`, l.org, campaignRecord.ID).Scan(&operationCount); err != nil {
		t.Fatal(err)
	}
	if phase != "Draft" || targetCount != 0 || operationCount != 0 {
		t.Fatalf("rejected start changed execution state: phase=%s targets=%d operations=%d", phase, targetCount, operationCount)
	}

	// An identical retry within the bounded audit window remains denied but
	// does not append duplicate audit noise.
	retry := start()
	if retry.Code != http.StatusConflict || !strings.Contains(retry.Body.String(), `"auditRecorded":true`) {
		t.Fatalf("rejected retry did not remain denied and auditable: %d %s", retry.Code, retry.Body.String())
	}
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM audit_events WHERE organization_id=$1 AND action='campaign.start_rejected' AND resource_id=$2 AND actor='bootstrap-admin'`, l.org, campaignRecord.ID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("duplicate rejected-start audit count=%d err=%v, want one", auditCount, err)
	}
}

func TestDisconnectedCampaignStartIsDeniedAndAudited(t *testing.T) {
	l := newCampaignLab(t, 1)
	clusterID := l.clusters[0]
	if _, err := l.db.Pool.Exec(l.ctx, `UPDATE clusters SET last_heartbeat_at=now()-interval '3 minutes',observed_at=now()-interval '3 minutes' WHERE id=$1`, clusterID); err != nil {
		t.Fatal(err)
	}
	campaignRecord, err := l.db.CreateCampaign(l.ctx, l.org, store.NewID(), l.spec, "creator", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	const apiToken = "test-disconnected-campaign-token-at-least-32-characters"
	handler := httpapi.New(l.db, apiToken, "Kordex", slog.New(slog.NewTextHandler(io.Discard, nil)))
	path := "/v1/organizations/" + l.org + "/campaigns/" + campaignRecord.ID + "/start"
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(fmt.Sprintf(`{"revision":%d}`, campaignRecord.Revision)))
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusConflict {
		t.Fatalf("disconnected campaign start status=%d body=%s, want 409", response.Code, response.Body.String())
	}
	var body struct {
		Error         string                `json:"error"`
		Decision      string                `json:"decision"`
		Reasons       []store.SafetyFinding `json:"reasons"`
		AuditRecorded bool                  `json:"auditRecorded"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode disconnected rejection: %v body=%s", err, response.Body.String())
	}
	if body.Error != "stale_report" || body.Decision != "Rejected" || !body.AuditRecorded {
		t.Fatalf("disconnected start was not clearly denied/audited: %+v", body)
	}
	var found bool
	for _, reason := range body.Reasons {
		if reason.Code == "ClusterInventoryStale" && reason.ClusterID == clusterID && reason.Explanation != "" && reason.Remediation != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("disconnected start did not explain stale cluster evidence: %+v", body.Reasons)
	}
	var metadataRaw string
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT metadata::text FROM audit_events WHERE organization_id=$1 AND action='campaign.start_rejected' AND resource_id=$2`, l.org, campaignRecord.ID).Scan(&metadataRaw); err != nil {
		t.Fatalf("rejected disconnected decision missing from audit: %v", err)
	}
	var metadata struct {
		Started  bool `json:"started"`
		Executed bool `json:"executed"`
		Evidence struct {
			StaleClusterIDs []string `json:"inventoryStaleClusterIds"`
		} `json:"evidence"`
	}
	if err = json.Unmarshal([]byte(metadataRaw), &metadata); err != nil {
		t.Fatalf("decode disconnected audit: %v", err)
	}
	if metadata.Started || metadata.Executed || len(metadata.Evidence.StaleClusterIDs) != 1 || metadata.Evidence.StaleClusterIDs[0] != clusterID {
		t.Fatalf("disconnected audit does not prove fail-closed decision: %s", metadataRaw)
	}
	var phase string
	var targetCount, operationCount int
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT phase FROM campaigns WHERE organization_id=$1 AND id=$2`, l.org, campaignRecord.ID).Scan(&phase); err != nil {
		t.Fatal(err)
	}
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM campaign_targets WHERE organization_id=$1 AND campaign_id=$2`, l.org, campaignRecord.ID).Scan(&targetCount); err != nil {
		t.Fatal(err)
	}
	if err = l.db.Pool.QueryRow(l.ctx, `SELECT count(*) FROM node_operations WHERE organization_id=$1 AND campaign_id=$2`, l.org, campaignRecord.ID).Scan(&operationCount); err != nil {
		t.Fatal(err)
	}
	if phase != "Draft" || targetCount != 0 || operationCount != 0 {
		t.Fatalf("disconnected rejection changed execution state: phase=%s targets=%d operations=%d", phase, targetCount, operationCount)
	}
}
