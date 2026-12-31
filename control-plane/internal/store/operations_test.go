package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

func TestDurableNodeOperationDelivery(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("database required")
		}
		t.Skip("disposable database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	requestID := store.NewID()
	org, err := db.CreateOrganization(ctx, "operations-"+store.NewID(), "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetMembership(ctx, org.ID, "test", "administrator", "test-fixture", store.NewID()); err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "lab", "local", "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "lab", "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "cluster", Provider: "self-managed"}, "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	managedSite, err := db.CreateSite(ctx, org.ID, "managed-site", "remote", "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	managedCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: managedSite.ID, Name: "managed-cluster", Provider: "eks"}, "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.RequestLabStop(ctx, org.ID, managedCluster.ID, "test", requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("managed cluster entered the self-managed lab lifecycle: %v", err)
	}
	enrollment, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(rand.Reader)
	e := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "test-kube-" + store.NewID(), Token: enrollment.Token, PublicKey: protocol.EncodeKey(agentPublic)}
	e.Proof = protocol.Proof(agentPrivate, protocol.EnrollmentMessage(e))
	if _, err = db.EnrollAgent(ctx, e, requestID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	policy := protocol.PolicyReference{Name: "safe-workers", UID: "policy-uid", Generation: 1}
	catalog := &protocol.MaintenancePolicyCatalog{ObservedAt: now, Items: []protocol.MaintenancePolicyCatalogEntry{{Policy: policy, AllowedActions: []string{protocol.ValidateOnly}}}}
	if err = db.AcceptReport(ctx, cluster.ID, protocol.KeyID(agentPublic), "inventory-nonce", protocol.Report{ClusterUID: e.ClusterUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.37.0", Nodes: []protocol.Node{{UID: "worker-uid", Name: "worker1", Ready: true}}, PolicyCatalog: catalog}); err != nil {
		t.Fatal(err)
	}
	identity, err := db.CheckAgent(ctx, cluster.ID, protocol.KeyID(agentPublic), "identity-snapshot-version-nonce")
	if err != nil || identity.SnapshotVersion != 1 {
		t.Fatalf("authenticated identity did not return the committed inventory version: version=%d err=%v", identity.SnapshotVersion, err)
	}
	hubPublic, hubPrivate, _ := ed25519.GenerateKey(rand.Reader)
	missingOperatorKey := protocol.MaintenanceRequest{OperationID: store.NewID(), NodeName: "worker1", NodeUID: "worker-uid", Policy: policy, Action: protocol.ValidateOnly}
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, missingOperatorKey, hubPrivate, "test", requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("maintenance admission proceeded without a pinned local Operator report signer: %v", err)
	}
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, cluster.ID, "test", "test", store.NewID(), operatorPublic); err != nil {
		t.Fatal(err)
	}
	// A signed K3s request with a valid local plan must still be rejected at
	// hub admission while the operator does not advertise a verified executor.
	k3sPolicy := protocol.K3sUpgradePolicy{
		SchemaVersion: 1, TargetVersion: "v1.37.1+k3s1",
		UpgradeImage: "ghcr.io/k3s-io/k3s-upgrade:v1.37.1-k3s1@sha256:" + strings.Repeat("a", 64),
		SUCNamespace: "system-upgrade", SUCControllerName: "system-upgrade-controller",
		SUCControllerUID: "11111111-1111-4111-8111-111111111111", SUCControllerImageDigest: "sha256:" + strings.Repeat("b", 64),
		Timeout: 30 * time.Minute,
	}
	k3sPlanDigest, err := k3sPolicy.Digest()
	if err != nil {
		t.Fatalf("prepare valid K3s admission plan: %v", err)
	}
	k3sCatalog := &protocol.MaintenancePolicyCatalog{ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true, K3sUpgrade: false}, Items: []protocol.MaintenancePolicyCatalogEntry{{
		Policy: policy, AllowedActions: []string{protocol.UpgradeK3s}, K3sUpgrade: &k3sPolicy, K3sUpgradePlanDigest: k3sPlanDigest,
	}}}
	k3sCatalogJSON, err := json.Marshal(k3sCatalog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET maintenance_policy_catalog=$2, maintenance_policy_catalog_observed_at=$3 WHERE id=$1`, cluster.ID, k3sCatalogJSON, now); err != nil {
		t.Fatal(err)
	}
	k3sRequest := protocol.MaintenanceRequest{
		OperationID: store.NewID(), NodeName: "worker1", NodeUID: "worker-uid", Policy: policy,
		Action: protocol.UpgradeK3s, PlanDigest: k3sPlanDigest,
		K3sTransition: &protocol.K3sUpgradeTransition{NodeRole: "agent", CurrentNodeVersion: "v1.37.0+k3s1", TargetVersion: "v1.37.1+k3s1", ControlPlaneVersions: []string{"v1.37.1+k3s1"}},
	}
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, k3sRequest, hubPrivate, "test", requestID); !errors.Is(err, store.ErrUpgradeAdmission) {
		t.Fatalf("hub admitted K3s mutation without a local executor capability: %v", err)
	} else {
		var admission *store.UpgradeAdmissionError
		if !errors.As(err, &admission) || admission.Reason != "LocalK3sAdapterUnavailableAtAdmission" {
			t.Fatalf("K3s request was rejected for an unexpected reason: %v", err)
		}
	}
	initialCatalogJSON, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE clusters SET maintenance_policy_catalog=$2, maintenance_policy_catalog_observed_at=$3 WHERE id=$1`, cluster.ID, initialCatalogJSON, now); err != nil {
		t.Fatal(err)
	}
	disallowed := protocol.MaintenanceRequest{OperationID: store.NewID(), NodeName: "worker1", NodeUID: "worker-uid", Policy: policy, Action: protocol.DrainAndVerify}
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, disallowed, hubPrivate, "test", requestID); !errors.Is(err, store.ErrUpgradeAdmission) {
		t.Fatalf("central admission allowed an action missing from the policy catalog: %v", err)
	}
	_, recoveryPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recoveryDigest, err := protocol.RegistrationRecoveryOperationDigest([]protocol.RegistrationRecoveryOperation{})
	if err != nil {
		t.Fatal(err)
	}
	recoveryEvidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: cluster.ID, NewClusterID: store.NewID(), ManagedClusterID: cluster.ID, ClusterUID: e.ClusterUID,
		LeaseResourceVersion: "recovery-test-rv", FencingGeneration: 0, OperationDigest: recoveryDigest, ObservedAt: time.Now().UTC(),
	}
	recoveryEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(recoveryEvidence, recoveryPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, recoveryEvidence, store.NewID()); err != nil {
		t.Fatalf("record recovery snapshot before maintenance race: %v", err)
	}
	initiator := "oidc:maintenance-recovery-race"
	pending, err := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, initiator, protocol.RecoveryModeIndependent, store.NewID())
	if err != nil {
		t.Fatalf("start recovery before maintenance admission: %v", err)
	}
	input := protocol.MaintenanceRequest{OperationID: store.NewID(), NodeName: "worker1", NodeUID: "worker-uid", Policy: protocol.PolicyReference{Name: "safe-workers", UID: "policy-uid", Generation: 1}, Action: protocol.ValidateOnly}
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, input, hubPrivate, "test", requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("maintenance admission proceeded while recovery held the cluster boundary: %v", err)
	}
	if err = db.CancelRegistrationRecovery(ctx, org.ID, cluster.ID, pending.ID, initiator, store.NewID(), nil); err != nil {
		t.Fatalf("pending recovery did not close before maintenance: %v", err)
	}
	if err = db.CancelRegistrationRecovery(ctx, org.ID, cluster.ID, pending.ID, initiator, store.NewID(), nil); err != nil {
		t.Fatalf("lost pending-cancellation response was not idempotent: %v", err)
	}
	_, competingPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	competingEvidence := recoveryEvidence
	competingEvidence.NewClusterID = store.NewID()
	competingEvidence.NewIdentityPublicKey = ""
	competingEvidence.NewIdentityKeyID = ""
	competingEvidence.NewIdentitySignature = ""
	competingEvidence, err = protocol.SignRegistrationRecoveryNewIdentity(competingEvidence, competingPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RecordRegistrationRecoveryEvidence(ctx, competingEvidence, store.NewID()); err != nil {
		t.Fatalf("record independent snapshot for concurrent admission test: %v", err)
	}
	beforeSnapshot, err := db.SchedulerSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	type raceResult struct {
		recovery store.RegistrationRecovery
		op       store.NodeOperation
		err      error
	}
	startRace := make(chan struct{})
	initiation := make(chan raceResult, 1)
	maintenance := make(chan raceResult, 1)
	go func() {
		<-startRace
		recovery, recoveryErr := db.InitiateRegistrationRecovery(ctx, org.ID, cluster.ID, "oidc:concurrent-recovery", protocol.RecoveryModeIndependent, store.NewID())
		initiation <- raceResult{recovery: recovery, err: recoveryErr}
	}()
	go func() {
		<-startRace
		operation, operationErr := db.CreateNodeOperation(ctx, org.ID, cluster.ID, input, hubPrivate, "test", requestID)
		maintenance <- raceResult{op: operation, err: operationErr}
	}()
	close(startRace)
	recoveryResult, operationResult := <-initiation, <-maintenance
	var op store.NodeOperation
	switch {
	case operationResult.err == nil && errors.Is(recoveryResult.err, store.ErrConflict):
		op = operationResult.op
	case errors.Is(operationResult.err, store.ErrConflict) && recoveryResult.err == nil:
		if err = db.CancelRegistrationRecovery(ctx, org.ID, cluster.ID, recoveryResult.recovery.ID, "oidc:concurrent-recovery", store.NewID(), nil); err != nil {
			t.Fatalf("close recovery winner after maintenance lost the cluster lock: %v", err)
		}
		op, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, input, hubPrivate, "test", requestID)
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("maintenance/recovery race had unsafe or unexplained outcomes: recovery=%v maintenance=%v", recoveryResult.err, operationResult.err)
	}
	snapshot, err := db.SchedulerSnapshot(ctx)
	if err != nil || snapshot.ActiveReservations != beforeSnapshot.ActiveReservations+1 {
		t.Fatalf("new active reservation snapshot = %+v, err=%v", snapshot, err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE operation_reservations SET created_at=now()-interval '91 seconds' WHERE operation_id=$1`, op.ID); err != nil {
		t.Fatal(err)
	}
	snapshot, err = db.SchedulerSnapshot(ctx)
	if err != nil || snapshot.ActiveReservations != beforeSnapshot.ActiveReservations+1 || snapshot.OldestReservationAge < 90 {
		t.Fatalf("aged active reservation snapshot = %+v, err=%v", snapshot, err)
	}
	spec, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	validateResponse := func(op store.NodeOperation) {
		t.Helper()
		encoded, err := json.Marshal(op)
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if err = json.Unmarshal(encoded, &value); err != nil {
			t.Fatal(err)
		}
		if err = spec.Components.Schemas["NodeOperation"].Value.VisitJSON(value); err != nil {
			t.Fatal(err)
		}
	}
	validateResponse(op)
	permit, err := protocol.DecodeMaintenance(op.Command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if err != nil || permit.ClusterUID != e.ClusterUID || permit.NodeUID != "worker-uid" {
		t.Fatalf("bad signed operation: %v", err)
	}
	for i := 0; i < 3; i++ {
		again, err := db.CreateNodeOperation(ctx, org.ID, cluster.ID, input, hubPrivate, "test", requestID)
		if err != nil || again.Command.Digest() != op.Command.Digest() {
			t.Fatal("idempotent create changed the signed command")
		}
	}
	conflicting := input
	conflicting.Action = protocol.DrainAndVerify
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, conflicting, hubPrivate, "test", requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatal("operation ID reused with different action")
	}
	second := input
	second.OperationID = store.NewID()
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, second, hubPrivate, "test", requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("cluster concurrency violated: %v", err)
	}
	first, err := db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "delivery-1", protocol.OperationSync{}, requestID)
	if err != nil || len(first.Commands) != 1 {
		t.Fatalf("command not delivered: %v", err)
	}
	repeated, err := db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "delivery-2", protocol.OperationSync{}, requestID)
	if err != nil || len(repeated.Commands) != 1 || repeated.Commands[0].Digest() != first.Commands[0].Digest() {
		t.Fatal("delivery retry changed identity")
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "delivery-2", protocol.OperationSync{}, requestID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("sync nonce replay accepted")
	}
	wrongAction := protocol.OperationReport{OperationID: op.ID, Sequence: 4, Phase: "Cordoning", Reason: "test"}
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Cordoning"} {
		wrongAction.Events = append(wrongAction.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: "test", Time: metav1.Now()})
	}
	wrongAction, err = protocol.SignOperationReport(wrongAction, op.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "wrong-action-phases", protocol.OperationSync{Reports: []protocol.OperationReport{wrongAction}}, requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("ValidateOnly operation accepted drain phases: %v", err)
	}
	status := protocol.OperationReport{OperationID: op.ID, Sequence: 1, Phase: "Pending", Reason: "RequestAccepted", Events: []protocol.PhaseEvent{{Sequence: 1, Phase: "Pending", Reason: "RequestAccepted", Time: metav1.Now()}}}
	future := status
	future.Events = append([]protocol.PhaseEvent(nil), status.Events...)
	future.Events[0].Time = metav1.NewTime(time.Now().Add(protocol.ClockSkew + time.Second))
	future, err = protocol.SignOperationReport(future, op.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "future-time", protocol.OperationSync{Reports: []protocol.OperationReport{future}}, requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("future-dated operation report was accepted: %v", err)
	}
	status, err = protocol.SignOperationReport(status, op.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "status-1", protocol.OperationSync{Reports: []protocol.OperationReport{status}}, requestID)
	if err != nil || ack.Acknowledged[op.ID] != 1 {
		t.Fatalf("status not acknowledged: %v", err)
	}
	// A later report cannot rewrite the already-audited prefix.
	tampered := status
	tampered.Events = append([]protocol.PhaseEvent(nil), status.Events...)
	tampered.Events[0].Reason = "changed-history"
	tampered.Events = append(tampered.Events, protocol.PhaseEvent{Sequence: 2, Phase: "Validating", Reason: "AuthorizationValidated", Time: metav1.Now()})
	tampered.Sequence = 2
	tampered.Phase = "Validating"
	tampered.Reason = "AuthorizationValidated"
	tampered.AgentAttestation = nil
	tampered, err = protocol.SignOperationReport(tampered, op.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "tamper", protocol.OperationSync{Reports: []protocol.OperationReport{tampered}}, requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatal("audited event history rewritten")
	}
	for _, phase := range []string{"Validating", "SafetyChecking", "Succeeded"} {
		status.Sequence++
		status.Phase = phase
		status.Reason = "Test" + phase
		status.Events = append(status.Events, protocol.PhaseEvent{Sequence: status.Sequence, Phase: phase, Reason: status.Reason, Time: metav1.Now()})
	}
	permit, err = protocol.DecodeMaintenance(op.Command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if err != nil {
		t.Fatal(err)
	}
	status.AgentAttestation = nil
	status.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyNoMutation, OperationID: permit.OperationID, ClusterID: permit.ClusterID, ClusterUID: permit.ClusterUID, TargetNodeName: permit.NodeName, TargetNodeUID: permit.NodeUID, Action: permit.Action, FencingGeneration: permit.FencingGeneration, Attempt: 1, PermitDigest: op.Command.Digest(), ReportSequence: status.Sequence, VerifiedAt: metav1.NewTime(time.Now().UTC()), Conditions: []string{"NoMutationObserved"}}
	status, err = protocol.SignOperatorOperationReport(status, op.Command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	status, err = protocol.SignOperationReport(status, op.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	done, err := db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "complete", protocol.OperationSync{Reports: []protocol.OperationReport{status}}, requestID)
	if err != nil || len(done.Commands) != 0 || done.Acknowledged[op.ID] != 4 {
		t.Fatalf("completion did not release central capacity: %v", err)
	}
	// A delivered Failed report cannot release capacity from phase alone. The
	// Hub rejects the Agent-only claim, retains the reservation, then accepts
	// the same terminal history only after the pinned Operator attests that no
	// mutation occurred.
	failedCluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "failed-terminal-cluster", Provider: "self-managed"}, "test", store.NewID())
	if err != nil {
		t.Fatalf("create isolated cluster for failed-terminal reservation test: %v", err)
	}
	failedEnrollment, err := db.IssueEnrollment(ctx, org.ID, failedCluster.ID, "test", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	failedAgentPublic, failedAgentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	failedClusterUID := "failed-terminal-kube-" + store.NewID()
	failedAgent := protocol.Enrollment{ClusterID: failedCluster.ID, ClusterUID: failedClusterUID, Token: failedEnrollment.Token, PublicKey: protocol.EncodeKey(failedAgentPublic)}
	failedAgent.Proof = protocol.Proof(failedAgentPrivate, protocol.EnrollmentMessage(failedAgent))
	if _, err = db.EnrollAgent(ctx, failedAgent, store.NewID()); err != nil {
		t.Fatal(err)
	}
	_, failedOperatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.RegisterRegistrationRecoveryOperatorKey(ctx, org.ID, failedCluster.ID, "test", "test", store.NewID(), failedOperatorPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if err = db.AcceptReport(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), store.NewID(), protocol.Report{
		ClusterUID: failedClusterUID, Version: 1, ObservedAt: time.Now().UTC(), KubernetesVersion: "v1.37.0",
		Nodes: []protocol.Node{{UID: "worker-uid", Name: "worker1", Ready: true}}, PolicyCatalog: &protocol.MaintenancePolicyCatalog{ObservedAt: time.Now().UTC(), Items: []protocol.MaintenancePolicyCatalogEntry{{Policy: policy, AllowedActions: []string{protocol.ValidateOnly}}}},
	}); err != nil {
		t.Fatal(err)
	}
	failedInput := input
	failedInput.OperationID = store.NewID()
	failedOp, err := db.CreateNodeOperation(ctx, org.ID, failedCluster.ID, failedInput, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatalf("create operation for failed-terminal reservation test: %v", err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-operation-delivery", protocol.OperationSync{}, requestID); err != nil {
		t.Fatalf("deliver operation for failed-terminal reservation test: %v", err)
	}
	failedReport := protocol.OperationReport{OperationID: failedOp.ID, Sequence: 4, Phase: "Failed", Reason: "PreflightFailed", Events: []protocol.PhaseEvent{
		{Sequence: 1, Phase: "Pending", Reason: "Accepted", Time: metav1.Now()},
		{Sequence: 2, Phase: "Validating", Reason: "AuthorizationValidated", Time: metav1.Now()},
		{Sequence: 3, Phase: "SafetyChecking", Reason: "Preflight", Time: metav1.Now()},
		{Sequence: 4, Phase: "Failed", Reason: "PreflightFailed", Time: metav1.Now()},
	}}
	failedPermit, err := protocol.DecodeMaintenance(failedOp.Command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if err != nil {
		t.Fatal(err)
	}
	failedReport.SafetyEvidence = &protocol.OperationSafetyEvidence{
		Kind: protocol.OperationSafetyNoMutation, OperationID: failedOp.ID, ClusterID: failedCluster.ID, ClusterUID: failedClusterUID,
		TargetNodeName: failedPermit.NodeName, TargetNodeUID: failedPermit.NodeUID, Action: failedPermit.Action,
		FencingGeneration: failedPermit.FencingGeneration, Attempt: 1, PermitDigest: failedOp.Command.Digest(),
		ReportSequence: failedReport.Sequence, VerifiedAt: metav1.Now(), Conditions: []string{"NoMutationObserved"},
	}
	agentOnlyFailure, err := protocol.SignOperationReport(failedReport, failedOp.Command.Digest(), failedAgentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-without-operator-receipt", protocol.OperationSync{Reports: []protocol.OperationReport{agentOnlyFailure}}, requestID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("Agent-only failed terminal report was accepted: %v", err)
	}
	var retained bool
	if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NULL FROM operation_reservations WHERE operation_id=$1`, failedOp.ID).Scan(&retained); err != nil || !retained {
		t.Fatalf("unattested failed report did not retain capacity: retained=%t err=%v", retained, err)
	}
	blockedByHeldFailure := failedInput
	blockedByHeldFailure.OperationID = store.NewID()
	if _, err = db.CreateNodeOperation(ctx, org.ID, failedCluster.ID, blockedByHeldFailure, hubPrivate, "test", requestID); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("active reservation for unattested Failed operation did not block a new disruptive admission: %v", err)
	}
	failedReport, err = protocol.SignOperatorOperationReport(failedReport, failedOp.Command.Digest(), failedOperatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	failedReport, err = protocol.SignOperationReport(failedReport, failedOp.Command.Digest(), failedAgentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-with-operator-receipt", protocol.OperationSync{Reports: []protocol.OperationReport{failedReport}}, requestID); err != nil {
		t.Fatalf("Operator-attested no-mutation failure was rejected: %v", err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NOT NULL FROM operation_reservations WHERE operation_id=$1`, failedOp.ID).Scan(&retained); err != nil || !retained {
		t.Fatalf("verified no-mutation failure did not release its reservation: released=%t err=%v", retained, err)
	}
	// Cancellation before delivery is definitive no-mutation evidence: the
	// command was never exposed to the Agent. Keep the reservation until the
	// next admission transaction performs its bounded terminal cleanup.
	neverDeliveredCancel := failedInput
	neverDeliveredCancel.OperationID = store.NewID()
	cancelledBeforeDelivery, err := db.CreateNodeOperation(ctx, org.ID, failedCluster.ID, neverDeliveredCancel, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatalf("create never-delivered cancellation case: %v", err)
	}
	if err = db.CancelNodeOperation(ctx, org.ID, failedCluster.ID, cancelledBeforeDelivery.ID, hubPrivate, "test", requestID); err != nil {
		t.Fatalf("cancel operation before delivery: %v", err)
	}
	var cancelledPhase string
	var cancelledSequence int64
	var cancelledDelivery *time.Time
	var cancelledReservationReleased bool
	if err = db.Pool.QueryRow(ctx, `SELECT o.phase,o.sequence,o.delivered_at,r.released_at IS NOT NULL
		FROM node_operations o JOIN operation_reservations r ON r.operation_id=o.id WHERE o.id=$1`, cancelledBeforeDelivery.ID).
		Scan(&cancelledPhase, &cancelledSequence, &cancelledDelivery, &cancelledReservationReleased); err != nil {
		t.Fatalf("read never-delivered cancellation state: %v", err)
	}
	if cancelledPhase != "Cancelled" || cancelledSequence != 0 || cancelledDelivery != nil || cancelledReservationReleased {
		t.Fatalf("pre-delivery cancellation did not preserve its initial fence: phase=%s sequence=%d delivered=%v released=%t", cancelledPhase, cancelledSequence, cancelledDelivery, cancelledReservationReleased)
	}
	var terminalAuditMetadata json.RawMessage
	var terminalAuditHasHash bool
	if err = db.Pool.QueryRow(ctx, `SELECT metadata,event_hash IS NOT NULL FROM audit_events WHERE resource_id=$1 AND action='maintenance.Succeeded' ORDER BY id DESC LIMIT 1`, op.ID).Scan(&terminalAuditMetadata, &terminalAuditHasHash); err != nil {
		t.Fatalf("terminal safety receipt was not written to the durable audit chain: %v", err)
	}
	var terminalAuditFields map[string]json.RawMessage
	if err = json.Unmarshal(terminalAuditMetadata, &terminalAuditFields); err != nil || !terminalAuditHasHash || len(terminalAuditFields["safetyEvidence"]) == 0 || len(terminalAuditFields["operatorAttestation"]) == 0 || len(terminalAuditFields["agentAttestation"]) == 0 {
		t.Fatalf("terminal audit row lacks hash-bound safety receipt: hashed=%t metadata=%s err=%v", terminalAuditHasHash, terminalAuditMetadata, err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "complete-again", protocol.OperationSync{Reports: []protocol.OperationReport{status}}, requestID); err != nil {
		t.Fatal(err)
	}
	// A protocol-valid late recovery report must reopen the same durable
	// reservation that a terminal success released.
	now = time.Now().UTC()
	drainCatalog := &protocol.MaintenancePolicyCatalog{ObservedAt: now, Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true}, Items: []protocol.MaintenancePolicyCatalogEntry{{Policy: policy, AllowedActions: []string{protocol.DrainAndVerify, protocol.ValidateOnly}}}}
	if err = db.AcceptReport(ctx, cluster.ID, protocol.KeyID(agentPublic), "inventory-drain", protocol.Report{ClusterUID: e.ClusterUID, Version: 2, ObservedAt: now, KubernetesVersion: "v1.37.0", Nodes: []protocol.Node{{UID: "worker-uid", Name: "worker1", Ready: true}}, PolicyCatalog: drainCatalog}); err != nil {
		t.Fatalf("refresh policy catalog for recovery test: %v", err)
	}
	drainInput := protocol.MaintenanceRequest{OperationID: store.NewID(), NodeName: "worker1", NodeUID: "worker-uid", Policy: policy, Action: protocol.DrainAndVerify}
	drainOp, err := db.CreateNodeOperation(ctx, org.ID, cluster.ID, drainInput, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatalf("create drain operation for terminal recovery test: %v", err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NOT NULL FROM operation_reservations WHERE operation_id=$1`, cancelledBeforeDelivery.ID).Scan(&cancelledReservationReleased); err != nil || !cancelledReservationReleased {
		t.Fatalf("pre-delivery cancellation cleanup did not release its safe reservation: released=%t err=%v", cancelledReservationReleased, err)
	}
	drainStatus := protocol.OperationReport{OperationID: drainOp.ID, Phase: "Succeeded", Reason: "TestSucceeded"}
	for _, phase := range []string{"Pending", "Validating", "SafetyChecking", "Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded"} {
		drainStatus.Sequence++
		drainStatus.Phase = phase
		reason := "Test" + phase
		if phase == "Succeeded" {
			reason = drainStatus.Reason
		}
		drainStatus.Reason = reason
		drainStatus.Events = append(drainStatus.Events, protocol.PhaseEvent{Sequence: drainStatus.Sequence, Phase: phase, Reason: reason, Time: metav1.NewTime(time.Now().UTC())})
	}
	drainPermit, err := protocol.DecodeMaintenance(drainOp.Command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if err != nil {
		t.Fatal(err)
	}
	drainStatus.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyLocalRestored, OperationID: drainPermit.OperationID, ClusterID: drainPermit.ClusterID, ClusterUID: drainPermit.ClusterUID, TargetNodeName: drainPermit.NodeName, TargetNodeUID: drainPermit.NodeUID, Action: drainPermit.Action, FencingGeneration: drainPermit.FencingGeneration, Attempt: 1, PermitDigest: drainOp.Command.Digest(), ReportSequence: drainStatus.Sequence, VerifiedAt: metav1.NewTime(time.Now().UTC()), Conditions: []string{"CordonRestored", "NodeReady", "WorkloadsRecovered", "StorageHealthy", "QuorumHealthy"}}
	drainStatus, err = protocol.SignOperatorOperationReport(drainStatus, drainOp.Command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	drainStatus, err = protocol.SignOperationReport(drainStatus, drainOp.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "drain-success", protocol.OperationSync{Reports: []protocol.OperationReport{drainStatus}}, requestID); err != nil {
		t.Fatalf("record initial drain success: %v", err)
	}
	lateRecovery := drainStatus
	lateRecovery.Events = append([]protocol.PhaseEvent(nil), drainStatus.Events...)
	lateRecovery.AgentAttestation = nil
	lateRecovery.OperatorAttestation = nil
	lateRecovery.SafetyEvidence = nil
	lateRecovery.Sequence++
	lateRecovery.Phase = "RecoveryRequired"
	lateRecovery.Reason = "TerminalRecoveryIncomplete"
	lateRecovery.Events = append(lateRecovery.Events, protocol.PhaseEvent{Sequence: lateRecovery.Sequence, Phase: lateRecovery.Phase, Reason: lateRecovery.Reason, Time: metav1.NewTime(time.Now().UTC())})
	lateRecovery, err = protocol.SignOperationReport(lateRecovery, drainOp.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "late-terminal-recovery", protocol.OperationSync{Reports: []protocol.OperationReport{lateRecovery}}, requestID); err != nil {
		t.Fatalf("protocol-authorized terminal recovery transition was rejected: %v", err)
	}
	var phase string
	var reservationActive bool
	if err = db.Pool.QueryRow(ctx, `SELECT o.phase,r.released_at IS NULL FROM node_operations o JOIN operation_reservations r ON r.operation_id=o.id WHERE o.id=$1`, drainOp.ID).Scan(&phase, &reservationActive); err != nil || phase != "RecoveryRequired" || !reservationActive {
		t.Fatalf("terminal recovery did not restore its durable fence: phase=%s reservationActive=%t err=%v", phase, reservationActive, err)
	}
	blockedLifecycle, err := db.LabLifecycleStatus(ctx, org.ID, cluster.ID)
	if err != nil || blockedLifecycle.UnsafeOperations == 0 || blockedLifecycle.UnreleasedReservations == 0 {
		t.Fatalf("recovery state did not block lifecycle stop: %+v err=%v", blockedLifecycle, err)
	}
	recovered := lateRecovery
	recovered.Events = append([]protocol.PhaseEvent(nil), lateRecovery.Events...)
	for _, recoveryPhase := range []string{"VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded"} {
		recovered.Sequence++
		recovered.Phase = recoveryPhase
		recovered.Reason = "Recovered" + recoveryPhase
		recovered.Events = append(recovered.Events, protocol.PhaseEvent{Sequence: recovered.Sequence, Phase: recoveryPhase, Reason: recovered.Reason, Time: metav1.NewTime(time.Now().UTC())})
	}
	recovered.AgentAttestation = nil
	recovered.OperatorAttestation = nil
	recovered.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyLocalRestored, OperationID: drainPermit.OperationID, ClusterID: drainPermit.ClusterID, ClusterUID: drainPermit.ClusterUID, TargetNodeName: drainPermit.NodeName, TargetNodeUID: drainPermit.NodeUID, Action: drainPermit.Action, FencingGeneration: drainPermit.FencingGeneration, Attempt: 1, PermitDigest: drainOp.Command.Digest(), ReportSequence: recovered.Sequence, VerifiedAt: metav1.NewTime(time.Now().UTC()), Conditions: []string{"CordonRestored", "NodeReady", "WorkloadsRecovered", "StorageHealthy", "QuorumHealthy"}}
	recovered, err = protocol.SignOperatorOperationReport(recovered, drainOp.Command.Digest(), operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err = protocol.SignOperationReport(recovered, drainOp.Command.Digest(), agentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "terminal-recovery-complete", protocol.OperationSync{Reports: []protocol.OperationReport{recovered}}, requestID); err != nil {
		t.Fatalf("recovered operation did not complete: %v", err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT o.phase,r.released_at IS NULL FROM node_operations o JOIN operation_reservations r ON r.operation_id=o.id WHERE o.id=$1`, drainOp.ID).Scan(&phase, &reservationActive); err != nil || phase != "Succeeded" || reservationActive {
		t.Fatalf("completed recovery did not release its reservation: phase=%s reservationActive=%t err=%v", phase, reservationActive, err)
	}
	if err = db.AcceptReport(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), store.NewID(), protocol.Report{
		ClusterUID: failedClusterUID, Version: 2, ObservedAt: time.Now().UTC(), KubernetesVersion: "v1.37.0",
		Nodes: []protocol.Node{{UID: "worker-uid", Name: "worker1", Ready: true}}, PolicyCatalog: drainCatalog,
	}); err != nil {
		t.Fatal(err)
	}
	// A Failed terminal phase can release a delivered operation's reservation
	// only when the independently signed receipt proves local safety was
	// restored after mutation. Keep these deliberately Failed operations on the
	// isolated cluster: capacity release does not clear lifecycle failure blockers.
	failedRestoredInput := drainInput
	failedRestoredInput.OperationID = store.NewID()
	failedRestoredOp, err := db.CreateNodeOperation(ctx, org.ID, failedCluster.ID, failedRestoredInput, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatalf("create failed-but-restored drain operation: %v", err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-restored-delivery", protocol.OperationSync{}, requestID); err != nil {
		t.Fatalf("deliver failed-but-restored drain operation: %v", err)
	}
	failedRestoredReport := protocol.OperationReport{OperationID: failedRestoredOp.ID, Phase: "Failed", Reason: "ExecutionFailedAfterRestoration"}
	failedRestoredPhases := []string{"Pending", "Validating", "SafetyChecking", "Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Failed"}
	failedRestoredStarted := time.Now().UTC().Add(-time.Duration(len(failedRestoredPhases)) * time.Second)
	for i, eventPhase := range failedRestoredPhases {
		reason := "Test" + eventPhase
		if eventPhase == "Failed" {
			reason = failedRestoredReport.Reason
		}
		failedRestoredReport.Events = append(failedRestoredReport.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: eventPhase, Reason: reason, Time: metav1.NewTime(failedRestoredStarted.Add(time.Duration(i) * time.Second))})
	}
	failedRestoredReport.Sequence = int64(len(failedRestoredReport.Events))
	failedRestoredPermit, err := protocol.DecodeMaintenance(failedRestoredOp.Command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
	if err != nil {
		t.Fatalf("decode failed-but-restored permit: %v", err)
	}
	failedRestoredReport.SafetyEvidence = &protocol.OperationSafetyEvidence{
		Kind: protocol.OperationSafetyLocalRestored, OperationID: failedRestoredPermit.OperationID,
		ClusterID: failedRestoredPermit.ClusterID, ClusterUID: failedRestoredPermit.ClusterUID,
		TargetNodeName: failedRestoredPermit.NodeName, TargetNodeUID: failedRestoredPermit.NodeUID,
		Action: failedRestoredPermit.Action, FencingGeneration: failedRestoredPermit.FencingGeneration,
		Attempt: 1, PermitDigest: failedRestoredOp.Command.Digest(), ReportSequence: failedRestoredReport.Sequence,
		VerifiedAt: metav1.NewTime(time.Now().UTC()), Conditions: []string{"CordonRestored", "NodeReady", "WorkloadsRecovered", "StorageHealthy", "QuorumHealthy"},
	}
	failedRestoredReport, err = protocol.SignOperatorOperationReport(failedRestoredReport, failedRestoredOp.Command.Digest(), failedOperatorPrivate)
	if err != nil {
		t.Fatalf("sign failed-but-restored Operator receipt: %v", err)
	}
	failedRestoredReport, err = protocol.SignOperationReport(failedRestoredReport, failedRestoredOp.Command.Digest(), failedAgentPrivate)
	if err != nil {
		t.Fatalf("sign failed-but-restored Agent report: %v", err)
	}
	staleRestoration := failedRestoredReport
	staleRestoration.AgentAttestation = nil
	staleRestoration.OperatorAttestation = nil
	staleEvidence := *failedRestoredReport.SafetyEvidence
	staleEvidence.FencingGeneration++
	staleRestoration.SafetyEvidence = &staleEvidence
	staleRestoration, err = protocol.SignOperatorOperationReport(staleRestoration, failedRestoredOp.Command.Digest(), failedOperatorPrivate)
	if err != nil {
		t.Fatalf("sign stale-fence Operator receipt: %v", err)
	}
	staleRestoration, err = protocol.SignOperationReport(staleRestoration, failedRestoredOp.Command.Digest(), failedAgentPrivate)
	if err != nil {
		t.Fatalf("sign stale-fence Agent report: %v", err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-restored-stale-fence", protocol.OperationSync{Reports: []protocol.OperationReport{staleRestoration}}, requestID); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("validly signed restoration evidence with a stale fencing generation was accepted: %v", err)
	}
	if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NULL FROM operation_reservations WHERE operation_id=$1`, failedRestoredOp.ID).Scan(&reservationActive); err != nil || !reservationActive {
		t.Fatalf("stale restoration evidence released the reservation: active=%t err=%v", reservationActive, err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-restored-terminal", protocol.OperationSync{Reports: []protocol.OperationReport{failedRestoredReport}}, requestID); err != nil {
		t.Fatalf("accept failed operation with verified local restoration: %v", err)
	}
	var failedRestoredAt time.Time
	if err = db.Pool.QueryRow(ctx, `SELECT released_at FROM operation_reservations WHERE operation_id=$1`, failedRestoredOp.ID).Scan(&failedRestoredAt); err != nil {
		t.Fatalf("verified restoration did not release the failed operation reservation: %v", err)
	}
	if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "failed-restored-duplicate", protocol.OperationSync{Reports: []protocol.OperationReport{failedRestoredReport}}, requestID); err != nil {
		t.Fatalf("duplicate failed terminal report was not idempotent: %v", err)
	}
	var duplicateReleaseAt time.Time
	if err = db.Pool.QueryRow(ctx, `SELECT released_at FROM operation_reservations WHERE operation_id=$1`, failedRestoredOp.ID).Scan(&duplicateReleaseAt); err != nil || !duplicateReleaseAt.Equal(failedRestoredAt) {
		t.Fatalf("duplicate terminal report changed reservation release time: first=%s duplicate=%s err=%v", failedRestoredAt, duplicateReleaseAt, err)
	}
	// Verified local safety frees capacity, but must not authorize lab shutdown
	// while Failed operations remain. The later stop race uses the clean cluster.
	failedLifecycle, err := db.LabLifecycleStatus(ctx, org.ID, failedCluster.ID)
	if err != nil || failedLifecycle.UnsafeOperations != 2 || failedLifecycle.UnreleasedReservations != 0 || failedLifecycle.CanStop {
		t.Fatalf("verified Failed receipt changed lifecycle safety policy: %+v err=%v", failedLifecycle, err)
	}
	failureBlocker := false
	for _, blocker := range failedLifecycle.Blockers {
		if blocker == "failed_or_recovery_required_operation" {
			failureBlocker = true
		}
	}
	if !failureBlocker {
		t.Fatalf("verified Failed receipt cleared the lifecycle failure blocker: %+v", failedLifecycle)
	}
	// Delivery and cancellation serialize on the cluster row. Whichever wins,
	// no terminal reservation is released until a never-delivered command is
	// cleaned up or a delivered command reports verified local safety.
	deliveryCancelInput := drainInput
	deliveryCancelInput.OperationID = store.NewID()
	deliveryCancelOp, err := db.CreateNodeOperation(ctx, org.ID, failedCluster.ID, deliveryCancelInput, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatalf("create concurrent delivery/cancellation case: %v", err)
	}
	cancelRaceStore, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open independent Store for delivery/cancellation race: %v", err)
	}
	defer cancelRaceStore.Close()
	type deliveryRaceResult struct {
		result protocol.OperationSyncResult
		err    error
	}
	deliveryRaceStart := make(chan struct{})
	deliveryRaceDone := make(chan deliveryRaceResult, 1)
	cancelRaceDone := make(chan error, 1)
	go func() {
		<-deliveryRaceStart
		result, syncErr := db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "delivery-cancel-race", protocol.OperationSync{}, requestID)
		deliveryRaceDone <- deliveryRaceResult{result: result, err: syncErr}
	}()
	go func() {
		<-deliveryRaceStart
		cancelRaceDone <- cancelRaceStore.CancelNodeOperation(ctx, org.ID, failedCluster.ID, deliveryCancelOp.ID, hubPrivate, "test", requestID)
	}()
	close(deliveryRaceStart)
	deliveryRace, cancelRaceErr := <-deliveryRaceDone, <-cancelRaceDone
	if deliveryRace.err != nil || cancelRaceErr != nil {
		t.Fatalf("concurrent delivery/cancellation failed: delivery=%v cancellation=%v", deliveryRace.err, cancelRaceErr)
	}
	var racedPhase string
	var racedSequence int64
	var racedDeliveredAt, racedCancelledAt *time.Time
	var racedReservationReleased bool
	if err = db.Pool.QueryRow(ctx, `SELECT o.phase,o.sequence,o.delivered_at,o.cancel_requested_at,r.released_at IS NOT NULL
		FROM node_operations o JOIN operation_reservations r ON r.operation_id=o.id WHERE o.id=$1`, deliveryCancelOp.ID).
		Scan(&racedPhase, &racedSequence, &racedDeliveredAt, &racedCancelledAt, &racedReservationReleased); err != nil {
		t.Fatalf("read concurrent delivery/cancellation state: %v", err)
	}
	if racedReservationReleased || racedCancelledAt == nil {
		t.Fatalf("delivery/cancellation race lost its cancellation or reservation fence: phase=%s released=%t cancel=%v", racedPhase, racedReservationReleased, racedCancelledAt)
	}
	if len(deliveryRace.result.Commands) == 1 {
		if racedDeliveredAt == nil || racedPhase != "Pending" || racedSequence != 0 {
			t.Fatalf("delivered command has inconsistent durable state: phase=%s sequence=%d delivered=%v", racedPhase, racedSequence, racedDeliveredAt)
		}
		probe := drainInput
		probe.OperationID = store.NewID()
		if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, probe, hubPrivate, "test", requestID); !errors.Is(err, store.ErrCapacity) {
			t.Fatalf("delivered drain must hold capacity across clusters until attested cancellation: %v", err)
		}
		command := deliveryRace.result.Commands[0]
		p, err := protocol.DecodeMaintenance(command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
		if err != nil || p.OperationID != deliveryCancelOp.ID {
			t.Fatalf("unexpected delivered command: id=%s err=%v", p.OperationID, err)
		}
		report := protocol.OperationReport{OperationID: p.OperationID, Sequence: 2, Phase: "Cancelled", Reason: "CancelledByHub", Events: []protocol.PhaseEvent{
			{Sequence: 1, Phase: "Pending", Reason: "Accepted", Time: metav1.Now()},
			{Sequence: 2, Phase: "Cancelled", Reason: "CancelledByHub", Time: metav1.Now()},
		}}
		report.SafetyEvidence = &protocol.OperationSafetyEvidence{
			Kind: protocol.OperationSafetyNoMutation, OperationID: p.OperationID, ClusterID: p.ClusterID, ClusterUID: p.ClusterUID,
			TargetNodeName: p.NodeName, TargetNodeUID: p.NodeUID, Action: p.Action, FencingGeneration: p.FencingGeneration,
			Attempt: 1, PermitDigest: command.Digest(), ReportSequence: report.Sequence, VerifiedAt: metav1.Now(), Conditions: []string{"NoMutationObserved"},
		}
		report, err = protocol.SignOperatorOperationReport(report, command.Digest(), failedOperatorPrivate)
		if err != nil {
			t.Fatal(err)
		}
		report, err = protocol.SignOperationReport(report, command.Digest(), failedAgentPrivate)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.SyncNodeOperations(ctx, failedCluster.ID, protocol.KeyID(failedAgentPublic), "delivery-cancel-receipt", protocol.OperationSync{Reports: []protocol.OperationReport{report}}, requestID); err != nil {
			t.Fatalf("submit verified cancellation: %v", err)
		}
		if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NOT NULL FROM operation_reservations WHERE operation_id=$1`, deliveryCancelOp.ID).Scan(&racedReservationReleased); err != nil || !racedReservationReleased {
			t.Fatalf("attested cancellation did not release capacity: released=%t err=%v", racedReservationReleased, err)
		}
	} else if len(deliveryRace.result.Commands) == 0 {
		if racedDeliveredAt != nil || racedPhase != "Cancelled" || racedSequence != 0 {
			t.Fatalf("pre-delivery cancellation did not prevent command delivery: phase=%s sequence=%d delivered=%v", racedPhase, racedSequence, racedDeliveredAt)
		}
	} else {
		t.Fatalf("delivery race returned %d commands, want at most one", len(deliveryRace.result.Commands))
	}
	// A second Store uses an independent connection pool to exercise the same
	// durable cluster-row lock used by operation admission.
	db2, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	raceInput := input
	raceInput.OperationID = store.NewID()
	raceErr := make(chan error, 1)
	raceOperation := make(chan store.NodeOperation, 1)
	stopResult := make(chan store.LabLifecycle, 1)
	stopErr := make(chan error, 1)
	start := make(chan struct{})
	go func() {
		<-start
		created, e := db.CreateNodeOperation(ctx, org.ID, cluster.ID, raceInput, hubPrivate, "race-test", requestID)
		raceOperation <- created
		raceErr <- e
	}()
	go func() {
		<-start
		v, e := db2.RequestLabStop(ctx, org.ID, cluster.ID, "race-test", requestID)
		stopResult <- v
		stopErr <- e
	}()
	close(start)
	createErr := <-raceErr
	stopState := <-stopResult
	if e := <-stopErr; e != nil {
		t.Fatal(e)
	}
	if createErr != nil && !errors.Is(createErr, store.ErrLabBarrier) {
		t.Fatalf("concurrent operation admission failed unexpectedly: %v", createErr)
	}
	if createErr == nil && (stopState.State != store.LabDraining || stopState.CanStop) {
		t.Fatalf("shutdown crossed an admitted operation: state=%+v", stopState)
	}
	if errors.Is(createErr, store.ErrLabBarrier) && stopState.State != store.LabReadyToStop {
		t.Fatalf("stop barrier did not fence admission: state=%+v", stopState)
	}
	raceOp := <-raceOperation
	dbRestarted, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer dbRestarted.Close()
	restartedState, err := dbRestarted.LabLifecycleStatus(ctx, org.ID, cluster.ID)
	if err != nil || restartedState.State != stopState.State {
		t.Fatalf("lifecycle barrier did not survive controller restart: before=%s after=%s err=%v", stopState.State, restartedState.State, err)
	}
	if createErr == nil {
		raceReport := protocol.OperationReport{OperationID: raceInput.OperationID, Sequence: 4, Phase: "Succeeded", Reason: "RaceTestSucceeded"}
		for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Succeeded"} {
			raceReport.Events = append(raceReport.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: "RaceTest" + phase, Time: metav1.Now()})
		}
		racePermit, decodeErr := protocol.DecodeMaintenance(raceOp.Command, map[string]ed25519.PublicKey{protocol.KeyID(hubPublic): hubPublic})
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		raceReport.SafetyEvidence = &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyNoMutation, OperationID: racePermit.OperationID, ClusterID: racePermit.ClusterID, ClusterUID: racePermit.ClusterUID, TargetNodeName: racePermit.NodeName, TargetNodeUID: racePermit.NodeUID, Action: racePermit.Action, FencingGeneration: racePermit.FencingGeneration, Attempt: 1, PermitDigest: raceOp.Command.Digest(), ReportSequence: raceReport.Sequence, VerifiedAt: metav1.Now(), Conditions: []string{"NoMutationObserved"}}
		raceReport, err = protocol.SignOperatorOperationReport(raceReport, raceOp.Command.Digest(), operatorPrivate)
		if err != nil {
			t.Fatal(err)
		}
		raceReport, err = protocol.SignOperationReport(raceReport, raceOp.Command.Digest(), agentPrivate)
		if err != nil {
			t.Fatal(err)
		}
		if !raceReport.ValidateForAction(input.Action) || !raceReport.ValidateAt(time.Now(), protocol.ClockSkew) {
			t.Fatal("test terminal report is not protocol-valid")
		}
		if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "race-finish", protocol.OperationSync{Reports: []protocol.OperationReport{raceReport}}, requestID); err != nil {
			t.Fatalf("admitted operation could not finish while draining state=%s: %v", stopState.State, err)
		}
	}
	// Duplicate stop requests on independent controller pools converge on one
	// durable barrier; a stopped state is not committed until VM verification.
	var wg sync.WaitGroup
	stopErrors := make(chan error, 2)
	for _, controller := range []*store.Store{db, db2} {
		wg.Add(1)
		go func(s *store.Store) {
			defer wg.Done()
			_, e := s.RequestLabStop(ctx, org.ID, cluster.ID, "race-test", requestID)
			stopErrors <- e
		}(controller)
	}
	wg.Wait()
	close(stopErrors)
	for e := range stopErrors {
		if e != nil {
			t.Fatal(e)
		}
	}
	ready, err := db.LabLifecycleStatus(ctx, org.ID, cluster.ID)
	if err != nil || ready.State != store.LabReadyToStop || !ready.CanStop || ready.UnreleasedReservations != 0 {
		t.Fatalf("terminal reports/reservations did not safely drain: %+v err=%v", ready, err)
	}
	markErrors := make(chan error, 2)
	for _, controller := range []*store.Store{db, db2} {
		wg.Add(1)
		go func(s *store.Store) {
			defer wg.Done()
			_, e := s.MarkLabStopping(ctx, org.ID, cluster.ID, "race-test", requestID)
			markErrors <- e
		}(controller)
	}
	wg.Wait()
	close(markErrors)
	var marked, conflicted int
	for e := range markErrors {
		if e == nil {
			marked++
		} else if errors.Is(e, store.ErrConflict) {
			conflicted++
		} else {
			t.Fatal(e)
		}
	}
	if marked != 1 || conflicted != 1 {
		t.Fatalf("concurrent stop claim had %d winners and %d conflicts", marked, conflicted)
	}
	lateRecovery = protocol.OperationReport{OperationID: raceInput.OperationID, Sequence: 5, Phase: "RecoveryRequired", Reason: "TerminalRecoveryIncomplete"}
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Succeeded", "RecoveryRequired"} {
		reason := "RaceTest" + phase
		if phase == "RecoveryRequired" {
			reason = lateRecovery.Reason
		}
		lateRecovery.Events = append(lateRecovery.Events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: reason, Time: metav1.Now()})
	}
	if _, err = db2.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "late-recovery-after-stop-claim",
		protocol.OperationSync{Reports: []protocol.OperationReport{lateRecovery}}, requestID); !errors.Is(err, store.ErrLabBarrier) {
		t.Fatalf("late recovery report crossed an active stop claim: %v", err)
	}
	if _, err = db.CompleteLabStop(ctx, org.ID, cluster.ID, "race-test", requestID); err != nil {
		t.Fatal(err)
	}
	blocked := input
	blocked.OperationID = store.NewID()
	if _, err = db2.CreateNodeOperation(ctx, org.ID, cluster.ID, blocked, hubPrivate, "race-test", requestID); !errors.Is(err, store.ErrLabBarrier) {
		t.Fatalf("stopped lab admitted maintenance: %v", err)
	}
	if _, err = db2.BeginLabStart(ctx, org.ID, cluster.ID, "race-test", requestID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.CompleteLabStart(ctx, org.ID, cluster.ID, "race-test", requestID); err != nil {
		t.Fatal(err)
	}
	started, err := db.LabLifecycleStatus(ctx, org.ID, cluster.ID)
	if err != nil || started.State != store.LabRunning {
		t.Fatalf("lab did not return to running after verified-start transition: %+v %v", started, err)
	}
	snapshots, err := db.ListNodeOperations(ctx, org.ID, cluster.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range snapshots {
		validateResponse(snapshot)
	}
	var auditCount int
	if err = db.Pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE resource_id=$1 AND action LIKE 'maintenance.%'", op.ID).Scan(&auditCount); err != nil || auditCount != 5 {
		t.Fatalf("duplicate or missing audit transitions: %d %v", auditCount, err)
	}
	if _, err = db.ListNodeOperations(ctx, store.NewID(), cluster.ID, 100, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("cross-tenant operation access")
	}
	next, err := db.CreateNodeOperation(ctx, org.ID, cluster.ID, second, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, "UPDATE node_operations SET expires_at=now()-interval '1 minute' WHERE id=$1", next.ID); err != nil {
		t.Fatal(err)
	}
	response, err := db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "expired-undelivered", protocol.OperationSync{}, requestID)
	if err != nil || len(response.Commands) != 0 {
		t.Fatal("expired undelivered command offered")
	}
	// An offered command has unknown acceptance until local status arrives; expiry cannot release it.
	third := input
	third.OperationID = store.NewID()
	held, err := db.CreateNodeOperation(ctx, org.ID, cluster.ID, third, hubPrivate, "test", requestID)
	if err != nil {
		t.Fatal(err)
	}
	var expiredReservationReleased bool
	if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NOT NULL FROM operation_reservations WHERE operation_id=$1`, next.ID).Scan(&expiredReservationReleased); err != nil || !expiredReservationReleased {
		t.Fatalf("never-delivered expired command did not release its reservation: released=%t err=%v", expiredReservationReleased, err)
	}
	if _, err = db.SyncNodeOperations(ctx, cluster.ID, protocol.KeyID(agentPublic), "offered", protocol.OperationSync{}, requestID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, "UPDATE node_operations SET expires_at=now()-interval '1 minute' WHERE id=$1", held.ID); err != nil {
		t.Fatal(err)
	}
	queueReport := protocol.OperationReport{
		OperationID: held.ID, Sequence: 1, Phase: "RecoveryRequired", Reason: "TestRecoveryRequired",
		Events: []protocol.PhaseEvent{{Sequence: 1, Phase: "RecoveryRequired", Reason: "TestRecoveryRequired", Time: metav1.Now()}},
	}
	queueStatus, err := json.Marshal(queueReport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Pool.Exec(ctx, "UPDATE node_operations SET phase='RecoveryRequired',sequence=1,status=$2 WHERE id=$1", held.ID, queueStatus); err != nil {
		t.Fatal(err)
	}
	attention, err := db.ListOrganizationOperations(ctx, org.ID, "RecoveryRequired", 100, 0)
	if err != nil || len(attention) != 1 || attention[0].ID != held.ID || attention[0].Evidence == nil || attention[0].Status == nil {
		t.Fatalf("organization recovery queue omitted durable evidence: items=%+v err=%v", attention, err)
	}
	otherTenant, err := db.ListOrganizationOperations(ctx, store.NewID(), "RecoveryRequired", 100, 0)
	if err != nil || len(otherTenant) != 0 {
		t.Fatalf("recovery queue crossed organization boundary: items=%+v err=%v", otherTenant, err)
	}
	if _, err = db.ListOrganizationOperations(ctx, org.ID, "Executing", 100, 0); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("unlisted operation phase accepted by review queue: %v", err)
	}
	fourth := input
	fourth.OperationID = store.NewID()
	if _, err = db.CreateNodeOperation(ctx, org.ID, cluster.ID, fourth, hubPrivate, "test", requestID); !errors.Is(err, store.ErrConflict) {
		t.Fatal("expiry released potentially disrupted capacity")
	}
	blockedStop, err := db.RequestLabStop(ctx, org.ID, cluster.ID, "test", requestID)
	if err != nil || blockedStop.State != store.LabDraining || blockedStop.CanStop || blockedStop.UnsafeOperations < 1 {
		t.Fatalf("recovery-required operation did not retain the stop fence: %+v %v", blockedStop, err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE node_operations SET phase='Succeeded',terminal_at=now(),sequence=0,status='{}'::jsonb WHERE id=$1`, held.ID); err != nil {
		t.Fatal(err)
	}
	incomplete, err := db2.RequestLabStop(ctx, org.ID, cluster.ID, "test", requestID)
	if err != nil || incomplete.CanStop || !contains(incomplete.Blockers, "terminal_operation_report_not_finalized") || incomplete.UnreleasedReservations == 0 {
		t.Fatalf("incomplete terminal evidence/reservation did not block shutdown: %+v %v", incomplete, err)
	}
	// Legacy or externally restored Failed state is not enough to release a
	// delivered reservation. Admission and operational inventory continue to
	// treat the unreleased reservation as fenced capacity.
	if _, err = db.Pool.Exec(ctx, `UPDATE node_operations SET phase='Failed',terminal_at=now(),sequence=0,status='{}'::jsonb WHERE id=$1`, held.ID); err != nil {
		t.Fatal(err)
	}
	failedStop, err := db2.RequestLabStop(ctx, org.ID, cluster.ID, "test", requestID)
	if err != nil || failedStop.State != store.LabDraining || failedStop.CanStop || failedStop.UnreleasedReservations == 0 || !contains(failedStop.Blockers, "unreleased_operation_reservation") {
		t.Fatalf("unattested failed terminal phase did not retain the lifecycle reservation fence: %+v %v", failedStop, err)
	}
	blockedByFailed := input
	blockedByFailed.OperationID = store.NewID()
	if _, err = db2.CreateNodeOperation(ctx, org.ID, cluster.ID, blockedByFailed, hubPrivate, "test", requestID); !errors.Is(err, store.ErrLabBarrier) {
		t.Fatalf("lab lifecycle barrier did not reject admission while failed-operation reservation remained held: %v", err)
	}
	var failedReservationRetained bool
	if err = db.Pool.QueryRow(ctx, `SELECT released_at IS NULL FROM operation_reservations WHERE operation_id=$1`, held.ID).Scan(&failedReservationRetained); err != nil || !failedReservationRetained {
		t.Fatalf("unattested failed operation reservation was released: retained=%t err=%v", failedReservationRetained, err)
	}
}

func contains(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}
