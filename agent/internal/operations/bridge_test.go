package operations

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	remote "kordex.local/agent/internal/client"
	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

func TestRegistrationRecoveryAllowsFirstEnrollmentBeforeLeaseInitialization(t *testing.T) {
	bridge := Bridge{
		Kubernetes: kubefake.NewSimpleClientset(),
		Namespace:  "kordex-system",
	}
	attempted, err := bridge.RecoverRegistration(context.Background(), nil)
	if err != nil || attempted {
		t.Fatalf("missing connection Lease should allow initial enrollment, attempted=%t err=%v", attempted, err)
	}
}

func TestConsumedRecoveryCandidateErrorRemainsStructuredForRunner(t *testing.T) {
	const candidateID = "11111111-1111-4111-8111-111111111111"
	const oldID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const managedID = "44444444-4444-4444-8444-444444444444"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/agent/registration-recovery/authorization" {
			http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/agent/registration-recovery/evidence" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"recovery_candidate_consumed"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	remoteClient, err := remote.New(server.URL, candidateID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteClient.HTTP = server.Client()
	holder := oldID
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "6df7ebce-0607-4a19-b76c-62f3813b1fb5"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", ResourceVersion: "17", Annotations: map[string]string{protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}},
	)
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	bridge := Bridge{Remote: remoteClient, Dynamic: dynamicfake.NewSimpleDynamicClient(scheme), Kubernetes: kube, Namespace: "ops", ManagedClusterID: managedID}
	attempted, err := bridge.RecoverRegistration(context.Background(), private)
	var apiErr *remote.APIError
	var consumed *remote.RecoveryCandidateConsumedError
	if !attempted || !errors.As(err, &consumed) || consumed.OldRegistrationID != oldID || !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != remote.ErrorRecoveryCandidateConsumed {
		t.Fatalf("bridge did not preserve the consumed-candidate response: attempted=%t err=%v", attempted, err)
	}
}

func TestForeignRegistrationRecoveryFailsClosedWhenReservationLedgerIsForbidden(t *testing.T) {
	const clusterID = "11111111-1111-4111-8111-111111111111"
	const oldClusterID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const managedClusterID = "44444444-4444-4444-8444-444444444444"
	_, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remoteRequests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteRequests++
		http.NotFound(w, r)
	}))
	defer server.Close()
	remoteClient, err := remote.New(server.URL, clusterID, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteClient.HTTP = server.Client()
	holder := oldClusterID
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", ResourceVersion: "13"},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}},
	)
	kube.PrependReactor("get", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
		get, ok := action.(k8stesting.GetAction)
		if ok && action.GetNamespace() == protocol.SlotNamespace && get.GetName() == protocol.SlotLease {
			return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"),
				protocol.SlotLease, errors.New("service account cannot read operations ledger"))
		}
		return false, nil, nil
	})
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	bridge := Bridge{
		Remote: remoteClient, Dynamic: dynamicfake.NewSimpleDynamicClient(scheme),
		Kubernetes: kube, Namespace: "ops", ManagedClusterID: managedClusterID,
	}
	_, err = bridge.RecoverRegistration(context.Background(), agentPrivate)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "forbidden") {
		t.Fatalf("registration recovery error = %v, want fail-closed forbidden ledger read", err)
	}
	if remoteRequests != 0 {
		t.Fatalf("forbidden reservation-ledger read reached the hub %d times", remoteRequests)
	}
}

func TestReadPodLogBindsExactPodAndBoundsPreviousLogs(t *testing.T) {
	logRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/apps/pods/api":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(&corev1.Pod{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "apps", UID: "pod-uid"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/apps/pods/api/log":
			logRequests++
			if r.URL.Query().Get("container") != "app" || r.URL.Query().Get("previous") != "true" || r.URL.Query().Get("tailLines") != "50" || r.URL.Query().Get("limitBytes") != "8" {
				t.Errorf("log request was not narrowly bounded: %s", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, "123456789")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	kube, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL, QPS: 20, Burst: 20})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := protocol.PodLogRequest{RequestID: "be4d03bc-5ca9-45c4-97ac-ade859c7449e", Namespace: "apps", PodName: "api", PodUID: "pod-uid", Container: "app", Previous: true, TailLines: 50, MaxBytes: 8, ExpiresAt: now.Add(time.Minute)}
	result := (&Bridge{Kubernetes: kube}).readPodLog(context.Background(), request)
	if result.State != "Succeeded" || result.Content != "12345678" || !result.Truncated || logRequests != 1 {
		t.Fatalf("unexpected bounded previous log result: %#v, requests=%d", result, logRequests)
	}

	request.PodUID = "replaced-pod-uid"
	result = (&Bridge{Kubernetes: kube}).readPodLog(context.Background(), request)
	if result.State != "StalePod" || result.Content != "" || logRequests != 1 {
		t.Fatalf("replaced pod UID was not rejected before reading logs: %#v, requests=%d", result, logRequests)
	}
}

func TestDurableDeliveryAcknowledgementAndDisconnect(t *testing.T) {
	ctx := context.Background()
	cluster := "11111111-1111-4111-8111-111111111111"
	id := "22222222-2222-4222-8222-222222222222"
	now := time.Now().UTC()
	_, hub, _ := ed25519.GenerateKey(rand.Reader)
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(rand.Reader)
	command, err := protocol.SignMaintenance(protocol.MaintenancePermit{OrganizationID: "33333333-3333-4333-8333-333333333333", ClusterID: cluster, ClusterUID: "cluster-uid", MaintenanceRequest: protocol.MaintenanceRequest{OperationID: id, NodeName: "worker1", NodeUID: "node-uid", Action: protocol.ValidateOnly, Policy: protocol.PolicyReference{Name: "safe", UID: "policy-uid", Generation: 1}}, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute)}, hub)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	offline := false
	reports := 0
	cancelOperation := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if !protocol.Verify(r, agentPublic, body, time.Now()) {
			t.Error("unsigned sync request")
		}
		if offline {
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"error":"offline"}`))
			return
		}
		var input protocol.OperationSync
		if err = json.Unmarshal(body, &input); err != nil {
			t.Error(err)
		}
		response := protocol.OperationSyncResult{Commands: []protocol.MaintenanceCommand{command}, ServerTime: time.Now().UTC(), Acknowledged: map[string]int64{}}
		if cancelOperation {
			control, e := protocol.SignCancellation(id, cluster, command.Digest(), time.Now(), hub)
			if e != nil {
				t.Error(e)
			}
			response.Controls = []protocol.OperationControl{control}
		}
		for _, report := range input.Reports {
			if !report.Validate() {
				t.Error("invalid status report")
			}
			if report.UpgradeCheckpoint != nil && (report.UpgradeCheckpoint.NodeUID != "node-uid" || report.UpgradeCheckpoint.Sequence != 2) {
				t.Error("upgrade checkpoint was not preserved in the hub report")
			}
			reports++
			response.Acknowledged[report.OperationID] = report.Sequence
		}
		if err = json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	client, err := remote.New(server.URL, cluster, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dynamic := dynamicfake.NewSimpleDynamicClient(scheme)
	initializedHolder := cluster
	initializedDuration := int32(protocol.ConnectionTTL.Seconds())
	initializedRenewal := metav1.NewMicroTime(time.Now().UTC())
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", Annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &initializedHolder, LeaseDurationSeconds: &initializedDuration, RenewTime: &initializedRenewal}},
	)
	bridge := Bridge{Remote: client, Dynamic: dynamic, Kubernetes: kube, Namespace: "ops"}
	if err = bridge.Sync(ctx, agentPrivate); err != nil {
		t.Fatal(err)
	}
	inbox := dynamic.Resource(Resource).Namespace("ops")
	object, err := inbox.Get(ctx, "op-"+id, metav1.GetOptions{})
	if err != nil {
		t.Fatal("command not durably created")
	}
	if len(object.GetFinalizers()) != 1 || object.GetFinalizers()[0] != protocol.OperationFinalizer {
		t.Fatal("inbox item was not protected before acceptance")
	}
	mu.Lock()
	cancelOperation = true
	mu.Unlock()
	if err = bridge.Sync(ctx, agentPrivate); err != nil {
		t.Fatal(err)
	}
	object, err = inbox.Get(ctx, "op-"+id, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if object.GetAnnotations()[protocol.CancellationAnnotation] == "" {
		t.Fatal("cancellation was not durably persisted")
	}
	lease, err := kube.CoordinationV1().Leases("ops").Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil || lease.Spec.RenewTime == nil || *lease.Spec.HolderIdentity != cluster {
		t.Fatal("hub connection not recorded after persistence")
	}
	var m operations.NodeMaintenance
	if err = runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, &m); err != nil {
		t.Fatal(err)
	}
	m.Status = operations.NodeMaintenanceStatus{
		OperationID: id, Sequence: 1, Phase: "Pending", Reason: "RequestAccepted",
		Events:            []protocol.PhaseEvent{{Sequence: 1, Phase: "Pending", Reason: "RequestAccepted", Time: metav1.Now()}},
		UpgradeCheckpoint: &protocol.UpgradeCheckpoint{PlanDigest: strings.Repeat("a", 64), NodeUID: "node-uid", Phase: protocol.UpgradePending, Sequence: 2, UpdatedAt: metav1.Now()},
	}
	data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&m)
	if err != nil {
		t.Fatal(err)
	}
	object.Object = data
	if _, err = inbox.UpdateStatus(ctx, object, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = bridge.Sync(ctx, agentPrivate); err != nil {
		t.Fatal(err)
	}
	acknowledged, err := inbox.Get(ctx, object.GetName(), metav1.GetOptions{})
	if err != nil || acknowledged.GetAnnotations()[protocol.AckAnnotation] != "1" {
		t.Fatal("acknowledgement not durable")
	}
	restarted := bridge
	if err = restarted.Sync(ctx, agentPrivate); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if reports != 1 {
		t.Errorf("status resent after durable acknowledgement: %d", reports)
	}
	offline = true
	mu.Unlock()
	before, _ := kube.CoordinationV1().Leases("ops").Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err = restarted.Sync(ctx, agentPrivate); err == nil {
		t.Fatal("disconnection ignored")
	}
	after, _ := kube.CoordinationV1().Leases("ops").Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if !before.Spec.RenewTime.Equal(after.Spec.RenewTime) {
		t.Fatal("renewed authorization while hub disconnected")
	}
	// Existing operation payloads are immutable; conflicting delivery must not overwrite the inbox.
	bad := acknowledged.DeepCopy()
	spec := bad.Object["spec"].(map[string]any)
	spec["signature"] = "conflict"
	if _, err = inbox.Update(ctx, bad, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	offline = false
	mu.Unlock()
	if err = restarted.Sync(ctx, agentPrivate); err == nil {
		t.Fatal("operation payload conflict was accepted")
	}
}

func TestBridgeDeliversRecoveryAfterOperatorClearsTerminalReceipt(t *testing.T) {
	ctx := context.Background()
	const cluster = "11111111-1111-4111-8111-111111111111"
	const operationID = "22222222-2222-4222-8222-222222222222"
	const organization = "33333333-3333-4333-8333-333333333333"
	_, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	command, err := protocol.SignMaintenance(protocol.MaintenancePermit{
		OrganizationID: organization, ClusterID: cluster, ClusterUID: "cluster-uid",
		MaintenanceRequest: protocol.MaintenanceRequest{OperationID: operationID, NodeName: "worker", NodeUID: "node-uid", Action: protocol.DrainAndVerify, Policy: protocol.PolicyReference{Name: "safe", UID: "policy-uid", Generation: 1}},
		IssuedAt:           time.Now(), NotBefore: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Minute),
	}, hubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil || !protocol.Verify(r, agentPrivate.Public().(ed25519.PublicKey), body, time.Now()) {
			t.Errorf("Agent sync request signature invalid: %v", readErr)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var input protocol.OperationSync
		if decodeErr := json.Unmarshal(body, &input); decodeErr != nil || len(input.Reports) != 1 {
			t.Errorf("unexpected recovery sync payload: reports=%d err=%v", len(input.Reports), decodeErr)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		report := input.Reports[0]
		if report.Phase != "RecoveryRequired" || report.OperatorAttestation != nil || report.SafetyEvidence != nil || !report.Validate() {
			t.Errorf("recovery report carried stale terminal receipt or failed validation: %+v", report)
			http.Error(w, "invalid recovery report", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.OperationSyncResult{ServerTime: time.Now().UTC(), Acknowledged: map[string]int64{operationID: report.Sequence}})
	}))
	defer server.Close()
	remoteClient, err := remote.New(server.URL, cluster, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteClient.HTTP = server.Client()
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	events := []protocol.PhaseEvent{}
	eventBase := time.Now().UTC().Add(-10 * time.Second)
	for i, phase := range []string{"Pending", "Validating", "SafetyChecking", "Cordoning", "Draining", "VerifyingNode", "VerifyingWorkloads", "Uncordoning", "Succeeded", "RecoveryRequired"} {
		reason := "test-" + phase
		if phase == "RecoveryRequired" {
			reason = "TerminalRecoveryIncomplete"
		}
		events = append(events, protocol.PhaseEvent{Sequence: int64(i + 1), Phase: phase, Reason: reason, Time: metav1.NewTime(eventBase.Add(time.Duration(i) * time.Second))})
	}
	maintenance := &operations.NodeMaintenance{ObjectMeta: metav1.ObjectMeta{
		Namespace: "ops", Name: "op-" + operationID, Finalizers: []string{protocol.OperationFinalizer},
		Labels:      map[string]string{protocol.OperationGroup + "/cluster-id": cluster},
		Annotations: map[string]string{protocol.AckAnnotation: "9"},
	}, Spec: operations.NodeMaintenanceSpec{Authorization: command.Authorization, Signature: command.Signature}, Status: operations.NodeMaintenanceStatus{
		OperationID: operationID, Sequence: 10, Phase: "RecoveryRequired", Reason: "TerminalRecoveryIncomplete", Events: events,
		// Operator.persist clears the previous terminal receipt when it appends
		// this new nonterminal sequence; the bridge must deliver this exact state.
		SafetyEvidence: nil, OperatorAttestation: nil,
	}}
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(maintenance)
	if err != nil {
		t.Fatal(err)
	}
	object["apiVersion"] = protocol.OperationGroup + "/" + protocol.OperationVersion
	object["kind"] = "NodeMaintenance"
	dynamic := dynamicfake.NewSimpleDynamicClient(scheme, &unstructured.Unstructured{Object: object})
	holder := cluster
	leaseDuration := int32(protocol.ConnectionTTL.Seconds())
	renewal := metav1.NewMicroTime(time.Now().UTC())
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", Annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &leaseDuration, RenewTime: &renewal}},
	)
	bridge := Bridge{Remote: remoteClient, Dynamic: dynamic, Kubernetes: kube, Namespace: "ops", ManagedClusterID: cluster}
	if err = bridge.Sync(ctx, agentPrivate); err != nil {
		t.Fatalf("Agent bridge rejected post-terminal recovery report: %v", err)
	}
}

func TestConnectionLeaseReconnectRequiresSameClusterIdentity(t *testing.T) {
	cluster := "11111111-1111-4111-8111-111111111111"
	otherCluster := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	ctx := context.Background()
	now := time.Now().UTC()
	var syncCallsMu sync.Mutex
	syncCalls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/agent/operations/sync" {
			syncCallsMu.Lock()
			syncCalls++
			syncCallsMu.Unlock()
			_ = json.NewEncoder(w).Encode(protocol.OperationSyncResult{
				ServerTime:   now,
				Commands:     []protocol.MaintenanceCommand{},
				Controls:     []protocol.OperationControl{},
				Acknowledged: map[string]int64{},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client, err := remote.New(server.URL, cluster, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	_, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name          string
		holder        string
		wantErr       bool
		wantHolder    string
		expectNoRenew bool
	}{
		{name: "empty lease waits for operator initialization", holder: "", wantErr: true, wantHolder: "", expectNoRenew: true},
		{name: "same cluster reconnects after expiry", holder: cluster, wantHolder: cluster},
		{name: "expired foreign identity remains fenced", holder: otherCluster, wantErr: true, wantHolder: otherCluster, expectNoRenew: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expired := metav1.NewMicroTime(now.Add(-time.Hour))
			duration := int32(protocol.ConnectionTTL.Seconds())
			annotations := map[string]string{}
			if tc.holder != "" {
				annotations[protocol.RegistrationClusterUIDAnnotation] = "cluster-uid"
				annotations[protocol.RegistrationFencingGenerationAnnotation] = "0"
			}
			kube := kubefake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}, &coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", Annotations: annotations},
				Spec:       coordinationv1.LeaseSpec{HolderIdentity: &tc.holder, LeaseDurationSeconds: &duration, RenewTime: &expired},
			})
			dynamic := dynamicfake.NewSimpleDynamicClient(scheme)
			bridge := Bridge{
				Remote: client, Dynamic: dynamic,
				Kubernetes: kube, Namespace: "ops", ManagedClusterID: cluster,
			}
			err := bridge.Sync(ctx, agentPrivate)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Sync() error = %v, wantErr %v", err, tc.wantErr)
			}
			lease, getErr := kube.CoordinationV1().Leases("ops").Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
			if getErr != nil {
				t.Fatal(getErr)
			}
			if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != tc.wantHolder {
				t.Fatalf("lease holder = %v, want %q", lease.Spec.HolderIdentity, tc.wantHolder)
			}
			if tc.expectNoRenew && !lease.Spec.RenewTime.Equal(&expired) {
				t.Fatalf("foreign lease was renewed while rejecting it: got %v, want %v", lease.Spec.RenewTime, &expired)
			}
			if !tc.wantErr && !lease.Spec.RenewTime.Equal(&metav1.MicroTime{Time: now}) {
				t.Fatalf("legitimate reconnect did not renew at hub time: got %v, want %v", lease.Spec.RenewTime, now)
			}
			items, listErr := dynamic.Resource(Resource).Namespace("ops").List(ctx, metav1.ListOptions{})
			if listErr != nil {
				t.Fatal(listErr)
			}
			if len(items.Items) != 0 {
				t.Fatalf("unexpected local operation state created: %d objects", len(items.Items))
			}
		})
	}
	syncCallsMu.Lock()
	defer syncCallsMu.Unlock()
	if syncCalls != 1 {
		t.Fatalf("hub sync calls = %d, want 1 (empty or foreign Lease must fail before sync)", syncCalls)
	}
}

func TestExpiredForeignLeaseRequiresSignedRecoveryAndLocalOperatorCAS(t *testing.T) {
	cluster := "11111111-1111-4111-8111-111111111111"
	managedCluster := "44444444-4444-4444-8444-444444444444"
	oldCluster := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	recoveryID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	now := time.Now().UTC()
	var evidence protocol.RegistrationRecoveryEvidence
	var signedAuthorization protocol.SignedRegistrationRecoveryAuthorization
	var evidencePosts, authorizationReads int
	var authorizationReady bool
	hubPublic, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/agent/registration-recovery/authorization":
			authorizationReads++
			if evidence.NewClusterID == "" || !authorizationReady {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not_found"}`))
				return
			}
			if signedAuthorization.Authorization == "" {
				a := protocol.RegistrationRecoveryAuthorization{RecoveryID: recoveryID, OrganizationID: "55555555-5555-4555-8555-555555555555", OldClusterID: evidence.OldClusterID, NewClusterID: evidence.NewClusterID, ManagedClusterID: evidence.ManagedClusterID, NewIdentityKeyID: evidence.NewIdentityKeyID, ClusterUID: evidence.ClusterUID, ExpectedLeaseVersion: evidence.LeaseResourceVersion, ExpectedFencingGeneration: evidence.FencingGeneration, NewFencingGeneration: evidence.FencingGeneration + 1, OperationDigest: evidence.OperationDigest, Initiator: "oidc:operator", Approver: "oidc:approver", Mode: protocol.RecoveryModeIndependent, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Minute)}
				var signErr error
				signedAuthorization, signErr = protocol.SignRegistrationRecovery(a, hubPrivate)
				if signErr != nil {
					t.Error(signErr)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"authorization": signedAuthorization, "evidence": evidence})
		case "/v1/agent/registration-recovery/evidence":
			evidencePosts++
			if decodeErr := json.NewDecoder(r.Body).Decode(&evidence); decodeErr != nil {
				t.Error(decodeErr)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"evidence_recorded"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	remoteClient, err := remote.New(server.URL, cluster, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteClient.HTTP = server.Client()
	_, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	renewed := metav1.NewMicroTime(now.Add(-time.Hour))
	duration := int32(protocol.ConnectionTTL.Seconds())
	holder := oldCluster
	empty := ""
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", ResourceVersion: "13"}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &duration, RenewTime: &renewed}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.SlotLease, Namespace: protocol.SlotNamespace}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &empty}},
	)
	dynamic := dynamicfake.NewSimpleDynamicClient(scheme)
	bridge := Bridge{Remote: remoteClient, Dynamic: dynamic, Kubernetes: kube, Namespace: "ops", ManagedClusterID: managedCluster}
	if err = bridge.Sync(context.Background(), agentPrivate); !errors.Is(err, ErrRegistrationRecoveryPending) {
		t.Fatalf("foreign Lease sync error = %v, want pending recovery", err)
	}
	lease, err := kube.CoordinationV1().Leases("ops").Get(context.Background(), protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != oldCluster {
		t.Fatalf("agent transferred foreign Lease without operator approval: %v", lease.Spec.HolderIdentity)
	}
	resource := dynamic.Resource(RecoveryResource).Namespace("ops")
	recoveries, err := resource.List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveries.Items) != 0 {
		t.Fatalf("local authorization was created before the independent approval response: %d objects", len(recoveries.Items))
	}
	// The proof approved by the hub is from the previous sync. A later sync
	// observes an identical cluster snapshot with a different timestamp and
	// signature; it must normalize and verify that proof without changing state.
	authorizationReady = true
	time.Sleep(2 * time.Millisecond)
	if err = bridge.Sync(context.Background(), agentPrivate); !errors.Is(err, ErrRegistrationRecoveryPending) {
		t.Fatalf("approved recovery sync error = %v, want pending local operator CAS", err)
	}
	recoveries, err = resource.List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveries.Items) != 1 {
		t.Fatalf("local recovery authorizations=%d, want one", len(recoveries.Items))
	}
	if authorizationReads < 3 || evidencePosts != 1 || len(hubPublic) != ed25519.PublicKeySize {
		t.Fatalf("recovery exchange counts: authorization reads=%d evidence posts=%d", authorizationReads, evidencePosts)
	}
	// A duplicate sync is idempotent: it reuses the exact authorization, and
	// still leaves Lease ownership to the local operator's resource-version CAS.
	if err = bridge.Sync(context.Background(), agentPrivate); !errors.Is(err, ErrRegistrationRecoveryPending) {
		t.Fatalf("duplicate recovery delivery error = %v, want pending", err)
	}
	recoveries, err = resource.List(context.Background(), metav1.ListOptions{})
	if err != nil || len(recoveries.Items) != 1 || evidencePosts != 1 {
		t.Fatalf("duplicate delivery was not idempotent: records=%d evidencePosts=%d err=%v", len(recoveries.Items), evidencePosts, err)
	}
}

func TestAppliedRegistrationRecoveryCompletesAfterSameHolderLeaseRenewal(t *testing.T) {
	const newRegistration = "b597ba54-6730-4ca4-add3-5ab7374fb1ed"
	const oldRegistration = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	const managedCluster = "a9fa8677-6480-4581-8cde-949b6577eb5c"
	const recoveryID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	const clusterUID = "cluster-uid"
	now := time.Now().UTC()
	recoveryIdentityPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: oldRegistration, NewClusterID: newRegistration, ManagedClusterID: managedCluster,
		ClusterUID: clusterUID, LeaseResourceVersion: "19", FencingGeneration: 0,
		NewIdentityKeyID: protocol.KeyID(recoveryIdentityPublic), OperationDigest: strings.Repeat("a", 64),
	}
	receipt, err := protocol.SignRegistrationRecoveryTransfer(protocol.RegistrationRecoveryTransferReceipt{
		RecoveryID: recoveryID, OrganizationID: "55555555-5555-4555-8555-555555555555", ManagedClusterID: managedCluster,
		OldRegistrationID: oldRegistration, NewRegistrationID: newRegistration, NewIdentityKeyID: evidence.NewIdentityKeyID,
		ClusterUID: clusterUID, ExpectedLeaseResourceVersion: evidence.LeaseResourceVersion,
		LeaseResourceVersion: "21", ExpectedFencingGeneration: 0, FencingGeneration: 1,
		OperationDigest: evidence.OperationDigest, TransferredAt: now,
	}, operatorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	recovery := operations.RegistrationRecovery{
		TypeMeta:   metav1.TypeMeta{APIVersion: operations.GroupVersion.String(), Kind: "RegistrationRecovery"},
		ObjectMeta: metav1.ObjectMeta{Name: "recovery-" + recoveryID, Namespace: "ops"},
		Spec:       operations.RegistrationRecoverySpec{Authorization: "signed-authorization", Signature: strings.Repeat("x", 86), Evidence: string(evidenceJSON)},
		Status:     operations.RegistrationRecoveryStatus{Phase: "Applied", TransferReceipt: string(receiptJSON)},
	}
	recoveryObject, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&recovery)
	if err != nil {
		t.Fatal(err)
	}
	var completion protocol.RegistrationRecoveryCompletion
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/agent/registration-recovery/complete" {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(body, &completion) != nil {
			t.Errorf("read completion body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requestPublic, err := protocol.DecodeKey(r.Header.Get(protocol.AgentPublicKeyHeader))
		if err != nil || protocol.KeyID(requestPublic) != protocol.KeyID(agentPrivate.Public().(ed25519.PublicKey)) || !protocol.Verify(r, requestPublic, body, time.Now()) {
			t.Errorf("completion was not authenticated using the currently active rotated identity")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if completion.NewIdentityKeyID != evidence.NewIdentityKeyID {
			t.Errorf("completion lost the original recovery-authorized identity key: got %s want %s", completion.NewIdentityKeyID, evidence.NewIdentityKeyID)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "completed"})
	}))
	defer server.Close()
	remoteClient, err := remote.New(server.URL, newRegistration, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	remoteClient.HTTP = server.Client()
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dynamic := dynamicfake.NewSimpleDynamicClient(scheme, &unstructured.Unstructured{Object: recoveryObject})
	fence := "1"
	leaseRecovery := recoveryID
	holder := newRegistration
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: clusterUID}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", ResourceVersion: "36", Annotations: map[string]string{
			protocol.RegistrationClusterUIDAnnotation:        clusterUID,
			protocol.RegistrationFencingGenerationAnnotation: fence,
			protocol.RegistrationRecoveryIDAnnotation:        leaseRecovery,
		}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}},
	)
	bridge := Bridge{Remote: remoteClient, Dynamic: dynamic, Kubernetes: kube, Namespace: "ops", ManagedClusterID: managedCluster}
	if err = bridge.completeRegistrationRecovery(context.Background(), agentPrivate, mustGetLease(t, kube, "ops")); err != nil {
		t.Fatal(err)
	}
	if completion.LeaseResourceVersion != receipt.Receipt.LeaseResourceVersion || completion.LeaseResourceVersion == "36" {
		t.Fatalf("idempotent completion did not retain the signed CAS resourceVersion: completion=%q receipt=%q currentLease=36", completion.LeaseResourceVersion, receipt.Receipt.LeaseResourceVersion)
	}
	if completion.NewIdentityKeyID == protocol.KeyID(agentPrivate.Public().(ed25519.PublicKey)) {
		t.Fatal("completion substituted the rotated Agent key for the recovery-authorized key")
	}
}

func mustGetLease(t *testing.T, kube kubernetes.Interface, namespace string) *coordinationv1.Lease {
	t.Helper()
	lease, err := kube.CoordinationV1().Leases(namespace).Get(context.Background(), protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

func TestConnectionLeaseChangeDuringSyncBlocksDeliveryBeforeLocalMutation(t *testing.T) {
	cluster := "11111111-1111-4111-8111-111111111111"
	otherCluster := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	id := "22222222-2222-4222-8222-222222222222"
	now := time.Now().UTC()
	holder := cluster
	duration := int32(protocol.ConnectionTTL.Seconds())
	renewed := metav1.NewMicroTime(now.Add(-time.Minute))
	kube := kubefake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}}, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", Annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "0"}},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &duration, RenewTime: &renewed},
	})
	_, hubPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	permit := protocol.MaintenancePermit{
		OrganizationID: "33333333-3333-4333-8333-333333333333",
		ClusterID:      cluster,
		ClusterUID:     "cluster-uid",
		MaintenanceRequest: protocol.MaintenanceRequest{
			OperationID: id, NodeName: "worker1", NodeUID: "node-uid", Action: protocol.ValidateOnly,
			Policy: protocol.PolicyReference{Name: "safe", UID: "policy-uid", Generation: 1},
		},
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute),
	}
	command, err := protocol.SignMaintenance(permit, hubPrivate)
	if err != nil {
		t.Fatal(err)
	}
	var callsMu sync.Mutex
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callsMu.Lock()
		calls++
		callsMu.Unlock()
		lease, getErr := kube.CoordinationV1().Leases("ops").Get(r.Context(), protocol.ConnectionLease, metav1.GetOptions{})
		if getErr != nil {
			t.Errorf("get connection Lease in test server: %v", getErr)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		lease.Spec.HolderIdentity = &otherCluster
		if _, updateErr := kube.CoordinationV1().Leases("ops").Update(r.Context(), lease, metav1.UpdateOptions{}); updateErr != nil {
			t.Errorf("change connection Lease in test server: %v", updateErr)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.OperationSyncResult{
			ServerTime:   now,
			Commands:     []protocol.MaintenanceCommand{command},
			Controls:     []protocol.OperationControl{},
			Acknowledged: map[string]int64{},
		})
	}))
	defer server.Close()
	client, err := remote.New(server.URL, cluster, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP = server.Client()
	_, agentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	if err = operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dynamic := dynamicfake.NewSimpleDynamicClient(scheme)
	bridge := Bridge{Remote: client, Dynamic: dynamic, Kubernetes: kube, Namespace: "ops"}
	if err = bridge.Sync(context.Background(), agentPrivate); err == nil || !strings.Contains(err.Error(), "connection lease belongs to another cluster") {
		t.Fatalf("Sync() error = %v, want foreign-identity fence", err)
	}
	callsMu.Lock()
	defer callsMu.Unlock()
	if calls != 1 {
		t.Fatalf("hub sync calls = %d, want 1", calls)
	}
	items, err := dynamic.Resource(Resource).Namespace("ops").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(items.Items) != 0 {
		t.Fatalf("stale response created local operation state: %d objects", len(items.Items))
	}
	lease, err := kube.CoordinationV1().Leases("ops").Get(context.Background(), protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != otherCluster {
		t.Fatalf("foreign holder changed after rejection: lease=%#v err=%v", lease, err)
	}
}

func TestKubeRequestErrorIncludesEndpointAndStatusWithoutRequestData(t *testing.T) {
	err := kubeRequestError("PATCH", "/apis/operations.kordex.local/v1alpha1/namespaces/kordex-system/nodemaintenances/op-test", apierrors.NewBadRequest("sensitive request body"))
	message := err.Error()
	for _, want := range []string{"PATCH /apis/operations.kordex.local/v1alpha1/namespaces/kordex-system/nodemaintenances/op-test", "status=400", "reason=BadRequest"} {
		if !strings.Contains(message, want) {
			t.Errorf("error %q does not contain %q", message, want)
		}
	}
	if strings.Contains(message, "sensitive request body") {
		t.Fatalf("request body leaked into diagnostic: %q", message)
	}
}

type syncTransport func(*http.Request) (*http.Response, error)

func (f syncTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestBridgeDefersTerminalUntilOperatorReceipt(t *testing.T) {
	ctx := context.Background()
	const cluster = "11111111-1111-4111-8111-111111111111"
	const terminal = "22222222-2222-4222-8222-222222222222"
	const pending = "33333333-3333-4333-8333-333333333333"
	_, hub, _ := ed25519.GenerateKey(rand.Reader)
	agentPublic, agent, _ := ed25519.GenerateKey(rand.Reader)
	operatorPublic, operator, _ := ed25519.GenerateKey(rand.Reader)
	scheme := runtime.NewScheme()
	if err := operations.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	dynamic := dynamicfake.NewSimpleDynamicClient(scheme)
	inbox := dynamic.Resource(Resource).Namespace("ops")
	now := time.Now().UTC()
	stamp := metav1.NewTime(now.Truncate(time.Second))
	create := func(id string) *operations.NodeMaintenance {
		command, err := protocol.SignMaintenance(protocol.MaintenancePermit{
			OrganizationID: "44444444-4444-4444-8444-444444444444", ClusterID: cluster, ClusterUID: "cluster-uid",
			MaintenanceRequest: protocol.MaintenanceRequest{OperationID: id, NodeName: "worker", NodeUID: "node-uid", Action: protocol.DrainAndVerify, Policy: protocol.PolicyReference{Name: "safe", UID: "policy-uid", Generation: 1}},
			IssuedAt:           now, NotBefore: now, ExpiresAt: now.Add(time.Minute),
		}, hub)
		if err != nil {
			t.Fatal(err)
		}
		m := &operations.NodeMaintenance{
			TypeMeta:   metav1.TypeMeta{APIVersion: operations.GroupVersion.String(), Kind: "NodeMaintenance"},
			ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "op-" + id, Labels: map[string]string{protocol.OperationGroup + "/cluster-id": cluster}},
			Spec:       operations.NodeMaintenanceSpec{Authorization: command.Authorization, Signature: command.Signature},
			Status:     operations.NodeMaintenanceStatus{OperationID: id, Sequence: 1, Phase: "Pending", Reason: "Accepted", Events: []protocol.PhaseEvent{{Sequence: 1, Phase: "Pending", Reason: "Accepted", Time: stamp}}},
		}
		if id == terminal {
			m.Status.Sequence, m.Status.Phase, m.Status.Reason = 2, "Cancelled", "CancelledByHub"
			m.Status.Events = append(m.Status.Events, protocol.PhaseEvent{Sequence: 2, Phase: m.Status.Phase, Reason: m.Status.Reason, Time: stamp})
		}
		data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = inbox.Create(ctx, &unstructured.Unstructured{Object: data}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := create(terminal)
	create(pending)
	digest := m.Spec.Command().Digest()
	report, err := protocol.SignOperatorOperationReport(protocol.OperationReport{
		OperationID: terminal, Sequence: 2, Phase: m.Status.Phase, Reason: m.Status.Reason, Events: m.Status.Events,
		SafetyEvidence: &protocol.OperationSafetyEvidence{Kind: protocol.OperationSafetyNoMutation, OperationID: terminal, ClusterID: cluster, ClusterUID: "cluster-uid", TargetNodeName: "worker", TargetNodeUID: "node-uid", Action: protocol.DrainAndVerify, Attempt: 1, PermitDigest: digest, ReportSequence: 2, VerifiedAt: stamp, Conditions: []string{"NoMutationObserved"}},
	}, digest, operator)
	if err != nil {
		t.Fatal(err)
	}
	client, err := remote.New("https://hub.invalid", cluster, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	var want string
	client.HTTP = &http.Client{Transport: syncTransport(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		var input protocol.OperationSync
		if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
			return nil, err
		}
		acks := map[string]int64{}
		if want == "" {
			if len(input.Reports) != 0 {
				t.Fatal("sent partial receipt")
			}
		} else {
			if len(input.Reports) != 1 || input.Reports[0].OperationID != want {
				t.Fatalf("expected only %s, got %d reports", want, len(input.Reports))
			}
			got := input.Reports[0]
			if want == terminal && (!protocol.VerifyOperatorOperationReportAttestation(got, digest, operatorPublic) || !protocol.VerifyOperationReportAttestation(got, digest, agentPublic)) {
				t.Fatal("missing valid dual signature")
			}
			acks[want] = got.Sequence
		}
		w := httptest.NewRecorder()
		err := json.NewEncoder(w).Encode(protocol.OperationSyncResult{ServerTime: time.Now().UTC(), Acknowledged: acks})
		return w.Result(), err
	})}
	holder := cluster
	duration := int32(protocol.ConnectionTTL.Seconds())
	renewal := metav1.NewMicroTime(now.Add(-time.Second))
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-uid"}},
		&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "ops", Annotations: map[string]string{protocol.RegistrationClusterUIDAnnotation: "cluster-uid", protocol.RegistrationFencingGenerationAnnotation: "0"}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &duration, RenewTime: &renewal}},
	)
	bridge := Bridge{Remote: client, Dynamic: dynamic, Kubernetes: kube, Namespace: "ops", ManagedClusterID: cluster}
	for step, tc := range []struct {
		evidence    *protocol.OperationSafetyEvidence
		attestation *protocol.OperationReportAttestation
		send, ack   string
	}{
		{send: pending},
		{evidence: report.SafetyEvidence},
		{attestation: report.OperatorAttestation},
		{evidence: report.SafetyEvidence, attestation: report.OperatorAttestation, send: terminal, ack: "2"},
	} {
		want = tc.send
		if step > 0 {
			m.Status.SafetyEvidence, m.Status.OperatorAttestation = tc.evidence, tc.attestation
			data, err := runtime.DefaultUnstructuredConverter.ToUnstructured(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = inbox.UpdateStatus(ctx, &unstructured.Unstructured{Object: data}, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := bridge.Sync(ctx, agent); err != nil {
			t.Fatal(err)
		}
		obj, err := inbox.Get(ctx, m.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := obj.GetAnnotations()[protocol.AckAnnotation]; got != tc.ack {
			t.Fatalf("step %d: terminal acknowledgement %q", step, got)
		}
		lease, err := kube.CoordinationV1().Leases("ops").Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
		if err != nil || !lease.Spec.RenewTime.After(renewal.Time) {
			t.Fatal("lease not renewed")
		}
	}
}
