package store_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/httpapi"
	"kordex.local/control-plane/internal/store"
)

const workloadReadToken = "workload-observation-integration-token"

type workloadObservationVerifier struct{}

func (workloadObservationVerifier) Verify(_ context.Context, token string) (string, error) {
	if token != workloadReadToken {
		return "", errors.New("invalid integration token")
	}
	return "workload-observer", nil
}

func TestSignedAgentPodObservationsPersistAndReadThroughAuthorizedAPI(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("CI requires a disposable KORDEX_TEST_DATABASE_URL")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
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
	org, err := db.CreateOrganization(ctx, "pod-observation-"+store.NewID(), "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "local", "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, SiteID: site.ID, FleetID: fleet.ID, Name: "workload-inventory", Provider: "self-managed"}, "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "integration", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentRequest := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "kube-" + store.NewID(), Token: enrollment.Token, PublicKey: protocol.EncodeKey(public)}
	enrollmentRequest.Proof = protocol.Proof(private, protocol.EnrollmentMessage(enrollmentRequest))
	if _, err = db.EnrollAgent(ctx, enrollmentRequest, store.NewID()); err != nil {
		t.Fatal(err)
	}
	if err = db.SetMembership(ctx, org.ID, "workload-observer", "viewer", "integration", store.NewID()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	report := protocol.Report{
		ClusterUID: enrollmentRequest.ClusterUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.37.2", Nodes: []protocol.Node{{
			UID: "node-uid-1", Name: "worker-1", Labels: map[string]string{}, Capacity: map[string]string{"cpu": "4", "memory": "8Gi"},
			Allocatable: map[string]string{"cpu": "3900m", "memory": "7Gi"}, Usage: map[string]string{"cpu": "250m", "memory": "2Gi"}, UsageObservedAt: &now,
		}},
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", ResourceVersions: map[string]string{"pods": "123", "events": "123"},
			Metrics:     &protocol.ResourceMetricsObservation{State: "Observed", Source: "KubernetesMetricsAPI", ObservedAt: &now},
			EventsState: "Observed", EventsComplete: true, EventsObservedAt: &now, EventsResourceVersion: "123",
			Events:  []protocol.KubernetesEventObservation{{EventUID: "event-uid-1", Namespace: "apps", Name: "api-0.1", ResourceUID: "pod-uid-123", ResourceKind: "Pod", ResourceName: "api-0", Type: "Warning", Reason: "BackOff", Message: "Back-off restarting failed container", ReportingController: "kubelet", Count: 3, FirstObservedAt: &now, LastObservedAt: &now}},
			Summary: protocol.WorkloadInventorySummary{Pods: 1, UnhealthyPods: 1}, PodObservationsComplete: true,
			PodObservations: []protocol.PodObservation{{
				UID: "pod-uid-123", Namespace: "apps", Name: "api-0", OwnerKind: "StatefulSet", OwnerName: "api", NodeName: "worker-1", Phase: "Running", Ready: false,
				Containers: []protocol.PodContainerEvidence{{Name: "api", Kind: "container", Image: "registry.example/api:v2", ImageID: "registry.example/api@sha256:abcd", State: "Waiting", WaitingReason: "CrashLoopBackOff", RestartCount: 7, Limits: map[string]string{"memory": "256Mi"}, Usage: map[string]string{"cpu": "40m", "memory": "128Mi"}, UsageObservedAt: &now}},
				Issues:     []protocol.PodIssueEvidence{{Code: "CrashLoopBackOff", Severity: "Critical", State: "Active"}},
			}},
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Resources: []string{}, Pods: []string{}},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Resources: []string{}, Pods: []string{}},
			},
			Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
			PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{}, Nodes: []protocol.NodeSafetyEvidence{},
		},
	}
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	server := httpapi.NewWithOptions(db, "unused-bootstrap-token-at-least-32-bytes", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), httpapi.Options{Verifier: workloadObservationVerifier{}, AllowBootstrap: false})
	ingest := httptest.NewRequest(http.MethodPost, "/v1/agent/report", bytes.NewReader(body))
	ingest.Header.Set("Content-Type", "application/json")
	protocol.Sign(ingest, cluster.ID, private, body, now)
	ingestResponse := httptest.NewRecorder()
	server.ServeHTTP(ingestResponse, ingest)
	if ingestResponse.Code != http.StatusOK {
		t.Fatalf("signed agent report was rejected: %d %s", ingestResponse.Code, ingestResponse.Body.String())
	}

	read := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/clusters/"+cluster.ID+"/workloads/pods?limit=10&issue=CrashLoopBackOff", nil)
	read.Header.Set("Authorization", "Bearer "+workloadReadToken)
	readResponse := httptest.NewRecorder()
	server.ServeHTTP(readResponse, read)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("authorized pod observations read failed: %d %s", readResponse.Code, readResponse.Body.String())
	}
	var page struct {
		Fresh    bool                      `json:"fresh"`
		Complete bool                      `json:"complete"`
		Total    int                       `json:"total"`
		Items    []protocol.PodObservation `json:"items"`
	}
	if err = json.Unmarshal(readResponse.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if !page.Fresh || !page.Complete || page.Total != 1 || len(page.Items) != 1 || page.Items[0].UID != "pod-uid-123" || page.Items[0].Containers[0].WaitingReason != "CrashLoopBackOff" || page.Items[0].Containers[0].Usage["memory"] != "128Mi" {
		t.Fatalf("signed pod report did not survive PostgreSQL round-trip and API projection: %+v", page)
	}
	fleetPage, err := db.FleetWorkloadPods(ctx, org.ID, store.FleetPodFilter{IssueState: "Active", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if fleetPage.Total != 1 || len(fleetPage.Items) != 1 || fleetPage.Items[0].ClusterID != cluster.ID || fleetPage.Items[0].Name != "api-0" || !fleetPage.Items[0].Connected || !fleetPage.Items[0].Fresh || !fleetPage.Items[0].Complete || fleetPage.IssueCounts["CrashLoopBackOff"] != 1 {
		t.Fatalf("normalized fleet query did not return the indexed pod and its state: %+v", fleetPage)
	}
	exactPodPage, err := db.FleetWorkloadPods(ctx, org.ID, store.FleetPodFilter{ClusterID: cluster.ID, Namespace: "apps", PodUID: "pod-uid-123", IssueState: "All", Limit: 1})
	if err != nil || exactPodPage.Total != 1 || len(exactPodPage.Items) != 1 || exactPodPage.Items[0].UID != "pod-uid-123" {
		t.Fatalf("stable pod UID filter did not return the exact observed resource: %+v err=%v", exactPodPage, err)
	}
	missingPodPage, err := db.FleetWorkloadPods(ctx, org.ID, store.FleetPodFilter{ClusterID: cluster.ID, Namespace: "apps", PodUID: "another-pod-uid", IssueState: "All", Limit: 1})
	if err != nil || missingPodPage.Total != 0 || len(missingPodPage.Items) != 0 {
		t.Fatalf("stable pod UID filter returned a different resource: %+v err=%v", missingPodPage, err)
	}
	// On-demand logs require an operator membership and traverse the signed
	// agent synchronization channel. Raw output is returned once, then cleared.
	logBody := `{"clusterId":"` + cluster.ID + `","namespace":"apps","podUid":"pod-uid-123","container":"api","tailLines":100,"maxBytes":4096}`
	viewerLogRequest := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/workloads/log-requests", bytes.NewBufferString(logBody))
	viewerLogRequest.Header.Set("Authorization", "Bearer "+workloadReadToken)
	viewerLogRequest.Header.Set("Content-Type", "application/json")
	viewerLogResponse := httptest.NewRecorder()
	server.ServeHTTP(viewerLogResponse, viewerLogRequest)
	if viewerLogResponse.Code != http.StatusForbidden {
		t.Fatalf("viewer accessed pod log request: %d %s", viewerLogResponse.Code, viewerLogResponse.Body.String())
	}
	if err = db.SetMembership(ctx, org.ID, "workload-observer", "operator", "integration", store.NewID()); err != nil {
		t.Fatal(err)
	}
	logRequest := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/workloads/log-requests", bytes.NewBufferString(logBody))
	logRequest.Header.Set("Authorization", "Bearer "+workloadReadToken)
	logRequest.Header.Set("Content-Type", "application/json")
	logRequestResponse := httptest.NewRecorder()
	server.ServeHTTP(logRequestResponse, logRequest)
	if logRequestResponse.Code != http.StatusAccepted {
		t.Fatalf("operator log request was rejected: %d %s", logRequestResponse.Code, logRequestResponse.Body.String())
	}
	var queued store.PodLogStatus
	if err = json.Unmarshal(logRequestResponse.Body.Bytes(), &queued); err != nil || queued.RequestID == "" || queued.Status != "Pending" {
		t.Fatalf("invalid queued log status: %+v err=%v", queued, err)
	}
	firstSync := signedPodLogSync(t, server, cluster.ID, private, protocol.PodLogSync{})
	if len(firstSync.Requests) != 1 || firstSync.Requests[0].RequestID != queued.RequestID || firstSync.Requests[0].PodUID != "pod-uid-123" || firstSync.Requests[0].Container != "api" {
		t.Fatalf("agent did not receive exact bounded pod request: %+v", firstSync.Requests)
	}
	logResult := protocol.PodLogResult{RequestID: queued.RequestID, State: "Succeeded", Content: "SENSITIVE_LOG_SENTINEL\n", CompletedAt: time.Now().UTC()}
	if resultSync := signedPodLogSync(t, server, cluster.ID, private, protocol.PodLogSync{Results: []protocol.PodLogResult{logResult}}); len(resultSync.Requests) != 0 {
		t.Fatalf("completed request was redelivered: %+v", resultSync.Requests)
	}
	readLogs := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/workloads/log-requests/"+queued.RequestID, nil)
	readLogs.Header.Set("Authorization", "Bearer "+workloadReadToken)
	readLogsResponse := httptest.NewRecorder()
	server.ServeHTTP(readLogsResponse, readLogs)
	var delivered store.PodLogStatus
	if readLogsResponse.Code != http.StatusOK || json.Unmarshal(readLogsResponse.Body.Bytes(), &delivered) != nil || delivered.Status != "Succeeded" || delivered.Content != "SENSITIVE_LOG_SENTINEL\n" {
		t.Fatalf("operator did not receive on-demand logs: %d %+v %s", readLogsResponse.Code, delivered, readLogsResponse.Body.String())
	}
	secondRead := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/workloads/log-requests/"+queued.RequestID, nil)
	secondRead.Header.Set("Authorization", "Bearer "+workloadReadToken)
	secondReadResponse := httptest.NewRecorder()
	server.ServeHTTP(secondReadResponse, secondRead)
	var redelivered store.PodLogStatus
	if secondReadResponse.Code != http.StatusOK || json.Unmarshal(secondReadResponse.Body.Bytes(), &redelivered) != nil || redelivered.Content != "" {
		t.Fatalf("log output was not single-read: %d %+v", secondReadResponse.Code, redelivered)
	}
	var leaked int
	if err = db.Pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE organization_id=$1 AND metadata::text LIKE $2", org.ID, "%SENSITIVE_LOG_SENTINEL%").Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("raw log content was persisted to audit: count=%d err=%v", leaked, err)
	}
	cleanupBody := `{"clusterId":"` + cluster.ID + `","namespace":"apps","podUid":"pod-uid-123","container":"api","tailLines":50,"maxBytes":1024}`
	cleanupRequest := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/workloads/log-requests", bytes.NewBufferString(cleanupBody))
	cleanupRequest.Header.Set("Authorization", "Bearer "+workloadReadToken)
	cleanupRequest.Header.Set("Content-Type", "application/json")
	cleanupResponse := httptest.NewRecorder()
	server.ServeHTTP(cleanupResponse, cleanupRequest)
	var pendingCleanup store.PodLogStatus
	if cleanupResponse.Code != http.StatusAccepted || json.Unmarshal(cleanupResponse.Body.Bytes(), &pendingCleanup) != nil {
		t.Fatalf("second operator log request failed: %d %s", cleanupResponse.Code, cleanupResponse.Body.String())
	}
	cleanupOffer := signedPodLogSync(t, server, cluster.ID, private, protocol.PodLogSync{})
	if len(cleanupOffer.Requests) != 1 || cleanupOffer.Requests[0].RequestID != pendingCleanup.RequestID {
		t.Fatalf("agent did not receive log request for expiry test: %+v", cleanupOffer.Requests)
	}
	cleanupResult := protocol.PodLogResult{RequestID: pendingCleanup.RequestID, State: "Succeeded", Content: "EXPIRING_LOG_SENTINEL", CompletedAt: time.Now().UTC()}
	_ = signedPodLogSync(t, server, cluster.ID, private, protocol.PodLogSync{Results: []protocol.PodLogResult{cleanupResult}})
	if _, err = db.Pool.Exec(ctx, "UPDATE pod_log_requests SET expires_at=now()-interval '1 second' WHERE id=$1", pendingCleanup.RequestID); err != nil {
		t.Fatal(err)
	}
	if err = db.CleanupPodLogs(ctx); err != nil {
		t.Fatalf("periodic transient-log cleanup failed: %v", err)
	}
	var cleanupStatus string
	var cleanupContent *string
	if err = db.Pool.QueryRow(ctx, "SELECT status,response_text FROM pod_log_requests WHERE id=$1", pendingCleanup.RequestID).Scan(&cleanupStatus, &cleanupContent); err != nil || cleanupStatus != "Succeeded" || cleanupContent != nil {
		t.Fatalf("expired log response was not cleared while retaining result metadata: status=%s content=%v err=%v", cleanupStatus, cleanupContent, err)
	}
	fleetRead := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/workloads/pods?issue=CrashLoopBackOff&issueState=Active&health=Unhealthy&limit=10", nil)
	fleetRead.Header.Set("Authorization", "Bearer "+workloadReadToken)
	fleetResponse := httptest.NewRecorder()
	server.ServeHTTP(fleetResponse, fleetRead)
	if fleetResponse.Code != http.StatusOK {
		t.Fatalf("authorized fleet pod observations read failed: %d %s", fleetResponse.Code, fleetResponse.Body.String())
	}
	var fleetAPIPage struct {
		Total int `json:"total"`
		Items []struct {
			ClusterID string `json:"clusterId"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"items"`
	}
	if err = json.Unmarshal(fleetResponse.Body.Bytes(), &fleetAPIPage); err != nil {
		t.Fatal(err)
	}
	if fleetAPIPage.Total != 1 || len(fleetAPIPage.Items) != 1 || fleetAPIPage.Items[0].ClusterID != cluster.ID || fleetAPIPage.Items[0].Name != "api-0" || fleetAPIPage.Items[0].Namespace != "apps" {
		t.Fatalf("fleet API did not expose the indexed pod with cluster identity: %+v", fleetAPIPage)
	}
	eventPage, err := db.FleetWorkloadEvents(ctx, org.ID, store.FleetEventFilter{ClusterID: cluster.ID, Namespace: "apps", Reason: "BackOff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if eventPage.Total != 1 || len(eventPage.Items) != 1 || eventPage.Items[0].EventUID != "event-uid-1" || eventPage.Items[0].ResourceUID != "pod-uid-123" || eventPage.Items[0].Message != "Back-off restarting failed container" {
		t.Fatalf("normalized event query did not return the signed event: %+v", eventPage)
	}
	eventRead := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/workloads/events?reason=BackOff&namespace=apps&limit=10", nil)
	eventRead.Header.Set("Authorization", "Bearer "+workloadReadToken)
	eventResponse := httptest.NewRecorder()
	server.ServeHTTP(eventResponse, eventRead)
	if eventResponse.Code != http.StatusOK {
		t.Fatalf("authorized workload event query returned %d: %s", eventResponse.Code, eventResponse.Body.String())
	}
	var eventAPIPage store.FleetEventPage
	if err = json.Unmarshal(eventResponse.Body.Bytes(), &eventAPIPage); err != nil || eventAPIPage.Total != 1 || len(eventAPIPage.Items) != 1 {
		t.Fatalf("fleet event API did not return expected event: %+v err=%v", eventAPIPage, err)
	}
	otherTenantEvents, err := db.FleetWorkloadEvents(ctx, store.NewID(), store.FleetEventFilter{Limit: 10})
	if err != nil || otherTenantEvents.Total != 0 || len(otherTenantEvents.Items) != 0 {
		t.Fatalf("fleet event query exposed another tenant: %+v err=%v", otherTenantEvents, err)
	}
	eventUpdate := report
	eventUpdate.Version = 2
	eventUpdate.ObservedAt = now.Add(time.Second)
	eventUpdate.WorkloadInventory.ObservedAt = eventUpdate.ObservedAt
	eventUpdate.WorkloadInventory.EventsObservedAt = &eventUpdate.ObservedAt
	eventUpdate.WorkloadInventory.Events[0].Count = 5
	eventUpdate.WorkloadInventory.Events[0].LastObservedAt = &eventUpdate.ObservedAt
	eventUpdate.WorkloadInventory.Events[0].Message = "container still restarting"
	eventUpdateBody, err := json.Marshal(eventUpdate)
	if err != nil {
		t.Fatal(err)
	}
	eventUpdateRequest := httptest.NewRequest(http.MethodPost, "/v1/agent/report", bytes.NewReader(eventUpdateBody))
	eventUpdateRequest.Header.Set("Content-Type", "application/json")
	protocol.Sign(eventUpdateRequest, cluster.ID, private, eventUpdateBody, eventUpdate.ObservedAt)
	eventUpdateResponse := httptest.NewRecorder()
	server.ServeHTTP(eventUpdateResponse, eventUpdateRequest)
	if eventUpdateResponse.Code != http.StatusOK {
		t.Fatalf("repeated event report was rejected: %d %s", eventUpdateResponse.Code, eventUpdateResponse.Body.String())
	}
	eventPage, err = db.FleetWorkloadEvents(ctx, org.ID, store.FleetEventFilter{Limit: 10})
	if err != nil || eventPage.Total != 1 || len(eventPage.Items) != 1 || eventPage.Items[0].Count != 5 || eventPage.Items[0].Message != "container still restarting" {
		t.Fatalf("repeated event observation was not upserted by stable identity: %+v err=%v", eventPage, err)
	}
	otherTenantPage, err := db.FleetWorkloadPods(ctx, store.NewID(), store.FleetPodFilter{IssueState: "All", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if otherTenantPage.Total != 0 || len(otherTenantPage.Items) != 0 {
		t.Fatalf("fleet workload query exposed another tenant: %+v", otherTenantPage)
	}

	// A partial report updates the cluster-level freshness state, but it must
	// not delete pod rows from the last complete snapshot or call them healthy.
	eventAttemptAt := now.Add(2 * time.Second)
	partial := protocol.Report{ClusterUID: enrollmentRequest.ClusterUID, Version: 3, ObservedAt: eventAttemptAt, KubernetesVersion: "v1.37.2",
		Nodes: []protocol.Node{}, WorkloadInventory: &protocol.ClusterWorkloadInventory{ObservedAt: eventAttemptAt, State: "Partial", PodObservationsComplete: false,
			EventsState: "Unknown", EventsObservedAt: &eventAttemptAt, EventsReasonCode: "Forbidden",
			PodObservations: []protocol.PodObservation{}, Summary: protocol.WorkloadInventorySummary{},
			StorageSystems: protocol.ClusterStorageSystems{RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Resources: []string{}, Pods: []string{}}, Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Resources: []string{}, Pods: []string{}}},
			Workloads:      []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{}, PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{}, Nodes: []protocol.NodeSafetyEvidence{},
		}}
	partialBody, err := json.Marshal(partial)
	if err != nil {
		t.Fatal(err)
	}
	partialRequest := httptest.NewRequest(http.MethodPost, "/v1/agent/report", bytes.NewReader(partialBody))
	partialRequest.Header.Set("Content-Type", "application/json")
	protocol.Sign(partialRequest, cluster.ID, private, partialBody, partial.ObservedAt)
	partialResponse := httptest.NewRecorder()
	server.ServeHTTP(partialResponse, partialRequest)
	if partialResponse.Code != http.StatusOK {
		t.Fatalf("partial report was rejected: %d %s", partialResponse.Code, partialResponse.Body.String())
	}
	fleetPage, err = db.FleetWorkloadPods(ctx, org.ID, store.FleetPodFilter{IssueState: "Active", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if fleetPage.Total != 1 || fleetPage.Summary.HealthyPods != 0 || fleetPage.Summary.UnknownPods != 1 || fleetPage.Items[0].Complete {
		t.Fatalf("partial report erased or marked the previous pod healthy: %+v", fleetPage)
	}
	eventPage, err = db.FleetWorkloadEvents(ctx, org.ID, store.FleetEventFilter{Limit: 10})
	if err != nil || eventPage.Total != 1 || len(eventPage.Items) != 1 || eventPage.Items[0].ObservationState != "Unknown" || eventPage.Items[0].ObservationComplete {
		t.Fatalf("incomplete event collection deleted history or claimed completeness: %+v err=%v", eventPage, err)
	}
	incidentPage, err := db.FleetWorkloadIncidents(ctx, org.ID, store.FleetIssueIncidentFilter{PodUID: "pod-uid-123", State: "All", Limit: 10})
	if err != nil || incidentPage.Total != 1 || len(incidentPage.Items) != 1 || incidentPage.Items[0].State != "Active" {
		t.Fatalf("partial pod snapshot must not resolve an active issue episode: %+v err=%v", incidentPage, err)
	}

	// A still-present Pod UID with a complete, ready observation resolves the
	// issue. A later recurrence creates a new episode, and a complete snapshot
	// that omits the UID marks that episode deleted rather than recovered.
	recovered := report
	recovered.WorkloadInventory = cloneWorkloadInventory(report.WorkloadInventory)
	recovered.Version = 4
	recovered.ObservedAt = now.Add(3 * time.Second)
	recovered.WorkloadInventory.ObservedAt = recovered.ObservedAt
	recovered.WorkloadInventory.PodObservationsComplete = true
	recovered.WorkloadInventory.PodObservations[0].Phase = "Running"
	recovered.WorkloadInventory.PodObservations[0].Ready = true
	recovered.WorkloadInventory.PodObservations[0].Containers[0].State = "Running"
	recovered.WorkloadInventory.PodObservations[0].Containers[0].Ready = true
	recovered.WorkloadInventory.PodObservations[0].Containers[0].WaitingReason = ""
	recovered.WorkloadInventory.PodObservations[0].Issues[0].State = "Historical"
	acceptSignedWorkloadReport(t, server, cluster.ID, private, recovered)
	incidentPage, err = db.FleetWorkloadIncidents(ctx, org.ID, store.FleetIssueIncidentFilter{State: "All", Limit: 10})
	if err != nil || incidentPage.Total != 1 || incidentPage.Items[0].State != "Resolved" || incidentPage.Items[0].Resolution != "ObservedHistorical" || incidentPage.Items[0].ResolvedAt == nil {
		t.Fatalf("same-UID fresh recovery was not retained as resolved evidence: %+v err=%v", incidentPage, err)
	}

	recurred := report
	recurred.WorkloadInventory = cloneWorkloadInventory(report.WorkloadInventory)
	recurred.Version = 5
	recurred.ObservedAt = now.Add(4 * time.Second)
	recurred.WorkloadInventory.ObservedAt = recurred.ObservedAt
	recurred.WorkloadInventory.PodObservationsComplete = true
	acceptSignedWorkloadReport(t, server, cluster.ID, private, recurred)
	incidentPage, err = db.FleetWorkloadIncidents(ctx, org.ID, store.FleetIssueIncidentFilter{State: "All", Limit: 10})
	if err != nil || incidentPage.Total != 2 || incidentPage.Summary.Active != 1 || incidentPage.Summary.Resolved != 1 || incidentPage.Items[0].State != "Active" || incidentPage.Items[0].Recurrence != 2 {
		t.Fatalf("recurrence did not create a distinct second episode: %+v err=%v", incidentPage, err)
	}

	deleted := recurred
	deleted.WorkloadInventory = cloneWorkloadInventory(recurred.WorkloadInventory)
	deleted.Version = 6
	deleted.ObservedAt = now.Add(5 * time.Second)
	deleted.WorkloadInventory.ObservedAt = deleted.ObservedAt
	deleted.WorkloadInventory.PodObservations = []protocol.PodObservation{}
	deleted.WorkloadInventory.PodObservationsComplete = true
	for resource := range deleted.WorkloadInventory.ResourceVersions {
		deleted.WorkloadInventory.ResourceVersions[resource] = "124"
	}
	deleted.WorkloadInventory.EventsResourceVersion = "124"
	acceptSignedWorkloadReport(t, server, cluster.ID, private, deleted)
	incidentPage, err = db.FleetWorkloadIncidents(ctx, org.ID, store.FleetIssueIncidentFilter{State: "All", Limit: 10})
	if err != nil || incidentPage.Total != 2 || incidentPage.Summary.Active != 0 || incidentPage.Summary.Resolved != 1 || incidentPage.Summary.ResourceDeleted != 1 {
		t.Fatalf("complete snapshot deletion was incorrectly treated as recovery: %+v err=%v", incidentPage, err)
	}
	incidentRead := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/workloads/incidents?state=ResourceDeleted&issue=CrashLoopBackOff&limit=10", nil)
	incidentRead.Header.Set("Authorization", "Bearer "+workloadReadToken)
	incidentResponse := httptest.NewRecorder()
	server.ServeHTTP(incidentResponse, incidentRead)
	if incidentResponse.Code != http.StatusOK {
		t.Fatalf("authorized workload incident query failed: %d %s", incidentResponse.Code, incidentResponse.Body.String())
	}
	var incidentAPIPage store.FleetIssueIncidentPage
	if err = json.Unmarshal(incidentResponse.Body.Bytes(), &incidentAPIPage); err != nil || incidentAPIPage.Total != 1 || len(incidentAPIPage.Items) != 1 || incidentAPIPage.Items[0].Resolution != "PodUIDAbsentFromCompleteSnapshot" {
		t.Fatalf("tenant-authorized incident API omitted deletion evidence: %+v err=%v", incidentAPIPage, err)
	}
	if _, err = db.Pool.Exec(ctx, `UPDATE workload_issue_incidents SET last_reported_at=$2 WHERE cluster_id=$1`, cluster.ID, time.Now().Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	incidentPage, err = db.FleetWorkloadIncidents(ctx, org.ID, store.FleetIssueIncidentFilter{State: "All", Limit: 10})
	if err != nil || incidentPage.Summary.StaleClusters != 1 || len(incidentPage.Items) != 2 || incidentPage.Items[0].Fresh {
		t.Fatalf("fresh agent heartbeat incorrectly made old issue evidence fresh: %+v err=%v", incidentPage, err)
	}
	wrongTenantIncidents := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+store.NewID()+"/workloads/incidents", nil)
	wrongTenantIncidents.Header.Set("Authorization", "Bearer "+workloadReadToken)
	wrongTenantIncidentResponse := httptest.NewRecorder()
	server.ServeHTTP(wrongTenantIncidentResponse, wrongTenantIncidents)
	if wrongTenantIncidentResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant incident read returned %d", wrongTenantIncidentResponse.Code)
	}
	wrongTenant := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+store.NewID()+"/clusters/"+cluster.ID+"/workloads/pods", nil)
	wrongTenant.Header.Set("Authorization", "Bearer "+workloadReadToken)
	wrongTenantResponse := httptest.NewRecorder()
	server.ServeHTTP(wrongTenantResponse, wrongTenant)
	if wrongTenantResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant workload read returned %d", wrongTenantResponse.Code)
	}
	wrongTenantEvents := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+store.NewID()+"/workloads/events", nil)
	wrongTenantEvents.Header.Set("Authorization", "Bearer "+workloadReadToken)
	wrongTenantEventsResponse := httptest.NewRecorder()
	server.ServeHTTP(wrongTenantEventsResponse, wrongTenantEvents)
	if wrongTenantEventsResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant Kubernetes event read returned %d", wrongTenantEventsResponse.Code)
	}
}

func acceptSignedWorkloadReport(t *testing.T, server http.Handler, clusterID string, private ed25519.PrivateKey, report protocol.Report) {
	t.Helper()
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/agent/report", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	protocol.Sign(req, clusterID, private, body, report.ObservedAt)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("signed workload report was rejected: %d %s", response.Code, response.Body.String())
	}
}

func signedPodLogSync(t *testing.T, server http.Handler, clusterID string, private ed25519.PrivateKey, input protocol.PodLogSync) protocol.PodLogSyncResult {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	req := httptest.NewRequest(http.MethodPost, "/v1/agent/workload-logs/sync", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	protocol.Sign(req, clusterID, private, body, now)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("signed agent pod log sync failed: %d %s", response.Code, response.Body.String())
	}
	var result protocol.PodLogSyncResult
	if err = json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func cloneWorkloadInventory(source *protocol.ClusterWorkloadInventory) *protocol.ClusterWorkloadInventory {
	if source == nil {
		return nil
	}
	clone := *source
	clone.PodObservations = append([]protocol.PodObservation{}, source.PodObservations...)
	for i := range clone.PodObservations {
		clone.PodObservations[i].Issues = append([]protocol.PodIssueEvidence{}, source.PodObservations[i].Issues...)
		clone.PodObservations[i].Containers = append([]protocol.PodContainerEvidence{}, source.PodObservations[i].Containers...)
		clone.PodObservations[i].Conditions = append([]protocol.PodConditionEvidence{}, source.PodObservations[i].Conditions...)
	}
	clone.Events = append([]protocol.KubernetesEventObservation{}, source.Events...)
	clone.ResourceVersions = make(map[string]string, len(source.ResourceVersions))
	for key, value := range source.ResourceVersions {
		clone.ResourceVersions[key] = value
	}
	return &clone
}
