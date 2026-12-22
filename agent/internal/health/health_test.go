package health

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthAndReadinessReflectLeaderAndRecentSuccessfulSync(t *testing.T) {
	state := New(time.Minute)
	started := state.startedAt
	if got := state.SnapshotAt(started.Add(time.Second)); got.Ready || got.Leader {
		t.Fatalf("new agent reported ready before leader sync: %+v", got)
	}
	state.SetLeader(true)
	state.RecordCycle(nil)
	lastSuccess := *state.SnapshotAt(time.Now().UTC()).LastSuccessfulSync
	if got := state.SnapshotAt(lastSuccess.Add(30 * time.Second)); !got.Ready || !got.Leader {
		t.Fatalf("leader with fresh successful sync is not ready: %+v", got)
	}
	if got := state.SnapshotAt(lastSuccess.Add(time.Minute + time.Second)); got.Ready {
		t.Fatalf("stale sync reported ready: %+v", got)
	}
	state.SetLeader(false)
	if got := state.SnapshotAt(lastSuccess.Add(time.Second)); got.Ready || got.Leader {
		t.Fatalf("non-leader reported ready: %+v", got)
	}

	response := httptest.NewRecorder()
	state.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK || response.Body.String() != "ok\n" {
		t.Fatalf("liveness failed during non-ready state: %d %q", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	state.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"ready":false`) {
		t.Fatalf("readiness did not report not-ready state: %d %s", response.Code, response.Body.String())
	}
}

func TestHealthDiagnosticsRedactCycleErrorsAndRecoverReadiness(t *testing.T) {
	state := New(time.Minute)
	state.SetLeader(true)
	state.RecordCycle(errors.New("authorization header contains private-token"))
	snapshot := state.SnapshotAt(time.Now().UTC())
	if snapshot.Ready || snapshot.ConsecutiveFailures != 1 || snapshot.LastFailureCode != "CycleFailed" {
		t.Fatalf("failed cycle status is incorrect: %+v", snapshot)
	}
	response := httptest.NewRecorder()
	state.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if strings.Contains(response.Body.String(), "private-token") || strings.Contains(response.Body.String(), "authorization header") {
		t.Fatal("agent diagnostics exposed raw cycle error data")
	}
	state.RecordCycle(nil)
	snapshot = state.SnapshotAt(time.Now().UTC())
	if !snapshot.Ready || snapshot.ConsecutiveFailures != 0 || snapshot.LastFailureCode != "" {
		t.Fatalf("successful cycle did not restore readiness: %+v", snapshot)
	}

	response = httptest.NewRecorder()
	state.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("health endpoint accepted non-GET method: %d", response.Code)
	}
}

type classifiedCycleError struct {
	code string
	err  string
}

func (e classifiedCycleError) Error() string       { return e.err }
func (e classifiedCycleError) FailureCode() string { return e.code }

func TestReadinessExposesOnlyAllowlistedCycleStage(t *testing.T) {
	state := New(time.Minute)
	state.SetLeader(true)
	state.RecordCycle(classifiedCycleError{code: "inventory_report_upload", err: "response contains synthetic-private-token"})
	snapshot := state.SnapshotAt(time.Now().UTC())
	if snapshot.LastFailureCode != "inventory_report_upload" {
		t.Fatalf("safe cycle stage was not recorded: %+v", snapshot)
	}
	response := httptest.NewRecorder()
	state.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if strings.Contains(response.Body.String(), "synthetic-private-token") || strings.Contains(response.Body.String(), "response contains") {
		t.Fatalf("readiness leaked raw cycle error: %s", response.Body.String())
	}
	state.RecordCycle(classifiedCycleError{code: "synthetic-token-value", err: "failure"})
	if got := state.SnapshotAt(time.Now().UTC()).LastFailureCode; got != "CycleFailed" {
		t.Fatalf("unrecognized cycle stage was exposed: %q", got)
	}
}

func TestReadinessAllowsBoundedReportFailureClass(t *testing.T) {
	state := New(time.Minute)
	state.RecordCycle(classifiedCycleError{code: "inventory_report_invalid", err: "server response with synthetic-token"})
	if got := state.SnapshotAt(time.Now().UTC()).LastFailureCode; got != "inventory_report_invalid" {
		t.Fatalf("bounded report failure class not recorded: %q", got)
	}
}

func TestReadinessAllowsBoundedRenewalTrustFailureStage(t *testing.T) {
	state := New(time.Minute)
	state.RecordCycle(classifiedCycleError{code: "renewal_trust", err: "response contains synthetic-private-token"})
	if got := state.SnapshotAt(time.Now().UTC()).LastFailureCode; got != "renewal_trust" {
		t.Fatalf("renewal trust stage was not exposed as a bounded code: %q", got)
	}
}

func TestReadinessAllowsWorkloadReportFailureCategory(t *testing.T) {
	state := New(time.Minute)
	state.RecordCycle(classifiedCycleError{code: "inventory_report_invalid_workload_inventory_pods", err: "server response with synthetic-token"})
	if got := state.SnapshotAt(time.Now().UTC()).LastFailureCode; got != "inventory_report_invalid_workload_inventory_pods" {
		t.Fatalf("bounded workload report failure class not recorded: %q", got)
	}
}

func TestIdentityLifecycleReadinessReportsExpiryAndRenewalFailureWithoutSecrets(t *testing.T) {
	state := New(time.Minute)
	now := time.Now().UTC()
	expires := now.Add(30 * time.Minute)
	rotated := now.Add(-23 * time.Hour)
	failed := now.Add(-2 * time.Minute)
	state.RecordIdentityLifecycle(&expires, &rotated, &failed, "hub_unavailable", time.Hour)
	snapshot := state.SnapshotAt(now)
	if snapshot.IdentityStatus != "renewal_failed" || snapshot.IdentityExpiresAt == nil || snapshot.IdentityLastRotatedAt == nil || snapshot.IdentityLastRenewalFailureCode != "hub_unavailable" || snapshot.IdentityRemainingSeconds == nil || *snapshot.IdentityRemainingSeconds != 1800 {
		t.Fatalf("identity lifecycle status missing or inaccurate: %+v", snapshot)
	}
	response := httptest.NewRecorder()
	state.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	body := response.Body.String()
	if !strings.Contains(body, `"identityStatus":"renewal_failed"`) || strings.Contains(body, "private-key") || strings.Contains(body, "registration-id") {
		t.Fatalf("readiness did not expose safe identity status: %s", body)
	}
	state.RecordIdentityLifecycle(&expires, &rotated, nil, "", time.Hour)
	if got := state.SnapshotAt(now.Add(2 * time.Hour)); got.IdentityStatus != "expired" {
		t.Fatalf("expired identity not distinguished: %+v", got)
	}
}
