package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type FleetRepository interface {
	CreateFleet(context.Context, string, string, string, string) (store.Fleet, error)
	ListFleets(context.Context, string, int, int) ([]store.Fleet, error)
	CreateCluster(context.Context, store.Cluster, string, string) (store.Cluster, error)
	ListClusters(context.Context, string, int, int) ([]store.Cluster, error)
	IssueEnrollment(context.Context, string, string, string, string) (store.EnrollmentToken, error)
	EnrollAgent(context.Context, protocol.Enrollment, string) (protocol.Identity, error)
	AgentIdentity(context.Context, string) (store.AgentKey, error)
	CheckAgent(context.Context, string, string, string) (protocol.Identity, error)
	AcceptReport(context.Context, string, string, string, protocol.Report) error
	RotateAgent(context.Context, string, string, string, string, protocol.Rotation, string) (protocol.Identity, error)
	RevokeAgent(context.Context, string, string, string, string) error
	ListNodes(context.Context, string, string, int, int) ([]protocol.Node, error)
	MaintenancePolicyCatalog(context.Context, string, string) (store.PolicyCatalogSnapshot, error)
	Membership(context.Context, string, string) (string, error)
	SetMembership(context.Context, string, string, string, string, string) error
	OrganizationsForSubject(context.Context, string, int, int) ([]store.Organization, error)
}

type AgentRenewalRepository interface {
	AgentRenewalTrust(context.Context, string) (store.RenewalTrustKey, error)
	RegisterAgentRenewalTrust(context.Context, string, string, string, string, protocol.RenewalTrustRegistration, string) (time.Time, error)
	RenewAgentIdentity(context.Context, string, string, string, string, protocol.IdentityRenewalRequest, string) (protocol.Identity, error)
}

type WorkloadInventoryRepository interface {
	ClusterWorkloadInventory(context.Context, string, string) (store.WorkloadInventorySnapshot, error)
}

type FleetWorkloadRepository interface {
	FleetWorkloadPods(context.Context, string, store.FleetPodFilter) (store.FleetWorkloadPage, error)
}

type FleetWorkloadEventRepository interface {
	FleetWorkloadEvents(context.Context, string, store.FleetEventFilter) (store.FleetEventPage, error)
}

type FleetWorkloadIncidentRepository interface {
	FleetWorkloadIncidents(context.Context, string, store.FleetIssueIncidentFilter) (store.FleetIssueIncidentPage, error)
}

type PodLogRepository interface {
	RequestPodLogs(context.Context, string, string, string, store.PodLogRequestInput) (store.PodLogStatus, error)
	ReadPodLogStatus(context.Context, string, string, string, string) (store.PodLogStatus, error)
}

type PodLogSyncRepository interface {
	SyncPodLogs(context.Context, string, string, string, protocol.PodLogSync, string) (protocol.PodLogSyncResult, error)
}

type MembershipListRepository interface {
	ListMemberships(context.Context, string, int, int) ([]store.MembershipRecord, error)
}

type RegistrationRecoveryAgentRepository interface {
	RecordRegistrationRecoveryEvidence(context.Context, protocol.RegistrationRecoveryEvidence, string) error
	RegistrationRecoveryAuthorization(context.Context, string, string, string) (store.RegistrationRecoveryBundle, error)
	CompleteRegistrationRecovery(context.Context, protocol.RegistrationRecoveryCompletion, string, string) error
}

type RegistrationRecoveryRepository interface {
	RegisterRegistrationRecoveryOperatorKey(context.Context, string, string, string, string, string, ed25519.PublicKey) error
	InitiateRegistrationRecovery(context.Context, string, string, string, string, string) (store.RegistrationRecovery, error)
	CancelRegistrationRecovery(context.Context, string, string, string, string, string, *protocol.SignedRegistrationRecoveryCancellationReceipt) error
	GetRegistrationRecovery(context.Context, string, string, string) (store.RegistrationRecoveryReview, error)
	GetActiveRegistrationRecovery(context.Context, string, string) (store.RegistrationRecoveryReview, bool, error)
	ApproveRegistrationRecovery(context.Context, string, string, string, string, string, ed25519.PrivateKey) (protocol.SignedRegistrationRecoveryAuthorization, store.RegistrationRecovery, error)
}

type RegistrationRecoveryCandidateRetirementRepository interface {
	RetireUnboundRegistrationRecoveryCandidates(context.Context, string, string, string, string, string) (int, error)
}

type RegistrationHubTransferAdminRepository interface {
	InitiateHubRegistrationTransfer(context.Context, string, string, string, string, string, string, ed25519.PublicKey) (store.HubRegistrationTransfer, error)
	ApproveHubRegistrationTransfer(context.Context, string, string, string, string, string, string, ed25519.PrivateKey) (store.HubRegistrationTransfer, error)
	GetHubRegistrationTransfer(context.Context, string, string, string) (store.HubRegistrationTransfer, error)
	ImportHubRegistrationTransfer(context.Context, string, string, string, string, string, string, string, string, ed25519.PublicKey, protocol.SignedRegistrationTransferRelease, protocol.SignedRegistrationTransferOperatorConsent, string) (store.Cluster, store.HubRegistrationTransfer, error)
	AuthorizeHubRegistrationTransfer(context.Context, string, string, string, string, string, ed25519.PrivateKey) (store.HubRegistrationTransfer, error)
}

type RegistrationHubTransferAgentRepository interface {
	PendingSourceHubRegistrationTransfer(context.Context, string, string, string) (store.HubRegistrationTransfer, error)
	RecordHubRegistrationTransferConsent(context.Context, string, string, string, protocol.SignedRegistrationTransferOperatorConsent, string) error
	PendingDestinationHubRegistrationTransfer(context.Context, string, string, ed25519.PrivateKey, string) (store.HubRegistrationTransfer, error)
	CompleteHubRegistrationTransfer(context.Context, protocol.SignedRegistrationTransferOperatorReceipt, string, string, ed25519.PublicKey, string) error
}

type RegistrationRetirementRepository interface {
	InitiateRegistrationRetirement(context.Context, string, string, string, string, string, string, string) (store.RegistrationRetirement, error)
	ApproveRegistrationRetirement(context.Context, string, string, string, string, string) (store.RegistrationRetirement, error)
	RejectRegistrationRetirement(context.Context, string, string, string, string, string, string) error
	GetRegistrationRetirement(context.Context, string, string, string) (store.RegistrationRetirement, error)
}

func (s *Server) registerFleetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/hub/registration-transfer-key", s.registrationTransferHubKey)
	mux.Handle("GET /v1/organizations/{organizationID}/recovery-policy", s.auth(http.HandlerFunc(s.recoveryPolicyAdmin)))
	mux.Handle("PUT /v1/organizations/{organizationID}/recovery-policy", s.auth(http.HandlerFunc(s.recoveryPolicyAdmin)))
	for _, route := range []string{"GET /v1/organizations/{organizationID}/fleets", "POST /v1/organizations/{organizationID}/fleets", "GET /v1/organizations/{organizationID}/clusters", "POST /v1/organizations/{organizationID}/clusters", "GET /v1/organizations/{organizationID}/maintenance-readiness", "POST /v1/organizations/{organizationID}/maintenance-plans/dry-run", "GET /v1/organizations/{organizationID}/workloads/pods", "GET /v1/organizations/{organizationID}/workloads/events", "GET /v1/organizations/{organizationID}/workloads/incidents", "POST /v1/organizations/{organizationID}/workloads/log-requests", "GET /v1/organizations/{organizationID}/workloads/log-requests/{requestID}", "POST /v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens", "POST /v1/organizations/{organizationID}/clusters/{clusterID}/revoke", "GET /v1/organizations/{organizationID}/clusters/{clusterID}/nodes", "GET /v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-policies", "GET /v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-readiness", "GET /v1/organizations/{organizationID}/clusters/{clusterID}/workloads", "GET /v1/organizations/{organizationID}/clusters/{clusterID}/workloads/pods", "GET /v1/organizations/{organizationID}/memberships", "PUT /v1/organizations/{organizationID}/memberships"} {
		mux.Handle(route, s.auth(http.HandlerFunc(s.fleetAdmin)))
	}
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("PUT /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-keys", s.auth(http.HandlerFunc(s.recoveryOperatorKeyAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations", s.auth(http.HandlerFunc(s.recoveryOperatorKeyAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations/{rotationID}/approve", s.auth(http.HandlerFunc(s.recoveryOperatorKeyAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations/{rotationID}/reject", s.auth(http.HandlerFunc(s.recoveryOperatorKeyAdmin)))
	mux.Handle("GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/cancel", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve", s.auth(http.HandlerFunc(s.registrationRecoveryAdmin)))
	mux.Handle("GET /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}", s.auth(http.HandlerFunc(s.hubRegistrationTransferAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers", s.auth(http.HandlerFunc(s.hubRegistrationTransferAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/approve", s.auth(http.HandlerFunc(s.hubRegistrationTransferAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/authorize", s.auth(http.HandlerFunc(s.hubRegistrationTransferAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/hub-registration-transfer-imports", s.auth(http.HandlerFunc(s.hubRegistrationTransferAdmin)))
	mux.Handle("GET /v1/agent/hub-registration-transfer/release", http.HandlerFunc(s.agent))
	mux.Handle("POST /v1/agent/hub-registration-transfer/consent", http.HandlerFunc(s.agent))
	mux.Handle("GET /v1/agent/hub-registration-transfer/authorization", http.HandlerFunc(s.agent))
	mux.Handle("POST /v1/agent/hub-registration-transfer/complete", http.HandlerFunc(s.agent))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements", s.auth(http.HandlerFunc(s.registrationRetirementAdmin)))
	mux.Handle("GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}", s.auth(http.HandlerFunc(s.registrationRetirementAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}/approve", s.auth(http.HandlerFunc(s.registrationRetirementAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}/reject", s.auth(http.HandlerFunc(s.registrationRetirementAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens/cancel", s.auth(http.HandlerFunc(s.registrationAbandonmentAdmin)))
	mux.Handle("POST /v1/organizations/{organizationID}/clusters/{clusterID}/abandon", s.auth(http.HandlerFunc(s.registrationAbandonmentAdmin)))
	for _, method := range []string{"GET", "POST"} {
		mux.Handle(method+" /v1/organizations/{organizationID}/clusters/{clusterID}/operations", s.auth(http.HandlerFunc(s.operationAdmin)))
	}
	for _, route := range []string{
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/authorization",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop/started",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop/complete",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/start",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/start/complete",
	} {
		mux.Handle(route, s.auth(http.HandlerFunc(s.labLifecycleAdmin)))
	}
	mux.HandleFunc("POST /v1/agent/operations/sync", s.agent)
	mux.HandleFunc("POST /v1/agent/workload-logs/sync", s.agent)
	mux.HandleFunc("POST /v1/agent/enroll", s.enroll)
	for _, route := range []string{"GET /v1/agent/identity", "GET /v1/agent/registration-recovery/authorization", "POST /v1/agent/registration-recovery/evidence", "POST /v1/agent/registration-recovery/complete", "POST /v1/agent/report", "POST /v1/agent/rotate"} {
		mux.HandleFunc(route, s.agent)
	}
	mux.HandleFunc("POST /v1/agent/renewal-trust", s.agent)
	mux.HandleFunc("POST /v1/agent/renew", s.agent)
}
func requestID(r *http.Request) string { v, _ := r.Context().Value(requestKey{}).(string); return v }
func (s *Server) fleetRepo(w http.ResponseWriter) (FleetRepository, bool) {
	repo, ok := s.repo.(FleetRepository)
	if !ok {
		problem(w, 503, "inventory_unavailable")
	}
	return repo, ok
}
func (s *Server) fleetAdmin(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.fleetRepo(w)
	if !ok {
		return
	}
	org := r.PathValue("organizationID")
	cluster := r.PathValue("clusterID")
	if cluster != "" && !validID(cluster) {
		problem(w, 400, "invalid_cluster_id")
		return
	}
	switch r.Pattern {
	case "POST /v1/organizations/{organizationID}/workloads/log-requests":
		var input struct {
			ClusterID string `json:"clusterId"`
			Namespace string `json:"namespace"`
			PodUID    string `json:"podUid"`
			Container string `json:"container"`
			Previous  bool   `json:"previous"`
			TailLines int    `json:"tailLines"`
			MaxBytes  int    `json:"maxBytes"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !validID(input.ClusterID) || !validText(input.Namespace, 253) || !validText(input.PodUID, 128) || !validText(input.Container, 253) || input.TailLines < 1 || input.TailLines > protocol.MaxPodLogLines || input.MaxBytes < 1 || input.MaxBytes > protocol.MaxPodLogBytes {
			problem(w, 400, "invalid_pod_log_request")
			return
		}
		logs, ok := s.repo.(PodLogRepository)
		if !ok {
			problem(w, 503, "pod_logs_unavailable")
			return
		}
		result, err := logs.RequestPodLogs(r.Context(), org, principal(r).Subject, requestID(r), store.PodLogRequestInput{ClusterID: input.ClusterID, Namespace: input.Namespace, PodUID: input.PodUID, Container: input.Container, Previous: input.Previous, TailLines: input.TailLines, MaxBytes: input.MaxBytes})
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusAccepted, result)
	case "GET /v1/organizations/{organizationID}/workloads/log-requests/{requestID}":
		id := r.PathValue("requestID")
		if !validID(id) {
			problem(w, 400, "invalid_request_id")
			return
		}
		logs, ok := s.repo.(PodLogRepository)
		if !ok {
			problem(w, 503, "pod_logs_unavailable")
			return
		}
		result, err := logs.ReadPodLogStatus(r.Context(), org, principal(r).Subject, id, requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
	case "GET /v1/organizations/{organizationID}/workloads/pods":
		workloadRepo, ok := s.repo.(FleetWorkloadRepository)
		if !ok {
			problem(w, 503, "inventory_unavailable")
			return
		}
		filter, ok := fleetPodFilter(w, r)
		if !ok {
			return
		}
		result, err := workloadRepo.FleetWorkloadPods(r.Context(), org, filter)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, result)
	case "GET /v1/organizations/{organizationID}/workloads/events":
		eventRepo, ok := s.repo.(FleetWorkloadEventRepository)
		if !ok {
			problem(w, 503, "inventory_unavailable")
			return
		}
		filter, ok := fleetEventFilter(w, r)
		if !ok {
			return
		}
		result, err := eventRepo.FleetWorkloadEvents(r.Context(), org, filter)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, result)
	case "GET /v1/organizations/{organizationID}/workloads/incidents":
		incidentRepo, ok := s.repo.(FleetWorkloadIncidentRepository)
		if !ok {
			problem(w, 503, "inventory_unavailable")
			return
		}
		filter, ok := fleetIssueIncidentFilter(w, r)
		if !ok {
			return
		}
		result, err := incidentRepo.FleetWorkloadIncidents(r.Context(), org, filter)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, result)
	case "GET /v1/organizations/{organizationID}/memberships":
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		listRepo, ok := s.repo.(MembershipListRepository)
		if !ok {
			problem(w, 503, "inventory_unavailable")
			return
		}
		items, err := listRepo.ListMemberships(r.Context(), org, limit, offset)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset})
	case "PUT /v1/organizations/{organizationID}/memberships":
		var input struct {
			Subject string `json:"subject"`
			Role    string `json:"role"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !validText(input.Subject, 255) || (input.Role != "viewer" && input.Role != "administrator" && input.Role != "operator" && input.Role != "approver") {
			problem(w, 400, "invalid_membership")
			return
		}
		if err := repo.SetMembership(r.Context(), org, input.Subject, input.Role, actor(r), requestID(r)); err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, map[string]string{"status": "updated"})
	case "POST /v1/organizations/{organizationID}/fleets":
		var input struct {
			Name string `json:"name"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !validName(input.Name) {
			problem(w, 400, "invalid_name")
			return
		}
		item, err := repo.CreateFleet(r.Context(), org, input.Name, actor(r), requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 201, item)
	case "GET /v1/organizations/{organizationID}/fleets":
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		items, err := repo.ListFleets(r.Context(), org, limit, offset)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset})
	case "POST /v1/organizations/{organizationID}/clusters":
		var input struct {
			Name             string                  `json:"name"`
			FleetID          string                  `json:"fleetId"`
			SiteID           string                  `json:"siteId"`
			Provider         string                  `json:"provider"`
			ProviderMetadata *store.ProviderMetadata `json:"providerMetadata,omitempty"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !validName(input.Name) || !validID(input.FleetID) || !validID(input.SiteID) || (input.Provider != "self-managed" && input.Provider != "gke" && input.Provider != "eks" && input.Provider != "aks") {
			problem(w, 400, "invalid_cluster")
			return
		}
		if input.Provider == "gke" && !store.ValidGKEProviderMetadata(input.ProviderMetadata) || input.Provider != "gke" && input.ProviderMetadata != nil {
			problem(w, 400, "invalid_provider_metadata")
			return
		}
		item, err := repo.CreateCluster(r.Context(), store.Cluster{OrganizationID: org, FleetID: input.FleetID, SiteID: input.SiteID, Name: input.Name, Provider: input.Provider, ProviderMetadata: input.ProviderMetadata}, actor(r), requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 201, item)
	case "GET /v1/organizations/{organizationID}/clusters":
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		items, err := repo.ListClusters(r.Context(), org, limit, offset)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset})
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens":
		item, err := repo.IssueEnrollment(r.Context(), org, cluster, actor(r), requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 201, item)
	case "POST /v1/organizations/{organizationID}/clusters/{clusterID}/revoke":
		if err := repo.RevokeAgent(r.Context(), org, cluster, actor(r), requestID(r)); err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, map[string]string{"status": "revoked"})
	case "GET /v1/organizations/{organizationID}/clusters/{clusterID}/nodes":
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		items, err := repo.ListNodes(r.Context(), org, cluster, limit, offset)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset})
	case "GET /v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-policies":
		catalog, err := repo.MaintenancePolicyCatalog(r.Context(), org, cluster)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, catalog)
	case "GET /v1/organizations/{organizationID}/maintenance-readiness":
		s.handleFleetMaintenanceReadiness(w, r, repo, org)
	case "POST /v1/organizations/{organizationID}/maintenance-plans/dry-run":
		s.handleMaintenancePlanDryRun(w, r, repo, org)
	case "GET /v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-readiness":
		s.handleMaintenanceReadiness(w, r, repo, org, cluster)
	case "GET /v1/organizations/{organizationID}/clusters/{clusterID}/workloads":
		wlRepo, ok := s.repo.(WorkloadInventoryRepository)
		if !ok {
			problem(w, 503, "inventory_unavailable")
			return
		}
		snapshot, err := wlRepo.ClusterWorkloadInventory(r.Context(), org, cluster)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		// Keep the existing summary/safety endpoint compact. Individual pod
		// details are served through the paginated read-only endpoint below.
		if snapshot.Inventory != nil {
			inventorySummary := *snapshot.Inventory
			inventorySummary.PodObservations = nil
			inventorySummary.Events = nil
			snapshot.Inventory = &inventorySummary
		}
		write(w, 200, snapshot)
	case "GET /v1/organizations/{organizationID}/clusters/{clusterID}/workloads/pods":
		wlRepo, ok := s.repo.(WorkloadInventoryRepository)
		if !ok {
			problem(w, 503, "inventory_unavailable")
			return
		}
		snapshot, err := wlRepo.ClusterWorkloadInventory(r.Context(), org, cluster)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		limit, offset, ok := podPage(w, r)
		if !ok {
			return
		}
		search, namespace, issue, issueState := r.URL.Query().Get("search"), r.URL.Query().Get("namespace"), r.URL.Query().Get("issue"), r.URL.Query().Get("issueState")
		if issueState == "" {
			issueState = "Active"
		}
		if len(search) > 128 || len(namespace) > 253 || len(issue) > 64 || !slices.Contains([]string{"Active", "Historical", "All"}, issueState) || !utf8.ValidString(search+namespace+issue) {
			problem(w, 400, "invalid_workload_filter")
			return
		}
		var inventory *protocol.ClusterWorkloadInventory
		if snapshot.Inventory != nil {
			inventory = snapshot.Inventory
		}
		items, issueCounts, total := filterPodObservations(inventory, search, namespace, issue, issueState)
		if offset > len(items) {
			offset = len(items)
		}
		end := min(offset+limit, len(items))
		// Keep the JSON collection shape stable for clusters whose agents have
		// not reported pod-level observations yet. A nil slice would serialize
		// as null and break clients that render an empty workload state.
		pageItems := append([]protocol.PodObservation{}, items[offset:end]...)
		state, complete := "Unknown", false
		if inventory != nil {
			state, complete = inventory.State, inventory.PodObservationsComplete
		}
		write(w, 200, map[string]any{
			"observedAt": snapshot.ObservedAt, "fresh": snapshot.Fresh, "state": state,
			"complete": complete, "total": total, "issueCounts": issueCounts,
			"items": pageItems, "limit": limit, "offset": offset,
		})
	}
}

const (
	readinessPageSize    = 500
	maxReadinessClusters = 2000
	maxReadinessNodes    = protocol.MaxNodes
)

var (
	errReadinessClusterLimit = &readinessLimitError{code: "fleet_size_limit_exceeded"}
	errReadinessNodeLimit    = &readinessLimitError{code: "cluster_node_limit_exceeded"}
)

type readinessLimitError struct{ code string }

func (e *readinessLimitError) Error() string { return e.code }

func listAllClusters(ctx context.Context, repo FleetRepository, org string) ([]store.Cluster, error) {
	seen := map[string]struct{}{}
	out := []store.Cluster{}
	for offset := 0; ; offset += readinessPageSize {
		page, err := repo.ListClusters(ctx, org, readinessPageSize, offset)
		if err != nil {
			return nil, err
		}
		for _, c := range page {
			if _, dup := seen[c.ID]; dup {
				continue
			}
			seen[c.ID] = struct{}{}
			out = append(out, c)
			if len(out) > maxReadinessClusters {
				return nil, errReadinessClusterLimit
			}
		}
		if len(page) < readinessPageSize {
			break
		}
	}
	return out, nil
}

func listAllNodes(ctx context.Context, repo FleetRepository, org, clusterID string) ([]protocol.Node, error) {
	seen := map[string]struct{}{}
	out := []protocol.Node{}
	for offset := 0; ; offset += readinessPageSize {
		page, err := repo.ListNodes(ctx, org, clusterID, readinessPageSize, offset)
		if err != nil {
			return nil, err
		}
		for _, n := range page {
			key := n.UID
			if key == "" {
				key = n.Name
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, n)
			if len(out) > maxReadinessNodes {
				return nil, errReadinessNodeLimit
			}
		}
		if len(page) < readinessPageSize {
			break
		}
	}
	return out, nil
}

func (s *Server) buildReadinessInput(ctx context.Context, repo FleetRepository, org string, c store.Cluster, now time.Time) (protocol.ReadinessAssessmentInput, error) {
	nodes, err := listAllNodes(ctx, repo, org, c.ID)
	if err != nil {
		return protocol.ReadinessAssessmentInput{}, err
	}
	catalogSnap, err := repo.MaintenancePolicyCatalog(ctx, org, c.ID)
	if err != nil {
		return protocol.ReadinessAssessmentInput{}, err
	}
	var catalog *protocol.MaintenancePolicyCatalog
	if catalogSnap.ObservedAt != nil || len(catalogSnap.Items) > 0 || catalogSnap.Capabilities != nil {
		catalog = &protocol.MaintenancePolicyCatalog{
			Items:        catalogSnap.Items,
			Capabilities: catalogSnap.Capabilities,
		}
		if catalogSnap.ObservedAt != nil {
			catalog.ObservedAt = *catalogSnap.ObservedAt
		}
	}
	var wlInv *protocol.ClusterWorkloadInventory
	var wlObs *time.Time
	wlFresh := false
	if wlRepo, ok := s.repo.(WorkloadInventoryRepository); ok {
		wlSnap, err := wlRepo.ClusterWorkloadInventory(ctx, org, c.ID)
		if err != nil {
			return protocol.ReadinessAssessmentInput{}, err
		}
		wlInv = wlSnap.Inventory
		wlObs = wlSnap.ObservedAt
		wlFresh = wlSnap.Fresh
	}
	invFresh := c.ObservedAt != nil && now.Sub(*c.ObservedAt) <= 90*time.Second
	return protocol.ReadinessAssessmentInput{
		ClusterID:                  c.ID,
		ClusterName:                c.Name,
		Connected:                  c.Connected,
		RegistrationLifecycleState: c.RegistrationLifecycleState,
		AgentIdentityStatus:        c.AgentIdentityStatus,
		AgentIdentityExpiresAt:     c.AgentIdentityExpiresAt,
		LastHeartbeatAt:            c.LastHeartbeatAt,
		InventoryObservedAt:        c.ObservedAt,
		InventoryFresh:             invFresh,
		Nodes:                      nodes,
		WorkloadInventory:          wlInv,
		WorkloadInventoryObserved:  wlObs,
		WorkloadInventoryFresh:     wlFresh,
		PolicyCatalog:              catalog,
		PolicyCatalogObserved:      catalogSnap.ObservedAt,
		PolicyCatalogFresh:         catalogSnap.Fresh,
	}, nil
}

type readinessSnapshotProvider interface {
	ReadinessFleetSnapshot(ctx context.Context, org, clusterFilter string, maxClusters, maxNodesPerCluster int) ([]store.ReadinessClusterSnapshot, error)
}

func snapshotToReadinessInput(snap store.ReadinessClusterSnapshot, now time.Time) protocol.ReadinessAssessmentInput {
	var catalog *protocol.MaintenancePolicyCatalog
	if snap.PolicyCatalog.ObservedAt != nil || len(snap.PolicyCatalog.Items) > 0 || snap.PolicyCatalog.Capabilities != nil {
		catalog = &protocol.MaintenancePolicyCatalog{
			Items:        snap.PolicyCatalog.Items,
			Capabilities: snap.PolicyCatalog.Capabilities,
		}
		if snap.PolicyCatalog.ObservedAt != nil {
			catalog.ObservedAt = *snap.PolicyCatalog.ObservedAt
		}
	}
	c := snap.Cluster
	invFresh := c.ObservedAt != nil && now.Sub(*c.ObservedAt) <= 90*time.Second
	return protocol.ReadinessAssessmentInput{
		ClusterID:                  c.ID,
		ClusterName:                c.Name,
		Connected:                  c.Connected,
		RegistrationLifecycleState: c.RegistrationLifecycleState,
		AgentIdentityStatus:        c.AgentIdentityStatus,
		AgentIdentityExpiresAt:     c.AgentIdentityExpiresAt,
		LastHeartbeatAt:            c.LastHeartbeatAt,
		InventoryObservedAt:        c.ObservedAt,
		InventoryFresh:             invFresh,
		Nodes:                      snap.Nodes,
		WorkloadInventory:          snap.WorkloadInventory.Inventory,
		WorkloadInventoryObserved:  snap.WorkloadInventory.ObservedAt,
		WorkloadInventoryFresh:     snap.WorkloadInventory.Fresh,
		PolicyCatalog:              catalog,
		PolicyCatalogObserved:      snap.PolicyCatalog.ObservedAt,
		PolicyCatalogFresh:         snap.PolicyCatalog.Fresh,
		ReservedNodes:              snap.ReservedNodeUIDs,
	}
}

func (s *Server) loadReadinessInputs(ctx context.Context, repo FleetRepository, org, clusterFilter string, now time.Time) ([]protocol.ReadinessAssessmentInput, error) {
	if snapRepo, ok := repo.(readinessSnapshotProvider); ok {
		snaps, err := snapRepo.ReadinessFleetSnapshot(ctx, org, clusterFilter, maxReadinessClusters, protocol.MaxNodes)
		if err != nil {
			if errors.Is(err, store.ErrFleetReadinessLimitExceeded) {
				return nil, &readinessLimitError{code: "fleet_size_limit_exceeded"}
			}
			if errors.Is(err, store.ErrClusterNodeLimitExceeded) {
				return nil, &readinessLimitError{code: "cluster_node_limit_exceeded"}
			}
			return nil, err
		}
		inputs := make([]protocol.ReadinessAssessmentInput, 0, len(snaps))
		for _, snap := range snaps {
			inputs = append(inputs, snapshotToReadinessInput(snap, now))
		}
		return inputs, nil
	}
	clusters, err := listAllClusters(ctx, repo, org)
	if err != nil {
		return nil, err
	}
	inputs := make([]protocol.ReadinessAssessmentInput, 0, len(clusters))
	for _, c := range clusters {
		if clusterFilter != "" && c.ID != clusterFilter {
			continue
		}
		in, err := s.buildReadinessInput(ctx, repo, org, c, now)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	return inputs, nil
}

func (s *Server) handleMaintenanceReadiness(w http.ResponseWriter, r *http.Request, repo FleetRepository, org, cluster string) {
	var opsFilter []protocol.ReadinessOperation
	for key, values := range r.URL.Query() {
		if key != "operation" || len(values) != 1 {
			problem(w, 400, "invalid_readiness_query")
			return
		}
		op, ok := protocol.ParseReadinessOperation(values[0])
		if !ok {
			problem(w, 400, "invalid_readiness_operation")
			return
		}
		opsFilter = []protocol.ReadinessOperation{op}
	}
	now := time.Now().UTC()
	inputs, err := s.loadReadinessInputs(r.Context(), repo, org, cluster, now)
	if err != nil {
		if lim, ok := err.(*readinessLimitError); ok {
			problem(w, 413, lim.code)
			return
		}
		s.failure(w, r, err)
		return
	}
	if len(inputs) == 0 {
		problem(w, 404, "not_found")
		return
	}
	input := inputs[0]
	input.OperationsFilter = opsFilter
	report := protocol.AssessMaintenanceReadiness(input, now)
	if err := report.Validate(); err != nil {
		problem(w, 500, "readiness_invariant_violation")
		return
	}
	write(w, 200, report)
}

func (s *Server) handleFleetMaintenanceReadiness(w http.ResponseWriter, r *http.Request, repo FleetRepository, org string) {
	op := protocol.OperationDrainAndVerify
	for key, values := range r.URL.Query() {
		if key != "operation" || len(values) != 1 {
			problem(w, 400, "invalid_readiness_query")
			return
		}
		parsed, ok := protocol.ParseReadinessOperation(values[0])
		if !ok {
			problem(w, 400, "invalid_readiness_operation")
			return
		}
		op = parsed
	}
	now := time.Now().UTC()
	inputs, err := s.loadReadinessInputs(r.Context(), repo, org, "", now)
	if err != nil {
		if lim, ok := err.(*readinessLimitError); ok {
			problem(w, 413, lim.code)
			return
		}
		s.failure(w, r, err)
		return
	}
	summary := protocol.AssessFleetMaintenanceReadiness(org, inputs, op, now)
	if err := summary.Validate(); err != nil {
		problem(w, 500, "readiness_invariant_violation")
		return
	}
	write(w, 200, summary)
}

func (s *Server) handleMaintenancePlanDryRun(w http.ResponseWriter, r *http.Request, repo FleetRepository, org string) {
	var req protocol.MaintenancePlanRequest
	if !decode(w, r, &req) {
		return
	}
	clusterFilter := map[string]bool{}
	for _, cid := range req.ClusterIDs {
		if !validID(cid) {
			problem(w, 400, "invalid_cluster_id")
			return
		}
		clusterFilter[cid] = true
	}
	if err := req.Validate(); err != nil {
		problem(w, 400, "invalid_maintenance_plan_request")
		return
	}
	now := time.Now().UTC()
	allInputs, err := s.loadReadinessInputs(r.Context(), repo, org, "", now)
	if err != nil {
		if lim, ok := err.(*readinessLimitError); ok {
			problem(w, 413, lim.code)
			return
		}
		s.failure(w, r, err)
		return
	}
	inputs := make([]protocol.ReadinessAssessmentInput, 0, len(allInputs))
	for _, in := range allInputs {
		if len(clusterFilter) > 0 && !clusterFilter[in.ClusterID] {
			continue
		}
		inputs = append(inputs, in)
	}
	plan, err := protocol.PlanFleetMaintenance(org, inputs, req, now)
	if err != nil {
		problem(w, 400, "invalid_maintenance_plan_request")
		return
	}
	write(w, 200, plan)
}

func fleetIssueIncidentFilter(w http.ResponseWriter, r *http.Request) (store.FleetIssueIncidentFilter, bool) {
	filter := store.FleetIssueIncidentFilter{Limit: 50, State: "All"}
	allowed := []string{"clusterId", "siteId", "fleetId", "namespace", "node", "podUid", "issue", "state", "search", "limit", "offset"}
	for key, values := range r.URL.Query() {
		if !slices.Contains(allowed, key) || len(values) != 1 {
			problem(w, 400, "invalid_workload_incident_filter")
			return filter, false
		}
		value := values[0]
		switch key {
		case "clusterId", "siteId", "fleetId":
			if value != "" && !validID(value) {
				problem(w, 400, "invalid_workload_incident_filter")
				return filter, false
			}
			switch key {
			case "clusterId":
				filter.ClusterID = value
			case "siteId":
				filter.SiteID = value
			case "fleetId":
				filter.FleetID = value
			}
		case "namespace":
			filter.Namespace = value
		case "node":
			filter.Node = value
		case "podUid":
			filter.PodUID = value
		case "issue":
			filter.Issue = value
		case "state":
			filter.State = value
		case "search":
			filter.Search = strings.TrimSpace(value)
		case "limit", "offset":
			n, err := strconv.Atoi(value)
			if err != nil {
				problem(w, 400, "invalid_pagination")
				return filter, false
			}
			if key == "limit" {
				filter.Limit = n
			} else {
				filter.Offset = n
			}
		}
	}
	if filter.Limit < 1 || filter.Limit > 100 || filter.Offset < 0 || filter.Offset > 50000 ||
		len(filter.Namespace) > 253 || len(filter.Node) > 253 || len(filter.PodUID) > 128 || !utf8.ValidString(filter.PodUID) || len(filter.Issue) > 64 || len(filter.Search) > 128 ||
		!slices.Contains([]string{"All", "Active", "Resolved", "ResourceDeleted", "Historical"}, filter.State) {
		problem(w, 400, "invalid_workload_incident_filter")
		return filter, false
	}
	return filter, true
}

func fleetPodFilter(w http.ResponseWriter, r *http.Request) (store.FleetPodFilter, bool) {
	filter := store.FleetPodFilter{Limit: 50, IssueState: "Active"}
	allowed := []string{"clusterId", "siteId", "fleetId", "namespace", "node", "podUid", "ownerKind", "ownerName", "issue", "issueState", "health", "freshness", "search", "limit", "offset"}
	for key, values := range r.URL.Query() {
		if !slices.Contains(allowed, key) || len(values) != 1 {
			problem(w, 400, "invalid_workload_filter")
			return filter, false
		}
		value := values[0]
		switch key {
		case "clusterId", "siteId", "fleetId":
			if value != "" && !validID(value) {
				problem(w, 400, "invalid_workload_filter")
				return filter, false
			}
			if key == "clusterId" {
				filter.ClusterID = value
			}
			if key == "siteId" {
				filter.SiteID = value
			}
			if key == "fleetId" {
				filter.FleetID = value
			}
		case "namespace":
			filter.Namespace = value
		case "node":
			filter.Node = value
		case "podUid":
			filter.PodUID = value
		case "ownerKind":
			filter.OwnerKind = value
		case "ownerName":
			filter.OwnerName = value
		case "issue":
			filter.Issue = value
		case "issueState":
			filter.IssueState = value
		case "health":
			filter.Health = value
		case "freshness":
			filter.Freshness = value
		case "search":
			filter.Search = strings.TrimSpace(value)
		case "limit", "offset":
			n, err := strconv.Atoi(value)
			if err != nil {
				problem(w, 400, "invalid_pagination")
				return filter, false
			}
			if key == "limit" {
				filter.Limit = n
			} else {
				filter.Offset = n
			}
		}
	}
	if filter.Limit < 1 || filter.Limit > 100 || filter.Offset < 0 || filter.Offset > protocol.MaxWorkloadInventoryPodObservations ||
		len(filter.Namespace) > 253 || len(filter.Node) > 253 || len(filter.PodUID) > 128 || len(filter.OwnerKind) > 64 || len(filter.OwnerName) > 253 || len(filter.Issue) > 64 || len(filter.Search) > 128 ||
		!slices.Contains([]string{"Active", "Historical", "All"}, filter.IssueState) ||
		!slices.Contains([]string{"", "Healthy", "Unhealthy", "Pending", "Unknown"}, filter.Health) ||
		!slices.Contains([]string{"", "Fresh", "Stale"}, filter.Freshness) || !utf8.ValidString(filter.PodUID+filter.Namespace+filter.Node+filter.OwnerKind+filter.OwnerName+filter.Issue+filter.Search) {
		problem(w, 400, "invalid_workload_filter")
		return filter, false
	}
	return filter, true
}

func fleetEventFilter(w http.ResponseWriter, r *http.Request) (store.FleetEventFilter, bool) {
	filter := store.FleetEventFilter{Limit: 50}
	allowed := []string{"clusterId", "siteId", "fleetId", "namespace", "resourceUid", "reason", "type", "search", "limit", "offset"}
	for key, values := range r.URL.Query() {
		if !slices.Contains(allowed, key) || len(values) != 1 {
			problem(w, 400, "invalid_event_filter")
			return filter, false
		}
		value := values[0]
		switch key {
		case "clusterId", "siteId", "fleetId":
			if value != "" && !validID(value) {
				problem(w, 400, "invalid_event_filter")
				return filter, false
			}
			switch key {
			case "clusterId":
				filter.ClusterID = value
			case "siteId":
				filter.SiteID = value
			case "fleetId":
				filter.FleetID = value
			}
		case "namespace":
			filter.Namespace = value
		case "resourceUid":
			filter.Resource = value
		case "reason":
			filter.Reason = value
		case "type":
			filter.Type = value
		case "search":
			filter.Search = strings.TrimSpace(value)
		case "limit", "offset":
			n, err := strconv.Atoi(value)
			if err != nil {
				problem(w, 400, "invalid_pagination")
				return filter, false
			}
			if key == "limit" {
				filter.Limit = n
			} else {
				filter.Offset = n
			}
		}
	}
	if filter.Limit < 1 || filter.Limit > 100 || filter.Offset < 0 || filter.Offset > 20000 ||
		len(filter.Namespace) > 253 || len(filter.Resource) > 128 || len(filter.Reason) > 128 || len(filter.Type) > 32 || len(filter.Search) > 128 ||
		!utf8.ValidString(filter.Namespace+filter.Resource+filter.Reason+filter.Type+filter.Search) {
		problem(w, 400, "invalid_event_filter")
		return filter, false
	}
	return filter, true
}

func podPage(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	limit, offset := 50, 0
	for key, values := range r.URL.Query() {
		if !slices.Contains([]string{"limit", "offset", "search", "namespace", "issue", "issueState"}, key) || len(values) != 1 {
			problem(w, 400, "invalid_workload_filter")
			return 0, 0, false
		}
		if key != "limit" && key != "offset" {
			continue
		}
		n, err := strconv.Atoi(values[0])
		if err != nil {
			problem(w, 400, "invalid_pagination")
			return 0, 0, false
		}
		if key == "limit" {
			limit = n
		} else {
			offset = n
		}
	}
	if limit < 1 || limit > 100 || offset < 0 || offset > protocol.MaxWorkloadInventoryPodObservations {
		problem(w, 400, "invalid_pagination")
		return 0, 0, false
	}
	return limit, offset, true
}

func filterPodObservations(inventory *protocol.ClusterWorkloadInventory, search, namespace, issue, issueState string) ([]protocol.PodObservation, map[string]int, int) {
	issueCounts := map[string]int{}
	if inventory == nil {
		return []protocol.PodObservation{}, issueCounts, 0
	}
	search, namespace, issue = strings.ToLower(strings.TrimSpace(search)), strings.ToLower(strings.TrimSpace(namespace)), strings.ToLower(strings.TrimSpace(issue))
	if issueState == "" {
		issueState = "Active"
	}
	filtered := make([]protocol.PodObservation, 0, len(inventory.PodObservations))
	for _, pod := range inventory.PodObservations {
		matches := true
		if namespace != "" && !strings.Contains(strings.ToLower(pod.Namespace), namespace) {
			matches = false
		}
		if search != "" && !strings.Contains(strings.ToLower(strings.Join([]string{pod.Name, pod.Namespace, pod.NodeName, pod.OwnerKind, pod.OwnerName}, " ")), search) {
			matches = false
		}
		if !matches {
			continue
		}
		podIssueMatch := issue == "" && issueState == "All"
		for _, podIssue := range pod.Issues {
			if podIssue.State == "Active" {
				issueCounts[podIssue.Code]++
			}
			if (issue == "" || strings.EqualFold(podIssue.Code, issue)) && (issueState == "All" || podIssue.State == issueState) {
				podIssueMatch = true
			}
		}
		if matches && podIssueMatch {
			filtered = append(filtered, pod)
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].Namespace != filtered[j].Namespace {
			return filtered[i].Namespace < filtered[j].Namespace
		}
		if filtered[i].Name != filtered[j].Name {
			return filtered[i].Name < filtered[j].Name
		}
		return filtered[i].UID < filtered[j].UID
	})
	return filtered, issueCounts, len(filtered)
}
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.fleetRepo(w)
	if !ok {
		return
	}
	var e protocol.Enrollment
	if !decode(w, r, &e) {
		return
	}
	if !validID(e.ClusterID) || !validText(e.ClusterUID, 128) || len(e.Token) != 43 {
		problem(w, 400, "invalid_enrollment")
		return
	}
	v, err := repo.EnrollAgent(r.Context(), e, requestID(r))
	if err != nil {
		s.failure(w, r, err)
		return
	}
	write(w, 201, v)
}
func (s *Server) agent(w http.ResponseWriter, r *http.Request) {
	repo, ok := s.fleetRepo(w)
	if !ok {
		return
	}
	cluster := r.Header.Get("X-Kordex-Cluster")
	if !validID(cluster) {
		problem(w, 401, "unauthorized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxReportBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		problem(w, 413, "report_too_large")
		return
	}
	registrationID := cluster
	if r.Pattern == "POST /v1/agent/renew" {
		renewal, supported := repo.(AgentRenewalRepository)
		if !supported {
			problem(w, http.StatusServiceUnavailable, "agent_renewal_unavailable")
			return
		}
		trust, trustErr := renewal.AgentRenewalTrust(r.Context(), registrationID)
		public, decodeErr := protocol.DecodeKey(r.Header.Get(protocol.AgentPublicKeyHeader))
		if trustErr != nil || decodeErr != nil || trust.KeyID != r.Header.Get("X-Kordex-Key") || trust.KeyID != protocol.KeyID(public) || !protocol.Verify(r, trust.PublicKey, body, time.Now()) {
			problem(w, http.StatusUnauthorized, "renewal_authorization_rejected")
			return
		}
		var input protocol.IdentityRenewalRequest
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if r.Header.Get("Content-Type") != "application/json" || decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			problem(w, http.StatusBadRequest, "invalid_identity_renewal")
			return
		}
		result, renewErr := renewal.RenewAgentIdentity(r.Context(), trust.ClusterID, registrationID, trust.KeyID, r.Header.Get("X-Kordex-Nonce"), input, requestID(r))
		if renewErr != nil {
			s.failure(w, r, renewErr)
			return
		}
		write(w, http.StatusOK, result)
		return
	}
	if r.Pattern == "GET /v1/agent/registration-recovery/authorization" || r.Pattern == "POST /v1/agent/registration-recovery/evidence" || r.Pattern == "POST /v1/agent/registration-recovery/complete" ||
		r.Pattern == "GET /v1/agent/hub-registration-transfer/release" || r.Pattern == "POST /v1/agent/hub-registration-transfer/consent" ||
		r.Pattern == "GET /v1/agent/hub-registration-transfer/authorization" || r.Pattern == "POST /v1/agent/hub-registration-transfer/complete" {
		public, decodeErr := protocol.DecodeKey(r.Header.Get(protocol.AgentPublicKeyHeader))
		keyID := protocol.KeyID(public)
		if decodeErr != nil || keyID != r.Header.Get("X-Kordex-Key") || !protocol.Verify(r, public, body, time.Now()) {
			problem(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if strings.HasPrefix(r.Pattern, "GET /v1/agent/hub-registration-transfer/") || strings.HasPrefix(r.Pattern, "POST /v1/agent/hub-registration-transfer/") {
			s.hubRegistrationTransferAgent(w, r, registrationID, keyID, body)
			return
		}
		if s.registrationRecoveryAgent(w, r, registrationID, keyID, body) {
			return
		}
	}
	key, err := repo.AgentIdentity(r.Context(), cluster)
	if err != nil {
		s.failure(w, r, err)
		return
	}
	if !protocol.Verify(r, key.PublicKey, body, time.Now()) {
		problem(w, 401, "unauthorized")
		return
	}
	nonce := r.Header.Get("X-Kordex-Nonce")
	cluster = key.ClusterID
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if len(body) > 0 {
			problem(w, 400, "unexpected_body")
			return
		}
		v, err := repo.CheckAgent(r.Context(), cluster, key.KeyID, nonce)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		v.ClusterID = registrationID
		v.RegistrationID = registrationID
		v.ManagedClusterID = key.ClusterID
		v.RenewalTrustExpiresAt = key.RenewalTrustExpiresAt
		_, v.RenewalTrustEnabled = repo.(AgentRenewalRepository)
		write(w, 200, v)
		return
	}
	// Verify the exact bytes before decoding. Unknown fields and trailing JSON are rejected.
	r.Body = io.NopCloser(bytes.NewReader(body))
	if r.Pattern == "POST /v1/agent/renewal-trust" {
		renewal, supported := repo.(AgentRenewalRepository)
		if !supported {
			problem(w, http.StatusServiceUnavailable, "agent_renewal_unavailable")
			return
		}
		var input protocol.RenewalTrustRegistration
		if !decode(w, r, &input) {
			return
		}
		expiresAt, registerErr := renewal.RegisterAgentRenewalTrust(r.Context(), key.ClusterID, registrationID, key.KeyID, r.Header.Get("X-Kordex-Nonce"), input, requestID(r))
		if registerErr != nil {
			s.failure(w, r, registerErr)
			return
		}
		write(w, http.StatusOK, map[string]time.Time{"expiresAt": expiresAt})
		return
	}
	if r.Pattern == "POST /v1/agent/rotate" {
		var input protocol.Rotation
		if !decode(w, r, &input) {
			return
		}
		v, err := repo.RotateAgent(r.Context(), cluster, registrationID, key.KeyID, nonce, input, requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		v.ClusterID = registrationID
		v.RegistrationID = registrationID
		v.ManagedClusterID = key.ClusterID
		write(w, 200, v)
		return
	}
	if r.Pattern == "POST /v1/agent/operations/sync" {
		var input protocol.OperationSync
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		if r.Header.Get("Content-Type") != "application/json" || d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || len(input.Reports) > 10 {
			problem(w, 400, "invalid_operation_sync")
			return
		}
		seen := map[string]bool{}
		for _, report := range input.Reports {
			if !report.Validate() || seen[report.OperationID] {
				problem(w, 400, "invalid_operation_status")
				return
			}
			seen[report.OperationID] = true
		}
		repo, ok := s.repo.(operationRepository)
		if !ok {
			problem(w, 503, "maintenance_unavailable")
			return
		}
		result, err := repo.SyncNodeOperations(r.Context(), cluster, key.KeyID, nonce, input, requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, result)
		return
	}
	if r.Pattern == "POST /v1/agent/workload-logs/sync" {
		var input protocol.PodLogSync
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		if r.Header.Get("Content-Type") != "application/json" || d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || len(input.Results) > 1 {
			problem(w, 400, "invalid_pod_log_sync")
			return
		}
		for _, result := range input.Results {
			if !result.Validate() {
				problem(w, 400, "invalid_pod_log_result")
				return
			}
		}
		repo, ok := s.repo.(PodLogSyncRepository)
		if !ok {
			problem(w, 503, "pod_logs_unavailable")
			return
		}
		result, err := repo.SyncPodLogs(r.Context(), cluster, key.KeyID, nonce, input, requestID(r))
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, 200, result)
		return
	}
	var report protocol.Report
	// Inventory has its own larger bound; decode() intentionally caps administrative bodies at 16 KiB.
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if r.Header.Get("Content-Type") != "application/json" || d.Decode(&report) != nil || d.Decode(new(any)) != io.EOF {
		problem(w, 400, "invalid_report")
		return
	}
	if reason := reportValidationReason(report, time.Now()); reason != "" {
		write(w, http.StatusBadRequest, map[string]string{"error": "invalid_report", "reason": reason})
		return
	}
	if err = repo.AcceptReport(r.Context(), cluster, key.KeyID, nonce, report); err != nil {
		s.failure(w, r, err)
		return
	}
	write(w, 200, map[string]string{"status": "accepted"})
}
func validText(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}
func validReport(v protocol.Report, now time.Time) bool {
	return reportValidationReason(v, now) == ""
}

// reportValidationReason returns only a stable schema category. It never
// reflects inventory values, which can contain customer-controlled metadata.
func reportValidationReason(v protocol.Report, now time.Time) string {
	if !validText(v.ClusterUID, 128) || v.Version < 1 || v.ObservedAt.Before(now.Add(-protocol.ClockSkew)) || v.ObservedAt.After(now.Add(protocol.ClockSkew)) || !validText(v.KubernetesVersion, 128) || v.Nodes == nil || len(v.Nodes) > protocol.MaxNodes {
		return "report_header"
	}
	if v.PolicyCatalog != nil && v.PolicyCatalog.Validate(now) != nil {
		return "policy_catalog"
	}
	if v.ClusterCapabilities != nil && v.ClusterCapabilities.Validate(now) != nil {
		return "cluster_capabilities"
	}
	if v.WorkloadInventory != nil {
		if err := v.WorkloadInventory.Validate(now); err != nil {
			return workloadInventoryValidationReason(err)
		}
	}
	uids := map[string]bool{}
	names := map[string]bool{}
	metricBytes := 0
	for _, node := range v.Nodes {
		if !protocol.ValidNodeLabels(node.Labels) {
			return "node_labels"
		}
		if !protocol.ValidNodeDetails(node, now) {
			return "node_details"
		}
		if node.Lifecycle != nil && node.Lifecycle.Validate() != nil {
			return "node_lifecycle"
		}
		if !validText(node.UID, 128) || !validText(node.Name, 253) || uids[node.UID] || names[node.Name] {
			return "node_identity"
		}
		uids[node.UID] = true
		names[node.Name] = true
		for name, quantity := range node.Usage {
			metricBytes += len(node.Name) + len(name) + len(quantity) + 32
		}
		for _, field := range []struct {
			value string
			limit int
		}{{node.OSImage, 256}, {node.KernelVersion, 256}, {node.KubeletVersion, 256}, {node.Architecture, 256}, {node.ContainerRuntime, 256}, {node.Zone, 256}, {node.ProviderID, 512}} {
			if len(field.value) > field.limit || (!validText(field.value, field.limit) && field.value != "") {
				return "node_metadata"
			}
		}
	}
	if metricBytes > protocol.MaxWorkloadInventoryMetricUsageBytes {
		return "node_metric_usage"
	}
	return ""
}

// Workload inventory validation errors are fixed protocol messages. Map them
// to a closed set of diagnostic categories; never return an error or report
// field that could contain customer-controlled inventory data.
func workloadInventoryValidationReason(err error) string {
	message := err.Error()
	switch {
	case strings.Contains(message, "event"):
		return "workload_inventory_events"
	case strings.Contains(message, "pod"):
		return "workload_inventory_pods"
	case strings.Contains(message, "metric"):
		return "workload_inventory_metrics"
	case strings.Contains(message, "resource version"):
		return "workload_inventory_resource_versions"
	case strings.Contains(message, "storage"):
		return "workload_inventory_storage"
	case strings.Contains(message, "node"):
		return "workload_inventory_node_safety"
	case strings.Contains(message, "workload inventory"):
		return "workload_inventory_header"
	default:
		return "workload_inventory_other"
	}
}
