package httpapi

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"

	"kordex.local/api/campaign"
	"kordex.local/control-plane/internal/store"
)

type CampaignRepository interface {
	PreviewCampaign(context.Context, string, campaign.Spec) (store.CampaignPreview, error)
	CreateCampaign(context.Context, string, string, campaign.Spec, string, string) (store.Campaign, error)
	UpdateCampaign(context.Context, string, string, int64, campaign.Spec, string, string) (store.Campaign, error)
	StartCampaign(context.Context, string, string, int64, string, string) (store.Campaign, error)
	ControlCampaign(context.Context, string, string, string, store.CampaignControl, string, string, string, ed25519.PrivateKey) (store.Campaign, error)
	GetCampaign(context.Context, string, string) (store.Campaign, error)
	ListCampaigns(context.Context, string, int, int) ([]store.Campaign, error)
	ListCampaignTargets(context.Context, string, string, int, int) ([]store.CampaignTarget, error)
	ListCampaignOperations(context.Context, string, string, int, int) ([]store.NodeOperation, error)
	ListCampaignEvents(context.Context, string, string, int, int) ([]store.CampaignEvent, error)
	ListCampaignApprovals(context.Context, string, string, int, int) ([]store.Approval, error)
	GetConcurrencyPolicy(context.Context, string) (store.ConcurrencyPolicy, error)
	SetConcurrencyPolicy(context.Context, string, int64, campaign.Limits, string, string) (store.ConcurrencyPolicy, error)
	CancelNodeOperation(context.Context, string, string, string, ed25519.PrivateKey, string, string) error
}

type OrganizationOperationRepository interface {
	ListOrganizationOperations(context.Context, string, string, int, int) ([]store.NodeOperation, error)
}

func authorizedRoute(r *http.Request, role string) bool {
	if role != "viewer" && role != "operator" && role != "approver" && role != "administrator" {
		return false
	}
	patternMethod, _, hasMethod := strings.Cut(r.Pattern, " ")
	if !hasMethod || (r.Method != patternMethod && !(r.Method == http.MethodHead && patternMethod == http.MethodGet)) {
		return false
	}
	access, exists := organizationRouteAccess[r.Pattern]
	if !exists {
		return false
	}
	if role == "administrator" {
		return true
	}
	switch access {
	case routeViewer:
		return role == "viewer" || role == "operator" || role == "approver"
	case routeOperator:
		return role == "operator"
	case routeApprover:
		return role == "approver"
	case routeOperatorOrApprover:
		return role == "operator" || role == "approver"
	case routeAdministrator:
		return false
	default:
		return false
	}
}

type routeAccess uint8

const (
	routeViewer routeAccess = iota + 1
	routeOperator
	routeApprover
	routeOperatorOrApprover
	routeAdministrator
)

// organizationRouteAccess is an explicit method-and-pattern allowlist. New
// organization routes remain denied until their access policy is added here.
var organizationRouteAccess = buildOrganizationRouteAccess()

func buildOrganizationRouteAccess() map[string]routeAccess {
	access := map[string]routeAccess{}
	add := func(policy routeAccess, patterns ...string) {
		for _, pattern := range patterns {
			access[pattern] = policy
		}
	}
	add(routeViewer,
		"GET /v1/organizations/{organizationID}",
		"GET /v1/organizations/{organizationID}/recovery-policy",
		"GET /v1/organizations/{organizationID}/sites",
		"GET /v1/organizations/{organizationID}/fleets",
		"GET /v1/organizations/{organizationID}/clusters",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/nodes",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-policies",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-readiness",
		"GET /v1/organizations/{organizationID}/maintenance-readiness",
		"POST /v1/organizations/{organizationID}/maintenance-plans/dry-run",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-keys",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/workloads",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/workloads/pods",
		"GET /v1/organizations/{organizationID}/workloads/pods",
		"GET /v1/organizations/{organizationID}/workloads/events",
		"GET /v1/organizations/{organizationID}/workloads/incidents",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/operations",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle",
		"GET /v1/organizations/{organizationID}/campaigns",
		"GET /v1/organizations/{organizationID}/campaigns/{campaignID}",
		"GET /v1/organizations/{organizationID}/campaigns/{campaignID}/targets",
		"GET /v1/organizations/{organizationID}/campaigns/{campaignID}/operations",
		"GET /v1/organizations/{organizationID}/campaigns/{campaignID}/events",
		"GET /v1/organizations/{organizationID}/campaigns/{campaignID}/approvals",
		"GET /v1/organizations/{organizationID}/operations",
		"GET /v1/organizations/{organizationID}/concurrency-policy",
		"GET /v1/organizations/{organizationID}/summary",
		"GET /v1/organizations/{organizationID}/identity",
		"GET /v1/organizations/{organizationID}/nodes",
		"GET /v1/organizations/{organizationID}/audit",
		"GET /v1/organizations/{organizationID}/audit/export",
		"GET /v1/organizations/{organizationID}/dashboard/fleets",
		"GET /v1/organizations/{organizationID}/dashboard/sites",
		"GET /v1/organizations/{organizationID}/dashboard/clusters",
		"GET /v1/organizations/{organizationID}/dashboard/search",
		"GET /v1/organizations/{organizationID}/lifecycle-drivers",
		"GET /v1/organizations/{organizationID}/kubernetes-compatibility",
	)
	add(routeOperator,
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens/cancel",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/cancel",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire",
		"POST /v1/organizations/{organizationID}/workloads/log-requests",
		"GET /v1/organizations/{organizationID}/workloads/log-requests/{requestID}",
		"POST /v1/organizations/{organizationID}/sites",
		"POST /v1/organizations/{organizationID}/fleets",
		"POST /v1/organizations/{organizationID}/clusters",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/revoke",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/operations",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/operations/{operationID}/cancel",
		"POST /v1/organizations/{organizationID}/campaigns",
		"POST /v1/organizations/{organizationID}/campaigns/preview",
		"PUT /v1/organizations/{organizationID}/campaigns/{campaignID}",
		"POST /v1/organizations/{organizationID}/campaigns/{campaignID}/start",
		"POST /v1/organizations/{organizationID}/campaigns/{campaignID}/pause",
		"POST /v1/organizations/{organizationID}/campaigns/{campaignID}/cancel",
	)
	add(routeApprover,
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}/approve",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}/reject",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve",
		"POST /v1/organizations/{organizationID}/campaigns/{campaignID}/approve",
		"POST /v1/organizations/{organizationID}/campaigns/{campaignID}/reject",
		"POST /v1/organizations/{organizationID}/campaigns/{campaignID}/approvals/{approvalID}/revoke",
	)
	add(routeOperatorOrApprover, "POST /v1/organizations/{organizationID}/campaigns/{campaignID}/resume")
	add(routeAdministrator,
		"PUT /v1/organizations/{organizationID}/recovery-policy",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/approve",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/hub-registration-transfers/{transferID}/authorize",
		"POST /v1/organizations/{organizationID}/hub-registration-transfer-imports",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/abandon",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations/{rotationID}/approve",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations/{rotationID}/reject",
		"PUT /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key",
		"GET /v1/organizations/{organizationID}/memberships",
		"PUT /v1/organizations/{organizationID}/memberships",
		"GET /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/authorization",
		"PUT /v1/organizations/{organizationID}/concurrency-policy",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop/started",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/stop/complete",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/start",
		"POST /v1/organizations/{organizationID}/clusters/{clusterID}/lab-lifecycle/start/complete",
	)
	return access
}
func (s *Server) registerCampaignRoutes(m *http.ServeMux) {
	base := "/v1/organizations/{organizationID}"
	routes := []string{"GET " + base + "/campaigns", "POST " + base + "/campaigns", "POST " + base + "/campaigns/preview", "GET " + base + "/campaigns/{campaignID}", "PUT " + base + "/campaigns/{campaignID}", "GET " + base + "/operations", "GET " + base + "/concurrency-policy", "PUT " + base + "/concurrency-policy", "POST " + base + "/clusters/{clusterID}/operations/{operationID}/cancel"}
	for _, a := range []string{"start", "approve", "reject", "pause", "resume", "cancel"} {
		routes = append(routes, "POST "+base+"/campaigns/{campaignID}/"+a)
	}
	for _, a := range []string{"targets", "operations", "events", "approvals"} {
		routes = append(routes, "GET "+base+"/campaigns/{campaignID}/"+a)
	}
	routes = append(routes, "POST "+base+"/campaigns/{campaignID}/approvals/{approvalID}/revoke")
	for _, route := range routes {
		m.Handle(route, s.auth(http.HandlerFunc(s.campaignAdmin)))
	}
}
func (s *Server) campaignAdmin(w http.ResponseWriter, r *http.Request) {
	org, id := r.PathValue("organizationID"), r.PathValue("campaignID")
	if id != "" && !validID(id) {
		problem(w, 400, "invalid_campaign_id")
		return
	}
	ctx := r.Context()
	who, request := actor(r), requestID(r)
	suffix := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if r.Pattern == "GET /v1/organizations/{organizationID}/operations" {
		query := r.URL.Query()
		phases := query["phase"]
		if len(phases) != 1 || (phases[0] != "Blocked" && phases[0] != "RecoveryRequired" && phases[0] != "Failed") {
			problem(w, http.StatusBadRequest, "invalid_operation_phase")
			return
		}
		query.Del("phase")
		filtered := r.Clone(ctx)
		urlCopy := *r.URL
		urlCopy.RawQuery = query.Encode()
		filtered.URL = &urlCopy
		limit, offset, ok := page(w, filtered)
		if !ok {
			return
		}
		operations, ok := s.repo.(OrganizationOperationRepository)
		if !ok {
			problem(w, http.StatusServiceUnavailable, "operations_unavailable")
			return
		}
		items, err := operations.ListOrganizationOperations(ctx, org, phases[0], limit, offset)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset})
		return
	}
	repo, ok := s.repo.(CampaignRepository)
	if !ok {
		problem(w, 503, "campaigns_unavailable")
		return
	}
	if approvalID := r.PathValue("approvalID"); approvalID != "" {
		if !validID(approvalID) || r.Method != http.MethodPost {
			problem(w, http.StatusBadRequest, "invalid_approval_id")
			return
		}
		var input store.CampaignControl
		if !decode(w, r, &input) {
			return
		}
		input.ApprovalID = approvalID
		result, err := repo.ControlCampaign(ctx, org, id, "revoke-approval", input, who, principal(r).Role, request, s.maintenanceKey)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		write(w, http.StatusOK, result)
		return
	}
	if r.Method == http.MethodPost && suffix == "preview" && id == "" {
		var spec campaign.Spec
		if !decodeSize(w, r, &spec, 256<<10) {
			return
		}
		preview, e := repo.PreviewCampaign(ctx, org, spec)
		if e != nil {
			s.failure(w, r, e)
			return
		}
		write(w, http.StatusOK, preview)
		return
	}
	if strings.HasSuffix(r.Pattern, "/concurrency-policy") {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			v, e := repo.GetConcurrencyPolicy(ctx, org)
			if e != nil {
				s.failure(w, r, e)
				return
			}
			write(w, 200, v)
			return
		}
		var v store.ConcurrencyPolicy
		if !decode(w, r, &v) {
			return
		}
		result, e := repo.SetConcurrencyPolicy(ctx, org, v.Revision, v.Limits, who, request)
		if e != nil {
			s.failure(w, r, e)
			return
		}
		write(w, 200, result)
		return
	}
	if operation := r.PathValue("operationID"); operation != "" {
		cluster := r.PathValue("clusterID")
		if !validID(operation) || !validID(cluster) {
			problem(w, 400, "invalid_operation_id")
			return
		}
		var input struct{}
		if !decode(w, r, &input) {
			return
		}
		if e := repo.CancelNodeOperation(ctx, org, cluster, operation, s.maintenanceKey, who, request); e != nil {
			s.failure(w, r, e)
			return
		}
		write(w, 202, map[string]string{"status": "cancellation_requested"})
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if id != "" && suffix == id {
			v, e := repo.GetCampaign(ctx, org, id)
			if e != nil {
				s.failure(w, r, e)
				return
			}
			write(w, 200, v)
			return
		}
		if suffix == "approvals" {
			limit, offset, ok := page(w, r)
			if !ok {
				return
			}
			v, e := repo.ListCampaignApprovals(ctx, org, id, limit, offset)
			if e != nil {
				s.failure(w, r, e)
				return
			}
			write(w, 200, map[string]any{"items": v, "limit": limit, "offset": offset})
			return
		}
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		var v any
		var e error
		switch suffix {
		case "targets":
			v, e = repo.ListCampaignTargets(ctx, org, id, limit, offset)
		case "operations":
			v, e = repo.ListCampaignOperations(ctx, org, id, limit, offset)
		case "events":
			v, e = repo.ListCampaignEvents(ctx, org, id, limit, offset)
		default:
			v, e = repo.ListCampaigns(ctx, org, limit, offset)
		}
		if e != nil {
			s.failure(w, r, e)
			return
		}
		write(w, 200, map[string]any{"items": v, "limit": limit, "offset": offset})
		return
	}
	if id == "" || r.Method == http.MethodPut {
		var input struct {
			ID       string        `json:"id"`
			Revision int64         `json:"revision"`
			Spec     campaign.Spec `json:"spec"`
		}
		if !decodeSize(w, r, &input, 256<<10) {
			return
		}
		var v store.Campaign
		var e error
		status := 200
		if id == "" {
			if !validID(input.ID) {
				problem(w, 400, "invalid_campaign_id")
				return
			}
			v, e = repo.CreateCampaign(ctx, org, input.ID, input.Spec, who, request)
			status = 201
		} else {
			if input.ID != "" && input.ID != id {
				problem(w, 400, "invalid_campaign_id")
				return
			}
			v, e = repo.UpdateCampaign(ctx, org, id, input.Revision, input.Spec, who, request)
		}
		if e != nil {
			s.failure(w, r, e)
			return
		}
		write(w, status, v)
		return
	}
	var input store.CampaignControl
	if !decode(w, r, &input) {
		return
	}
	var v store.Campaign
	var e error
	if suffix == "start" {
		v, e = repo.StartCampaign(ctx, org, id, input.Revision, who, request)
	} else {
		v, e = repo.ControlCampaign(ctx, org, id, suffix, input, who, principal(r).Role, request, s.maintenanceKey)
	}
	if e != nil {
		s.failure(w, r, e)
		return
	}
	write(w, 200, v)
}
