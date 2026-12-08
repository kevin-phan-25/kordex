package httpapi

import (
	"net/http/httptest"
	"testing"
)

func TestRegistrationRecoveryRoutesRequireOperatorAndIndependentApprover(t *testing.T) {
	initiate := httptest.NewRequest("POST", "/", nil)
	initiate.Pattern = "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries"
	approve := httptest.NewRequest("POST", "/", nil)
	approve.Pattern = "POST /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}/approve"
	review := httptest.NewRequest("GET", "/", nil)
	review.Pattern = "GET /v1/organizations/{organizationID}/clusters/{clusterID}/registration-recoveries/{recoveryID}"
	if !authorizedRoute(initiate, "operator") || authorizedRoute(initiate, "viewer") || authorizedRoute(initiate, "approver") {
		t.Fatal("recovery initiation must be operator-authorized")
	}
	if !authorizedRoute(approve, "approver") || authorizedRoute(approve, "operator") || authorizedRoute(approve, "viewer") {
		t.Fatal("recovery approval must be restricted to approvers")
	}
	if !authorizedRoute(review, "viewer") {
		t.Fatal("recovery evidence must be available for review before approval")
	}
}
