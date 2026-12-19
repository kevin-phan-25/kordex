package store

import (
	"testing"

	"kordex.local/api/protocol"
)

func TestRegistrationRecoveryApprovalAllowsSameOwnerOnlyForConfiguredIndependentRecovery(t *testing.T) {
	base := protocol.RegistrationRecoveryAuthorization{
		Initiator: "owner", Approver: "owner",
		ApprovalPolicy: string(RecoveryApprovalSingleOwner), Mode: protocol.RecoveryModeIndependent,
	}
	tests := []struct {
		name          string
		authorization protocol.RegistrationRecoveryAuthorization
		currentMode   RecoveryApprovalMode
		requireTwo    bool
		want          bool
	}{
		{name: "configured development single owner", authorization: base, currentMode: RecoveryApprovalSingleOwner, want: true},
		{name: "enterprise separation lock", authorization: base, currentMode: RecoveryApprovalSingleOwner, requireTwo: true, want: false},
		{name: "current organization requires two people", authorization: base, currentMode: RecoveryApprovalTwoPerson, want: false},
		{name: "signed policy must match", authorization: func() protocol.RegistrationRecoveryAuthorization {
			a := base
			a.ApprovalPolicy = string(RecoveryApprovalTwoPerson)
			return a
		}(), currentMode: RecoveryApprovalSingleOwner, want: false},
		{name: "old identity evidence is not single owner", authorization: func() protocol.RegistrationRecoveryAuthorization {
			a := base
			a.Mode = protocol.RecoveryModeOldIdentity
			return a
		}(), currentMode: RecoveryApprovalSingleOwner, want: false},
		{name: "independent approver remains valid", authorization: func() protocol.RegistrationRecoveryAuthorization { a := base; a.Approver = "other"; return a }(), currentMode: RecoveryApprovalTwoPerson, requireTwo: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := registrationRecoveryApprovalAllowsSameOwner(tt.authorization, tt.currentMode, tt.requireTwo); got != tt.want {
				t.Fatalf("registrationRecoveryApprovalAllowsSameOwner() = %t, want %t", got, tt.want)
			}
		})
	}
}
