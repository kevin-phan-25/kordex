package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func validRecoveryAuthorization(now time.Time) RegistrationRecoveryAuthorization {
	digest, _ := RegistrationRecoveryOperationDigest([]RegistrationRecoveryOperation{})
	return RegistrationRecoveryAuthorization{
		RecoveryID:                "33333333-3333-4333-8333-333333333333",
		OrganizationID:            "55555555-5555-4555-8555-555555555555",
		OldClusterID:              "11111111-1111-4111-8111-111111111111",
		NewClusterID:              "22222222-2222-4222-8222-222222222222",
		ManagedClusterID:          "44444444-4444-4444-8444-444444444444",
		NewIdentityKeyID:          strings.Repeat("a", 64),
		ClusterUID:                "kube-system-uid",
		ExpectedLeaseVersion:      "21826",
		ExpectedFencingGeneration: 4,
		NewFencingGeneration:      5,
		OperationDigest:           digest,
		Initiator:                 "oidc:operator",
		Approver:                  "oidc:approver",
		Mode:                      RecoveryModeIndependent,
		IssuedAt:                  now,
		ExpiresAt:                 now.Add(time.Minute),
	}
}

func TestRegistrationRecoveryReplacementSignatureSupportsOmittedPermanentIdentity(t *testing.T) {
	digest, _ := RegistrationRecoveryOperationDigest([]RegistrationRecoveryOperation{})
	evidence, _, private := signReplacementEvidence(t, RegistrationRecoveryEvidence{
		OldClusterID: "11111111-1111-4111-8111-111111111111", NewClusterID: "22222222-2222-4222-8222-222222222222",
		ClusterUID: "cluster-uid", LeaseResourceVersion: "7", OperationDigest: digest, Operations: []RegistrationRecoveryOperation{},
		ObservedAt: time.Now().UTC(),
	})
	if !VerifyRegistrationRecoveryNewIdentity(evidence) {
		t.Fatal("signed evidence without optional managedClusterId did not verify")
	}
	authorization := validRecoveryAuthorization(time.Now().UTC())
	authorization.OldClusterID = evidence.OldClusterID
	authorization.NewClusterID = evidence.NewClusterID
	authorization.NewIdentityKeyID = evidence.NewIdentityKeyID
	authorization.ClusterUID = evidence.ClusterUID
	authorization.ExpectedLeaseVersion = evidence.LeaseResourceVersion
	authorization.ExpectedFencingGeneration = evidence.FencingGeneration
	authorization.OperationDigest = evidence.OperationDigest
	if err := ValidateRegistrationRecoveryDecision(evidence, authorization, time.Now().UTC()); err != nil {
		t.Fatalf("hub authorization could not bind the derived permanent identity when omitted: %v", err)
	}
	evidence.ManagedClusterID = "44444444-4444-4444-8444-444444444444"
	if VerifyRegistrationRecoveryNewIdentity(evidence) {
		t.Fatal("replacement proof accepted server enrichment of a field omitted from signed evidence")
	}
	_ = private
}

func TestRegistrationRecoveryTransferReceiptRequiresOperatorKeyAndBindsLeaseCAS(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := RegistrationRecoveryOperationDigest(nil)
	receipt := RegistrationRecoveryTransferReceipt{
		RecoveryID: "33333333-3333-4333-8333-333333333333", OrganizationID: "55555555-5555-4555-8555-555555555555",
		ManagedClusterID: "44444444-4444-4444-8444-444444444444", OldRegistrationID: "11111111-1111-4111-8111-111111111111",
		NewRegistrationID: "22222222-2222-4222-8222-222222222222", NewIdentityKeyID: strings.Repeat("a", 64),
		ClusterUID: "cluster-uid", ExpectedLeaseResourceVersion: "7", LeaseResourceVersion: "8",
		ExpectedFencingGeneration: 4, FencingGeneration: 5, OperationDigest: digest, TransferredAt: time.Now().UTC(),
	}
	signed, err := SignRegistrationRecoveryTransfer(receipt, private)
	if err != nil || VerifyRegistrationRecoveryTransfer(signed, public) != nil {
		t.Fatalf("valid local operator receipt did not verify: err=%v", err)
	}
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyRegistrationRecoveryTransfer(signed, otherPublic) == nil {
		t.Fatal("receipt verified under a different operator key")
	}
	signed.Receipt.LeaseResourceVersion = "fabricated"
	if VerifyRegistrationRecoveryTransfer(signed, public) == nil {
		t.Fatal("receipt allowed Lease resourceVersion substitution")
	}
}

func TestSingleOwnerRecoveryRequiresExplicitPolicyAndIndependentEvidence(t *testing.T) {
	now := time.Now().UTC()
	digest, err := RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence, _, _ := signReplacementEvidence(t, RegistrationRecoveryEvidence{
		OldClusterID: "11111111-1111-4111-8111-111111111111", NewClusterID: "22222222-2222-4222-8222-222222222222",
		ManagedClusterID: "44444444-4444-4444-8444-444444444444", ClusterUID: "cluster-uid", LeaseResourceVersion: "7",
		OperationDigest: digest, ObservedAt: now, Operations: []RegistrationRecoveryOperation{},
	})
	authorization := validRecoveryAuthorization(now)
	authorization.OldClusterID = evidence.OldClusterID
	authorization.NewClusterID = evidence.NewClusterID
	authorization.ManagedClusterID = evidence.ManagedClusterID
	authorization.NewIdentityKeyID = evidence.NewIdentityKeyID
	authorization.ClusterUID = evidence.ClusterUID
	authorization.ExpectedLeaseVersion = evidence.LeaseResourceVersion
	authorization.ExpectedFencingGeneration = evidence.FencingGeneration
	authorization.NewFencingGeneration = evidence.FencingGeneration + 1
	authorization.OperationDigest = evidence.OperationDigest
	authorization.Initiator = "oidc:owner"
	authorization.Approver = "oidc:owner"
	authorization.ApprovalPolicy = "single_owner"
	if err := ValidateRegistrationRecoveryDecision(evidence, authorization, now); err != nil {
		t.Fatalf("explicit single-owner decision with independent evidence rejected: %v", err)
	}
	managementPublic, managementPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedAuthorization, err := SignRegistrationRecovery(authorization, managementPrivate)
	if err != nil {
		t.Fatalf("single-owner authorization could not be signed: %v", err)
	}
	if _, err = VerifyRegistrationRecovery(signedAuthorization, map[string]ed25519.PublicKey{KeyID(managementPublic): managementPublic}, now); err != nil {
		t.Fatalf("single-owner authorization signature failed verification: %v", err)
	}
	for name, mutate := range map[string]func(*RegistrationRecoveryEvidence, *RegistrationRecoveryAuthorization){
		"policy omitted": func(_ *RegistrationRecoveryEvidence, a *RegistrationRecoveryAuthorization) { a.ApprovalPolicy = "" },
		"old identity mode": func(_ *RegistrationRecoveryEvidence, a *RegistrationRecoveryAuthorization) {
			a.Mode = RecoveryModeOldIdentity
		},
		"old identity evidence": func(e *RegistrationRecoveryEvidence, _ *RegistrationRecoveryAuthorization) {
			e.OldIdentityKeyID = strings.Repeat("b", 64)
			e.OldIdentitySignature = "signature"
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, a := evidence, authorization
			mutate(&e, &a)
			if err := ValidateRegistrationRecoveryDecision(e, a, now); err == nil {
				t.Fatal("single-owner recovery accepted without explicit independent-evidence policy")
			}
		})
	}
}

func signReplacementEvidence(t *testing.T, evidence RegistrationRecoveryEvidence) (RegistrationRecoveryEvidence, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err = SignRegistrationRecoveryNewIdentity(evidence, private)
	if err != nil {
		t.Fatal(err)
	}
	return evidence, public, private
}

func TestRegistrationRecoveryAuthorizationBindsLeaseIdentityAndGeneration(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	signed, err := SignRegistrationRecovery(validRecoveryAuthorization(now), private)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyRegistrationRecovery(signed, map[string]ed25519.PublicKey{KeyID(public): public}, now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.OldClusterID != "11111111-1111-4111-8111-111111111111" || verified.NewClusterID != "22222222-2222-4222-8222-222222222222" || verified.ExpectedLeaseVersion != "21826" || verified.NewFencingGeneration != 5 {
		t.Fatalf("verified recovery authorization lost its bindings: %#v", verified)
	}
}

func TestRegistrationRecoveryAuthorizationRejectsWrongIdentityAndStaleGeneration(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for name, change := range map[string]func(*RegistrationRecoveryAuthorization){
		"same identity":                     func(a *RegistrationRecoveryAuthorization) { a.NewClusterID = a.OldClusterID },
		"non-increasing fencing generation": func(a *RegistrationRecoveryAuthorization) { a.NewFencingGeneration = a.ExpectedFencingGeneration },
		"missing Lease version":             func(a *RegistrationRecoveryAuthorization) { a.ExpectedLeaseVersion = "" },
		"invalid operation digest":          func(a *RegistrationRecoveryAuthorization) { a.OperationDigest = "not-a-digest" },
		"expired authorization":             func(a *RegistrationRecoveryAuthorization) { a.ExpiresAt = now.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			a := validRecoveryAuthorization(now)
			change(&a)
			signed, signErr := SignRegistrationRecovery(a, private)
			if signErr != nil {
				t.Fatal(signErr)
			}
			if _, verifyErr := VerifyRegistrationRecovery(signed, map[string]ed25519.PublicKey{KeyID(public): public}, now); verifyErr == nil {
				t.Fatal("invalid recovery authorization was accepted")
			}
		})
	}
	valid, err := SignRegistrationRecovery(validRecoveryAuthorization(now), private)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyRegistrationRecovery(valid, map[string]ed25519.PublicKey{}, now); err == nil {
		t.Fatal("untrusted signing identity was accepted")
	}
	valid.Signature = strings.Repeat("A", 86)
	if _, err = VerifyRegistrationRecovery(valid, map[string]ed25519.PublicKey{KeyID(public): public}, now); err == nil {
		t.Fatal("modified signature was accepted")
	}
}

func TestRegistrationRecoveryEvidenceRejectsUnresolvedOperationsAndStaleObservation(t *testing.T) {
	now := time.Now().UTC()
	operations := []RegistrationRecoveryOperation{
		{Name: "op-1", UID: "uid-1", Phase: "Succeeded", Sequence: 2, Acknowledged: 2},
		{Name: "op-2", UID: "uid-2", Phase: "Draining", Sequence: 1, Acknowledged: 1},
	}
	digest, err := RegistrationRecoveryOperationDigest(operations)
	if err != nil {
		t.Fatal(err)
	}
	evidence := RegistrationRecoveryEvidence{
		OldClusterID: "11111111-1111-4111-8111-111111111111", NewClusterID: "22222222-2222-4222-8222-222222222222",
		ManagedClusterID: "44444444-4444-4444-8444-444444444444",
		ClusterUID:       "kube-system-uid", LeaseResourceVersion: "21826", FencingGeneration: 4,
		NodeMaintenanceCount: 2, ActiveOperationCount: 1, PendingAcknowledgement: 0,
		ActiveReservationCount: 0,
		Operations:             operations, OperationDigest: digest, ObservedAt: now,
	}
	evidence, _, _ = signReplacementEvidence(t, evidence)
	if err := evidence.ValidateAt(now); err != nil {
		t.Fatal(err)
	}
	evidence.ActiveOperationCount = 0
	if err := evidence.ValidateAt(now); err == nil {
		t.Fatal("operation counts that disagree with the authenticated snapshot were accepted")
	}
	evidence.ActiveOperationCount = 1
	evidence.ObservedAt = now.Add(-6 * time.Minute)
	if err := evidence.ValidateAt(now); err == nil {
		t.Fatal("stale evidence was accepted")
	}
}

func TestReplacementIdentityProofBindsPermanentAndPriorRegistration(t *testing.T) {
	now := time.Now().UTC()
	digest, err := RegistrationRecoveryOperationDigest([]RegistrationRecoveryOperation{})
	if err != nil {
		t.Fatal(err)
	}
	evidence := RegistrationRecoveryEvidence{
		OldClusterID:     "a9fa8677-6480-4581-8cde-949b6577eb5c",
		NewClusterID:     "b597ba54-6730-4ca4-add3-5ab7374fb1ed",
		ManagedClusterID: "a9fa8677-6480-4581-8cde-949b6577eb5c",
		ClusterUID:       "kube-system-uid", LeaseResourceVersion: "42", OperationDigest: digest,
		Operations: []RegistrationRecoveryOperation{}, ObservedAt: now,
	}
	_, oldKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evidence, _, newKey := signReplacementEvidence(t, evidence)
	evidence, err = SignRegistrationRecoveryEvidence(evidence, oldKey)
	if err != nil || !VerifyRegistrationRecoveryOldIdentity(evidence, oldKey.Public().(ed25519.PublicKey)) || !VerifyRegistrationRecoveryNewIdentity(evidence) {
		t.Fatalf("both registration proofs should verify: err=%v", err)
	}
	changed := evidence
	changed.OldClusterID = "11111111-1111-4111-8111-111111111111"
	if VerifyRegistrationRecoveryNewIdentity(changed) {
		t.Fatal("replacement proof remained valid after changing the prior registration")
	}
	changed = evidence
	changed.ManagedClusterID = "22222222-2222-4222-8222-222222222222"
	if VerifyRegistrationRecoveryNewIdentity(changed) {
		t.Fatal("replacement proof remained valid after changing the permanent cluster")
	}
	if len(newKey) != ed25519.PrivateKeySize {
		t.Fatal("replacement proof did not use a replacement private key")
	}
}

func TestRegistrationRecoveryDecisionRequiresExactIndependentEvidence(t *testing.T) {
	now := time.Now().UTC()
	operations := []RegistrationRecoveryOperation{}
	digest, err := RegistrationRecoveryOperationDigest(operations)
	if err != nil {
		t.Fatal(err)
	}
	evidence := RegistrationRecoveryEvidence{
		OldClusterID: "11111111-1111-4111-8111-111111111111", NewClusterID: "22222222-2222-4222-8222-222222222222",
		ManagedClusterID: "44444444-4444-4444-8444-444444444444",
		ClusterUID:       "kube-system-uid", LeaseResourceVersion: "21826", FencingGeneration: 4,
		NodeMaintenanceCount: 0, Operations: operations, OperationDigest: digest, ObservedAt: now,
	}
	evidence, replacementPublic, replacementPrivate := signReplacementEvidence(t, evidence)
	authorization := validRecoveryAuthorization(now)
	authorization.NewIdentityKeyID = KeyID(replacementPublic)
	if err := ValidateRegistrationRecoveryDecision(evidence, authorization, now); err != nil {
		t.Fatalf("authorized recovery was rejected: %v", err)
	}
	cases := map[string]func(*RegistrationRecoveryEvidence, *RegistrationRecoveryAuthorization){
		"wrong new identity": func(e *RegistrationRecoveryEvidence, _ *RegistrationRecoveryAuthorization) {
			e.NewClusterID = "44444444-4444-4444-8444-444444444444"
		},
		"lost acknowledgement": func(e *RegistrationRecoveryEvidence, _ *RegistrationRecoveryAuthorization) {
			e.PendingAcknowledgement = 1
		},
		"interrupted operation": func(e *RegistrationRecoveryEvidence, _ *RegistrationRecoveryAuthorization) {
			e.ActiveOperationCount = 1
		},
		"retained reservation": func(e *RegistrationRecoveryEvidence, _ *RegistrationRecoveryAuthorization) {
			e.ActiveReservationCount = 1
		},
		"interrupted takeover resource version": func(e *RegistrationRecoveryEvidence, _ *RegistrationRecoveryAuthorization) {
			e.LeaseResourceVersion = "21827"
		},
		"stale generation": func(_ *RegistrationRecoveryEvidence, a *RegistrationRecoveryAuthorization) {
			a.ExpectedFencingGeneration = 3
		},
		"same identity approval": func(_ *RegistrationRecoveryEvidence, a *RegistrationRecoveryAuthorization) { a.Approver = a.Initiator },
		"unauthenticated old identity": func(e *RegistrationRecoveryEvidence, a *RegistrationRecoveryAuthorization) {
			a.Mode = RecoveryModeOldIdentity
		},
		"elapsed expiry is not authority": func(_ *RegistrationRecoveryEvidence, a *RegistrationRecoveryAuthorization) {
			a.ExpiresAt = now.Add(-time.Second)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e, a := evidence, authorization
			mutate(&e, &a)
			if err := ValidateRegistrationRecoveryDecision(e, a, now); err == nil {
				t.Fatal("unsafe recovery decision was accepted")
			}
		})
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldIdentityEvidence, err := SignRegistrationRecoveryEvidence(evidence, private)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyRegistrationRecoveryOldIdentity(oldIdentityEvidence, public) {
		t.Fatal("old identity proof did not verify")
	}
	if !VerifyRegistrationRecoveryNewIdentity(oldIdentityEvidence) || oldIdentityEvidence.NewIdentityKeyID != KeyID(replacementPublic) || len(replacementPrivate) != ed25519.PrivateKeySize {
		t.Fatal("replacement identity proof did not remain bound through old-identity signing")
	}
	oldIdentityAuthorization := authorization
	oldIdentityAuthorization.Mode = RecoveryModeOldIdentity
	if err := ValidateRegistrationRecoveryDecision(oldIdentityEvidence, oldIdentityAuthorization, now); err != nil {
		t.Fatalf("old and new identity authenticated handoff was rejected: %v", err)
	}
	oldIdentityEvidence.OperationDigest = strings.Repeat("c", 64)
	if VerifyRegistrationRecoveryOldIdentity(oldIdentityEvidence, public) {
		t.Fatal("modified old identity proof was accepted")
	}
}

func TestRegistrationRecoveryCancellationReceiptBindsUnchangedLeaseAuthority(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := RegistrationRecoveryOperationDigest([]RegistrationRecoveryOperation{})
	if err != nil {
		t.Fatal(err)
	}
	receipt := RegistrationRecoveryCancellationReceipt{
		RecoveryID: "33333333-3333-4333-8333-333333333333", OrganizationID: "55555555-5555-4555-8555-555555555555",
		ManagedClusterID: "44444444-4444-4444-8444-444444444444", OldRegistrationID: "11111111-1111-4111-8111-111111111111",
		NewRegistrationID: "22222222-2222-4222-8222-222222222222", NewIdentityKeyID: strings.Repeat("a", 64),
		ClusterUID: "kube-system-uid", ObservedHolderID: "11111111-1111-4111-8111-111111111111",
		ExpectedLeaseResourceVersion: "42", ObservedLeaseResourceVersion: "47", ExpectedFencingGeneration: 8,
		FencingGeneration: 8, OperationDigest: digest, ObservedAt: time.Now().UTC(),
	}
	signed, err := SignRegistrationRecoveryCancellation(receipt, private)
	if err != nil || VerifyRegistrationRecoveryCancellation(signed, public) != nil {
		t.Fatalf("signed local cancellation receipt did not verify: %v", err)
	}
	signed.Receipt.ObservedHolderID = signed.Receipt.NewRegistrationID
	if VerifyRegistrationRecoveryCancellation(signed, public) == nil {
		t.Fatal("cancellation receipt accepted a changed Lease holder")
	}
}
