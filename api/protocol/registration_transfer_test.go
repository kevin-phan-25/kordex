package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func transferFixture(t *testing.T, now time.Time) (SignedRegistrationTransferRelease, SignedRegistrationTransferOperatorConsent, SignedRegistrationTransferAuthorization, ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PrivateKey) {
	return transferFixtureGovernance(t, now, RegistrationTransferTwoPerson, RegistrationTransferTwoPerson,
		"oidc:source-init", "oidc:source-approve", "oidc:destination-import", "oidc:destination-approve")
}

func transferFixtureGovernance(t *testing.T, now time.Time, sourcePolicy, destinationPolicy, sourceInitiator, sourceApprover, destinationImporter, destinationAuthorizer string) (SignedRegistrationTransferRelease, SignedRegistrationTransferOperatorConsent, SignedRegistrationTransferAuthorization, ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	sourcePublic, sourcePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	destinationPublic, destinationPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldAgentPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newAgentPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operatorPublic, operatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	release, err := SignRegistrationTransferRelease(RegistrationTransferRelease{
		ApprovalPolicy: sourcePolicy, InitiatedBy: sourceInitiator, ApprovedBy: sourceApprover,
		TransferID:                "11111111-1111-4111-8111-111111111111",
		DestinationHubKeyID:       KeyID(destinationPublic),
		ManagedClusterID:          "22222222-2222-4222-8222-222222222222",
		ClusterUID:                "kubernetes-uid-123",
		OldRegistrationID:         "33333333-3333-4333-8333-333333333333",
		OldIdentityKeyID:          KeyID(oldAgentPublic),
		OldIdentityPublicKey:      EncodeKey(oldAgentPublic),
		NewRegistrationID:         "44444444-4444-4444-8444-444444444444",
		NewIdentityKeyID:          KeyID(newAgentPublic),
		NewIdentityPublicKey:      EncodeKey(newAgentPublic),
		RecoveryOperatorKeyID:     KeyID(operatorPublic),
		RecoveryOperatorPublicKey: EncodeKey(operatorPublic),
		SourceRetirementID:        "55555555-5555-4555-8555-555555555555",
		FencingGeneration:         7,
		OperationDigest:           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ActiveOperationCount:      0,
		ActiveReservationCount:    0,
		IssuedAt:                  now,
		ExpiresAt:                 now.Add(time.Hour),
	}, sourcePrivate)
	if err != nil {
		t.Fatal(err)
	}
	consent, err := SignRegistrationTransferOperatorConsent(release, RegistrationTransferOperatorConsent{
		TransferID:             release.Release.TransferID,
		ManagedClusterID:       release.Release.ManagedClusterID,
		ClusterUID:             release.Release.ClusterUID,
		ObservedHolderID:       release.Release.OldRegistrationID,
		LeaseResourceVersion:   "resource-version-123",
		FencingGeneration:      release.Release.FencingGeneration,
		OperationDigest:        release.Release.OperationDigest,
		ActiveOperationCount:   0,
		ActiveReservationCount: 0,
		ObservedAt:             now,
	}, operatorPrivate, sourcePublic, KeyID(destinationPublic), now)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := SignRegistrationTransferAuthorization(RegistrationTransferAuthorization{
		ApprovalPolicy: destinationPolicy, ImportedBy: destinationImporter, AuthorizedBy: destinationAuthorizer,
		LeaseResourceVersion: "resource-version-123",
		IssuedAt:             now,
		ExpiresAt:            now.Add(2 * time.Minute),
	}, release, consent, destinationPrivate, sourcePublic, now)
	if err != nil {
		t.Fatal(err)
	}
	return release, consent, authorization, sourcePublic, operatorPrivate, destinationPublic, destinationPrivate
}

func TestRegistrationTransferRequiresSourceOperatorAndDestinationSignatures(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	release, consent, authorization, sourcePublic, _, destinationPublic, _ := transferFixture(t, now)
	if err := VerifyRegistrationTransferRelease(release, sourcePublic, KeyID(destinationPublic), now); err != nil {
		t.Fatalf("valid source release rejected: %v", err)
	}
	if err := VerifyRegistrationTransferOperatorConsent(release, consent, sourcePublic, KeyID(destinationPublic), now); err != nil {
		t.Fatalf("valid local Operator consent rejected: %v", err)
	}
	if err := VerifyRegistrationTransferAuthorization(authorization, release, consent, destinationPublic, sourcePublic, now); err != nil {
		t.Fatalf("valid destination authorization rejected: %v", err)
	}
}

func TestRegistrationTransferSingleOwnerRequiresSignedProfileAndExplicitActors(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	release, consent, authorization, sourcePublic, _, destinationPublic, _ := transferFixtureGovernance(
		t, now, RegistrationTransferSingleOwner, RegistrationTransferSingleOwner,
		"oidc:owner", "oidc:owner", "oidc:owner", "oidc:owner")
	if err := VerifyRegistrationTransferRelease(release, sourcePublic, KeyID(destinationPublic), now); err != nil {
		t.Fatalf("explicit signed single-owner source approval rejected: %v", err)
	}
	if err := VerifyRegistrationTransferAuthorization(authorization, release, consent, destinationPublic, sourcePublic, now); err != nil {
		t.Fatalf("explicit signed single-owner destination authorization rejected: %v", err)
	}
	changedRelease := release
	changedRelease.Release.ApprovalPolicy = RegistrationTransferTwoPerson
	if err := VerifyRegistrationTransferRelease(changedRelease, sourcePublic, KeyID(destinationPublic), now); err == nil {
		t.Fatal("unsigned governance downgrade/upgrade on source release was accepted")
	}
	changedAuthorization := authorization
	changedAuthorization.Authorization.ApprovalPolicy = RegistrationTransferTwoPerson
	if err := VerifyRegistrationTransferAuthorization(changedAuthorization, release, consent, destinationPublic, sourcePublic, now); err == nil {
		t.Fatal("unsigned destination governance change was accepted")
	}
}

func TestRegistrationTransferTwoPersonRejectsSameActorAtBothBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	valid, consent, _, sourcePublic, sourcePrivate, _, destinationPrivate := transferFixture(t, now)
	selfRelease := valid.Release
	selfRelease.ApprovedBy = selfRelease.InitiatedBy
	if _, err := SignRegistrationTransferRelease(selfRelease, sourcePrivate); err == nil {
		t.Fatal("two-person source self-approval was signed")
	}
	selfAuthorization := RegistrationTransferAuthorization{
		ApprovalPolicy: RegistrationTransferTwoPerson, ImportedBy: "oidc:owner", AuthorizedBy: "oidc:owner",
		LeaseResourceVersion: consent.Consent.LeaseResourceVersion, IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if _, err := SignRegistrationTransferAuthorization(selfAuthorization, valid, consent, destinationPrivate, sourcePublic, now); err == nil {
		t.Fatal("two-person destination self-authorization was signed")
	}
}

func TestTransferConsentSurvivesApprovalDelayButExecutionAuthorizationDoesNot(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	release, consent, _, sourcePublic, _, destinationPublic, destinationPrivate := transferFixture(t, now)
	approvedAt := now.Add(10 * time.Minute)
	if err := VerifyRegistrationTransferOperatorConsent(release, consent, sourcePublic, KeyID(destinationPublic), approvedAt); err != nil {
		t.Fatalf("signed local Lease evidence should survive human import/approval delay inside the source release window: %v", err)
	}
	authorization, err := SignRegistrationTransferAuthorization(RegistrationTransferAuthorization{
		ApprovalPolicy: RegistrationTransferTwoPerson, ImportedBy: "oidc:destination-import", AuthorizedBy: "oidc:destination-approve",
		LeaseResourceVersion: consent.Consent.LeaseResourceVersion,
		IssuedAt:             approvedAt,
		ExpiresAt:            approvedAt.Add(2 * time.Minute),
	}, release, consent, destinationPrivate, sourcePublic, approvedAt)
	if err != nil {
		t.Fatalf("fresh short-lived authorization rejected after approval delay: %v", err)
	}
	if err = VerifyRegistrationTransferAuthorization(authorization, release, consent, destinationPublic, sourcePublic, approvedAt.Add(2*time.Minute)); err == nil {
		t.Fatal("expired execution authorization remained valid")
	}
}

func TestRegistrationTransferRejectsUntrustedWrongOrReplayedEvidence(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	release, consent, authorization, sourcePublic, _, destinationPublic, _ := transferFixture(t, now)
	attackerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		check func() error
	}{
		{"untrusted source key", func() error {
			return VerifyRegistrationTransferRelease(release, attackerPublic, KeyID(destinationPublic), now)
		}},
		{"wrong destination key", func() error {
			return VerifyRegistrationTransferRelease(release, sourcePublic, KeyID(attackerPublic), now)
		}},
		{"tampered cluster UID", func() error {
			v := release
			v.Release.ClusterUID = "other-cluster"
			return VerifyRegistrationTransferRelease(v, sourcePublic, KeyID(destinationPublic), now)
		}},
		{"tampered fencing", func() error {
			v := release
			v.Release.FencingGeneration++
			return VerifyRegistrationTransferRelease(v, sourcePublic, KeyID(destinationPublic), now)
		}},
		{"stale source release", func() error {
			return VerifyRegistrationTransferRelease(release, sourcePublic, KeyID(destinationPublic), now.Add(time.Hour))
		}},
		{"operator consent replayed for another release", func() error {
			v := release
			v.Release.TransferID = "66666666-6666-4666-8666-666666666666"
			return VerifyRegistrationTransferOperatorConsent(v, consent, sourcePublic, KeyID(destinationPublic), now)
		}},
		{"tampered operator Lease version", func() error {
			v := consent
			v.Consent.LeaseResourceVersion = "other-version"
			return VerifyRegistrationTransferOperatorConsent(release, v, sourcePublic, KeyID(destinationPublic), now)
		}},
		{"wrong destination signer", func() error {
			return VerifyRegistrationTransferAuthorization(authorization, release, consent, attackerPublic, sourcePublic, now)
		}},
		{"tampered destination fencing", func() error {
			v := authorization
			v.Authorization.NewFencing++
			return VerifyRegistrationTransferAuthorization(v, release, consent, destinationPublic, sourcePublic, now)
		}},
		{"expired destination authorization", func() error {
			return VerifyRegistrationTransferAuthorization(authorization, release, consent, destinationPublic, sourcePublic, now.Add(2*time.Minute))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.check(); err == nil {
				t.Fatal("invalid transfer evidence accepted")
			}
		})
	}
}

func TestRegistrationTransferRejectsNonQuiescentAndNonMonotonicState(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	_, sourcePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	destinationPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operatorPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := RegistrationTransferRelease{
		TransferID: "11111111-1111-4111-8111-111111111111", DestinationHubKeyID: KeyID(destinationPublic),
		ManagedClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "uid",
		OldRegistrationID: "33333333-3333-4333-8333-333333333333", OldIdentityKeyID: KeyID(agentPublic), OldIdentityPublicKey: EncodeKey(agentPublic),
		NewRegistrationID: "44444444-4444-4444-8444-444444444444", NewIdentityKeyID: KeyID(agentPublic), NewIdentityPublicKey: EncodeKey(agentPublic),
		RecoveryOperatorKeyID: KeyID(operatorPublic), RecoveryOperatorPublicKey: EncodeKey(operatorPublic),
		SourceRetirementID: "55555555-5555-4555-8555-555555555555", FencingGeneration: 4,
		OperationDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	for _, mutate := range []struct {
		name string
		edit func(*RegistrationTransferRelease)
	}{
		{"active operations", func(r *RegistrationTransferRelease) { r.ActiveOperationCount = 1 }},
		{"active reservation", func(r *RegistrationTransferRelease) { r.ActiveReservationCount = 1 }},
		{"fencing overflow", func(r *RegistrationTransferRelease) { r.FencingGeneration = int64(^uint64(0) >> 1) }},
		{"same old and new Agent key", func(r *RegistrationTransferRelease) { r.NewIdentityKeyID = r.OldIdentityKeyID }},
		{"expired before issue", func(r *RegistrationTransferRelease) { r.ExpiresAt = r.IssuedAt.Add(-time.Second) }},
		{"two-person source self-approval", func(r *RegistrationTransferRelease) { r.ApprovedBy = r.InitiatedBy }},
		{"unknown approval profile", func(r *RegistrationTransferRelease) { r.ApprovalPolicy = "" }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			candidate := base
			mutate.edit(&candidate)
			if _, err := SignRegistrationTransferRelease(candidate, sourcePrivate); err == nil {
				t.Fatal("unsafe release state signed")
			}
		})
	}
}

func TestOperatorConsentSignerDoesNotInventLocalQuiescence(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	release, _, _, sourcePublic, operatorPrivate, destinationPublic, _ := transferFixture(t, now)
	base := RegistrationTransferOperatorConsent{
		TransferID:           release.Release.TransferID,
		ManagedClusterID:     release.Release.ManagedClusterID,
		ClusterUID:           release.Release.ClusterUID,
		ObservedHolderID:     release.Release.OldRegistrationID,
		LeaseResourceVersion: "live-lease-rv",
		FencingGeneration:    release.Release.FencingGeneration,
		OperationDigest:      release.Release.OperationDigest,
		ObservedAt:           now,
	}
	for _, tc := range []struct {
		name   string
		mutate func(*RegistrationTransferOperatorConsent)
	}{
		{"active operation", func(v *RegistrationTransferOperatorConsent) { v.ActiveOperationCount = 1 }},
		{"active reservation", func(v *RegistrationTransferOperatorConsent) { v.ActiveReservationCount = 1 }},
		{"wrong cluster UID", func(v *RegistrationTransferOperatorConsent) { v.ClusterUID = "wrong-cluster" }},
		{"wrong Lease holder", func(v *RegistrationTransferOperatorConsent) {
			v.ObservedHolderID = "66666666-6666-4666-8666-666666666666"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := base
			tc.mutate(&candidate)
			if _, err := SignRegistrationTransferOperatorConsent(release, candidate, operatorPrivate, sourcePublic, KeyID(destinationPublic), now); err == nil {
				t.Fatal("Operator signer invented a safe local state")
			}
		})
	}
}

func TestDestinationTransferAuthorizationAdvancesPastBothHubFences(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	release, consent, _, sourcePublic, _, destinationPublic, destinationPrivate := transferFixture(t, now)
	signed, err := SignRegistrationTransferAuthorization(RegistrationTransferAuthorization{
		ApprovalPolicy: RegistrationTransferTwoPerson, ImportedBy: "oidc:destination-import", AuthorizedBy: "oidc:destination-approve",
		LeaseResourceVersion: "resource-version-123",
		DestinationFencing:   12,
		IssuedAt:             now,
		ExpiresAt:            now.Add(time.Minute),
	}, release, consent, destinationPrivate, sourcePublic, now)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Authorization.ExpectedFencing != release.Release.FencingGeneration || signed.Authorization.NewFencing != 13 {
		t.Fatalf("transfer did not advance beyond both Hub generations: expected=%d destination=%d new=%d", signed.Authorization.ExpectedFencing, signed.Authorization.DestinationFencing, signed.Authorization.NewFencing)
	}
	if err = VerifyRegistrationTransferAuthorization(signed, release, consent, destinationPublic, sourcePublic, now); err != nil {
		t.Fatalf("authorization with higher destination generation rejected: %v", err)
	}
}
