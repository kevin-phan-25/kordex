package auditchain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestLegacyRawMetadataHashIsNotValidAfterJSONBNormalization(t *testing.T) {
	// The historical store writer hashed json.Marshal(map[string]any) before
	// inserting metadata into JSONB. Go sorts map keys lexically, while JSONB
	// emits its own normalized key order and spacing on a later read.
	callerMetadata, err := json.Marshal(map[string]any{
		"stage":                "approved",
		"approvalEpoch":        2,
		"snapshotDigest":       "digest",
		"acknowledgedFailures": 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	persistedMetadata := json.RawMessage(`{"stage": "approved", "approvalEpoch": 2, "snapshotDigest": "digest", "acknowledgedFailures": 0}`)
	if string(callerMetadata) == string(persistedMetadata) {
		t.Fatal("fixture did not represent JSONB normalization")
	}
	previous := make([]byte, sha256.Size)
	event := Event{
		ID: 11, OrganizationID: "org", Actor: "approver", Action: "campaign.approve",
		ResourceID: "campaign", RequestID: "request", OccurredAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
		Metadata: callerMetadata,
	}
	legacyHash, err := Hash(previous, event)
	if err != nil {
		t.Fatal(err)
	}
	event.Metadata = persistedMetadata
	record := Record{Event: event, PreviousHash: hex.EncodeToString(previous), EventHash: hex.EncodeToString(legacyHash)}
	if _, err := Verify(record, previous); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("historical raw-metadata hash unexpectedly verified after JSONB normalization: %v", err)
	}

	// The current writer hashes the JSONB representation before persistence.
	currentHash, err := Hash(previous, event)
	if err != nil {
		t.Fatal(err)
	}
	record.EventHash = hex.EncodeToString(currentHash)
	if _, err := Verify(record, previous); err != nil {
		t.Fatalf("hash over persisted JSONB representation failed verification: %v", err)
	}
}
