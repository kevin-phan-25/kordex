package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/auditchain"
)

func TestPostgresAuditHashMatchesPersistedJSONBMetadata(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("CI requires KORDEX_TEST_DATABASE_URL")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)

	org := NewID()
	if _, err := tx.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ($1,$2)`, org, "audit-jsonb-"+org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO organization_limits(organization_id) VALUES ($1)`, org); err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(protocol.PhaseEvent{
		Sequence: 1,
		Phase:    "Pending",
		Reason:   "jsonb round trip",
		Time:     metav1.NewTime(time.Date(2026, time.December, 4, 0, 0, 0, 123456789, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	requestID, resourceID := NewID(), NewID()
	if err := audit(ctx, tx, org, "integration", "maintenance.Pending", resourceID, requestID, metadata); err != nil {
		t.Fatal(err)
	}

	var event auditchain.Event
	var previous, claimed []byte
	if err := tx.QueryRow(ctx, `SELECT id,organization_id,actor,action,resource_id,request_id,occurred_at,metadata,previous_hash,event_hash FROM audit_events WHERE organization_id=$1`, org).Scan(
		&event.ID, &event.OrganizationID, &event.Actor, &event.Action, &event.ResourceID, &event.RequestID, &event.OccurredAt, &event.Metadata, &previous, &claimed,
	); err != nil {
		t.Fatal(err)
	}
	if len(previous) != sha256.Size || len(claimed) != sha256.Size {
		t.Fatalf("persisted audit hashes have invalid sizes: previous=%d event=%d", len(previous), len(claimed))
	}
	if bytes.Equal(metadata, event.Metadata) {
		t.Fatal("test metadata did not exercise PostgreSQL JSONB key-order normalization")
	}
	// Before the JSONB fix, audit() hashed the caller's bytes. Reproduce that
	// historical writer behavior and ensure it is rejected after PostgreSQL has
	// normalized the metadata that a later reader receives.
	legacyEvent := event
	legacyEvent.Metadata = metadata
	legacyHash, err := auditchain.Hash(make([]byte, sha256.Size), legacyEvent)
	if err != nil {
		t.Fatal(err)
	}
	legacyRecord := auditchain.Record{Event: event, PreviousHash: hex.EncodeToString(previous), EventHash: hex.EncodeToString(legacyHash)}
	if _, err := auditchain.Verify(legacyRecord, make([]byte, sha256.Size)); !errors.Is(err, auditchain.ErrInvalidRecord) {
		t.Fatalf("historical pre-JSONB hash unexpectedly verified against persisted metadata: %v", err)
	}
	if _, err := auditchain.Verify(auditchain.Record{
		Event:        event,
		PreviousHash: hex.EncodeToString(previous),
		EventHash:    hex.EncodeToString(claimed),
	}, make([]byte, sha256.Size)); err != nil {
		if errors.Is(err, auditchain.ErrInvalidRecord) {
			t.Fatalf("audit hash does not verify against persisted JSONB: %v", err)
		}
		t.Fatal(err)
	}
}
