package auditchain

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"
	"time"
)

func hashV1GoldenEvent() Event {
	return Event{
		ID: 11, OrganizationID: "org", Actor: "approver", Action: "campaign.approve",
		ResourceID: "campaign", RequestID: "request",
		OccurredAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
		Metadata:   []byte(`{"stage": "approved", "approvalEpoch": 2, "snapshotDigest": "digest", "acknowledgedFailures": 0}`),
	}
}

func TestHashV1EncodingGoldenAndCrossProcess(t *testing.T) {
	const expectedPayload = `{"version":1,"id":11,"organizationId":"org","actor":"approver","action":"campaign.approve","resourceId":"campaign","requestId":"request","occurredAt":"2026-12-04T00:00:00Z","metadata":{"stage":"approved","approvalEpoch":2,"snapshotDigest":"digest","acknowledgedFailures":0}}`
	const expectedHash = "b4456fdd0ac2ec1978008fb28fc0877c5751a15564741001069784ce5dd3db15"

	payload, err := hashPayloadV1(hashV1GoldenEvent())
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != expectedPayload {
		t.Fatalf("hash-v1 payload changed:\n got %s\nwant %s", payload, expectedPayload)
	}
	hash, err := Hash(make([]byte, 32), hashV1GoldenEvent())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(hash); got != expectedHash {
		t.Fatalf("hash-v1 digest changed: got %s want %s", got, expectedHash)
	}

	if os.Getenv("KORDEX_AUDIT_HASH_V1_HELPER") == "1" {
		os.Stdout.Write(hash)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHashV1EncodingGoldenAndCrossProcess$")
	cmd.Env = append(os.Environ(), "KORDEX_AUDIT_HASH_V1_HELPER=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-v1 helper process failed: %v: %s", err, output)
	}
	if !bytes.Contains(output, hash) {
		t.Fatalf("second process produced a different hash-v1 digest: %x", output)
	}
}
