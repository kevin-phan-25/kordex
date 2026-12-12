package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"kordex.local/api/protocol"
)

type PodLogRequestInput struct {
	ClusterID string
	Namespace string
	PodUID    string
	Container string
	Previous  bool
	TailLines int
	MaxBytes  int
}

type PodLogStatus struct {
	RequestID string    `json:"requestId"`
	Status    string    `json:"status"`
	Content   string    `json:"content,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// CleanupPodLogs expires transient response bodies and old request metadata.
// It is safe to run from multiple API replicas; row locks are bounded and
// claimed with SKIP LOCKED.
func (s *Store) CleanupPodLogs(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `WITH expired AS (
 SELECT id FROM pod_log_requests
 WHERE response_text IS NOT NULL AND (expires_at<=now() OR completed_at<now()-interval '5 minutes')
 ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED
)
UPDATE pod_log_requests p SET response_text=NULL,status=CASE WHEN p.status='Pending' THEN 'Expired' ELSE p.status END
FROM expired WHERE p.id=expired.id`)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `WITH old AS (
 SELECT id FROM pod_log_requests WHERE requested_at<now()-interval '7 days'
 ORDER BY requested_at LIMIT 100 FOR UPDATE SKIP LOCKED
)
DELETE FROM pod_log_requests p USING old WHERE p.id=old.id`)
	return err
}

// RequestPodLogs queues one explicitly requested response. It verifies the
// exact current pod/container against a fresh, complete tenant-scoped snapshot.
func (s *Store) RequestPodLogs(ctx context.Context, org, subject, requestID string, in PodLogRequestInput) (PodLogStatus, error) {
	var out PodLogStatus
	if !protocol.ValidUUID(org) || !protocol.ValidUUID(in.ClusterID) || !protocol.ValidUUID(requestID) ||
		in.TailLines < 1 || in.TailLines > protocol.MaxPodLogLines || in.MaxBytes < 1 || in.MaxBytes > protocol.MaxPodLogBytes ||
		subject == "" || len(subject) > 512 {
		return out, ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var podJSON []byte
	var connected, fresh, complete bool
	var observedState string
	err = tx.QueryRow(ctx, `SELECT p.pod,
 coalesce(c.registration_retired_at IS NULL AND c.last_heartbeat_at>now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at>now(),false),
 coalesce(c.workload_inventory_observed_at>now()-interval '90 seconds',false),
 coalesce((c.workload_inventory->>'podObservationsComplete')::boolean,false),
 coalesce(c.workload_inventory->>'state','Unknown')
FROM workload_pod_observations p
JOIN clusters c ON c.id=p.cluster_id AND c.organization_id=p.organization_id
LEFT JOIN agent_identities a ON a.cluster_id=c.id
WHERE p.organization_id=$1 AND p.cluster_id=$2 AND p.pod_uid=$3 AND p.namespace=$4`,
		org, in.ClusterID, in.PodUID, in.Namespace).Scan(&podJSON, &connected, &fresh, &complete, &observedState)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	if !connected || !fresh || !complete || observedState != "Observed" {
		return out, ErrStale
	}
	var pod protocol.PodObservation
	if err = json.Unmarshal(podJSON, &pod); err != nil {
		return out, err
	}
	if pod.UID != in.PodUID || pod.Namespace != in.Namespace {
		return out, ErrNotFound
	}
	containerFound := false
	for _, c := range pod.Containers {
		if c.Name == in.Container {
			containerFound = true
			break
		}
	}
	if !containerFound {
		return out, ErrNotFound
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, org+"/"+subject+"/"+in.ClusterID); err != nil {
		return out, err
	}
	if err = cleanupPodLogsTx(ctx, tx); err != nil {
		return out, err
	}
	var recent int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pod_log_requests WHERE organization_id=$1 AND cluster_id=$2 AND requested_by=$3 AND requested_at>now()-interval '1 minute'`, org, in.ClusterID, subject).Scan(&recent); err != nil {
		return out, err
	}
	if recent >= 5 {
		return out, ErrRateLimited
	}
	id := NewID()
	var expires time.Time
	err = tx.QueryRow(ctx, `INSERT INTO pod_log_requests(id,organization_id,cluster_id,requested_by,namespace,pod_name,pod_uid,container_name,previous,tail_lines,max_bytes,status,expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'Pending',now()+interval '90 seconds') RETURNING expires_at`, id, org, in.ClusterID, subject, in.Namespace, pod.Name, pod.UID, in.Container, in.Previous, in.TailLines, in.MaxBytes).Scan(&expires)
	if err != nil {
		return out, classify(err)
	}
	metadata, _ := json.Marshal(map[string]any{"clusterId": in.ClusterID, "namespace": in.Namespace, "podUid": in.PodUID, "container": in.Container, "previous": in.Previous, "tailLines": in.TailLines, "maxBytes": in.MaxBytes})
	if err = audit(ctx, tx, org, "oidc:"+subject, "pod.logs.requested", id, requestID, metadata); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return PodLogStatus{RequestID: id, Status: "Pending", ExpiresAt: expires}, nil
}

func cleanupPodLogsTx(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `WITH expired AS (
 SELECT id FROM pod_log_requests WHERE response_text IS NOT NULL AND (expires_at<=now() OR completed_at<now()-interval '5 minutes')
 ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED
)
UPDATE pod_log_requests p SET response_text=NULL,status=CASE WHEN p.status='Pending' THEN 'Expired' ELSE p.status END
FROM expired WHERE p.id=expired.id`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `WITH old AS (
 SELECT id FROM pod_log_requests WHERE requested_at<now()-interval '7 days'
 ORDER BY requested_at LIMIT 100 FOR UPDATE SKIP LOCKED
)
DELETE FROM pod_log_requests p USING old WHERE p.id=old.id`)
	return err
}

// ReadPodLogStatus returns a response at most once and clears its content in
// the same transaction. The API never stores logs as inventory or audit data.
func (s *Store) ReadPodLogStatus(ctx context.Context, org, subject, id, requestID string) (PodLogStatus, error) {
	var out PodLogStatus
	if !protocol.ValidUUID(org) || !protocol.ValidUUID(id) || !protocol.ValidUUID(requestID) || subject == "" {
		return out, ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var content *string
	var truncated bool
	err = tx.QueryRow(ctx, `SELECT status,response_text,truncated,expires_at FROM pod_log_requests WHERE id=$1 AND organization_id=$2 AND requested_by=$3 FOR UPDATE`, id, org, subject).Scan(&out.Status, &content, &truncated, &out.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	out.RequestID = id
	if !out.ExpiresAt.After(time.Now()) {
		out.Status = "Expired"
		content = nil
		if _, err = tx.Exec(ctx, `UPDATE pod_log_requests SET status='Expired',response_text=NULL WHERE id=$1 AND organization_id=$2 AND requested_by=$3`, id, org, subject); err != nil {
			return out, err
		}
	}
	if content != nil {
		out.Content = *content
		out.Truncated = truncated
		if _, err = tx.Exec(ctx, `UPDATE pod_log_requests SET response_text=NULL,retrieved_at=now() WHERE id=$1`, id); err != nil {
			return out, err
		}
		metadata, _ := json.Marshal(map[string]any{"container": true, "bytes": len(*content), "truncated": truncated})
		if err = audit(ctx, tx, org, "oidc:"+subject, "pod.logs.retrieved", id, requestID, metadata); err != nil {
			return out, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func syncPodLogResults(ctx context.Context, tx pgx.Tx, org, cluster, key, request string, results []protocol.PodLogResult, now time.Time) error {
	if len(results) > 1 {
		return ErrConflict
	}
	for _, result := range results {
		if !result.Validate() {
			return ErrConflict
		}
		if !result.ValidateAt(now) {
			continue
		}
		var maxBytes int
		err := tx.QueryRow(ctx, `SELECT max_bytes FROM pod_log_requests WHERE id=$1 AND organization_id=$2 AND cluster_id=$3 AND status='Pending' AND expires_at>$4 FOR UPDATE`, result.RequestID, org, cluster, now).Scan(&maxBytes)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if len(result.Content) > maxBytes {
			return ErrConflict
		}
		status := result.State
		metadata, _ := json.Marshal(map[string]any{"clusterId": cluster, "requestId": result.RequestID, "status": status, "bytes": len(result.Content), "truncated": result.Truncated})
		if _, err = tx.Exec(ctx, `UPDATE pod_log_requests SET status=$2,response_text=CASE WHEN $2='Succeeded' THEN $3 ELSE NULL END,truncated=$4,completed_at=$5 WHERE id=$1`, result.RequestID, status, result.Content, result.Truncated, result.CompletedAt); err != nil {
			return err
		}
		if err = audit(ctx, tx, org, "agent:"+key, "pod.logs.completed", result.RequestID, request, metadata); err != nil {
			return err
		}
	}
	return nil
}

func pendingPodLogRequests(ctx context.Context, tx pgx.Tx, cluster string, now time.Time) ([]protocol.PodLogRequest, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,namespace,pod_name,pod_uid,container_name,previous,tail_lines,max_bytes,expires_at FROM pod_log_requests WHERE cluster_id=$1 AND status='Pending' AND expires_at>$2 AND (offered_at IS NULL OR offered_at<$2-interval '20 seconds') ORDER BY requested_at LIMIT 1 FOR UPDATE SKIP LOCKED`, cluster, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []protocol.PodLogRequest{}
	for rows.Next() {
		var item protocol.PodLogRequest
		if err = rows.Scan(&item.RequestID, &item.Namespace, &item.PodName, &item.PodUID, &item.Container, &item.Previous, &item.TailLines, &item.MaxBytes, &item.ExpiresAt); err != nil {
			return nil, err
		}
		item.ExpiresAt = item.ExpiresAt.UTC()
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, item := range items {
		if _, err = tx.Exec(ctx, `UPDATE pod_log_requests SET offered_at=$2 WHERE id=$1`, item.RequestID, now); err != nil {
			return nil, err
		}
	}
	return items, nil
}

// SyncPodLogs uses the agent's existing signed outbound identity but remains
// independent from the maintenance command channel. It is read-only and can
// operate when maintenance mutation is disabled on the spoke.
func (s *Store) SyncPodLogs(ctx context.Context, cluster, key, nonce string, input protocol.PodLogSync, requestID string) (protocol.PodLogSyncResult, error) {
	result := protocol.PodLogSyncResult{Requests: []protocol.PodLogRequest{}}
	if len(input.Results) > 1 {
		return result, ErrConflict
	}
	for _, item := range input.Results {
		if !item.Validate() {
			return result, ErrConflict
		}
	}
	tx, org, err := s.beginAgent(ctx, cluster, key, nonce)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	var now time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return result, err
	}
	if err = syncPodLogResults(ctx, tx, org, cluster, key, requestID, input.Results, now); err != nil {
		return result, err
	}
	result.Requests, err = pendingPodLogRequests(ctx, tx, cluster, now)
	if err != nil {
		return result, err
	}
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&result.ServerTime); err != nil {
		return result, err
	}
	return result, tx.Commit(ctx)
}
