package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kordex.local/api/lifecycle"
	"kordex.local/api/protocol"
)

var ErrUnauthorized = errors.New("unauthorized identity")
var ErrStale = errors.New("stale inventory version")

type Fleet struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organizationId"`
	Name           string    `json:"name"`
	CreatedAt      time.Time `json:"createdAt"`
}
type Cluster struct {
	ID                         string                          `json:"id"`
	OrganizationID             string                          `json:"organizationId"`
	FleetID                    string                          `json:"fleetId"`
	SiteID                     string                          `json:"siteId"`
	Name                       string                          `json:"name"`
	Provider                   string                          `json:"provider"`
	ProviderMetadata           *ProviderMetadata               `json:"providerMetadata,omitempty"`
	ClusterUID                 *string                         `json:"clusterUid"`
	KubernetesVersion          string                          `json:"kubernetesVersion"`
	Compatibility              *lifecycle.ClusterCompatibility `json:"compatibility,omitempty"`
	Capabilities               *protocol.ClusterCapabilities   `json:"capabilities,omitempty"`
	SnapshotVersion            int64                           `json:"snapshotVersion"`
	ObservedAt                 *time.Time                      `json:"observedAt"`
	LastHeartbeatAt            *time.Time                      `json:"lastHeartbeatAt"`
	RegistrationRetiredAt      *time.Time                      `json:"registrationRetiredAt,omitempty"`
	RegistrationAbandonedAt    *time.Time                      `json:"registrationAbandonedAt,omitempty"`
	RegistrationLifecycleState string                          `json:"registrationLifecycleState,omitempty"`
	AgentIdentityStatus        string                          `json:"agentIdentityStatus,omitempty"`
	AgentIdentityExpiresAt     *time.Time                      `json:"agentIdentityExpiresAt,omitempty"`
	AgentRenewalStatus         string                          `json:"agentRenewalStatus,omitempty"`
	CreatedAt                  time.Time                       `json:"createdAt"`
	Connected                  bool                            `json:"connected"`
}
type ProviderMetadata struct {
	GCPProjectID string `json:"gcpProjectId"`
	Location     string `json:"location"`
}
type EnrollmentToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	ClusterID string    `json:"clusterId"`
}
type AgentKey struct {
	// ClusterID is the permanent KORDEX cluster identity. RegistrationID is
	// the replaceable agent identity presented on authenticated agent requests.
	ClusterID             string
	RegistrationID        string
	PublicKey             ed25519.PublicKey
	KeyID                 string
	ExpiresAt             time.Time
	RenewalTrustExpiresAt *time.Time
}

type PolicyCatalogSnapshot struct {
	ObservedAt                 *time.Time                               `json:"observedAt"`
	Fresh                      bool                                     `json:"fresh"`
	MaintenanceDeliveryEnabled *bool                                    `json:"maintenanceDeliveryEnabled,omitempty"`
	Capabilities               *protocol.OperatorCapabilities           `json:"operatorCapabilities,omitempty"`
	Items                      []protocol.MaintenancePolicyCatalogEntry `json:"items"`
}

type WorkloadInventorySnapshot struct {
	ObservedAt *time.Time                         `json:"observedAt"`
	Fresh      bool                               `json:"fresh"`
	Inventory  *protocol.ClusterWorkloadInventory `json:"inventory,omitempty"`
}

type MembershipRecord struct {
	Subject string `json:"subject"`
	Role    string `json:"role"`
}

func (s *Store) CreateFleet(ctx context.Context, org, name, actor, request string) (Fleet, error) {
	v := Fleet{ID: NewID(), OrganizationID: org, Name: name}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return v, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, "INSERT INTO fleets(id,organization_id,name) VALUES ($1,$2,$3) RETURNING created_at", v.ID, org, name).Scan(&v.CreatedAt)
	if err != nil {
		return v, classify(err)
	}
	if err = audit(ctx, tx, org, actor, "fleet.created", v.ID, request); err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}
func (s *Store) ListFleets(ctx context.Context, org string, limit, offset int) ([]Fleet, error) {
	rows, err := s.Pool.Query(ctx, "SELECT id,organization_id,name,created_at FROM fleets WHERE organization_id=$1 ORDER BY created_at,id LIMIT $2 OFFSET $3", org, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Fleet{}
	for rows.Next() {
		var v Fleet
		if err = rows.Scan(&v.ID, &v.OrganizationID, &v.Name, &v.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, v)
	}
	return items, rows.Err()
}
func (s *Store) CreateCluster(ctx context.Context, v Cluster, actor, request string) (Cluster, error) {
	if !validProviderMetadata(v.Provider, v.ProviderMetadata) {
		return v, ErrConflict
	}
	metadata := []byte(`{}`)
	if v.ProviderMetadata != nil {
		var err error
		metadata, err = json.Marshal(v.ProviderMetadata)
		if err != nil {
			return v, err
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			return v, err
		}
		var existingMetadata []byte
		var existingClusterUID sql.NullString
		var existingRetiredAt, existingAbandonedAt *time.Time
		var existingFleet, existingSite, existingProvider string
		err = tx.QueryRow(ctx, `SELECT id,created_at,fleet_id,site_id,provider,provider_metadata,cluster_uid,registration_retired_at,registration_abandoned_at
FROM clusters WHERE organization_id=$1 AND name=$2 FOR UPDATE`, v.OrganizationID, v.Name).
			Scan(&v.ID, &v.CreatedAt, &existingFleet, &existingSite, &existingProvider, &existingMetadata, &existingClusterUID, &existingRetiredAt, &existingAbandonedAt)
		if err == nil {
			if existingRetiredAt != nil || existingAbandonedAt != nil {
				_ = tx.Rollback(ctx)
				return v, ErrConflict
			}
			if existingClusterUID.Valid {
				clusterUID := existingClusterUID.String
				v.ClusterUID = &clusterUID
			}
			if existingFleet != v.FleetID || existingSite != v.SiteID || existingProvider != v.Provider {
				_ = tx.Rollback(ctx)
				return v, ErrConflict
			}
			var current ProviderMetadata
			if err = json.Unmarshal(existingMetadata, &current); err != nil {
				_ = tx.Rollback(ctx)
				return v, err
			}
			metadataMatches := v.ProviderMetadata == nil && current == (ProviderMetadata{})
			if v.ProviderMetadata != nil && current == *v.ProviderMetadata {
				metadataMatches = true
			}
			if metadataMatches {
				return v, tx.Commit(ctx)
			}
			if current == (ProviderMetadata{}) && v.ProviderMetadata != nil && existingClusterUID.Valid {
				if _, err = tx.Exec(ctx, `UPDATE clusters SET provider_metadata=$1::jsonb WHERE id=$2`, metadata, v.ID); err != nil {
					_ = tx.Rollback(ctx)
					return v, classify(err)
				}
				if err = audit(ctx, tx, v.OrganizationID, actor, "cluster.provider_metadata_set", v.ID, request); err != nil {
					_ = tx.Rollback(ctx)
					return v, err
				}
				return v, tx.Commit(ctx)
			}
			_ = tx.Rollback(ctx)
			return v, ErrConflict
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			_ = tx.Rollback(ctx)
			return v, err
		}
		newID := NewID()
		err = tx.QueryRow(ctx, `INSERT INTO clusters(id,organization_id,fleet_id,site_id,name,provider,provider_metadata)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)
ON CONFLICT (organization_id,name) DO NOTHING
RETURNING id,created_at`, newID, v.OrganizationID, v.FleetID, v.SiteID, v.Name, v.Provider, metadata).Scan(&v.ID, &v.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			_ = tx.Rollback(ctx)
			continue
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return v, classify(err)
		}
		if err = audit(ctx, tx, v.OrganizationID, actor, "cluster.created", v.ID, request); err != nil {
			_ = tx.Rollback(ctx)
			return v, err
		}
		return v, tx.Commit(ctx)
	}
	return v, ErrConflict
}

func ValidGKEProviderMetadata(metadata *ProviderMetadata) bool {
	return validProviderMetadata("gke", metadata)
}

func validProviderMetadata(provider string, metadata *ProviderMetadata) bool {
	if provider != "gke" {
		return metadata == nil
	}
	if metadata == nil || len(metadata.GCPProjectID) < 6 || len(metadata.GCPProjectID) > 30 || metadata.GCPProjectID[0] < 'a' || metadata.GCPProjectID[0] > 'z' {
		return false
	}
	for _, r := range metadata.GCPProjectID {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	last := metadata.GCPProjectID[len(metadata.GCPProjectID)-1]
	if (last < 'a' || last > 'z') && (last < '0' || last > '9') {
		return false
	}
	parts := strings.Split(metadata.Location, "-")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" || len(parts) == 3 && len(parts[2]) != 1 {
		return false
	}
	for _, r := range parts[0] {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	digitSeen := false
	for _, r := range parts[1] {
		if r >= '0' && r <= '9' {
			digitSeen = true
			continue
		}
		if r < 'a' || r > 'z' || digitSeen {
			return false
		}
	}
	if !digitSeen || len(parts) == 3 && (parts[2][0] < 'a' || parts[2][0] > 'z') {
		return false
	}
	return true
}
func (s *Store) ListClusters(ctx context.Context, org string, limit, offset int) ([]Cluster, error) {
	rows, err := s.Pool.Query(ctx, `SELECT c.id,c.organization_id,c.fleet_id,c.site_id,c.name,c.provider,c.provider_metadata,c.cluster_uid,c.kubernetes_version,coalesce(c.cluster_capabilities,'null'::jsonb),c.snapshot_version,c.observed_at,c.last_heartbeat_at,c.registration_retired_at,c.registration_abandoned_at,
 CASE
   WHEN c.registration_retired_at IS NOT NULL THEN 'Retired'
   WHEN c.registration_abandoned_at IS NOT NULL THEN 'Abandoned'
   WHEN EXISTS(SELECT 1 FROM registration_recoveries rr WHERE rr.cluster_id=c.id AND rr.state IN ('PendingApproval','Authorized')) THEN 'Recovering'
   WHEN EXISTS(SELECT 1 FROM hub_registration_transfers ht WHERE ht.cluster_id=c.id AND ht.state IN ('PendingApproval','Relinquished','Imported')) THEN 'TransferPending'
   WHEN a.cluster_id IS NOT NULL AND a.revoked_at IS NULL THEN 'Active'
   WHEN a.cluster_id IS NOT NULL AND a.revoked_at IS NOT NULL THEN 'Revoked'
   ELSE 'NeverEnrolled'
 END,
 c.created_at,
 CASE
   WHEN a.cluster_id IS NULL THEN 'NotEnrolled'
   WHEN a.revoked_at IS NOT NULL THEN 'Revoked'
   WHEN a.expires_at IS NULL THEN 'Unknown'
   WHEN a.expires_at <= now() THEN 'Expired'
   ELSE 'Valid'
 END,
 a.expires_at,
 CASE
   WHEN a.cluster_id IS NULL THEN 'Unknown'
   WHEN t.cluster_id IS NOT NULL AND t.revoked_at IS NOT NULL THEN 'RenewalRejected'
   WHEN EXISTS(SELECT 1 FROM agent_renewal_trust_key_history h WHERE h.cluster_id=c.id AND h.registration_id=a.registration_id AND h.state='Revoked') THEN 'RenewalRejected'
   WHEN a.revoked_at IS NOT NULL THEN 'Rejected'
   WHEN t.cluster_id IS NOT NULL AND t.expires_at<=now() THEN 'Expired'
   WHEN t.cluster_id IS NOT NULL AND a.expires_at<=now() THEN 'RenewalPending'
   WHEN t.cluster_id IS NOT NULL THEN 'Valid'
   WHEN a.expires_at<=now() THEN 'RecoveryRequired'
   ELSE 'NotConfigured'
 END,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.last_heartbeat_at > now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at > now(),false)
 ,inventory.node_count,inventory.distribution_hints,inventory.os_image_count,inventory.architecture_count
 FROM clusters c LEFT JOIN agent_identities a ON a.cluster_id=c.id
 LEFT JOIN agent_renewal_trust t ON t.cluster_id=c.id AND t.registration_id=a.registration_id
 LEFT JOIN LATERAL (
   SELECT count(*)::bigint AS node_count,
     coalesce(jsonb_agg(DISTINCT coalesce(nullif(n.inventory #>> '{lifecycle,kubernetes,distribution}',''),'unknown')), '[]'::jsonb) AS distribution_hints,
     count(DISTINCT nullif(n.inventory->>'osImage',''))::bigint AS os_image_count,
     count(DISTINCT nullif(n.inventory->>'architecture',''))::bigint AS architecture_count
   FROM nodes n WHERE n.cluster_id=c.id AND n.present
 ) inventory ON true
 WHERE c.organization_id=$1 ORDER BY c.created_at,c.id LIMIT $2 OFFSET $3`, org, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Cluster{}
	registry := lifecycle.BuiltinKubernetesCompatibilityRegistry()
	for rows.Next() {
		var v Cluster
		var capabilities []byte
		var providerMetadata []byte
		var nodeCount, osImageCount, architectureCount int64
		var distributionHintsJSON []byte
		var agentIdentityExpiresAt sql.NullTime
		if err = rows.Scan(&v.ID, &v.OrganizationID, &v.FleetID, &v.SiteID, &v.Name, &v.Provider, &providerMetadata, &v.ClusterUID, &v.KubernetesVersion, &capabilities, &v.SnapshotVersion, &v.ObservedAt, &v.LastHeartbeatAt, &v.RegistrationRetiredAt, &v.RegistrationAbandonedAt, &v.RegistrationLifecycleState, &v.CreatedAt, &v.AgentIdentityStatus, &agentIdentityExpiresAt, &v.AgentRenewalStatus, &v.Connected, &nodeCount, &distributionHintsJSON, &osImageCount, &architectureCount); err != nil {
			return nil, err
		}
		if agentIdentityExpiresAt.Valid {
			expires := agentIdentityExpiresAt.Time.UTC()
			v.AgentIdentityExpiresAt = &expires
		}
		var metadata ProviderMetadata
		if err = json.Unmarshal(providerMetadata, &metadata); err != nil {
			return nil, err
		}
		if metadata.GCPProjectID != "" || metadata.Location != "" {
			v.ProviderMetadata = &metadata
		}
		var distributionHints []string
		if err = json.Unmarshal(distributionHintsJSON, &distributionHints); err != nil {
			return nil, err
		}
		assessment := lifecycle.AssessClusterCompatibility(int(nodeCount), int(osImageCount), int(architectureCount), distributionHints, registry)
		v.Compatibility = &assessment
		if len(capabilities) != 0 {
			if err = json.Unmarshal(capabilities, &v.Capabilities); err != nil {
				return nil, err
			}
		}
		items = append(items, v)
	}
	return items, rows.Err()
}
func (s *Store) ClusterOrganization(ctx context.Context, cluster string) (string, error) {
	var org string
	err := s.Pool.QueryRow(ctx, "SELECT organization_id FROM clusters WHERE id=$1", cluster).Scan(&org)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return org, err
}
func (s *Store) IssueEnrollment(ctx context.Context, org, cluster, actor, request string) (EnrollmentToken, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return EnrollmentToken{}, err
	}
	v := EnrollmentToken{Token: base64.RawURLEncoding.EncodeToString(secret), ClusterID: cluster}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return v, err
	}
	defer tx.Rollback(ctx)
	var actual string
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, "SELECT organization_id,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE", cluster).Scan(&actual, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	if actual != org {
		return v, ErrNotFound
	}
	if retiredAt != nil || abandonedAt != nil {
		return v, ErrConflict
	}
	var active bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1 AND revoked_at IS NULL)", cluster).Scan(&active); err != nil {
		return v, err
	}
	if active {
		return v, ErrConflict
	}
	if _, err = tx.Exec(ctx, "UPDATE enrollment_tokens SET consumed_at=now() WHERE cluster_id=$1 AND consumed_at IS NULL", cluster); err != nil {
		return v, err
	}
	err = tx.QueryRow(ctx, "INSERT INTO enrollment_tokens(token_hash,cluster_id,expires_at) VALUES ($1,$2,now()+interval '10 minutes') RETURNING expires_at", protocol.TokenHash(v.Token), cluster).Scan(&v.ExpiresAt)
	if err != nil {
		return v, err
	}
	if err = audit(ctx, tx, org, actor, "agent.enrollment_issued", cluster, request); err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}
func (s *Store) EnrollAgent(ctx context.Context, e protocol.Enrollment, request string) (protocol.Identity, error) {
	result := protocol.Identity{ClusterID: e.ClusterID, RegistrationID: e.ClusterID, ManagedClusterID: e.ClusterID}
	public, err := protocol.DecodeKey(e.PublicKey)
	if err != nil || !protocol.VerifyProof(public, protocol.EnrollmentMessage(e), e.Proof) {
		return result, ErrUnauthorized
	}
	result.KeyID = protocol.KeyID(public)
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	var org string
	var uid *string
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, "SELECT organization_id,cluster_uid,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE", e.ClusterID).Scan(&org, &uid, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrUnauthorized
	}
	if err != nil {
		return result, err
	}
	if retiredAt != nil || abandonedAt != nil {
		return result, ErrUnauthorized
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-registration:'||$1,0))`, e.ClusterID); err != nil {
		return result, err
	}
	if uid != nil && *uid != e.ClusterUID {
		return result, ErrUnauthorized
	}
	var tokenCluster string
	err = tx.QueryRow(ctx, "UPDATE enrollment_tokens SET consumed_at=now() WHERE token_hash=$1 AND cluster_id=$2 AND consumed_at IS NULL AND expires_at>now() RETURNING cluster_id", protocol.TokenHash(e.Token), e.ClusterID).Scan(&tokenCluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrUnauthorized
	}
	if err != nil {
		return result, err
	}
	// Authenticate and consume the single-use token before returning any
	// registration-state conflict. The surrounding transaction rolls this
	// update back if an active or recovery-reserved identity blocks enrollment.
	var active bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1 AND revoked_at IS NULL)", e.ClusterID).Scan(&active); err != nil {
		return result, err
	}
	if active {
		return result, ErrConflict
	}
	var recovered bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM registration_recoveries WHERE cluster_id=$1 AND state='Applied')`, e.ClusterID).Scan(&recovered); err != nil {
		return result, err
	}
	if recovered {
		return result, ErrConflict
	}
	var reserved bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(
  SELECT 1 FROM registration_recovery_evidence e
  WHERE e.new_registration_id=$1 AND (e.consumed_at IS NULL OR EXISTS(
    SELECT 1 FROM registration_recoveries r WHERE r.evidence_id=e.id AND r.state IN ('Authorized','Applied')
  ))
)`, e.ClusterID).Scan(&reserved); err != nil {
		return result, err
	}
	if reserved {
		return result, ErrConflict
	}
	var reusedRevokedKey bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agent_identity_key_history WHERE key_id=$1)", result.KeyID).Scan(&reusedRevokedKey); err != nil {
		return result, err
	}
	if reusedRevokedKey {
		return result, ErrConflict
	}
	err = tx.QueryRow(ctx, `INSERT INTO agent_identities(cluster_id,registration_id,key_id,public_key,expires_at) VALUES ($1,$1,$2,$3,now()+interval '24 hours') ON CONFLICT(cluster_id) DO UPDATE SET registration_id=excluded.registration_id,key_id=excluded.key_id,public_key=excluded.public_key,expires_at=excluded.expires_at,revoked_at=NULL RETURNING expires_at`, e.ClusterID, result.KeyID, []byte(public)).Scan(&result.ExpiresAt)
	if err != nil {
		return result, classify(err)
	}
	if _, err = tx.Exec(ctx, "UPDATE clusters SET cluster_uid=$2,snapshot_version=0,observed_at=NULL,last_heartbeat_at=NULL WHERE id=$1", e.ClusterID, e.ClusterUID); err != nil {
		return result, classify(err)
	}
	if _, err = tx.Exec(ctx, "UPDATE nodes SET present=false WHERE cluster_id=$1 AND present", e.ClusterID); err != nil {
		return result, err
	}
	if err = audit(ctx, tx, org, "agent:"+result.KeyID, "agent.enrolled", e.ClusterID, request); err != nil {
		return result, err
	}
	return result, tx.Commit(ctx)
}
func (s *Store) AgentIdentity(ctx context.Context, cluster string) (AgentKey, error) {
	var v AgentKey
	var public []byte
	var renewalExpires sql.NullTime
	err := s.Pool.QueryRow(ctx, `SELECT a.cluster_id,a.registration_id,a.public_key,a.key_id,a.expires_at,t.expires_at
FROM agent_identities a JOIN clusters c ON c.id=a.cluster_id
LEFT JOIN agent_renewal_trust t ON t.cluster_id=a.cluster_id AND t.registration_id=a.registration_id AND t.revoked_at IS NULL
WHERE a.registration_id=$1 AND a.revoked_at IS NULL AND a.expires_at>now() AND c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL`, cluster).Scan(&v.ClusterID, &v.RegistrationID, &public, &v.KeyID, &v.ExpiresAt, &renewalExpires)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, ErrUnauthorized
	}
	v.PublicKey = ed25519.PublicKey(public)
	if renewalExpires.Valid {
		value := renewalExpires.Time.UTC()
		v.RenewalTrustExpiresAt = &value
	}
	return v, err
}

// Every mutation rechecks the authenticated key under the same lock used by revocation.
func (s *Store) beginAgent(ctx context.Context, cluster, key, nonce string) (pgx.Tx, string, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	fail := func(err error) (pgx.Tx, string, error) { _ = tx.Rollback(ctx); return nil, "", err }
	var org string
	err = tx.QueryRow(ctx, "SELECT organization_id FROM clusters WHERE id=$1 AND registration_retired_at IS NULL AND registration_abandoned_at IS NULL FOR UPDATE", cluster).Scan(&org)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(ErrUnauthorized)
	}
	if err != nil {
		return fail(err)
	}
	var valid bool
	err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agent_identities WHERE cluster_id=$1 AND key_id=$2 AND revoked_at IS NULL AND expires_at>now())", cluster, key).Scan(&valid)
	if err != nil {
		return fail(err)
	}
	if !valid {
		return fail(ErrUnauthorized)
	}
	if _, err = tx.Exec(ctx, "DELETE FROM agent_nonces WHERE cluster_id=$1 AND expires_at<now()", cluster); err != nil {
		return fail(err)
	}
	_, err = tx.Exec(ctx, "INSERT INTO agent_nonces(cluster_id,nonce,expires_at) VALUES ($1,$2,now()+interval '5 minutes')", cluster, nonce)
	if err != nil {
		if errors.Is(classify(err), ErrConflict) {
			return fail(ErrUnauthorized)
		}
		return fail(err)
	}
	return tx, org, nil
}
func (s *Store) CheckAgent(ctx context.Context, cluster, key, nonce string) (protocol.Identity, error) {
	tx, _, err := s.beginAgent(ctx, cluster, key, nonce)
	if err != nil {
		return protocol.Identity{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "UPDATE clusters SET last_heartbeat_at=now() WHERE id=$1", cluster); err != nil {
		return protocol.Identity{}, err
	}
	v := protocol.Identity{ClusterID: cluster, ManagedClusterID: cluster, KeyID: key}
	if err = tx.QueryRow(ctx, `SELECT a.expires_at,c.snapshot_version
FROM agent_identities a JOIN clusters c ON c.id=a.cluster_id WHERE a.cluster_id=$1`, cluster).Scan(&v.ExpiresAt, &v.SnapshotVersion); err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}
func (s *Store) AcceptReport(ctx context.Context, cluster, key, nonce string, v protocol.Report) error {
	tx, organizationID, err := s.beginAgent(ctx, cluster, key, nonce)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// observed_at must be nondecreasing even if a buggy agent increments its version.
	var catalog any
	var catalogObserved any
	var capabilities any
	var workloads any
	var workloadsObserved any
	var eventsState any
	var eventsComplete any
	var eventsObserved any
	var eventsResourceVersion any
	if v.ClusterCapabilities != nil {
		data, marshalErr := json.Marshal(v.ClusterCapabilities)
		if marshalErr != nil {
			return marshalErr
		}
		capabilities = string(data)
	}
	if v.PolicyCatalog != nil {
		data, marshalErr := json.Marshal(v.PolicyCatalog)
		if marshalErr != nil {
			return marshalErr
		}
		catalog = string(data)
		catalogObserved = v.PolicyCatalog.ObservedAt
	}
	if v.WorkloadInventory != nil {
		data, marshalErr := json.Marshal(v.WorkloadInventory)
		if marshalErr != nil {
			return marshalErr
		}
		workloads = string(data)
		workloadsObserved = v.WorkloadInventory.ObservedAt
		if v.WorkloadInventory.EventsState != "" {
			eventsState = v.WorkloadInventory.EventsState
			eventsComplete = v.WorkloadInventory.EventsComplete
			eventsObserved = v.WorkloadInventory.EventsObservedAt
			eventsResourceVersion = v.WorkloadInventory.EventsResourceVersion
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE clusters SET snapshot_version=$2,observed_at=$3,last_heartbeat_at=now(),kubernetes_version=$4,
 maintenance_policy_catalog=coalesce($6::jsonb,maintenance_policy_catalog),
 maintenance_policy_catalog_observed_at=CASE WHEN $6::jsonb IS NULL THEN maintenance_policy_catalog_observed_at ELSE $7 END,
 cluster_capabilities=coalesce($8::jsonb,cluster_capabilities),
 workload_inventory=coalesce($9::jsonb,workload_inventory),
 workload_inventory_observed_at=CASE WHEN $9::jsonb IS NULL THEN workload_inventory_observed_at ELSE $10 END,
 workload_events_state=coalesce($11,workload_events_state),
 workload_events_complete=coalesce($12,workload_events_complete),
 workload_events_observed_at=coalesce($13,workload_events_observed_at),
 workload_events_resource_version=CASE WHEN $11 IS NULL THEN workload_events_resource_version ELSE $14 END
 WHERE id=$1 AND cluster_uid=$5 AND snapshot_version<$2 AND (observed_at IS NULL OR observed_at<=$3)`, cluster, v.Version, v.ObservedAt, v.KubernetesVersion, v.ClusterUID, catalog, catalogObserved, capabilities, workloads, workloadsObserved, eventsState, eventsComplete, eventsObserved, eventsResourceVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrStale
	}
	if v.WorkloadInventory != nil {
		inventory := v.WorkloadInventory
		if inventory.EventsObservedAt != nil && (inventory.EventsState == "Observed" || inventory.EventsState == "Partial") {
			if len(inventory.Events) > 0 {
				eventData, marshalErr := json.Marshal(inventory.Events)
				if marshalErr != nil {
					return marshalErr
				}
				_, err = tx.Exec(ctx, `INSERT INTO workload_event_observations (
 organization_id,cluster_id,event_uid,namespace,event_name,resource_uid,resource_kind,resource_name,event_type,reason,message,reporting_controller,occurrence_count,first_observed_at,last_observed_at,last_reported_at
 )
 SELECT $1,$2,e->>'eventUid',coalesce(e->>'namespace',''),e->>'name',coalesce(e->>'resourceUid',''),coalesce(e->>'resourceKind',''),coalesce(e->>'resourceName',''),coalesce(e->>'type',''),coalesce(e->>'reason',''),coalesce(e->>'message',''),coalesce(e->>'reportingController',''),greatest(1,coalesce((e->>'count')::integer,1)),nullif(e->>'firstObservedAt','')::timestamptz,nullif(e->>'lastObservedAt','')::timestamptz,$4
 FROM jsonb_array_elements($3::jsonb) e
 WHERE nullif(e->>'eventUid','') IS NOT NULL AND nullif(e->>'name','') IS NOT NULL
 ON CONFLICT (cluster_id,event_uid) DO UPDATE SET
 organization_id=excluded.organization_id,namespace=excluded.namespace,event_name=excluded.event_name,resource_uid=excluded.resource_uid,resource_kind=excluded.resource_kind,resource_name=excluded.resource_name,event_type=excluded.event_type,reason=excluded.reason,
 message=CASE WHEN excluded.last_reported_at>=workload_event_observations.last_reported_at THEN excluded.message ELSE workload_event_observations.message END,
 reporting_controller=excluded.reporting_controller,occurrence_count=greatest(workload_event_observations.occurrence_count,excluded.occurrence_count),
 first_observed_at=least(workload_event_observations.first_observed_at,excluded.first_observed_at),last_observed_at=greatest(workload_event_observations.last_observed_at,excluded.last_observed_at),
 last_reported_at=greatest(workload_event_observations.last_reported_at,excluded.last_reported_at)
 WHERE excluded.last_reported_at>=workload_event_observations.last_reported_at`, organizationID, cluster, eventData, *inventory.EventsObservedAt)
				if err != nil {
					return err
				}
			}
			// Bound both age and per-cluster accumulation. Events are best-effort
			// troubleshooting evidence, not security audit history.
			if _, err = tx.Exec(ctx, `DELETE FROM workload_event_observations WHERE cluster_id=$1 AND (
 last_reported_at<now()-interval '14 days' OR event_uid IN (
  SELECT event_uid FROM workload_event_observations WHERE cluster_id=$1 ORDER BY last_observed_at DESC NULLS LAST,last_reported_at DESC,event_uid OFFSET 20000
 ))`, cluster); err != nil {
				return err
			}
		}
		if inventory.PodObservationsComplete {
			if _, err = tx.Exec(ctx, "DELETE FROM workload_pod_observations WHERE cluster_id=$1", cluster); err != nil {
				return err
			}
		}
		if len(inventory.PodObservations) > 0 {
			_, err = tx.Exec(ctx, `INSERT INTO workload_pod_observations (
 organization_id,cluster_id,namespace,pod_uid,pod_name,node_name,owner_kind,owner_name,phase,ready,observed_at,pod,active_issue_codes,historical_issue_codes,has_active_critical_issue,has_active_warning_issue
 )
 SELECT $1,$2,pod->>'namespace',pod->>'uid',pod->>'name',coalesce(pod->>'nodeName',''),coalesce(pod->>'ownerKind',''),coalesce(pod->>'ownerName',''),coalesce(pod->>'phase',''),coalesce((pod->>'ready')::boolean,false),$4,pod,
 coalesce((SELECT array_agg(DISTINCT issue.value->>'code') FROM jsonb_array_elements(coalesce(pod->'issues','[]'::jsonb)) issue(value) WHERE issue.value->>'state'='Active' AND nullif(issue.value->>'code','') IS NOT NULL),'{}'::text[]),
 coalesce((SELECT array_agg(DISTINCT issue.value->>'code') FROM jsonb_array_elements(coalesce(pod->'issues','[]'::jsonb)) issue(value) WHERE issue.value->>'state'='Historical' AND nullif(issue.value->>'code','') IS NOT NULL),'{}'::text[]),
 EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(pod->'issues','[]'::jsonb)) issue(value) WHERE issue.value->>'state'='Active' AND issue.value->>'severity'='Critical'),
 EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(pod->'issues','[]'::jsonb)) issue(value) WHERE issue.value->>'state'='Active' AND issue.value->>'severity'='Warning')
 FROM jsonb_array_elements(coalesce($3::jsonb->'podObservations','[]'::jsonb)) pod
 WHERE nullif(pod->>'namespace','') IS NOT NULL AND nullif(pod->>'uid','') IS NOT NULL AND nullif(pod->>'name','') IS NOT NULL
 ON CONFLICT (cluster_id,namespace,pod_uid) DO UPDATE SET
 organization_id=excluded.organization_id,pod_name=excluded.pod_name,node_name=excluded.node_name,owner_kind=excluded.owner_kind,owner_name=excluded.owner_name,
 phase=excluded.phase,ready=excluded.ready,observed_at=excluded.observed_at,pod=excluded.pod,active_issue_codes=excluded.active_issue_codes,historical_issue_codes=excluded.historical_issue_codes,
 has_active_critical_issue=excluded.has_active_critical_issue,has_active_warning_issue=excluded.has_active_warning_issue
 WHERE excluded.observed_at>=workload_pod_observations.observed_at`, organizationID, cluster, workloads, inventory.ObservedAt)
			if err != nil {
				return err
			}
		}
		if err = syncWorkloadIssueIncidents(ctx, tx, organizationID, cluster, inventory); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, "UPDATE nodes SET present=false WHERE cluster_id=$1 AND present", cluster); err != nil {
		return err
	}
	batch := &pgx.Batch{}
	for _, node := range v.Nodes {
		data, marshalErr := json.Marshal(node)
		if marshalErr != nil {
			return marshalErr
		}
		batch.Queue(`INSERT INTO nodes(cluster_id,uid,name,inventory,last_seen_at,present) VALUES ($1,$2,$3,$4::jsonb,$5,true)
 ON CONFLICT (cluster_id,uid) DO UPDATE SET name=EXCLUDED.name,inventory=EXCLUDED.inventory,last_seen_at=EXCLUDED.last_seen_at,present=true`, cluster, node.UID, node.Name, string(data), v.ObservedAt)
	}
	if len(v.Nodes) > 0 {
		results := tx.SendBatch(ctx, batch)
		for range v.Nodes {
			if _, err = results.Exec(); err != nil {
				_ = results.Close()
				return err
			}
		}
		if err = results.Close(); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
func (s *Store) RotateAgent(ctx context.Context, cluster, registration, key, nonce string, rotation protocol.Rotation, request string) (protocol.Identity, error) {
	v := protocol.Identity{ClusterID: registration, RegistrationID: registration, ManagedClusterID: cluster}
	public, err := protocol.DecodeKey(rotation.PublicKey)
	if err != nil || !protocol.VerifyProof(public, protocol.RotationMessage(registration, key, rotation.PublicKey), rotation.Proof) {
		return v, ErrUnauthorized
	}
	v.KeyID = protocol.KeyID(public)
	if v.KeyID == key {
		return v, ErrConflict
	}
	tx, org, err := s.beginAgent(ctx, cluster, key, nonce)
	if err != nil {
		return v, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, "UPDATE agent_identities SET public_key=$3,key_id=$4,expires_at=now()+interval '24 hours' WHERE cluster_id=$1 AND registration_id=$2 RETURNING expires_at", cluster, registration, []byte(public), v.KeyID).Scan(&v.ExpiresAt)
	if err != nil {
		return v, classify(err)
	}
	if err = audit(ctx, tx, org, "agent:"+key, "agent.key_rotated", cluster, request); err != nil {
		return v, err
	}
	return v, tx.Commit(ctx)
}
func (s *Store) RevokeAgent(ctx context.Context, org, cluster, actor, request string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var actual string
	var retiredAt, abandonedAt *time.Time
	err = tx.QueryRow(ctx, "SELECT organization_id,registration_retired_at,registration_abandoned_at FROM clusters WHERE id=$1 FOR UPDATE", cluster).Scan(&actual, &retiredAt, &abandonedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if actual != org {
		return ErrNotFound
	}
	if retiredAt != nil || abandonedAt != nil {
		return ErrConflict
	}
	if _, err = tx.Exec(ctx, "UPDATE agent_identities SET revoked_at=now() WHERE cluster_id=$1", cluster); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE enrollment_tokens SET consumed_at=now() WHERE cluster_id=$1 AND consumed_at IS NULL", cluster); err != nil {
		return err
	}
	if err = audit(ctx, tx, org, actor, "agent.revoked", cluster, request); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) ListNodes(ctx context.Context, org, cluster string, limit, offset int) ([]protocol.Node, error) {
	actual, err := s.ClusterOrganization(ctx, cluster)
	if err != nil {
		return nil, err
	}
	if actual != org {
		return nil, ErrNotFound
	}
	rows, err := s.Pool.Query(ctx, "SELECT inventory FROM nodes WHERE cluster_id=$1 AND present ORDER BY name,uid LIMIT $2 OFFSET $3", cluster, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []protocol.Node{}
	for rows.Next() {
		var data []byte
		var node protocol.Node
		if err = rows.Scan(&data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &node); err != nil {
			return nil, err
		}
		items = append(items, node)
	}
	return items, rows.Err()
}

func (s *Store) MaintenancePolicyCatalog(ctx context.Context, org, cluster string) (PolicyCatalogSnapshot, error) {
	result := PolicyCatalogSnapshot{Items: []protocol.MaintenancePolicyCatalogEntry{}}
	var data []byte
	err := s.Pool.QueryRow(ctx, `SELECT maintenance_policy_catalog,maintenance_policy_catalog_observed_at,
	coalesce(registration_retired_at IS NULL AND registration_abandoned_at IS NULL AND maintenance_policy_catalog_observed_at>now()-interval '90 seconds',false)
 FROM clusters WHERE organization_id=$1 AND id=$2`, org, cluster).Scan(&data, &result.ObservedAt, &result.Fresh)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if len(data) == 0 {
		return result, nil
	}
	var catalog protocol.MaintenancePolicyCatalog
	if err = json.Unmarshal(data, &catalog); err != nil {
		return result, err
	}
	result.Items = catalog.Items
	result.MaintenanceDeliveryEnabled = catalog.MaintenanceDeliveryEnabled
	if catalog.Capabilities != nil && catalog.Capabilities.Fresh(time.Now().UTC()) {
		result.Capabilities = catalog.Capabilities
	}
	if result.Items == nil {
		result.Items = []protocol.MaintenancePolicyCatalogEntry{}
	}
	return result, nil
}

func (s *Store) ClusterWorkloadInventory(ctx context.Context, org, cluster string) (WorkloadInventorySnapshot, error) {
	result := WorkloadInventorySnapshot{}
	var data []byte
	err := s.Pool.QueryRow(ctx, `SELECT workload_inventory,workload_inventory_observed_at,
	coalesce(registration_retired_at IS NULL AND registration_abandoned_at IS NULL AND workload_inventory_observed_at>now()-interval '90 seconds',false)
 FROM clusters WHERE organization_id=$1 AND id=$2`, org, cluster).Scan(&data, &result.ObservedAt, &result.Fresh)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	if len(data) == 0 {
		return result, nil
	}
	var inv protocol.ClusterWorkloadInventory
	if err = json.Unmarshal(data, &inv); err != nil {
		return result, err
	}
	result.Inventory = &inv
	return result, nil
}

func (s *Store) ListMemberships(ctx context.Context, org string, limit, offset int) ([]MembershipRecord, error) {
	rows, err := s.Pool.Query(ctx, "SELECT subject,role FROM memberships WHERE organization_id=$1 ORDER BY role,subject LIMIT $2 OFFSET $3", org, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []MembershipRecord{}
	for rows.Next() {
		var item MembershipRecord
		if err = rows.Scan(&item.Subject, &item.Role); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) Membership(ctx context.Context, org, subject string) (string, error) {
	var role string
	err := s.Pool.QueryRow(ctx, "SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2", org, subject).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnauthorized
	}
	return role, err
}
func (s *Store) SetMembership(ctx context.Context, org, subject, role, actor, request string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize organization role changes so concurrent administrators cannot
	// demote the final administrator based on the same stale count.
	var lockedOrganization string
	err = tx.QueryRow(ctx, "SELECT organization_id FROM organization_limits WHERE organization_id=$1 FOR UPDATE", org).Scan(&lockedOrganization)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var currentRole string
	err = tx.QueryRow(ctx, "SELECT role FROM memberships WHERE organization_id=$1 AND subject=$2", org, subject).Scan(&currentRole)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var administrators int
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM memberships WHERE organization_id=$1 AND role='administrator'", org).Scan(&administrators); err != nil {
		return err
	}
	if currentRole == "administrator" && role != "administrator" && administrators <= 1 {
		return ErrLastAdministrator
	}
	if _, err = tx.Exec(ctx, "INSERT INTO memberships(organization_id,subject,role) VALUES ($1,$2,$3) ON CONFLICT(organization_id,subject) DO UPDATE SET role=excluded.role", org, subject, role); err != nil {
		return classify(err)
	}
	// Subject is not a resource UUID; the audit resource is the organization.
	metadata, err := json.Marshal(map[string]string{"subject": subject, "role": role})
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, org, actor, "membership.updated", org, request, json.RawMessage(metadata)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) OrganizationsForSubject(ctx context.Context, subject string, limit, offset int) ([]Organization, error) {
	rows, err := s.Pool.Query(ctx, `SELECT o.id,o.name,o.created_at FROM organizations o JOIN memberships m ON m.organization_id=o.id WHERE m.subject=$1 ORDER BY o.created_at,o.id LIMIT $2 OFFSET $3`, subject, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Organization{}
	for rows.Next() {
		var v Organization
		if err = rows.Scan(&v.ID, &v.Name, &v.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, v)
	}
	return items, rows.Err()
}

var (
	ErrFleetReadinessLimitExceeded = errors.New("fleet readiness cluster limit exceeded")
	ErrClusterNodeLimitExceeded    = errors.New("cluster readiness node limit exceeded")
)

// ReadinessClusterSnapshot is a single-snapshot consistent view of one cluster's
// metadata, present nodes, policy catalog, workload inventory, and active
// maintenance reservations loaded inside one REPEATABLE READ transaction.
type ReadinessClusterSnapshot struct {
	Cluster           Cluster
	Nodes             []protocol.Node
	PolicyCatalog     PolicyCatalogSnapshot
	WorkloadInventory WorkloadInventorySnapshot
	ReservedNodeUIDs  []string
}

// ReadinessFleetSnapshot loads one or all clusters for an organization inside a
// single PostgreSQL REPEATABLE READ READ ONLY transaction using deterministic
// keyset pagination (no OFFSET drift) and authoritative active operation_reservations.
func (s *Store) ReadinessFleetSnapshot(ctx context.Context, org, clusterFilter string, maxClusters, maxNodesPerCluster int) ([]ReadinessClusterSnapshot, error) {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	const pageSize = 500
	now := time.Now().UTC()
	out := []ReadinessClusterSnapshot{}
	cursor := ""

	for {
		var rows pgx.Rows
		if clusterFilter != "" {
			rows, err = tx.Query(ctx, `SELECT c.id,c.organization_id,c.fleet_id,c.site_id,c.name,c.provider,c.cluster_uid,c.kubernetes_version,c.snapshot_version,c.observed_at,c.last_heartbeat_at,c.registration_retired_at,c.registration_abandoned_at,
 CASE
   WHEN c.registration_retired_at IS NOT NULL THEN 'Retired'
   WHEN c.registration_abandoned_at IS NOT NULL THEN 'Abandoned'
   WHEN EXISTS(SELECT 1 FROM registration_recoveries rr WHERE rr.cluster_id=c.id AND rr.state IN ('PendingApproval','Authorized')) THEN 'Recovering'
   WHEN EXISTS(SELECT 1 FROM hub_registration_transfers ht WHERE ht.cluster_id=c.id AND ht.state IN ('PendingApproval','Relinquished','Imported')) THEN 'TransferPending'
   WHEN a.cluster_id IS NOT NULL AND a.revoked_at IS NULL THEN 'Active'
   WHEN a.cluster_id IS NOT NULL AND a.revoked_at IS NOT NULL THEN 'Revoked'
   ELSE 'NeverEnrolled'
 END,
 c.created_at,
 CASE
   WHEN a.cluster_id IS NULL THEN 'NotEnrolled'
   WHEN a.revoked_at IS NOT NULL THEN 'Revoked'
   WHEN a.expires_at IS NULL THEN 'Unknown'
   WHEN a.expires_at <= now() THEN 'Expired'
   ELSE 'Valid'
 END,
 a.expires_at,
 CASE
   WHEN a.cluster_id IS NULL THEN 'Unknown'
   WHEN t.cluster_id IS NOT NULL AND t.revoked_at IS NOT NULL THEN 'RenewalRejected'
   WHEN EXISTS(SELECT 1 FROM agent_renewal_trust_key_history h WHERE h.cluster_id=c.id AND h.registration_id=a.registration_id AND h.state='Revoked') THEN 'RenewalRejected'
   WHEN a.revoked_at IS NOT NULL THEN 'Rejected'
   WHEN t.cluster_id IS NOT NULL AND t.expires_at<=now() THEN 'Expired'
   WHEN t.cluster_id IS NOT NULL AND a.expires_at<=now() THEN 'RenewalPending'
   WHEN t.cluster_id IS NOT NULL THEN 'Valid'
   WHEN a.expires_at<=now() THEN 'RecoveryRequired'
   ELSE 'NotConfigured'
 END,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.last_heartbeat_at > now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at > now(),false),
 c.maintenance_policy_catalog,c.maintenance_policy_catalog_observed_at,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.maintenance_policy_catalog_observed_at>now()-interval '90 seconds',false),
 c.workload_inventory,c.workload_inventory_observed_at,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.workload_inventory_observed_at>now()-interval '90 seconds',false)
 FROM clusters c LEFT JOIN agent_identities a ON a.cluster_id=c.id
 LEFT JOIN agent_renewal_trust t ON t.cluster_id=c.id AND t.registration_id=a.registration_id
 WHERE c.organization_id=$1 AND c.id=$2`, org, clusterFilter)
		} else {
			rows, err = tx.Query(ctx, `SELECT c.id,c.organization_id,c.fleet_id,c.site_id,c.name,c.provider,c.cluster_uid,c.kubernetes_version,c.snapshot_version,c.observed_at,c.last_heartbeat_at,c.registration_retired_at,c.registration_abandoned_at,
 CASE
   WHEN c.registration_retired_at IS NOT NULL THEN 'Retired'
   WHEN c.registration_abandoned_at IS NOT NULL THEN 'Abandoned'
   WHEN EXISTS(SELECT 1 FROM registration_recoveries rr WHERE rr.cluster_id=c.id AND rr.state IN ('PendingApproval','Authorized')) THEN 'Recovering'
   WHEN a.cluster_id IS NOT NULL AND a.revoked_at IS NULL THEN 'Active'
   WHEN a.cluster_id IS NOT NULL AND a.revoked_at IS NOT NULL THEN 'Revoked'
   ELSE 'NeverEnrolled'
 END,
 c.created_at,
 CASE
   WHEN a.cluster_id IS NULL THEN 'NotEnrolled'
   WHEN a.revoked_at IS NOT NULL THEN 'Revoked'
   WHEN a.expires_at IS NULL THEN 'Unknown'
   WHEN a.expires_at <= now() THEN 'Expired'
   ELSE 'Valid'
 END,
 a.expires_at,
        CASE
           WHEN a.cluster_id IS NULL THEN 'Unknown'
           WHEN t.cluster_id IS NOT NULL AND t.revoked_at IS NOT NULL THEN 'RenewalRejected'
           WHEN EXISTS(SELECT 1 FROM agent_renewal_trust_key_history h WHERE h.cluster_id=c.id AND h.registration_id=a.registration_id AND h.state='Revoked') THEN 'RenewalRejected'
           WHEN a.revoked_at IS NOT NULL THEN 'Rejected'
           WHEN t.cluster_id IS NOT NULL AND t.expires_at<=now() THEN 'Expired'
           WHEN t.cluster_id IS NOT NULL AND a.expires_at<=now() THEN 'RenewalPending'
           WHEN t.cluster_id IS NOT NULL THEN 'Valid'
           WHEN a.expires_at<=now() THEN 'RecoveryRequired'
           ELSE 'NotConfigured'
         END,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.last_heartbeat_at > now()-interval '90 seconds' AND a.revoked_at IS NULL AND a.expires_at > now(),false),
 c.maintenance_policy_catalog,c.maintenance_policy_catalog_observed_at,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.maintenance_policy_catalog_observed_at>now()-interval '90 seconds',false),
 c.workload_inventory,c.workload_inventory_observed_at,
 coalesce(c.registration_retired_at IS NULL AND c.registration_abandoned_at IS NULL AND c.workload_inventory_observed_at>now()-interval '90 seconds',false)
 FROM clusters c LEFT JOIN agent_identities a ON a.cluster_id=c.id
 LEFT JOIN agent_renewal_trust t ON t.cluster_id=c.id AND t.registration_id=a.registration_id
 WHERE c.organization_id=$1 AND ($2='' OR c.id::text > $2)
 ORDER BY c.id::text ASC LIMIT $3`, org, cursor, pageSize)
		}
		if err != nil {
			return nil, err
		}
		pageCount := 0
		for rows.Next() {
			pageCount++
			if maxClusters > 0 && len(out) >= maxClusters {
				rows.Close()
				return nil, ErrFleetReadinessLimitExceeded
			}
			var snap ReadinessClusterSnapshot
			var agentExp sql.NullTime
			var catData, wlData []byte
			snap.PolicyCatalog.Items = []protocol.MaintenancePolicyCatalogEntry{}
			if err = rows.Scan(
				&snap.Cluster.ID, &snap.Cluster.OrganizationID, &snap.Cluster.FleetID, &snap.Cluster.SiteID,
				&snap.Cluster.Name, &snap.Cluster.Provider, &snap.Cluster.ClusterUID, &snap.Cluster.KubernetesVersion,
				&snap.Cluster.SnapshotVersion, &snap.Cluster.ObservedAt, &snap.Cluster.LastHeartbeatAt,
				&snap.Cluster.RegistrationRetiredAt, &snap.Cluster.RegistrationAbandonedAt, &snap.Cluster.RegistrationLifecycleState,
				&snap.Cluster.CreatedAt, &snap.Cluster.AgentIdentityStatus, &agentExp, &snap.Cluster.AgentRenewalStatus, &snap.Cluster.Connected,
				&catData, &snap.PolicyCatalog.ObservedAt, &snap.PolicyCatalog.Fresh,
				&wlData, &snap.WorkloadInventory.ObservedAt, &snap.WorkloadInventory.Fresh,
			); err != nil {
				rows.Close()
				return nil, err
			}
			if agentExp.Valid {
				exp := agentExp.Time.UTC()
				snap.Cluster.AgentIdentityExpiresAt = &exp
			}
			if len(catData) > 0 {
				var cat protocol.MaintenancePolicyCatalog
				if err = json.Unmarshal(catData, &cat); err != nil {
					rows.Close()
					return nil, err
				}
				snap.PolicyCatalog.Items = cat.Items
				if snap.PolicyCatalog.Items == nil {
					snap.PolicyCatalog.Items = []protocol.MaintenancePolicyCatalogEntry{}
				}
				if cat.Capabilities != nil && cat.Capabilities.Fresh(now) {
					snap.PolicyCatalog.Capabilities = cat.Capabilities
				}
			}
			if len(wlData) > 0 {
				var inv protocol.ClusterWorkloadInventory
				if err = json.Unmarshal(wlData, &inv); err != nil {
					rows.Close()
					return nil, err
				}
				snap.WorkloadInventory.Inventory = &inv
			}
			cursor = snap.Cluster.ID
			out = append(out, snap)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		if clusterFilter != "" || pageCount < pageSize {
			break
		}
	}

	// Within the SAME REPEATABLE READ snapshot, load present nodes (keyset pagination)
	// and authoritative active operation_reservations for each cluster.
	for i := range out {
		cid := out[i].Cluster.ID
		nodeCursor := ""
		nodes := []protocol.Node{}
		for {
			nRows, err := tx.Query(ctx, `SELECT uid,inventory FROM nodes WHERE cluster_id=$1 AND present AND ($2='' OR uid > $2) ORDER BY uid ASC LIMIT $3`, cid, nodeCursor, pageSize)
			if err != nil {
				return nil, err
			}
			nCount := 0
			for nRows.Next() {
				nCount++
				if maxNodesPerCluster > 0 && len(nodes) >= maxNodesPerCluster {
					nRows.Close()
					return nil, ErrClusterNodeLimitExceeded
				}
				var uid string
				var data []byte
				if err = nRows.Scan(&uid, &data); err != nil {
					nRows.Close()
					return nil, err
				}
				var node protocol.Node
				if err = json.Unmarshal(data, &node); err != nil {
					nRows.Close()
					return nil, err
				}
				nodeCursor = uid
				nodes = append(nodes, node)
			}
			if err = nRows.Err(); err != nil {
				nRows.Close()
				return nil, err
			}
			nRows.Close()
			if nCount < pageSize {
				break
			}
		}
		out[i].Nodes = nodes

		rRows, err := tx.Query(ctx, `SELECT DISTINCT node_uid FROM operation_reservations WHERE organization_id=$1 AND cluster_id=$2 AND released_at IS NULL ORDER BY node_uid ASC`, org, cid)
		if err != nil {
			return nil, err
		}
		reserved := []string{}
		for rRows.Next() {
			var nuid string
			if err = rRows.Scan(&nuid); err != nil {
				rRows.Close()
				return nil, err
			}
			if nuid != "" {
				reserved = append(reserved, nuid)
			}
		}
		if err = rRows.Err(); err != nil {
			rRows.Close()
			return nil, err
		}
		rRows.Close()
		out[i].ReservedNodeUIDs = reserved
	}

	return out, tx.Commit(ctx)
}
