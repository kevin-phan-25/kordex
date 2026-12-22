package health

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"
)

type Snapshot struct {
	Ready                          bool       `json:"ready"`
	Leader                         bool       `json:"leader"`
	StartedAt                      time.Time  `json:"startedAt"`
	LastSuccessfulSync             *time.Time `json:"lastSuccessfulSync,omitempty"`
	LastFailedSync                 *time.Time `json:"lastFailedSync,omitempty"`
	ConsecutiveFailures            uint64     `json:"consecutiveFailures"`
	LastFailureCode                string     `json:"lastFailureCode,omitempty"`
	IdentityStatus                 string     `json:"identityStatus"`
	IdentityExpiresAt              *time.Time `json:"identityExpiresAt,omitempty"`
	IdentityRemainingSeconds       *int64     `json:"identityRemainingSeconds,omitempty"`
	IdentityLastRotatedAt          *time.Time `json:"identityLastRotatedAt,omitempty"`
	IdentityLastRenewalFailureAt   *time.Time `json:"identityLastRenewalFailureAt,omitempty"`
	IdentityLastRenewalFailureCode string     `json:"identityLastRenewalFailureCode,omitempty"`
	IdentityRenewalWindowSeconds   int64      `json:"identityRenewalWindowSeconds"`
}

// State records only non-sensitive connection and worker health signals. It
// deliberately does not expose raw errors, credentials, node names, or tokens.
type State struct {
	mu                             sync.RWMutex
	startedAt                      time.Time
	maxSyncAge                     time.Duration
	leader                         bool
	lastSuccessfulSync             *time.Time
	lastFailedSync                 *time.Time
	consecutiveFailures            uint64
	lastFailureCode                string
	identityExpiresAt              *time.Time
	identityLastRotatedAt          *time.Time
	identityLastRenewalFailureAt   *time.Time
	identityLastRenewalFailureCode string
	identityRenewalWindow          time.Duration
}

// RecordIdentityLifecycle publishes only non-secret timestamps and bounded
// status codes. It never exposes registration IDs, keys, or raw errors.
func (s *State) RecordIdentityLifecycle(expiresAt, lastRotatedAt, lastFailureAt *time.Time, failureCode string, renewalWindow time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identityExpiresAt = copyTime(expiresAt)
	s.identityLastRotatedAt = copyTime(lastRotatedAt)
	s.identityLastRenewalFailureAt = copyTime(lastFailureAt)
	s.identityLastRenewalFailureCode = failureCode
	if renewalWindow > 0 {
		s.identityRenewalWindow = renewalWindow
	}
}

func copyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func New(maxSyncAge time.Duration) *State {
	if maxSyncAge <= 0 {
		maxSyncAge = 90 * time.Second
	}
	return &State{startedAt: time.Now().UTC(), maxSyncAge: maxSyncAge}
}

func (s *State) SetLeader(leader bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leader = leader
}

func (s *State) RecordCycle(err error) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.lastSuccessfulSync = &now
		s.consecutiveFailures = 0
		s.lastFailureCode = ""
		return
	}
	s.lastFailedSync = &now
	s.consecutiveFailures++
	s.lastFailureCode = "CycleFailed"
	var failure interface{ FailureCode() string }
	if errors.As(err, &failure) && knownFailureCode(failure.FailureCode()) {
		s.lastFailureCode = failure.FailureCode()
	}
}

func knownFailureCode(value string) bool {
	switch value {
	case "agent_state_load", "cluster_identity_read", "local_identity_validation",
		"identity_state_write", "hub_identity_read", "registration_recovery",
		"initial_enrollment", "identity_contract_validation", "identity_renewal", "renewal_trust",
		"maintenance_sync", "inventory_collection", "inventory_checkpoint_write",
		"inventory_report_upload", "inventory_report_invalid", "inventory_report_stale",
		"inventory_report_too_large", "inventory_report_unauthorized", "inventory_report_rate_limited",
		"inventory_report_server_error", "inventory_report_rejected",
		"inventory_report_invalid_report_header", "inventory_report_invalid_policy_catalog",
		"inventory_report_invalid_cluster_capabilities", "inventory_report_invalid_workload_inventory",
		"inventory_report_invalid_workload_inventory_events", "inventory_report_invalid_workload_inventory_pods",
		"inventory_report_invalid_workload_inventory_metrics", "inventory_report_invalid_workload_inventory_resource_versions",
		"inventory_report_invalid_workload_inventory_storage", "inventory_report_invalid_workload_inventory_node_safety",
		"inventory_report_invalid_workload_inventory_header", "inventory_report_invalid_workload_inventory_other",
		"inventory_report_invalid_node_labels", "inventory_report_invalid_node_details",
		"inventory_report_invalid_node_lifecycle", "inventory_report_invalid_node_identity",
		"inventory_report_invalid_node_metadata", "inventory_report_invalid_node_metric_usage":
		return true
	default:
		return false
	}
}

func (s *State) SnapshotAt(now time.Time) Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var lastSuccess, lastFailure *time.Time
	if s.lastSuccessfulSync != nil {
		v := *s.lastSuccessfulSync
		lastSuccess = &v
	}
	if s.lastFailedSync != nil {
		v := *s.lastFailedSync
		lastFailure = &v
	}
	ready := false
	if s.leader && lastSuccess != nil {
		age := now.Sub(*lastSuccess)
		ready = age >= 0 && age <= s.maxSyncAge
	}
	identityStatus := "unknown"
	var remaining *int64
	if s.identityExpiresAt != nil {
		seconds := int64(s.identityExpiresAt.Sub(now).Seconds())
		remaining = &seconds
		switch {
		case seconds <= 0:
			identityStatus = "expired"
		case s.identityRenewalWindow > 0 && time.Duration(seconds)*time.Second < s.identityRenewalWindow && s.identityLastRenewalFailureAt != nil:
			identityStatus = "renewal_failed"
		case s.identityRenewalWindow > 0 && time.Duration(seconds)*time.Second < s.identityRenewalWindow:
			identityStatus = "renewal_due"
		default:
			identityStatus = "valid"
		}
	}
	return Snapshot{
		Ready: ready, Leader: s.leader, StartedAt: s.startedAt,
		LastSuccessfulSync: lastSuccess, LastFailedSync: lastFailure,
		ConsecutiveFailures: s.consecutiveFailures, LastFailureCode: s.lastFailureCode,
		IdentityStatus: identityStatus, IdentityExpiresAt: copyTime(s.identityExpiresAt), IdentityRemainingSeconds: remaining,
		IdentityLastRotatedAt: copyTime(s.identityLastRotatedAt), IdentityLastRenewalFailureAt: copyTime(s.identityLastRenewalFailureAt),
		IdentityLastRenewalFailureCode: s.identityLastRenewalFailureCode, IdentityRenewalWindowSeconds: int64(s.identityRenewalWindow.Seconds()),
	}
}

func (s *State) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		snapshot := s.SnapshotAt(time.Now().UTC())
		if !snapshot.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(snapshot)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.NotFound(w, r)
	})
	return mux
}
