package operations

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"k8s.io/client-go/kubernetes"

	"kordex.local/agent/internal/client"
	"kordex.local/api/protocol"
)

// PodLogBridge carries only explicitly requested bounded log responses over
// the agent's signed outbound channel. It is independent from maintenance
// command delivery and has no Kubernetes mutation permissions.
type PodLogBridge struct {
	Remote     *client.Client
	Kubernetes kubernetes.Interface
}

func (b *PodLogBridge) Sync(ctx context.Context, key ed25519.PrivateKey) error {
	started := time.Now()
	var response protocol.PodLogSyncResult
	if err := b.Remote.Call(ctx, "POST", "/v1/agent/workload-logs/sync", protocol.PodLogSync{Results: []protocol.PodLogResult{}}, &response, key); err != nil {
		return fmt.Errorf("POST /v1/agent/workload-logs/sync: %w", err)
	}
	if response.ServerTime.IsZero() || response.ServerTime.Before(started.Add(-5*time.Second)) || response.ServerTime.After(time.Now().Add(5*time.Second)) || len(response.Requests) > 1 {
		return fmt.Errorf("invalid pod log synchronization response")
	}
	if len(response.Requests) == 0 {
		return nil
	}
	request := response.Requests[0]
	if !request.ValidateAt(time.Now()) {
		return fmt.Errorf("hub returned invalid or expired pod log request")
	}
	result := (&Bridge{Kubernetes: b.Kubernetes}).readPodLog(ctx, request)
	var follow protocol.PodLogSyncResult
	if err := b.Remote.Call(ctx, "POST", "/v1/agent/workload-logs/sync", protocol.PodLogSync{Results: []protocol.PodLogResult{result}}, &follow, key); err != nil {
		return fmt.Errorf("POST /v1/agent/workload-logs/sync: %w", err)
	}
	if follow.ServerTime.IsZero() || follow.ServerTime.Before(started.Add(-5*time.Second)) || follow.ServerTime.After(time.Now().Add(5*time.Second)) || len(follow.Requests) > 1 {
		return fmt.Errorf("invalid pod log synchronization response")
	}
	return nil
}
