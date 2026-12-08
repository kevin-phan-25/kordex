package controller

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"kordex.local/api/protocol"
)

// ConnectionLeaseInitializer gives the operator the only identity-changing
// write path. It initializes an empty Lease or fills the missing initial UID
// annotation for its existing holder; it never adopts a foreign holder.
type ConnectionLeaseInitializer struct {
	Kube           kubernetes.Interface
	Namespace      string
	RegistrationID string
	Logger         *slog.Logger
	Now            func() time.Time
}

func (r *ConnectionLeaseInitializer) NeedLeaderElection() bool { return true }

func (r *ConnectionLeaseInitializer) Start(ctx context.Context) error {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		if err := r.initialize(ctx); err != nil && r.Logger != nil {
			r.Logger.WarnContext(ctx, "initialize connection Lease", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (r *ConnectionLeaseInitializer) initialize(ctx context.Context) error {
	if r.Kube == nil || r.Namespace == "" || !protocol.ValidUUID(r.RegistrationID) {
		return fmt.Errorf("connection Lease initializer is not configured")
	}
	leases := r.Kube.CoordinationV1().Leases(r.Namespace)
	lease, err := leases.Get(ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		return err // Installation owns creation; missing is never recreated implicitly.
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" && *lease.Spec.HolderIdentity != r.RegistrationID {
		return nil // A foreign registration is handled only by signed recovery.
	}
	namespace, err := r.Kube.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return err
	}
	if namespace.UID == "" {
		return fmt.Errorf("Kubernetes cluster UID is unavailable")
	}
	generation := int64(0)
	if raw := lease.Annotations[protocol.RegistrationFencingGenerationAnnotation]; raw != "" {
		generation, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || generation < 0 {
			return fmt.Errorf("connection Lease fencing generation is invalid")
		}
	}
	if generation > 0 {
		if lease.Annotations[protocol.RegistrationClusterUIDAnnotation] != string(namespace.UID) || lease.Annotations[protocol.RegistrationRecoveryIDAnnotation] == "" {
			return fmt.Errorf("recovered connection Lease identity is inconsistent")
		}
		return nil
	}
	if existingUID := lease.Annotations[protocol.RegistrationClusterUIDAnnotation]; existingUID != "" && existingUID != string(namespace.UID) {
		return fmt.Errorf("connection Lease belongs to a different Kubernetes cluster UID")
	}
	if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity == r.RegistrationID && lease.Annotations[protocol.RegistrationClusterUIDAnnotation] == string(namespace.UID) && lease.Spec.RenewTime != nil && lease.Spec.LeaseDurationSeconds != nil && *lease.Spec.LeaseDurationSeconds == int32(protocol.ConnectionTTL.Seconds()) {
		return nil
	}
	holder := r.RegistrationID
	lease.Spec.HolderIdentity = &holder
	duration := int32(protocol.ConnectionTTL.Seconds())
	lease.Spec.LeaseDurationSeconds = &duration
	now := time.Now().UTC()
	if r.Now != nil {
		now = r.Now().UTC()
	}
	lease.Spec.RenewTime = &metav1.MicroTime{Time: now}
	if lease.Annotations == nil {
		lease.Annotations = map[string]string{}
	}
	lease.Annotations[protocol.RegistrationClusterUIDAnnotation] = string(namespace.UID)
	lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "0"
	delete(lease.Annotations, protocol.RegistrationRecoveryIDAnnotation)
	_, err = leases.Update(ctx, lease, metav1.UpdateOptions{})
	if apierrors.IsConflict(err) {
		return nil // A concurrent renewal or recovery wins; a fresh read will retry.
	}
	return err
}

var _ interface{ Start(context.Context) error } = (*ConnectionLeaseInitializer)(nil)
