package inventory

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	workloadInventoryPageSize    int64 = 250
	workloadInventoryMaxPages          = 100
	workloadInventoryMaxItems          = 10_000
	workloadInventoryPageRetries       = 2
	workloadInventoryRetryDelay        = 100 * time.Millisecond
	workloadInventoryTimeout           = 45 * time.Second
)

var (
	errInventorySnapshotExpired = errors.New("inventory list snapshot expired")
	errInventorySnapshotInvalid = errors.New("inventory list snapshot is inconsistent")
	errInventoryPaginationLoop  = errors.New("inventory continuation token repeated")
	errInventoryPageLimit       = errors.New("inventory page limit exceeded")
	errInventoryItemLimit       = errors.New("inventory item limit exceeded")
)

type inventoryListPage[T any] struct {
	Items []T
	Meta  metav1.ListMeta
}

// collectInventoryPages returns objects from one Kubernetes list snapshot. A
// ResourceExpired response restarts the entire list once; it never combines
// objects from two resource versions. Item, page, retry, and caller context
// bounds prevent an unhealthy API from causing unbounded collection work.
func collectInventoryPages[T any](
	ctx context.Context,
	fetch func(context.Context, metav1.ListOptions) (inventoryListPage[T], error),
	maxItems int,
	snapshotResourceVersion string,
) ([]T, string, error) {
	if maxItems <= 0 {
		return nil, "", fmt.Errorf("inventory item limit must be positive")
	}
	for snapshotAttempt := 0; snapshotAttempt < 2; snapshotAttempt++ {
		items := make([]T, 0)
		resourceVersion := ""
		continuation := ""
		seenTokens := map[string]struct{}{}
		restart := false
		for pageNumber := 0; pageNumber < workloadInventoryMaxPages; pageNumber++ {
			options := metav1.ListOptions{Limit: workloadInventoryPageSize, Continue: continuation}
			// Kubernetes continuation tokens bind the remaining pages to the
			// first response's resource version. The API rejects explicitly
			// repeating resourceVersion or resourceVersionMatch alongside a
			// continue token, so pin only the initial page.
			if snapshotResourceVersion != "" && continuation == "" {
				options.ResourceVersion = snapshotResourceVersion
				options.ResourceVersionMatch = metav1.ResourceVersionMatchExact
			}
			page, err := fetchInventoryPage(ctx, fetch, options)
			if apierrors.IsResourceExpired(err) {
				if snapshotResourceVersion == "" && snapshotAttempt == 0 {
					restart = true
					break
				}
				return nil, "", errInventorySnapshotExpired
			}
			if err != nil {
				return items, resourceVersion, err
			}
			// Kubernetes treats resourceVersion="0" as an "any version" read,
			// which cannot anchor a consistent inventory snapshot.
			if page.Meta.ResourceVersion == "" || page.Meta.ResourceVersion == "0" {
				return nil, "", errInventorySnapshotInvalid
			}
			if resourceVersion == "" {
				resourceVersion = page.Meta.ResourceVersion
			} else if page.Meta.ResourceVersion != resourceVersion {
				return nil, "", errInventorySnapshotInvalid
			}
			if snapshotResourceVersion != "" && page.Meta.ResourceVersion != snapshotResourceVersion {
				return nil, "", errInventorySnapshotInvalid
			}
			remaining := maxItems - len(items)
			if len(page.Items) > remaining {
				items = append(items, page.Items[:remaining]...)
				return items, resourceVersion, errInventoryItemLimit
			}
			items = append(items, page.Items...)
			if page.Meta.Continue == "" {
				return items, resourceVersion, nil
			}
			if _, exists := seenTokens[page.Meta.Continue]; exists {
				return items, resourceVersion, errInventoryPaginationLoop
			}
			seenTokens[page.Meta.Continue] = struct{}{}
			continuation = page.Meta.Continue
		}
		if restart {
			continue
		}
		return items, resourceVersion, errInventoryPageLimit
	}
	return nil, "", errInventorySnapshotExpired
}

func fetchInventoryPage[T any](
	ctx context.Context,
	fetch func(context.Context, metav1.ListOptions) (inventoryListPage[T], error),
	options metav1.ListOptions,
) (inventoryListPage[T], error) {
	for attempt := 0; ; attempt++ {
		page, err := fetch(ctx, options)
		if err == nil || !retryableInventoryListError(err) || attempt >= workloadInventoryPageRetries {
			return page, err
		}
		delay := workloadInventoryRetryDelay << attempt
		if seconds, suggested := apierrors.SuggestsClientDelay(err); suggested {
			if seconds > 2 {
				return page, err
			}
			if seconds > 0 {
				delay = time.Duration(seconds) * time.Second
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return inventoryListPage[T]{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func retryableInventoryListError(err error) bool {
	return apierrors.IsTooManyRequests(err) || apierrors.IsTimeout(err) ||
		apierrors.IsServerTimeout(err) || apierrors.IsServiceUnavailable(err) ||
		apierrors.IsInternalError(err)
}

func inventoryListReason(err error) string {
	switch {
	case errors.Is(err, errInventoryItemLimit), errors.Is(err, errInventoryPageLimit):
		return "EvidenceLimitExceeded"
	case errors.Is(err, errInventorySnapshotExpired):
		return "InventorySnapshotExpired"
	case errors.Is(err, errInventorySnapshotInvalid), errors.Is(err, errInventoryPaginationLoop):
		return "InventorySnapshotInconsistent"
	case errors.Is(err, context.Canceled):
		return "QueryCancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "QueryTimeout"
	default:
		return capabilityReason(err)
	}
}
