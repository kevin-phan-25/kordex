package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"

	"kordex.local/api/protocol"
)

func collectEventObservations(items []corev1.Event, observedAt time.Time) []protocol.KubernetesEventObservation {
	out := make([]protocol.KubernetesEventObservation, 0, min(len(items), protocol.MaxWorkloadInventoryEvents))
	for i := range items {
		e := &items[i]
		uid := string(e.UID)
		first := eventFirstObservedAt(e)
		last := eventLastObservedAt(e)
		if first.IsZero() {
			first = observedAt
		}
		if last.IsZero() {
			last = first
		}
		if uid == "" {
			seed := strings.Join([]string{e.Namespace, e.Name, string(e.InvolvedObject.UID), e.InvolvedObject.Kind, e.InvolvedObject.Name, e.Reason, e.Type, first.Format(time.RFC3339Nano)}, "\x00")
			sum := sha256.Sum256([]byte(seed))
			uid = hex.EncodeToString(sum[:])
		}
		count := e.Count
		if e.Series != nil {
			count = e.Series.Count
		}
		if count < 1 {
			count = 1
		}
		controller := e.ReportingController
		if controller == "" {
			controller = e.Source.Component
		}
		out = append(out, protocol.KubernetesEventObservation{
			EventUID: uid, Namespace: e.Namespace, Name: e.Name,
			ResourceUID: string(e.InvolvedObject.UID), ResourceKind: e.InvolvedObject.Kind,
			ResourceName: e.InvolvedObject.Name, Type: e.Type, Reason: e.Reason,
			Message:             truncateUTF8(sanitizeEventText(e.Message), protocol.MaxWorkloadInventoryEventMessageBytes),
			ReportingController: truncateUTF8(sanitizeEventText(controller), 253), Count: count,
			FirstObservedAt: &first, LastObservedAt: &last,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastObservedAt.Equal(*out[j].LastObservedAt) {
			return out[i].EventUID < out[j].EventUID
		}
		return out[i].LastObservedAt.After(*out[j].LastObservedAt)
	})
	bounded := make([]protocol.KubernetesEventObservation, 0, min(len(out), protocol.MaxWorkloadInventoryEvents))
	bytesUsed := 0
	for _, event := range out {
		if len(bounded) >= protocol.MaxWorkloadInventoryEvents {
			break
		}
		size := len(event.EventUID) + len(event.Namespace) + len(event.Name) + len(event.ResourceUID) + len(event.ResourceKind) + len(event.ResourceName) + len(event.Type) + len(event.Reason) + len(event.Message) + len(event.ReportingController) + 128
		if bytesUsed+size > protocol.MaxWorkloadInventoryEventBytes {
			continue
		}
		bytesUsed += size
		bounded = append(bounded, event)
	}
	return bounded
}

func eventFirstObservedAt(event *corev1.Event) time.Time {
	switch {
	case !event.FirstTimestamp.IsZero():
		return event.FirstTimestamp.Time.UTC()
	case !event.EventTime.IsZero():
		return event.EventTime.Time.UTC()
	case !event.CreationTimestamp.IsZero():
		return event.CreationTimestamp.Time.UTC()
	default:
		return time.Time{}
	}
}

func eventLastObservedAt(event *corev1.Event) time.Time {
	switch {
	case event.Series != nil && !event.Series.LastObservedTime.IsZero():
		return event.Series.LastObservedTime.Time.UTC()
	case !event.LastTimestamp.IsZero():
		return event.LastTimestamp.Time.UTC()
	case !event.EventTime.IsZero():
		return event.EventTime.Time.UTC()
	case !event.CreationTimestamp.IsZero():
		return event.CreationTimestamp.Time.UTC()
	default:
		return time.Time{}
	}
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	value = value[:maxBytes]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func sanitizeEventText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
}
