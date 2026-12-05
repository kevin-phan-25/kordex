package inventory

import (
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestCollectEventObservationsNormalizesBoundsAndSeries(t *testing.T) {
	now := time.Now().UTC()
	first := metav1.NewTime(now.Add(-time.Minute))
	last := metav1.NewMicroTime(now)
	items := []corev1.Event{
		{ObjectMeta: metav1.ObjectMeta{UID: "uid-z", Namespace: "apps", Name: "pod.2"}, InvolvedObject: corev1.ObjectReference{UID: "pod-uid", Kind: "Pod", Name: "api"}, Type: "Warning", Reason: "BackOff", Message: strings.Repeat("é", 3000), Count: 2, FirstTimestamp: first, LastTimestamp: metav1.NewTime(now.Add(-time.Second)), ReportingController: "kubelet"},
		{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod.1", CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute))}, InvolvedObject: corev1.ObjectReference{UID: "pod-uid", Kind: "Pod", Name: "api"}, Type: "Warning", Reason: "BackOff", Message: "repeated", Series: &corev1.EventSeries{Count: 7, LastObservedTime: last}},
	}
	got := collectEventObservations(items, now)
	if len(got) != 2 || got[1].EventUID != "uid-z" || got[1].Count != 2 || got[0].Count != 7 {
		t.Fatalf("event normalization or newest-first sort failed: %+v", got)
	}
	if len(got[1].Message) > 2048 || !strings.Contains(got[1].Message, "é") {
		t.Fatalf("event message was not UTF-8 safely bounded: %d bytes", len(got[1].Message))
	}
	if got[0].EventUID == "" || got[0].FirstObservedAt == nil || got[0].LastObservedAt == nil {
		t.Fatalf("missing stable identity or occurrence timestamps: %+v", got[0])
	}
	if again := collectEventObservations(items, now); again[0].EventUID != got[0].EventUID {
		t.Fatal("fallback event identity changed across identical observations")
	}
}

func TestCollectEventObservationsCapsCountAndPayload(t *testing.T) {
	now := time.Now().UTC()
	items := make([]corev1.Event, 0, 300)
	for i := 0; i < 300; i++ {
		id := strconv.Itoa(i)
		items = append(items, corev1.Event{ObjectMeta: metav1.ObjectMeta{UID: types.UID("uid-" + id), Namespace: "n", Name: "event-" + id}, Message: strings.Repeat("m", 1500), LastTimestamp: metav1.NewTime(now.Add(time.Duration(i) * time.Second))})
	}
	got := collectEventObservations(items, now)
	if len(got) > 256 {
		t.Fatalf("event count exceeded protocol bound: %d", len(got))
	}
	bytes := 0
	for _, event := range got {
		bytes += len(event.EventUID) + len(event.Namespace) + len(event.Name) + len(event.Message) + 128
	}
	if bytes > 384<<10 {
		t.Fatalf("event payload exceeded protocol byte bound: %d", bytes)
	}
}
