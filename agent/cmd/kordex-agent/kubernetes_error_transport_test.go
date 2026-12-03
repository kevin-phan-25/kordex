package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestKubernetesErrorTransportLogsSanitizedRequestIdentityAndPreservesBody(t *testing.T) {
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	body := `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"BadRequest","message":"sensitive request detail"}`
	transport := kubernetesErrorRoundTripper{
		logger: logger,
		next: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Audit-Id": []string{"audit-123"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}
	request := httptest.NewRequest(http.MethodPatch, "https://kubernetes.example/apis/operations.kordex.local/v1alpha1/namespaces/kordex-system/nodemaintenances/op-123?fieldManager=agent", nil)
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	readBack, err := io.ReadAll(response.Body)
	if err != nil || string(readBack) != body {
		t.Fatalf("transport changed API response body: body=%q err=%v", readBack, err)
	}
	message := logs.String()
	for _, want := range []string{"Kubernetes API request rejected", "method=PATCH", "status=400", "reason=BadRequest", "audit_id=audit-123", "/apis/operations.kordex.local/v1alpha1/namespaces/kordex-system/nodemaintenances/op-123"} {
		if !strings.Contains(message, want) {
			t.Errorf("diagnostic %q does not contain %q", message, want)
		}
	}
	if strings.Contains(message, "sensitive request detail") || strings.Contains(message, "fieldManager") {
		t.Fatalf("request or response details leaked into diagnostic: %q", message)
	}
}

func TestKubernetesErrorTransportInfersInvalidForUnprocessableEntity(t *testing.T) {
	var logs strings.Builder
	transport := kubernetesErrorRoundTripper{
		logger: slog.New(slog.NewTextHandler(&logs, nil)),
		next: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnprocessableEntity,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"kind":"Status","status":"Failure","message":"redacted"}`)),
			}, nil
		}),
	}
	response, err := transport.RoundTrip(httptest.NewRequest(http.MethodPatch, "https://kubernetes.example/api/v1/namespaces/kordex-system/secrets/identity", nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if !strings.Contains(logs.String(), "reason=Invalid") || strings.Contains(logs.String(), "redacted") {
		t.Fatalf("422 diagnostic did not report sanitized Kubernetes reason: %q", logs.String())
	}
}
