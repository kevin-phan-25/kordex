package outboundproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/http/httpproxy"
)

func requestFor(t *testing.T, raw string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestRequiredProxyRejectsEmptySchemeValueButKeepsNoProxyDirect(t *testing.T) {
	proxy := ProxyFunc(&httpproxy.Config{NoProxy: "internal.example,127.0.0.0/8"}, true)
	for _, target := range []string{"https://external.example/path", "http://external.example/path"} {
		if _, err := proxy(requestFor(t, target)); !errors.Is(err, ErrProxyRequired) {
			t.Errorf("%s: expected fail-closed proxy requirement, got %v", target, err)
		}
	}
	for _, target := range []string{"https://api.internal.example/path", "http://127.0.0.1:8080/health"} {
		got, err := proxy(requestFor(t, target))
		if err != nil || got != nil {
			t.Errorf("%s: expected direct bypass, proxy=%v err=%v", target, got, err)
		}
	}
}

func TestRequiredProxyUsesDestinationSchemeWithoutFallback(t *testing.T) {
	proxy := ProxyFunc(&httpproxy.Config{HTTPProxy: "http://http-proxy.example:8080"}, true)
	got, err := proxy(requestFor(t, "http://external.example/path"))
	if err != nil || got == nil || got.Host != "http-proxy.example:8080" {
		t.Fatalf("HTTP destination did not use HTTP_PROXY: proxy=%v err=%v", got, err)
	}
	if _, err = proxy(requestFor(t, "https://external.example/path")); !errors.Is(err, ErrProxyRequired) {
		t.Fatalf("HTTPS destination fell back to HTTP_PROXY: %v", err)
	}
}

func TestRequiredProxyAllowsEmptyUnusedSchemeAndExplicitNoProxy(t *testing.T) {
	proxy := ProxyFunc(&httpproxy.Config{
		HTTPProxy: "http://http-proxy.example:8080",
		NoProxy:   "direct.example",
	}, true)
	if got, err := proxy(requestFor(t, "http://direct.example/path")); err != nil || got != nil {
		t.Fatalf("explicit NO_PROXY did not permit direct egress: proxy=%v err=%v", got, err)
	}
	if _, err := proxy(requestFor(t, "https://external.example/path")); !errors.Is(err, ErrProxyRequired) {
		t.Fatalf("empty HTTPS_PROXY was not rejected: %v", err)
	}
}

func TestOptionalProxyPreservesDirectDefault(t *testing.T) {
	proxy := ProxyFunc(&httpproxy.Config{}, false)
	got, err := proxy(requestFor(t, "https://external.example/path"))
	if err != nil || got != nil {
		t.Fatalf("proxy-free default changed: proxy=%v err=%v", got, err)
	}
}

func TestInvalidProxyErrorDoesNotExposeCredential(t *testing.T) {
	const secret = "private-proxy-password"
	proxy := ProxyFunc(&httpproxy.Config{HTTPSProxy: "http://user:" + secret + "@%zz"}, true)
	_, err := proxy(requestFor(t, "https://external.example/path"))
	if err == nil {
		t.Fatalf("unexpected invalid-proxy error: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("proxy error exposed credential material")
	}
}

func TestRequiredFlagIsStrict(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
		bad   bool
	}{{"", false, false}, {"false", false, false}, {"true", true, false}, {"TRUE", false, true}, {"1", false, true}} {
		t.Setenv(RequiredEnvironmentVariable, tc.value)
		got, err := RequiredFromEnvironment()
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("value %q: got (%v,%v), want (%v,bad=%v)", tc.value, got, err, tc.want, tc.bad)
		}
	}
}

func TestConfigureDefaultTransportInstallsGuardOnlyWhenRequired(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	t.Setenv(RequiredEnvironmentVariable, "true")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	installed, err := ConfigureDefaultTransport()
	if err != nil || !installed {
		t.Fatalf("guard was not installed: installed=%v err=%v", installed, err)
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok || transport.Proxy == nil {
		t.Fatal("required proxy guard missing from default transport")
	}
	if _, err := transport.Proxy(requestFor(t, "https://external.example/path")); !errors.Is(err, ErrProxyRequired) {
		t.Fatalf("default transport bypassed the required proxy: %v", err)
	}
}

func TestRequiredProxyDoesNotFallBackToDirectHTTP(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	t.Setenv(RequiredEnvironmentVariable, "true")
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(name, "")
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	if _, err := ConfigureDefaultTransport(); err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport.(*http.Transport)
	directDialAttempted := false
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		directDialAttempted = true
		return nil, errors.New("unexpected direct dial")
	}
	request, err := http.NewRequest(http.MethodGet, "https://external.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = http.DefaultClient.Do(request)
	if !errors.Is(err, ErrProxyRequired) {
		t.Fatalf("request did not fail closed for empty HTTPS proxy: %v", err)
	}
	if directDialAttempted {
		t.Fatal("request attempted a direct connection without a proxy")
	}
}

func TestKubernetesProxyFuncUsesSameRequiredPolicy(t *testing.T) {
	t.Setenv(RequiredEnvironmentVariable, "true")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "cluster.local")
	t.Setenv("no_proxy", "")
	proxy, err := KubernetesProxyFunc()
	if err != nil || proxy == nil {
		t.Fatalf("Kubernetes client proxy guard unavailable: proxyConfigured=%v err=%v", proxy != nil, err)
	}
	if got, err := proxy(requestFor(t, "https://kubernetes.default.svc.cluster.local/api")); err != nil || got != nil {
		t.Fatalf("cluster NO_PROXY route was not direct: proxy=%v err=%v", got, err)
	}
	if _, err := proxy(requestFor(t, "https://external.example/api")); !errors.Is(err, ErrProxyRequired) {
		t.Fatalf("external Kubernetes client request was not guarded: %v", err)
	}
}
