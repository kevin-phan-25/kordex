// Package outboundproxy applies the optional, scheme-aware outbound proxy
// policy shared by the Hub, Agent, and Operator Go processes.
package outboundproxy

import (
	"errors"
	"net/http"
	"net/url"
	"os"

	"golang.org/x/net/http/httpproxy"
)

const RequiredEnvironmentVariable = "KORDEX_PROXY_REQUIRED"

var (
	ErrInvalidRequiredFlag = errors.New("KORDEX_PROXY_REQUIRED must be true or false")
	ErrProxyRequired       = errors.New("outbound proxy is required for this destination")
)

// RequiredFromEnvironment parses the deployment switch. An absent value
// preserves ordinary proxy-free deployments; malformed values fail closed.
func RequiredFromEnvironment() (bool, error) {
	value := os.Getenv(RequiredEnvironmentVariable)
	switch value {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, ErrInvalidRequiredFlag
	}
}

// ProxyFunc returns Go's normal HTTP_PROXY/HTTPS_PROXY and NO_PROXY routing,
// with an optional requirement that non-bypassed destinations use the proxy
// for their own scheme. Error messages intentionally omit proxy URLs, which
// can contain credentials.
func ProxyFunc(cfg *httpproxy.Config, required bool) func(*http.Request) (*url.URL, error) {
	if cfg == nil {
		cfg = httpproxy.FromEnvironment()
	}
	actual := cfg.ProxyFunc()
	// Sentinel proxies let the same mature Go matcher distinguish an explicit
	// NO_PROXY/loopback bypass from a missing scheme-specific proxy value.
	bypassConfig := *cfg
	bypassConfig.HTTPProxy = "http://kordex-proxy-bypass.invalid"
	bypassConfig.HTTPSProxy = "http://kordex-proxy-bypass.invalid"
	bypassConfig.CGI = false
	bypass := bypassConfig.ProxyFunc()
	return func(request *http.Request) (*url.URL, error) {
		if request == nil || request.URL == nil {
			return nil, errors.New("outbound request URL is unavailable")
		}
		proxy, err := actual(request.URL)
		if err != nil {
			return nil, errors.New("configured outbound proxy is invalid")
		}
		if proxy != nil || !required || (request.URL.Scheme != "http" && request.URL.Scheme != "https") {
			return proxy, nil
		}
		direct, err := bypass(request.URL)
		if err != nil {
			return nil, errors.New("outbound proxy routing could not be determined")
		}
		if direct == nil {
			return nil, nil // Explicit NO_PROXY and Go's built-in loopback bypass.
		}
		return nil, ErrProxyRequired
	}
}

// ConfigureDefaultTransport installs the fail-closed guard when the deployment
// explicitly requires a proxy. A disabled or absent flag does not alter the
// Go default transport.
func ConfigureDefaultTransport() (bool, error) {
	required, err := RequiredFromEnvironment()
	if err != nil || !required {
		return false, err
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return false, errors.New("default HTTP transport cannot be safely wrapped")
	}
	transport := base.Clone()
	cfg := httpproxy.FromEnvironment()
	proxy := ProxyFunc(cfg, true)
	transport.Proxy = func(request *http.Request) (*url.URL, error) { return proxy(request) }
	http.DefaultTransport = transport
	return true, nil
}

// KubernetesProxyFunc supplies the same policy to client-go/controller-runtime
// transports, which do not use net/http's process-wide DefaultTransport.
func KubernetesProxyFunc() (func(*http.Request) (*url.URL, error), error) {
	required, err := RequiredFromEnvironment()
	if err != nil {
		return nil, err
	}
	if !required {
		return nil, nil
	}
	return ProxyFunc(httpproxy.FromEnvironment(), true), nil
}
