package admission

import (
	"strings"
	"testing"
)

func TestK3sControllerRuntimeImageIDMatchesSignedDigests(t *testing.T) {
	manifest := "sha256:" + strings.Repeat("a", 64)
	config := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, imageID, manifestDigest, configDigest string
		want                                        bool
	}{
		{"containerd config digest", "containerd://" + config, manifest, config, true},
		{"CRI config digest with imported name", "docker.io/library/import-2026-12-04@" + config, manifest, config, true},
		{"pullable manifest digest", "docker-pullable://registry.example/suc@" + manifest, manifest, config, true},
		{"config digest not pinned", "containerd://" + config, manifest, "", false},
		{"wrong runtime digest", "containerd://sha256:" + strings.Repeat("c", 64), manifest, config, false},
		{"wrong manifest digest", "docker-pullable://registry.example/suc@sha256:" + strings.Repeat("c", 64), manifest, config, false},
		{"empty image ID", "", manifest, config, false},
		{"malformed manifest pin", "containerd://" + config, "latest", config, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := k3sControllerImageIDMatches(tc.imageID, tc.manifestDigest, tc.configDigest); got != tc.want {
				t.Fatalf("image ID identity = %t, want %t", got, tc.want)
			}
		})
	}
}
