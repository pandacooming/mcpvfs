package main

import "testing"

// TestResolveVersion covers the version fallback chain: goreleaser
// ldflags injection wins, then the embedded main module version
// (go install module@version), then "dev" for local builds.
func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name          string
		injected      string
		moduleVersion string
		want          string
	}{
		{name: "injected wins over module", injected: "0.2.0", moduleVersion: "v0.2.0", want: "0.2.0"},
		{name: "injected only", injected: "0.2.0", moduleVersion: "", want: "0.2.0"},
		{name: "injected wins over devel", injected: "0.2.0", moduleVersion: "(devel)", want: "0.2.0"},
		{name: "dev falls back to module", injected: "dev", moduleVersion: "v0.2.0", want: "v0.2.0"},
		{name: "empty falls back to module", injected: "", moduleVersion: "v0.2.0", want: "v0.2.0"},
		{name: "dev and devel is dev", injected: "dev", moduleVersion: "(devel)", want: "dev"},
		{name: "dev and no module is dev", injected: "dev", moduleVersion: "", want: "dev"},
		{name: "empty and devel is dev", injected: "", moduleVersion: "(devel)", want: "dev"},
		{name: "both empty is dev", injected: "", moduleVersion: "", want: "dev"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.injected, tc.moduleVersion); got != tc.want {
				t.Errorf("resolveVersion(%q, %q) = %q, want %q", tc.injected, tc.moduleVersion, got, tc.want)
			}
		})
	}
}

// TestCurrentVersionNotStale guards against reintroducing a hardcoded
// release version as the default: a plain local build must report the
// module version or "dev", never a stale release number.
func TestCurrentVersionNotStale(t *testing.T) {
	if version != "dev" {
		t.Errorf("default version = %q, want %q (goreleaser injects releases via ldflags)", version, "dev")
	}
	if got := currentVersion(); got == "" || got == "0.1.0" {
		t.Errorf("currentVersion() = %q, want module version or dev", got)
	}
}
