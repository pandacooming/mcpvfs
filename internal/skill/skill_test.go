package skill

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderSkill(t *testing.T) {
	out := Render("/tmp/my-mcp/")
	for _, want := range []string{
		"name: mcpvfs",
		"/tmp/my-mcp/search --tools",
		"/tmp/my-mcp/tools/<tool> --help",
		"/tmp/my-mcp/skills/<name>/SKILL.md",
		"--mcpvfs-timeout",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered SKILL.md missing %q", want)
		}
	}
	if strings.Contains(out, "/tmp/my-mcp//") {
		t.Errorf("rendered SKILL.md should trim trailing slash from mountpoint")
	}
	spaced := Render("/tmp/my mcp")
	if !strings.Contains(spaced, "'/tmp/my mcp'/search --tools") {
		t.Errorf("expected spaced mountpoint to be shell-quoted in bash snippets")
	}
}

func TestResolveTargetPath(t *testing.T) {
	home := "/Users/alice"
	cwd := "/Users/alice/work/repo"
	cases := []struct {
		target string
		want   string
	}{
		{"claude", "/Users/alice/.claude/skills/mcpvfs/SKILL.md"},
		{"codex", "/Users/alice/.codex/skills/mcpvfs/SKILL.md"},
		{"cursor", "/Users/alice/.cursor/skills/mcpvfs/SKILL.md"},
		{"agents", "/Users/alice/work/repo/.agents/skills/mcpvfs/SKILL.md"},
		{"/tmp/custom-dir", "/tmp/custom-dir/SKILL.md"},
		{"/tmp/custom/MY_SKILL.md", "/tmp/custom/MY_SKILL.md"},
	}
	for _, tc := range cases {
		got, err := ResolveTargetPath(tc.target, home, cwd)
		if err != nil {
			t.Errorf("ResolveTargetPath(%q) error: %v", tc.target, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ResolveTargetPath(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}
}

func TestInstallRespectsForce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my-skill")
	dest, err := Install("/tmp/demo-mcp", dir, false)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !strings.HasSuffix(dest, filepath.Join("my-skill", "SKILL.md")) {
		t.Fatalf("unexpected dest: %s", dest)
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "/tmp/demo-mcp") {
		t.Errorf("installed skill missing custom mount path")
	}

	// Second install without --force should fail.
	if _, err := Install("/tmp/other", dir, false); err == nil {
		t.Errorf("expected error when overwriting without force=true")
	}
	// With --force it succeeds and updates content.
	if _, err := Install("/tmp/other", dir, true); err != nil {
		t.Fatalf("Install with force=true failed: %v", err)
	}
	raw2, _ := os.ReadFile(dest)
	if !strings.Contains(string(raw2), "/tmp/other") {
		t.Errorf("expected forced install to update mount path")
	}
}
