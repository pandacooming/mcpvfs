package policy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolAllowedGlobMatching(t *testing.T) {
	e, err := New(Config{
		AllowPatterns: []string{"list_*", "prod:read_*", "add_numbers"},
		DenyPatterns:  []string{"*_secret", "prod:read_admin"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer e.Close()

	cases := []struct {
		server string
		tool   string
		want   bool
	}{
		{"default", "list_orders", true},
		{"default", "list_secret", false},     // denied beats allow
		{"default", "delete_order", false},    // not in allow
		{"default", "add_numbers", true},      // exact match
		{"prod", "read_metrics", true},        // server-qualified allow
		{"staging", "read_metrics", false},    // wrong server
		{"prod", "read_admin", false},         // server-qualified deny
	}
	for _, tc := range cases {
		got := e.ToolAllowed(tc.server, tc.tool)
		if got != tc.want {
			t.Errorf("ToolAllowed(%q, %q) = %v, want %v", tc.server, tc.tool, got, tc.want)
		}
	}
}

func TestAuthorizePolicyCmdHook(t *testing.T) {
	// Deny any tool annotated with destructiveHint=true.
	hook := `python3 -c 'import sys,json; r=json.load(sys.stdin); ok=not (r.get("annotations") or {}).get("destructiveHint"); sys.stderr.write("" if ok else "destructive blocked\n"); sys.exit(0 if ok else 1)'`
	e, err := New(Config{PolicyCmd: hook})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer e.Close()

	tr := true
	fa := false

	if err := e.Authorize(context.Background(), HookRequest{
		Server:      "s1",
		Tool:        "list_orders",
		Arguments:   map[string]any{"limit": 5},
		Annotations: &Annotations{ReadOnlyHint: &tr, DestructiveHint: &fa},
	}); err != nil {
		t.Fatalf("expected read-only tool to be allowed, got: %v", err)
	}

	err = e.Authorize(context.Background(), HookRequest{
		Server:      "s1",
		Tool:        "delete_order",
		Arguments:   map[string]any{"id": "ord-1"},
		Annotations: &Annotations{DestructiveHint: &tr},
	})
	if err == nil || !strings.Contains(err.Error(), "destructive blocked") {
		t.Fatalf("expected destructive tool to be denied with stderr reason, got: %v", err)
	}
}

func TestAuditLogJSONL(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	e, err := New(Config{AuditLogPath: logPath})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.RecordAudit(AuditEntry{
		Server:     "orders",
		Tool:       "list_orders",
		Decision:   "allow",
		Success:    true,
		DurationMs: 12,
	})
	e.RecordAudit(AuditEntry{
		Server:     "orders",
		Tool:       "delete_order",
		Decision:   "deny",
		Reason:     "blocked",
		Success:    false,
		DurationMs: 3,
	})
	if err := e.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit lines, got %d: %s", len(lines), string(raw))
	}
	var first, second AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("unmarshal line 0: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("unmarshal line 1: %v", err)
	}
	if first.Decision != "allow" || !first.Success || first.Timestamp == "" {
		t.Errorf("unexpected first entry: %+v", first)
	}
	if second.Decision != "deny" || second.Reason != "blocked" {
		t.Errorf("unexpected second entry: %+v", second)
	}
}

func TestInvalidGlobRejectedAndSafeHookEnv(t *testing.T) {
	if _, err := New(Config{DenyPatterns: []string{"[broken"}}); err == nil {
		t.Errorf("expected invalid --deny glob to fail New()")
	}
	if _, err := New(Config{AllowPatterns: []string{"[broken"}}); err == nil {
		t.Errorf("expected invalid --allow glob to fail New()")
	}

	// Verify --policy-cmd does not inherit host secrets like MCPVFS_BEARER_TOKEN.
	t.Setenv("MCPVFS_BEARER_TOKEN", "top-secret-token")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	e, err := New(Config{
		PolicyCmd: `test -z "$MCPVFS_BEARER_TOKEN" && test -z "$AWS_SECRET_ACCESS_KEY"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Authorize(context.Background(), HookRequest{Server: "s", Tool: "t"}); err != nil {
		t.Fatalf("policy hook unexpectedly inherited host secrets: %v", err)
	}

	// H-02: namespaced tools containing '/' must NOT bypass --deny globs.
	slashPol, err := New(Config{DenyPatterns: []string{"*delete*"}})
	if err != nil {
		t.Fatal(err)
	}
	if slashPol.ToolAllowed("github", "github/delete_repo") {
		t.Errorf("expected --deny '*delete*' to block 'github/delete_repo'")
	}

	// C-06: Concurrent RecordAudit + Close must be race-free under -race.
	raceLog := filepath.Join(t.TempDir(), "race.jsonl")
	racePol, err := New(Config{AuditLogPath: raceLog})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			racePol.RecordAudit(AuditEntry{Server: "s", Tool: "t", Decision: "allow", Success: true})
		}
		close(done)
	}()
	_ = racePol.Close()
	<-done
}
