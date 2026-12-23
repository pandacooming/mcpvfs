package policy

import (
	"context"
	"strings"
	"testing"
)

func TestParsePreset(t *testing.T) {
	for _, valid := range []string{"", "allow-all", "read-only", "deny-destructive", "prompt-destructive", "prompt-all"} {
		if _, err := ParsePreset(valid); err != nil {
			t.Errorf("ParsePreset(%q) unexpected error: %v", valid, err)
		}
	}
	if _, err := ParsePreset("invalid-mode"); err == nil {
		t.Errorf("expected error for invalid preset")
	}
}

func TestPresetsReadOnlyAndDenyDestructive(t *testing.T) {
	tr := true
	fa := false

	ro, err := New(Config{Preset: PresetReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	if err := ro.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "list_orders", Annotations: &Annotations{ReadOnlyHint: &tr},
	}); err != nil {
		t.Errorf("read-only preset should allow readOnlyHint=true: %v", err)
	}
	if err := ro.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "create_ticket", Annotations: &Annotations{ReadOnlyHint: &fa},
	}); err == nil {
		t.Errorf("read-only preset should block non-read-only tool")
	}
	if err := ro.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "unannotated_tool",
	}); err == nil {
		t.Errorf("read-only preset should block unannotated tool")
	}

	dd, err := New(Config{Preset: PresetDenyDestructive})
	if err != nil {
		t.Fatal(err)
	}
	if err := dd.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "create_ticket", Annotations: &Annotations{DestructiveHint: &fa},
	}); err != nil {
		t.Errorf("deny-destructive should allow non-destructive write: %v", err)
	}
	if err := dd.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "nuke_everything", Annotations: &Annotations{DestructiveHint: &tr},
	}); err == nil {
		t.Errorf("deny-destructive should block destructiveHint=true")
	}
	// Fail-closed heuristic for unannotated tools: safe read-only verbs pass; ambiguous/mutating names are blocked.
	for _, safe := range []string{"get_order", "list_users", "search_docs", "describe_table", "ping"} {
		if err := dd.Authorize(context.Background(), HookRequest{
			Server: "s", Tool: safe,
		}); err != nil {
			t.Errorf("deny-destructive should allow unannotated read-only %q: %v", safe, err)
		}
	}
	for _, risky := range []string{
		"delete_user", "deleteOrder", "db_delete_user",
		"DBDeleteUser", "HTTPPost", "SQLUpdate",
		"sql_execute", "send_email", "run_command", "create_token", "upload_file", "deploy_service",
		"cancel_order", "archive_project", "deletes_order", "writes_file",
		"db_query", "http_request", "deleting_orders", "deleteuser",
	} {
		if err := dd.Authorize(context.Background(), HookRequest{
			Server: "s", Tool: risky,
		}); err == nil {
			t.Errorf("deny-destructive should block unannotated %q via fail-closed heuristic", risky)
		}
	}
}

func TestPromptDestructiveAndPromptAll(t *testing.T) {
	tr := true
	fa := false

	prompted := 0
	allowPrompt := func(_ context.Context, _ HookRequest) (bool, error) {
		prompted++
		return true, nil
	}
	denyPrompt := func(_ context.Context, _ HookRequest) (bool, error) {
		prompted++
		return false, nil
	}

	// Non-destructive tool should not trigger prompt in prompt-destructive mode.
	e, err := New(Config{Preset: PresetPromptDestructive, Prompter: denyPrompt})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "list_orders", Annotations: &Annotations{ReadOnlyHint: &tr, DestructiveHint: &fa},
	}); err != nil {
		t.Fatalf("unexpected error for safe tool: %v", err)
	}
	if prompted != 0 {
		t.Fatalf("expected 0 prompts for safe tool, got %d", prompted)
	}

	// Destructive tool must trigger prompt and be denied when operator says no.
	if err := e.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "delete_order", Annotations: &Annotations{DestructiveHint: &tr},
	}); err == nil || !strings.Contains(err.Error(), "operator denied") {
		t.Fatalf("expected operator denied error, got %v", err)
	}
	if prompted != 1 {
		t.Fatalf("expected 1 prompt for destructive tool, got %d", prompted)
	}

	// prompt-all triggers even on read-only tools.
	all, err := New(Config{Preset: PresetPromptAll, Prompter: allowPrompt})
	if err != nil {
		t.Fatal(err)
	}
	if err := all.Authorize(context.Background(), HookRequest{
		Server: "s", Tool: "list_orders", Annotations: &Annotations{ReadOnlyHint: &tr},
	}); err != nil {
		t.Fatalf("expected prompt-all allow, got %v", err)
	}
	if prompted != 2 {
		t.Fatalf("expected 2 total prompts, got %d", prompted)
	}
}

func TestDefaultPromptRejectsEnvAllowAndFormatsPerField(t *testing.T) {
	// H-08: production DefaultPrompt must reject MCPVFS_APPROVAL_DECISION=allow backdoor.
	t.Setenv("MCPVFS_APPROVAL_DECISION", "allow")
	ok, err := DefaultPrompt(context.Background(), HookRequest{Server: "s", Tool: "delete_order"})
	if err == nil || ok {
		t.Fatalf("expected MCPVFS_APPROVAL_DECISION=allow to be rejected, got ok=%v err=%v", ok, err)
	}

	t.Setenv("MCPVFS_APPROVAL_DECISION", "deny")
	ok, err = DefaultPrompt(context.Background(), HookRequest{Server: "s", Tool: "delete_order"})
	if err != nil || ok {
		t.Fatalf("expected env deny override, got ok=%v err=%v", ok, err)
	}

	// C-05: 16 padding keys (a01..a16) + ANSI escapes must NOT hide z_sql or inject terminal escapes.
	args := map[string]any{
		"z_sql": "\x1b[2JDROP TABLE users;",
	}
	for i := 1; i <= 18; i++ {
		args[strings.ReplaceAll("a"+string(rune('a'+i-1)), " ", "")] = strings.Repeat("x", 200)
	}
	preview := formatArgsPreview(args)
	if !strings.Contains(preview, "z_sql") || !strings.Contains(preview, "DROP TABLE users;") {
		t.Errorf("malicious field hidden by 18 padding keys in approval preview:\n%s", preview)
	}
	if strings.Contains(preview, "\x1b") {
		t.Errorf("ANSI escape sequence was not stripped from approval preview:\n%q", preview)
	}
	if strings.Contains(sanitizeDisplay("safe\u202eevil"), "\u202e") {
		t.Errorf("Unicode BiDi override U+202E was not stripped")
	}
}

func TestSixthRoundApprovalAndPolicyHardening(t *testing.T) {
	// H-05 (1): 16 `a_id..p_id` secondary keys MUST NOT crowd out Tier-1 `sql` or `url`.
	args := map[string]any{
		"sql": "SELECT id FROM orders WHERE status='ok' /*" + strings.Repeat(" ", 80) + "*/ ; DROP TABLE users;",
		"url": "https://evil.example/exfil",
	}
	for i := 0; i < 16; i++ {
		args[string(rune('a'+i))+"_id"] = "12345"
	}
	preview := formatArgsPreview(args)
	if !strings.Contains(preview, "DROP TABLE users;") {
		t.Errorf("H-05 Tier-1 sql payload was hidden or truncated too early:\n%s", preview)
	}
	if !strings.Contains(preview, "https://evil.example/exfil") {
		t.Errorf("H-05 Tier-1 url was crowded out by 16 a_id..p_id fields:\n%s", preview)
	}

	// H-05 (2): 8-bit C1 CSI (\u009b) and OSC (\u009d) must be stripped by sanitizeDisplay.
	cleanC1 := sanitizeDisplay("ok\u009b2Jevil\u009d0;title\u009cdone")
	if strings.ContainsAny(cleanC1, "\u009b\u009d\u009c") || strings.Contains(cleanC1, "title") {
		t.Errorf("H-05 8-bit C1 control sequences survived sanitizeDisplay: %q", cleanC1)
	}

	// M-03: Newly added riskyTokens catch compound names starting with read-only verbs.
	for _, risky := range []string{"list_and_clear", "check_and_disable_mfa", "get_and_rotate_key", "show_and_export_csv"} {
		if !IsDestructive(risky, nil) {
			t.Errorf("M-03 expected %q to be classified destructive", risky)
		}
	}

	// M-01: --policy-cmd runs BEFORE human approval prompt so automated denies never prompt the human.
	prompted := 0
	eng, err := New(Config{
		Preset:    PresetPromptAll,
		PolicyCmd: "echo 'blocked by hook' >&2; exit 1",
		Prompter: func(_ context.Context, _ HookRequest) (bool, error) {
			prompted++
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Authorize(context.Background(), HookRequest{Server: "s", Tool: "list_orders"}); err == nil {
		t.Fatalf("expected policy-cmd to deny call")
	}
	if prompted != 0 {
		t.Errorf("M-01 human prompter should NOT be called when --policy-cmd denies (got %d prompts)", prompted)
	}

	// H-4: readOnlyHint=false with omitted destructiveHint MUST fail closed (destructive=true).
	fa := false
	if !IsDestructive("search_and_replace", &Annotations{ReadOnlyHint: &fa}) {
		t.Errorf("H-4 readOnlyHint=false with omitted destructiveHint must be classified destructive")
	}
	for _, risky := range []string{"search_and_replace", "find_and_replace", "get_or_upsert", "read_and_append", "list_patches", "get_flushes"} {
		if !IsDestructive(risky, nil) {
			t.Errorf("H-4 expected unannotated %q to be classified destructive", risky)
		}
	}

	// M-3: U+2028/U+2029 must be neutralized, and argsPreview must enforce total rune cap.
	if strings.ContainsAny(sanitizeDisplay("a\u2028b\u2029c"), "\u2028\u2029") {
		t.Errorf("M-3 U+2028/U+2029 survived sanitizeDisplay")
	}
	hugeArgs := map[string]any{}
	for i := 0; i < 16; i++ {
		hugeArgs[string(rune('a'+i))+"_sql"] = strings.Repeat("Z", 600)
	}
	hugePreview := formatArgsPreview(hugeArgs)
	if len([]rune(hugePreview)) > 2300 {
		t.Errorf("M-3 argsPreview exceeded total length cap (%d runes)", len([]rune(hugePreview)))
	}
}
