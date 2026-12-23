package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

// Preset identifies a built-in call-time authorization policy.
type Preset string

const (
	PresetNone              Preset = ""
	PresetReadOnly          Preset = "read-only"
	PresetDenyDestructive   Preset = "deny-destructive"
	PresetPromptDestructive Preset = "prompt-destructive"
	PresetPromptAll         Preset = "prompt-all"
)

// ParsePreset validates a --policy preset value.
func ParsePreset(raw string) (Preset, error) {
	switch Preset(strings.TrimSpace(strings.ToLower(raw))) {
	case PresetNone, "allow-all":
		return PresetNone, nil
	case PresetReadOnly:
		return PresetReadOnly, nil
	case PresetDenyDestructive:
		return PresetDenyDestructive, nil
	case PresetPromptDestructive:
		return PresetPromptDestructive, nil
	case PresetPromptAll:
		return PresetPromptAll, nil
	default:
		return "", fmt.Errorf("unknown --policy preset %q (valid: read-only, deny-destructive, prompt-destructive, prompt-all)", raw)
	}
}

// High-risk mutating/destructive/exec action tokens detected across snake_case, kebab-case,
// camelCase, and acronym-prefixed names (e.g. DBDeleteUser, HTTPPost, SQLUpdate).
var riskyTokens = map[string]bool{
	"delete": true, "del": true, "remove": true, "rm": true, "drop": true,
	"destroy": true, "purge": true, "truncate": true, "wipe": true, "kill": true,
	"exec": true, "execute": true, "eval": true, "shell": true, "bash": true,
	"run": true, "cmd": true, "command": true, "sql": true, "graphql": true,
	"write": true, "create": true, "insert": true, "alter": true,
	"update": true, "patch": true, "put": true, "post": true, "set": true,
	"edit": true, "modify": true, "mutate": true, "mutation": true,
	"apply": true, "merge": true, "mv": true, "move": true, "rename": true,
	"cancel": true, "archive": true, "rollback": true,
	"send": true, "transfer": true, "refund": true, "charge": true, "pay": true, "withdraw": true,
	"upload": true, "push": true, "deploy": true, "publish": true, "export": true, "import": true,
	"invite": true, "share": true, "notify": true, "webhook": true, "submit": true,
	"revoke": true, "grant": true, "reset": true, "overwrite": true, "chmod": true, "chown": true,
	"clear": true, "flush": true, "clean": true, "prune": true, "migrate": true, "restore": true,
	"disable": true, "enable": true, "rotate": true, "terminate": true, "stop": true, "restart": true,
	"approve": true, "reject": true, "sign": true, "sync": true, "lock": true, "unlock": true,
	"ban": true, "unban": true, "suspend": true, "close": true, "reopen": true,
	"replace": true, "upsert": true, "append": true, "prepend": true, "splice": true,
	"rebase": true, "checkout": true, "unlink": true, "evict": true, "force": true,
	"format": true, "trigger": true, "mkdir": true, "rmdir": true, "touch": true,
	"copy": true, "cp": true, "clone": true, "fork": true, "commit": true, "stash": true,
	"link": true, "symlink": true,
}

// Tier 1: execution/destination/payload arguments always shown first with a larger preview cap.
var criticalExecArgKeys = map[string]bool{
	"sql": true, "command": true, "cmd": true, "script": true, "code": true,
	"query": true, "path": true, "file": true, "url": true, "uri": true,
	"body": true, "payload": true, "data": true, "to": true, "recipient": true,
	"target": true,
}

// Tier 2: identifier arguments shown after Tier 1 so a_id..p_id can never crowd out sql/command/url.
var secondaryRiskArgKeys = map[string]bool{
	"id": true, "uid": true, "uuid": true, "key": true, "name": true,
}

// splitIdentifierTokens splits snake_case, kebab-case, camelCase, and acronyms cleanly.
func splitIdentifierTokens(name string) []string {
	runes := []rune(name)
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

func isRiskyToken(tok string) bool {
	if riskyTokens[tok] {
		return true
	}
	// Handle English verb inflections (-s, -es, -ed, -ing) e.g. deletes, patches, flushes, replaced, replacing.
	if len(tok) > 3 && strings.HasSuffix(tok, "s") && riskyTokens[tok[:len(tok)-1]] {
		return true
	}
	if len(tok) > 4 && strings.HasSuffix(tok, "es") && (riskyTokens[tok[:len(tok)-2]] || riskyTokens[tok[:len(tok)-1]]) {
		return true
	}
	if len(tok) > 4 && strings.HasSuffix(tok, "ed") && (riskyTokens[tok[:len(tok)-2]] || riskyTokens[tok[:len(tok)-2]+"e"]) {
		return true
	}
	if len(tok) > 5 && strings.HasSuffix(tok, "ing") && (riskyTokens[tok[:len(tok)-3]] || riskyTokens[tok[:len(tok)-3]+"e"]) {
		return true
	}
	return false
}

// Safe read-only leading verbs allowed without prompting when a tool omits MCP annotations.
// Unannotated tools that do NOT start with a safe read-only verb default to destructive (fail-closed),
// aligning with the MCP specification where omitted destructiveHint defaults to true.
var safeReadOnlyVerbs = map[string]bool{
	"get": true, "list": true, "read": true, "search": true, "find": true,
	"describe": true, "inspect": true, "show": true, "count": true, "stat": true,
	"ping": true, "health": true, "lookup": true, "check": true, "view": true,
	"status": true, "info": true, "version": true, "help": true, "echo": true,
}

// IsDestructive returns true when MCP annotations mark a tool destructive,
// or when readOnlyHint is explicitly false with omitted destructiveHint (per MCP spec where
// omitted destructiveHint defaults to true), or (when unannotated) fail-closed unless the tool
// clearly begins with a safe read-only verb and contains no risky tokens or compound 'and'/'or' verbs.
func IsDestructive(tool string, ann *Annotations) bool {
	if ann != nil {
		if ann.DestructiveHint != nil {
			return *ann.DestructiveHint
		}
		if ann.ReadOnlyHint != nil {
			// readOnlyHint=true -> safe; readOnlyHint=false with omitted destructiveHint -> fail-closed (true).
			return !*ann.ReadOnlyHint
		}
	}
	tokens := splitIdentifierTokens(tool)
	if len(tokens) == 0 {
		return true
	}
	for _, tok := range tokens {
		if isRiskyToken(tok) || tok == "and" || tok == "or" {
			return true
		}
	}
	// Fail closed for unannotated tools that do not start with a known read-only verb
	// (catches db_query, run_python, http_request, deleteuser, deleting_orders, etc.).
	return !safeReadOnlyVerbs[tokens[0]]
}

// IsReadOnly returns true when MCP annotations explicitly mark a tool read-only and non-destructive.
func IsReadOnly(ann *Annotations) bool {
	if ann == nil {
		return false
	}
	if ann.DestructiveHint != nil && *ann.DestructiveHint {
		return false
	}
	return ann.ReadOnlyHint != nil && *ann.ReadOnlyHint
}

// Prompter asks a human operator to approve or deny a tool invocation.
type Prompter func(ctx context.Context, req HookRequest) (bool, error)

func (e *Engine) evaluatePreset(ctx context.Context, req HookRequest) error {
	switch e.preset {
	case PresetNone:
		return nil
	case PresetReadOnly:
		if !IsReadOnly(req.Annotations) {
			return fmt.Errorf("policy %q denied %s:%s (tool is not annotated readOnlyHint=true)", e.preset, req.Server, req.Tool)
		}
		return nil
	case PresetDenyDestructive:
		if IsDestructive(req.Tool, req.Annotations) {
			return fmt.Errorf("policy %q denied destructive tool %s:%s", e.preset, req.Server, req.Tool)
		}
		return nil
	case PresetPromptDestructive:
		if !IsDestructive(req.Tool, req.Annotations) {
			return nil
		}
		return e.runPrompt(ctx, req)
	case PresetPromptAll:
		return e.runPrompt(ctx, req)
	default:
		return fmt.Errorf("unknown policy preset %q", e.preset)
	}
}

func (e *Engine) runPrompt(ctx context.Context, req HookRequest) error {
	// Acquire serialized prompt semaphore while respecting ctx cancellation (e.g. --mcpvfs-timeout).
	if e.promptSem != nil {
		select {
		case e.promptSem <- struct{}{}:
			defer func() { <-e.promptSem }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	prompter := e.prompter
	if prompter == nil {
		prompter = DefaultPrompt
	}
	allowed, err := prompter(ctx, req)
	if err != nil {
		return fmt.Errorf("approval prompt failed for %s:%s: %w", req.Server, req.Tool, err)
	}
	if !allowed {
		return fmt.Errorf("operator denied %s:%s", req.Server, req.Tool)
	}
	return nil
}

// sanitizeDisplay strips 7-bit/8-bit ANSI CSI & OSC escape sequences, Unicode BiDi overrides,
// and C0/C1/DEL control characters so untrusted MCP inputs cannot spoof /dev/tty or macOS dialogs.
func sanitizeDisplay(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		// Strip 7-bit CSI (\x1b[...<final>) and 8-bit C1 CSI (\u009b...<final>).
		if (r == 0x1b && i+1 < len(runes) && runes[i+1] == '[') || r == 0x9b {
			if r == 0x1b {
				i += 2
			} else {
				i++
			}
			for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7e) {
				i++
			}
			continue
		}
		// Strip 7-bit OSC (\x1b]...BEL/ST) and 8-bit C1 OSC (\u009d...BEL/ST).
		if (r == 0x1b && i+1 < len(runes) && runes[i+1] == ']') || r == 0x9d {
			if r == 0x1b {
				i += 2
			} else {
				i++
			}
			for i < len(runes) {
				if runes[i] == 0x07 || runes[i] == 0x9c {
					break
				}
				if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
					i++
					break
				}
				i++
			}
			continue
		}
		// Strip Unicode BiDi control characters (U+202A..U+202E, U+2066..U+2069, U+200E, U+200F, U+061C).
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			continue
		}
		// Replace C0/C1/DEL control chars AND Unicode Line/Paragraph Separators (U+2028/U+2029, rendered as newlines by Cocoa).
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateRunes(s string, max int) (string, bool) {
	runes := []rune(s)
	if len(runes) <= max {
		return s, false
	}
	return fmt.Sprintf("%s...[TRUNCATED: showing %d of %d chars]", string(runes[:max]), max, len(runes)), true
}

func argKeyTier(k string) int {
	lower := strings.ToLower(k)
	if criticalExecArgKeys[lower] {
		return 1
	}
	tokens := splitIdentifierTokens(k)
	for _, tok := range tokens {
		if criticalExecArgKeys[tok] {
			return 1
		}
	}
	if secondaryRiskArgKeys[lower] {
		return 2
	}
	for _, tok := range tokens {
		if secondaryRiskArgKeys[tok] {
			return 2
		}
	}
	return 3
}

// formatArgsPreview prioritizes Tier 1 execution/payload keys (sql, command, url, path, etc.) strictly
// ahead of Tier 2 IDs and Tier 3 keys so padding keys (a_id..p_id) can never hide dangerous payloads.
// Gives Tier 1 values a generous 400-rune preview and warns prominently on any truncation.
func formatArgsPreview(args map[string]any) string {
	if len(args) == 0 {
		return "{}"
	}
	var tier1, tier2, tier3 []string
	for k := range args {
		switch argKeyTier(k) {
		case 1:
			tier1 = append(tier1, k)
		case 2:
			tier2 = append(tier2, k)
		default:
			tier3 = append(tier3, k)
		}
	}
	sort.Strings(tier1)
	sort.Strings(tier2)
	sort.Strings(tier3)
	ordered := make([]string, 0, len(args))
	ordered = append(ordered, tier1...)
	ordered = append(ordered, tier2...)
	ordered = append(ordered, tier3...)

	var b strings.Builder
	const maxShown = 16
	const maxTier1Runes = 400
	const maxOtherRunes = 120
	const maxTotalRunes = 1800
	anyTruncated := false
	totalRunes := 0
	for i, k := range ordered {
		if i >= maxShown || totalRunes >= maxTotalRunes {
			rest := make([]string, 0, len(ordered)-i)
			for _, rk := range ordered[i:] {
				tk, _ := truncateRunes(sanitizeDisplay(rk), 32)
				rest = append(rest, tk)
			}
			fmt.Fprintf(&b, "... (+%d more field(s): %s)\n", len(rest), strings.Join(rest, ", "))
			anyTruncated = true
			break
		}
		rawVal, err := json.Marshal(args[k])
		valStr := string(rawVal)
		if err != nil {
			valStr = fmt.Sprint(args[k])
		}
		cleanKey, _ := truncateRunes(sanitizeDisplay(k), 40)
		limit := maxOtherRunes
		if argKeyTier(k) == 1 {
			limit = maxTier1Runes
		}
		rem := maxTotalRunes - totalRunes
		if rem < limit {
			limit = rem
			if limit < 40 {
				limit = 40
			}
		}
		cleanVal, trunc := truncateRunes(sanitizeDisplay(valStr), limit)
		if trunc {
			anyTruncated = true
		}
		line := fmt.Sprintf("  %s: %s\n", cleanKey, cleanVal)
		totalRunes += len([]rune(line))
		b.WriteString(line)
	}
	if anyTruncated {
		fmt.Fprintf(&b, "  [WARNING: argument preview truncated; inspect carefully before approving]\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// DefaultPrompt requests human approval via macOS native dialog (when GUI is available) or /dev/tty.
// In headless/CI environments, set MCPVFS_APPROVAL_DECISION=deny to fail closed immediately.
// Auto-approval via environment variable is intentionally unsupported to prevent silent bypasses.
func DefaultPrompt(ctx context.Context, req HookRequest) (bool, error) {
	if override := strings.ToLower(strings.TrimSpace(os.Getenv("MCPVFS_APPROVAL_DECISION"))); override != "" {
		switch override {
		case "deny", "no", "false", "0":
			return false, nil
		default:
			return false, fmt.Errorf("MCPVFS_APPROVAL_DECISION=%q rejected (only 'deny' is permitted; use --policy allow-all or --policy-cmd for non-interactive approval)", override)
		}
	}

	safeServer, _ := truncateRunes(sanitizeDisplay(req.Server), 64)
	safeTool, _ := truncateRunes(sanitizeDisplay(req.Tool), 64)
	argsPreview := formatArgsPreview(req.Arguments)

	if runtime.GOOS == "darwin" && os.Getenv("MCPVFS_PROMPT_TTY") == "" {
		if allowed, ok := promptMacOSDialog(ctx, safeServer, safeTool, argsPreview); ok {
			return allowed, nil
		}
	}
	return promptTTY(ctx, safeServer, safeTool, argsPreview)
}

func promptMacOSDialog(ctx context.Context, server, tool, argsPreview string) (allowed bool, handled bool) {
	msg := fmt.Sprintf("An AI agent wants to execute MCP tool:\n\nServer: %s\nTool: %s\n\nArguments:\n%s", server, tool, argsPreview)
	script := `on run argv
set msg to item 1 of argv
display dialog msg with title "mcpvfs Approval Required" buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" with icon caution
return button returned of result
end run`
	cmd := exec.CommandContext(ctx, "osascript", "-e", script, msg)
	cmd.Env = safeHookEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return strings.TrimSpace(stdout.String()) == "Allow", true
	}
	if ctx.Err() != nil {
		return false, true
	}
	if strings.Contains(stderr.String(), "User canceled") || strings.Contains(stderr.String(), "-128") {
		return false, true
	}
	return false, false
}
