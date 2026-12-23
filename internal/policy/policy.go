package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync"
	"time"
)

// Annotations mirrors MCP ToolAnnotations hints.
type Annotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Config configures tool filtering, built-in safety presets, call-time policy hooks, and JSONL audit logging.
type Config struct {
	AllowPatterns []string
	DenyPatterns  []string
	Preset        Preset
	PolicyCmd     string
	AuditLogPath  string
	Prompter      Prompter // optional override for tests
}

// Engine enforces visibility filtering, invocation hooks, and audit logging.
type Engine struct {
	allow     []string
	deny      []string
	preset    Preset
	policyCmd string
	prompter  Prompter

	promptSem    chan struct{}
	mu           sync.Mutex
	auditFile    *os.File
	auditErrWarn bool
}

// HookRequest is sent as JSON on stdin to --policy-cmd before executing a tool.
type HookRequest struct {
	Server      string         `json:"server"`
	Tool        string         `json:"tool"`
	Arguments   map[string]any `json:"arguments"`
	Annotations *Annotations   `json:"annotations,omitempty"`
}

// AuditEntry is written as a single JSON line to the audit log.
type AuditEntry struct {
	Timestamp  string `json:"ts"`
	Server     string `json:"server"`
	Tool       string `json:"tool"`
	Decision   string `json:"decision"` // "allow" | "deny"
	Reason     string `json:"reason,omitempty"`
	Success    bool   `json:"success"`
	Spilled    bool   `json:"spilled,omitempty"`
	Redacted   int    `json:"redacted,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

func New(cfg Config) (*Engine, error) {
	// Fail fast on malformed globs instead of silently failing open at runtime.
	for _, pat := range cfg.AllowPatterns {
		if err := validateGlob(pat); err != nil {
			return nil, fmt.Errorf("invalid --allow pattern %q: %w", pat, err)
		}
	}
	for _, pat := range cfg.DenyPatterns {
		if err := validateGlob(pat); err != nil {
			return nil, fmt.Errorf("invalid --deny pattern %q: %w", pat, err)
		}
	}

	e := &Engine{
		allow:     cfg.AllowPatterns,
		deny:      cfg.DenyPatterns,
		preset:    cfg.Preset,
		policyCmd: strings.TrimSpace(cfg.PolicyCmd),
		prompter:  cfg.Prompter,
		promptSem: make(chan struct{}, 1),
	}
	if cfg.AuditLogPath != "" {
		if fi, err := os.Lstat(cfg.AuditLogPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to open symlink as audit log: %q", cfg.AuditLogPath)
		}
		f, err := openAuditFile(cfg.AuditLogPath)
		if err != nil {
			return nil, fmt.Errorf("open audit log %q: %w", cfg.AuditLogPath, err)
		}
		_ = f.Chmod(0o600)
		e.auditFile = f
	}
	return e, nil
}

func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.auditFile != nil {
		err := e.auditFile.Close()
		e.auditFile = nil
		return err
	}
	return nil
}

// ToolAllowed checks whether a tool should be exposed and callable under allow/deny rules.
// Patterns can match either the bare tool name ("delete_*") or "server:tool" ("prod:delete_*").
func (e *Engine) ToolAllowed(server, tool string) bool {
	if e == nil {
		return true
	}
	qualified := server + ":" + tool
	if len(e.allow) > 0 {
		matched := false
		for _, pat := range e.allow {
			if matchPattern(pat, tool) || matchPattern(pat, qualified) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, pat := range e.deny {
		if matchPattern(pat, tool) || matchPattern(pat, qualified) {
			return false
		}
	}
	return true
}

func validateGlob(pattern string) error {
	normPat := strings.ReplaceAll(pattern, "/", "\x1f")
	_, err := path.Match(normPat, "")
	return err
}

// matchPattern matches globs across '/' as well so namespaced tools like "github/delete_repo" cannot bypass --deny.
func matchPattern(pattern, target string) bool {
	normPat := strings.ReplaceAll(pattern, "/", "\x1f")
	normTarget := strings.ReplaceAll(target, "/", "\x1f")
	ok, err := path.Match(normPat, normTarget)
	if err != nil {
		return pattern == target
	}
	return ok
}

var safeHookEnvKeys = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM",
}

func safeHookEnv() []string {
	env := make([]string, 0, len(safeHookEnvKeys))
	for _, k := range safeHookEnvKeys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = l.buf.Write(p)
	}
	return origLen, nil
}

// Authorize checks static allow/deny rules, non-interactive presets, --policy-cmd hook,
// and finally interactive human approval prompts (so automated denies never cause prompt fatigue).
func (e *Engine) Authorize(ctx context.Context, req HookRequest) error {
	if e == nil {
		return nil
	}
	if !e.ToolAllowed(req.Server, req.Tool) {
		return fmt.Errorf("tool %s:%s blocked by allow/deny policy", req.Server, req.Tool)
	}
	if e.preset == PresetReadOnly || e.preset == PresetDenyDestructive {
		if err := e.evaluatePreset(ctx, req); err != nil {
			return err
		}
	}
	if e.policyCmd != "" {
		payload, err := json.Marshal(req)
		if err != nil {
			return fmt.Errorf("encode policy hook payload: %w", err)
		}
		cmd := exec.Command("/bin/sh", "-c", e.policyCmd)
		cmd.Env = safeHookEnv()
		cmd.Stdin = bytes.NewReader(payload)
		stderr := &limitedBuffer{max: 64 * 1024}
		cmd.Stderr = stderr
		if err := runHookCommand(ctx, cmd); err != nil {
			reason := strings.TrimSpace(stderr.buf.String())
			if reason == "" {
				reason = err.Error()
			}
			return fmt.Errorf("policy hook denied %s:%s: %s", req.Server, req.Tool, reason)
		}
	}
	if e.preset == PresetPromptDestructive || e.preset == PresetPromptAll {
		return e.evaluatePreset(ctx, req)
	}
	return nil
}

// RecordAudit writes an audit entry if an audit log is configured.
func (e *Engine) RecordAudit(entry AuditEntry) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.auditFile == nil {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	if _, err := e.auditFile.Write(line); err != nil {
		if !e.auditErrWarn {
			e.auditErrWarn = true
			fmt.Fprintf(os.Stderr, "mcpvfs: warning: failed to write audit log entry: %v\n", err)
		}
	} else {
		e.auditErrWarn = false
	}
}
