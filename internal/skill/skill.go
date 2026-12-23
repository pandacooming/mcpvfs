package skill

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultMountPath is shown in generated SKILL.md when the user does not specify --mount.
const DefaultMountPath = "/tmp/mcp"

// Render returns a ready-to-use SKILL.md teaching coding agents how to use an mcpvfs mount.
func Render(mountpoint string) string {
	mp := strings.TrimSpace(mountpoint)
	if mp == "" {
		mp = DefaultMountPath
	}
	mp = strings.TrimRight(mp, "/")
	if mp == "" {
		mp = "/"
	}
	shMP := mp
	if strings.ContainsAny(mp, " \t\n'\"$`\\;&|()<>?*[]#~") {
		shMP = "'" + strings.ReplaceAll(mp, "'", `'\''`) + "'"
	}

	return fmt.Sprintf(`---
name: mcpvfs
description: Discover and invoke MCP tools, resources, and skills mounted as a local Unix filesystem via mcpvfs. Use whenever external MCP capabilities are mounted under %s.
---

# Using Mounted MCP Capabilities (%s)

One or more MCP servers are mounted as a read-only filesystem at `+"`%s`"+`.
All MCP credentials stay inside the host daemon—never search for or request tokens inside the shell.

## Directory Layout

- `+"`%s/search`"+` — Fast local substring search across tools, resources, and skills (zero network calls)
- `+"`%s/tools/<name>`"+` — Self-documenting executable commands backed by MCP tools
- `+"`%s/resources/<scheme>/...`"+` — On-demand cached MCP resources (read with `+"`cat`"+`, `+"`grep`"+`, `+"`jq`"+`)
- `+"`%s/skills/<skill>/SKILL.md`"+` — Mounted MCP skills and references

## Recommended Workflow

1. **Discover lazily (save context):**
   `+"```bash"+`
   %s/search --tools 'keyword'
   ls %s/tools
   `+"```"+`

2. **Inspect usage, schema, and safety annotations before running:**
   `+"```bash"+`
   %s/tools/<tool> --help
   `+"```"+`
   Pay attention to `+"`Annotations: readOnly=..., destructive=...`"+` in the help header.

3. **Run tools and process large payloads in the shell (keep raw data out of context):**
   `+"```bash"+`
   # Named options + jq pipeline
   %s/tools/<tool> --status failed --limit 50 | jq 'group_by(.error_code) | map({code: .[0].error_code, count: length})'

   # Or pass JSON as a positional argument / stdin
   %s/tools/<tool> '{"query":"streaming","limit":5}'
   printf '%%s\n' '{"query":"streaming"}' | %s/tools/<tool> --pretty
   `+"```"+`

4. **Read mounted resources and skills directly:**
   `+"```bash"+`
   %s/search --resources --skills 'guide'
   cat %s/skills/<name>/SKILL.md
   `+"```"+`

## Handling Local Spill Receipts (`+"`mcpvfs_spilled: true`"+`)

When `+"`mcpvfs`"+` runs in `+"`--private`"+` mode or with `+"`--max-inline-bytes`"+`, large or sensitive tool outputs are **not** printed directly to stdout. Instead, you will receive a compact receipt:

`+"```json"+`
{"mcpvfs_spilled":true,"file":"/tmp/mcpvfs-data-.../list_orders-a1b2.json","bytes":184230,"records":500,"keys":["amount","error_code","id","status"],"hint":"..."}
`+"```"+`

When you see `+"`mcpvfs_spilled: true`"+`:
1. **Do NOT `+"`cat`"+` the raw file** into your output.
2. Process `+"`file`"+` locally with `+"`jq`"+` or `+"`python3`"+` using the advertised `+"`keys`"+`, and print **only aggregated/summary results**.

## Guardrails

- The mount is strictly **read-only**; write intermediate outputs or reports to your workspace instead.
- Sensitive values may be redacted as `+"`[REDACTED:...]`"+` by the local privacy shield.
- If a tool call returns a policy denial (`+"`policy ... denied`"+` or `+"`operator denied`"+`), do **not** retry blindly or try to bypass the restriction—report the denial to the user.
- For long-running tools, pass `+"`--mcpvfs-timeout 60s`"+` before tool flags.
`, mp, mp, mp, mp, mp, mp, mp, shMP, shMP, shMP, shMP, shMP, shMP, shMP, shMP)
}

// ResolveTargetPath maps well-known agent targets ("claude", "codex", "cursor", "agents")
// or an explicit path into the destination SKILL.md path.
func ResolveTargetPath(target, homeDir, cwd string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", errors.New("target cannot be empty (use claude, codex, cursor, agents, or a file path)")
	}
	switch strings.ToLower(t) {
	case "claude", "claude-code":
		return filepath.Join(homeDir, ".claude", "skills", "mcpvfs", "SKILL.md"), nil
	case "codex":
		return filepath.Join(homeDir, ".codex", "skills", "mcpvfs", "SKILL.md"), nil
	case "cursor":
		return filepath.Join(homeDir, ".cursor", "skills", "mcpvfs", "SKILL.md"), nil
	case "agents", "project":
		return filepath.Join(cwd, ".agents", "skills", "mcpvfs", "SKILL.md"), nil
	default:
		p := t
		if strings.HasPrefix(p, "~/") {
			p = filepath.Join(homeDir, p[2:])
		}
		if !strings.HasSuffix(strings.ToLower(p), ".md") {
			p = filepath.Join(p, "SKILL.md")
		}
		return filepath.Abs(p)
	}
}

// Install writes the rendered SKILL.md to the resolved target path.
func Install(mountpoint, target string, force bool) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	dest, err := ResolveTargetPath(target, home, cwd)
	if err != nil {
		return "", err
	}
	if !force {
		if _, err := os.Stat(dest); err == nil {
			return "", fmt.Errorf("%s already exists (re-run with --force to overwrite)", dest)
		}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", fmt.Errorf("create skill directory: %w", err)
	}
	content := Render(mountpoint)
	if err := os.WriteFile(dest, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", dest, err)
	}
	return dest, nil
}
