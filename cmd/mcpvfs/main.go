package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pandacooming/mcpvfs/internal/config"
	"github.com/pandacooming/mcpvfs/internal/guard"
	"github.com/pandacooming/mcpvfs/internal/mcpclient"
	"github.com/pandacooming/mcpvfs/internal/mount"
	"github.com/pandacooming/mcpvfs/internal/policy"
	"github.com/pandacooming/mcpvfs/internal/rpc"
	"github.com/pandacooming/mcpvfs/internal/script"
	"github.com/pandacooming/mcpvfs/internal/skill"
	"github.com/pandacooming/mcpvfs/internal/vfs"
)

// Set at build time via -ldflags "-X main.version=..." (goreleaser injects
// the release version). The default stays "dev" so binaries built without
// ldflags, e.g. via go install, fall back to the embedded module version
// instead of reporting a stale hardcoded release.
var version = "dev"

// resolveVersion picks the version to report: a goreleaser-injected value
// wins, then the main module version from the build info (present for
// go install module@version builds), then "dev" for local builds. This
// mirrors the clientInfo version logic in internal/mcpclient.
func resolveVersion(injected, moduleVersion string) string {
	if injected != "" && injected != "dev" {
		return injected
	}
	if moduleVersion != "" && moduleVersion != "(devel)" {
		return moduleVersion
	}
	return "dev"
}

// currentVersion reports the version of this binary.
func currentVersion() string {
	moduleVersion := ""
	if info, ok := debug.ReadBuildInfo(); ok {
		moduleVersion = info.Main.Version
	}
	return resolveVersion(version, moduleVersion)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "mount":
		err = cmdMount(os.Args[2:])
	case "unmount":
		err = cmdUnmount(os.Args[2:])
	case "invoke":
		err = cmdInvoke(os.Args[2:])
	case "search":
		err = cmdSearch(os.Args[2:])
	case "skill":
		err = cmdSkill(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("mcpvfs %s\n", currentVersion())
		return
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "mcpvfs: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		var exitErr *exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintln(os.Stderr, exitErr.msg)
			}
			os.Exit(exitErr.code)
		}
		fmt.Fprintf(os.Stderr, "mcpvfs: %v\n", err)
		os.Exit(1)
	}
}

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

func printUsage() {
	fmt.Print(`mcpvfs - Mount MCP servers as a read-only local filesystem (macOS driverless NFSv3, Linux, & DirMode)

Usage:
  mcpvfs mount [options] <uri> <mountpoint> [-- <stdio-command> <args...>]
  mcpvfs mount [options] <mountpoint> --server <name> <uri> [--command <cmd> <args...>]...
  mcpvfs mount [options] --from <claude|cursor|auto|path/to/mcp.json> <mountpoint>
  mcpvfs unmount <mountpoint>
  mcpvfs skill [--mount <path>]
  mcpvfs skill install [--mount <path>] --target <claude|codex|cursor|agents|path> [--force]
  mcpvfs version

Mount Options:
  --private                 Local Privacy Shield: enables --redact, --redact-spilled, --max-inline-bytes 2048, and --policy prompt-destructive
  --redact                  Redact PII (email/phone/card/SSN) and secrets (API keys/JWT/DB URLs/sensitive keys) in inline outputs, errors & resources
  --redact-spilled          Redact data written into local spill files (enabled by default under --private)
  --raw-spill               Opt out of redacting local spill files under --private (keeps raw data on 0600 local disk)
  --redact-pattern <K=RE>   Add a custom redaction regex rule (repeatable, e.g. 'EMP_ID=EMP-[0-9]{6}')
  --max-inline-bytes <N>    Spill tool outputs larger than N bytes to a private local file; return only a compact receipt
  --spill-dir <dir>         Directory for locally spilled tool outputs (auto-wiped on unmount unless --keep-spill)
  --spill-always <glob>     Always spill matching tools to local disk regardless of size (repeatable, e.g. 'list_*')
  --keep-spill              Keep locally spilled files on disk after unmount
  --no-spill-reap           Do not reap stale managed spill dirs left by a crashed/SIGKILLed mcpvfs at mount startup
  --allow <glob>            Only expose/allow matching tools (repeatable, e.g. 'list_*' or 'prod:read_*')
  --deny <glob>             Hide and block matching tools (repeatable, e.g. '*delete*')
  --policy <preset>         Built-in safety preset: read-only, deny-destructive, prompt-destructive, prompt-all
  --policy-cmd <cmd>        Run shell hook before each tool call (receives JSON on stdin; nonzero denies)
  --audit-log <path>        Append JSONL invocation audit records to path
  --timeout <duration>      Default MCP request timeout (default 30s)
  --bearer-token-env <var>  Read HTTP Bearer token from environment variable (single-server mode)
  --env-from <[SRV:]VAR>    Forward an existing parent env var by name to a stdio MCP server (use SRV:VAR in multi-server mode)
  --env <[SRV:]KEY=VAL>     Explicitly pass an env var to a stdio MCP server (avoid for secrets; prefer --env-from)
  --deny-resources          Hide and block non-skill MCP resources/ reads
  --max-resource-bytes <N>  Reject mounted resource reads larger than N bytes (default 256 KiB under --private)
  --partial                 Continue mounting if one of multiple servers fails to connect
  --backend <mode>          Mount backend: auto (default), nfs (macOS), fuse (Linux), dir
  --dir-mode                Shorthand for --backend dir (materialize files without OS mounts)
  --from <source>           Import servers from claude, cursor, auto, or a JSON config file

Examples:
  # Mount a public Streamable HTTP MCP server on macOS (zero drivers, no sudo):
  mcpvfs mount https://developers.openai.com/mcp /tmp/openai-docs

  # Mount a local stdio MCP server with tool policy filtering:
  mcpvfs mount --deny 'delete_*' --audit-log /tmp/mcp.jsonl stdio:// /tmp/demo -- python3 testdata/mock_mcp.py

  # Local Privacy Shield: redact PII/secrets, auto-spill large data locally, prompt on destructive calls:
  mcpvfs mount --private --from auto --partial /tmp/my-mcp

  # Install the companion SKILL.md for Claude Code / Codex / Cursor:
  mcpvfs skill install --mount /tmp/my-mcp --target claude
`)
}

type mountArgs struct {
	specs             []mcpclient.ServerSpec
	mountpoint        string
	allow             []string
	deny              []string
	policyPreset      policy.Preset
	policySet         bool
	policyCmd         string
	auditLog          string
	privateMode       bool
	redact            bool
	redactSpilled     bool
	rawSpill          bool
	redactPatterns    []guard.PatternRule
	maxInlineBytes    int
	maxInlineSet      bool
	spillDir          string
	spillAlways       []string
	keepSpill         bool
	noSpillReap       bool
	timeout           time.Duration
	allowPartialMount bool
	denyResources     bool
	maxResourceBytes  int
	maxResourceSet    bool
	backend           mount.Backend
	fromSource        string
	bearerTokenEnv    string
	extraEnv          map[string]string
	scopedEnv         map[string]map[string]string
}

func parseMountArgs(args []string) (mountArgs, error) {
	out := mountArgs{timeout: 30 * time.Second}

	var positional []string
	var trailingCmd []string
	hasNamedServers := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			trailingCmd = append(trailingCmd, args[i+1:]...)
			break
		}
		if arg == "--help" || arg == "-h" {
			printUsage()
			os.Exit(0)
		}
		if arg == "--server" {
			hasNamedServers = true
			if i+2 >= len(args) {
				return out, errors.New("--server requires NAME and URI")
			}
			spec := mcpclient.ServerSpec{
				Name:           args[i+1],
				URI:            args[i+2],
				RequestTimeout: out.timeout,
			}
			i += 2
			// Parse server-scoped options until next --server or --
			for i+1 < len(args) {
				next := args[i+1]
				if next == "--server" || next == "--" {
					break
				}
				if next == "--bearer-token-env" || strings.HasPrefix(next, "--bearer-token-env=") {
					var envName string
					if strings.HasPrefix(next, "--bearer-token-env=") {
						envName = strings.TrimPrefix(next, "--bearer-token-env=")
						i++
					} else {
						if i+2 >= len(args) {
							return out, errors.New("--bearer-token-env requires VAR")
						}
						envName = args[i+2]
						i += 2
					}
					val, ok := os.LookupEnv(envName)
					if !ok {
						return out, fmt.Errorf("environment variable %q for --bearer-token-env is not set", envName)
					}
					spec.BearerToken = val
					continue
				}
				if next == "--env-from" || strings.HasPrefix(next, "--env-from=") {
					var envName string
					if strings.HasPrefix(next, "--env-from=") {
						envName = strings.TrimPrefix(next, "--env-from=")
						i++
					} else {
						if i+2 >= len(args) {
							return out, errors.New("--env-from requires VAR")
						}
						envName = args[i+2]
						i += 2
					}
					val, ok := os.LookupEnv(envName)
					if !ok {
						return out, fmt.Errorf("environment variable %q for --env-from is not set", envName)
					}
					if spec.Env == nil {
						spec.Env = make(map[string]string)
					}
					spec.Env[envName] = val
					continue
				}
				if next == "--env" || strings.HasPrefix(next, "--env=") {
					var kv string
					if strings.HasPrefix(next, "--env=") {
						kv = strings.TrimPrefix(next, "--env=")
						i++
					} else {
						if i+2 >= len(args) {
							return out, errors.New("--env requires KEY=VAL")
						}
						kv = args[i+2]
						i += 2
					}
					eq := strings.IndexByte(kv, '=')
					if eq <= 0 {
						return out, fmt.Errorf("invalid --env %q (expected KEY=VAL)", kv)
					}
					if spec.Env == nil {
						spec.Env = make(map[string]string)
					}
					spec.Env[kv[:eq]] = kv[eq+1:]
					continue
				}
				if next == "--command" {
					i++
					for i+1 < len(args) && args[i+1] != "--server" && args[i+1] != "--" {
						cand := args[i+1]
						if isMcpvfsMountFlag(cand) {
							return out, fmt.Errorf("mcpvfs option %q placed after --command for server %q would be swallowed by the subprocess; place global options before --server or terminate --command with '--'", cand, spec.Name)
						}
						i++
						spec.Command = append(spec.Command, args[i])
					}
					if len(spec.Command) == 0 {
						return out, fmt.Errorf("--command for server %q requires a command", spec.Name)
					}
					break
				}
				break
			}
			out.specs = append(out.specs, spec)
			continue
		}

		if strings.HasPrefix(arg, "--") {
			key := arg
			var val string
			hasEq := false
			if eq := strings.IndexByte(arg, '='); eq != -1 {
				key = arg[:eq]
				val = arg[eq+1:]
				hasEq = true
			}
			needVal := func() (string, error) {
				if hasEq {
					return val, nil
				}
				if i+1 >= len(args) {
					return "", fmt.Errorf("%s requires a value", key)
				}
				i++
				return args[i], nil
			}
			switch key {
			case "--private":
				out.privateMode = true
			case "--redact":
				out.redact = true
			case "--redact-spilled":
				out.redactSpilled = true
			case "--raw-spill":
				out.rawSpill = true
			case "--redact-pattern":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				rule, err := guard.ParsePattern(v)
				if err != nil {
					return out, err
				}
				out.redactPatterns = append(out.redactPatterns, rule)
			case "--max-inline-bytes":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				n, err := strconv.Atoi(v)
				if err != nil || n < 0 {
					return out, fmt.Errorf("invalid --max-inline-bytes %q (expected non-negative integer)", v)
				}
				out.maxInlineBytes = n
				out.maxInlineSet = true
			case "--spill-dir":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.spillDir = v
			case "--spill-always":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.spillAlways = append(out.spillAlways, v)
			case "--keep-spill":
				out.keepSpill = true
			case "--no-spill-reap":
				out.noSpillReap = true
			case "--allow":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.allow = append(out.allow, v)
			case "--deny":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.deny = append(out.deny, v)
			case "--policy":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				preset, err := policy.ParsePreset(v)
				if err != nil {
					return out, err
				}
				out.policyPreset = preset
				out.policySet = true
			case "--policy-cmd":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.policyCmd = v
			case "--audit-log":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.auditLog = v
			case "--timeout":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				d, err := time.ParseDuration(v)
				if err != nil || d <= 0 {
					return out, fmt.Errorf("invalid --timeout %q (expected positive duration, e.g. 30s)", v)
				}
				out.timeout = d
			case "--bearer-token-env":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.bearerTokenEnv = v
			case "--env-from":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				srvScope, varName, hasScope := strings.Cut(v, ":")
				if hasScope {
					if srvScope == "" || varName == "" {
						return out, fmt.Errorf("invalid --env-from %q (expected VAR or SERVER:VAR)", v)
					}
				} else {
					varName = v
					if varName == "" {
						return out, errors.New("--env-from requires a variable name")
					}
				}
				val, ok := os.LookupEnv(varName)
				if !ok {
					return out, fmt.Errorf("environment variable %q for --env-from is not set", varName)
				}
				if hasScope {
					if out.scopedEnv == nil {
						out.scopedEnv = make(map[string]map[string]string)
					}
					if out.scopedEnv[srvScope] == nil {
						out.scopedEnv[srvScope] = make(map[string]string)
					}
					out.scopedEnv[srvScope][varName] = val
				} else {
					if out.extraEnv == nil {
						out.extraEnv = make(map[string]string)
					}
					out.extraEnv[varName] = val
				}
			case "--env":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				eq := strings.IndexByte(v, '=')
				if eq <= 0 {
					return out, fmt.Errorf("invalid --env %q (expected KEY=VAL or SERVER:KEY=VAL)", v)
				}
				lhs, val := v[:eq], v[eq+1:]
				if srvScope, keyName, hasScope := strings.Cut(lhs, ":"); hasScope {
					if srvScope == "" || keyName == "" {
						return out, fmt.Errorf("invalid --env %q (expected KEY=VAL or SERVER:KEY=VAL)", v)
					}
					if out.scopedEnv == nil {
						out.scopedEnv = make(map[string]map[string]string)
					}
					if out.scopedEnv[srvScope] == nil {
						out.scopedEnv[srvScope] = make(map[string]string)
					}
					out.scopedEnv[srvScope][keyName] = val
				} else {
					if out.extraEnv == nil {
						out.extraEnv = make(map[string]string)
					}
					out.extraEnv[lhs] = val
				}
			case "--deny-resources":
				out.denyResources = true
			case "--max-resource-bytes":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				n, err := strconv.Atoi(v)
				if err != nil || n < 0 {
					return out, fmt.Errorf("invalid --max-resource-bytes %q (expected non-negative integer)", v)
				}
				out.maxResourceBytes = n
				out.maxResourceSet = true
			case "--from":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				out.fromSource = v
			case "--partial":
				out.allowPartialMount = true
			case "--backend":
				v, err := needVal()
				if err != nil {
					return out, err
				}
				b, err := mount.ParseBackend(v)
				if err != nil {
					return out, err
				}
				out.backend = b
			case "--dir-mode":
				out.backend = mount.BackendDir
			default:
				return out, fmt.Errorf("unknown mount option %q", key)
			}
			continue
		}
		positional = append(positional, arg)
	}

	if out.redactSpilled && out.rawSpill {
		return out, errors.New("--redact-spilled and --raw-spill cannot be used together")
	}
	if out.redactSpilled {
		out.redact = true
	}
	if out.privateMode {
		out.redact = true
		if !out.rawSpill {
			out.redactSpilled = true
		}
		if !out.maxInlineSet {
			out.maxInlineBytes = 2048
		}
		if !out.maxResourceSet {
			out.maxResourceBytes = 256 * 1024
		}
		if !out.policySet {
			out.policyPreset = policy.PresetPromptDestructive
		}
	}

	applyEnvToSpecs := func(specs []mcpclient.ServerSpec) error {
		if len(out.extraEnv) > 0 && len(specs) > 1 {
			return errors.New("unscoped --env / --env-from cannot be used with multiple servers (use --env-from SERVER:VAR or pass --env-from after --server NAME URI)")
		}
		known := make(map[string]bool, len(specs))
		for i := range specs {
			known[specs[i].Name] = true
			if len(out.extraEnv) > 0 && len(specs) == 1 {
				if specs[i].Env == nil {
					specs[i].Env = make(map[string]string, len(out.extraEnv))
				}
				for k, v := range out.extraEnv {
					if _, exists := specs[i].Env[k]; !exists {
						specs[i].Env[k] = v
					}
				}
			}
			if scoped, ok := out.scopedEnv[specs[i].Name]; ok {
				if specs[i].Env == nil {
					specs[i].Env = make(map[string]string, len(scoped))
				}
				for k, v := range scoped {
					specs[i].Env[k] = v
				}
			}
		}
		for srvScope := range out.scopedEnv {
			if !known[srvScope] {
				return fmt.Errorf("unknown server %q in scoped --env / --env-from", srvScope)
			}
		}
		return nil
	}

	if out.fromSource != "" {
		if out.bearerTokenEnv != "" {
			return out, errors.New("global --bearer-token-env cannot be used with --from (configure headers in mcp.json or pass --bearer-token-env after --server NAME URI)")
		}
		if len(positional) != 1 {
			return out, errors.New("with --from, pass exactly one positional argument: <mountpoint>")
		}
		out.mountpoint = positional[0]
		loaded, files, err := config.Discover(out.fromSource)
		if err != nil {
			return out, err
		}
		fmt.Fprintf(os.Stderr, "mcpvfs: imported %d server(s) from %s\n", len(loaded), strings.Join(files, ", "))
		out.specs = append(out.specs, loaded...)
		for i := range out.specs {
			out.specs[i].RequestTimeout = out.timeout
		}
		if err := applyEnvToSpecs(out.specs); err != nil {
			return out, err
		}
		return out, nil
	}

	if hasNamedServers {
		if out.bearerTokenEnv != "" {
			return out, errors.New("global --bearer-token-env cannot be used with --server (pass --bearer-token-env VAR right after --server NAME URI)")
		}
		if len(positional) != 1 {
			return out, errors.New("with --server, pass exactly one positional argument: <mountpoint>")
		}
		out.mountpoint = positional[0]
		for i := range out.specs {
			out.specs[i].RequestTimeout = out.timeout
		}
		if err := applyEnvToSpecs(out.specs); err != nil {
			return out, err
		}
		return out, nil
	}

	if len(positional) != 2 {
		return out, errors.New("expected <uri> <mountpoint> (or use --server / --from)")
	}
	token := os.Getenv("MCPVFS_BEARER_TOKEN")
	if out.bearerTokenEnv != "" {
		val, ok := os.LookupEnv(out.bearerTokenEnv)
		if !ok {
			return out, fmt.Errorf("environment variable %q for --bearer-token-env is not set", out.bearerTokenEnv)
		}
		token = val
	}
	out.specs = []mcpclient.ServerSpec{{
		Name:           "default",
		URI:            positional[0],
		Command:        trailingCmd,
		Env:            out.extraEnv,
		BearerToken:    token,
		RequestTimeout: out.timeout,
	}}
	if err := applyEnvToSpecs(out.specs); err != nil {
		return out, err
	}
	out.mountpoint = positional[1]
	return out, nil
}

// canonicalPath resolves symlinks on the deepest existing ancestor of absPath so that
// non-existent nested paths (e.g. /tmp/work/demo on macOS before mkdir) produce the exact
// same canonical path before and after directory creation.
func canonicalPath(absPath string) string {
	cur := filepath.Clean(absPath)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
}

func socketPathForMount(absMount string) string {
	canonical := canonicalPath(absMount)
	sum := sha256.Sum256([]byte(canonical))
	sockName := fmt.Sprintf("m-%s.sock", hex.EncodeToString(sum[:8]))
	// On Linux, prefer private per-user XDG_RUNTIME_DIR when available and within sun_path limits.
	if runtime.GOOS == "linux" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			cand := filepath.Join(xdg, "mcpvfs", sockName)
			if len(cand) <= 96 {
				if fi, err := os.Stat(xdg); err == nil && fi.IsDir() {
					return cand
				}
			}
		}
	}
	sockDir := filepath.Join("/tmp", fmt.Sprintf("mcpvfs-%d", os.Getuid()))
	return filepath.Join(sockDir, sockName)
}

func isMcpvfsMountFlag(arg string) bool {
	key := arg
	if eq := strings.IndexByte(arg, '='); eq != -1 {
		key = arg[:eq]
	}
	switch key {
	case "--private", "--redact", "--redact-spilled", "--raw-spill", "--redact-pattern",
		"--max-inline-bytes", "--spill-dir", "--spill-always", "--keep-spill", "--no-spill-reap",
		"--allow", "--deny", "--policy", "--policy-cmd", "--audit-log",
		"--deny-resources", "--max-resource-bytes", "--from", "--partial",
		"--backend", "--dir-mode", "--bearer-token-env", "--env-from":
		return true
	}
	return false
}

func cmdMount(args []string) error {
	cfg, err := parseMountArgs(args)
	if err != nil {
		return err
	}

	// Reap managed spill dirs left by a crashed/SIGKILLed mcpvfs before
	// creating this mount's guard, whether or not this mount spills.
	// Only dirs proven to be mcpvfs-created and owner-dead are removed;
	// failures warn but never block startup.
	if !cfg.noSpillReap {
		guard.ReapStaleSpillDirs(os.TempDir(), os.Stderr)
	}

	helperBin, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve own executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(helperBin); err == nil {
		helperBin = resolved
	}

	pol, err := policy.New(policy.Config{
		AllowPatterns: cfg.allow,
		DenyPatterns:  cfg.deny,
		Preset:        cfg.policyPreset,
		PolicyCmd:     cfg.policyCmd,
		AuditLogPath:  cfg.auditLog,
	})
	if err != nil {
		return err
	}

	dataGuard, err := guard.New(guard.Config{
		Redact:          cfg.redact,
		RedactSpilled:   cfg.redactSpilled,
		CustomPatterns:  cfg.redactPatterns,
		MaxInlineBytes:  cfg.maxInlineBytes,
		SpillDir:        cfg.spillDir,
		KeepSpillOnExit: cfg.keepSpill,
		SpillAlways:     cfg.spillAlways,
	})
	if err != nil {
		_ = pol.Close()
		return err
	}

	absMount, err := filepath.Abs(cfg.mountpoint)
	if err != nil {
		_ = dataGuard.Close()
		_ = pol.Close()
		return err
	}
	sockPath := socketPathForMount(absMount)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Connect VFS BEFORE starting RPC server so handler never races with v initialization.
	connectCtx, connectCancel := context.WithTimeout(ctx, cfg.timeout)
	v, err := vfs.New(connectCtx, cfg.specs, vfs.Options{
		HelperBin:         helperBin,
		SocketPath:        sockPath,
		Policy:            pol,
		Guard:             dataGuard,
		AllowPartialMount: cfg.allowPartialMount,
		DenyResources:     cfg.denyResources,
		MaxResourceBytes:  cfg.maxResourceBytes,
	})
	connectCancel()
	if err != nil {
		_ = dataGuard.Close()
		_ = pol.Close()
		return err
	}

	rpcSrv, err := rpc.Start(ctx, sockPath, func(callCtx context.Context, req rpc.InvokeRequest) rpc.InvokeResponse {
		return v.Invoke(callCtx, req)
	}, cancel)
	if err != nil {
		v.Close()
		_ = dataGuard.Close()
		_ = pol.Close()
		return err
	}

	// Exact LIFO shutdown sequence (eliminates spill-after-wipe race and premature socket unlink):
	//   1. m.Close()               (unmount filesystem)
	//   2. rpcSrv.ShutdownServer() (stop accepting & drain all in-flight /invoke calls)
	//   3. dataGuard.Close()       (mark closed & wipe all spilled files cleanly)
	//   4. v.Close()               (terminate all stdio process groups concurrently)
	//   5. pol.Close()             (flush & close audit log)
	//   6. rpcSrv.RemoveSocket()   (unlink UDS LAST so `mcpvfs unmount` returns only when 100% clean)
	defer func() {
		_ = pol.Close()
		_ = rpcSrv.RemoveSocket()
	}()
	defer v.Close()
	defer dataGuard.Close()
	defer rpcSrv.ShutdownServer()

	m, err := mount.Start(ctx, v, absMount, cfg.backend)
	if err != nil {
		return err
	}
	defer m.Close()

	servers, tools, resources := v.Summary()
	fmt.Fprintf(os.Stderr, "mcpvfs: mounted %s [%s]\n", m.Mountpoint, m.Label)
	if cfg.redact || dataGuard.SpillActive() || cfg.policyPreset != policy.PresetNone {
		var shields []string
		if cfg.redact {
			if cfg.redactSpilled {
				shields = append(shields, "redact=on+spilled")
			} else {
				shields = append(shields, "redact=on")
			}
		}
		if dataGuard.SpillActive() {
			shields = append(shields, fmt.Sprintf("spill>%dB -> %s", cfg.maxInlineBytes, dataGuard.SpillDir()))
		}
		if cfg.policyPreset != policy.PresetNone {
			shields = append(shields, "policy="+string(cfg.policyPreset))
		}
		fmt.Fprintf(os.Stderr, "mcpvfs: local privacy shield active (%s)\n", strings.Join(shields, ", "))
	}
	fmt.Fprintf(os.Stderr, "mcpvfs: %d server(s), %d tool(s), %d resource(s) ready. Press Ctrl+C to unmount.\n", servers, tools, resources)

	select {
	case <-ctx.Done():
		// Restore default OS signal handling immediately so a second Ctrl+C can force-exit if needed.
		cancel()
		fmt.Fprintln(os.Stderr, "\nmcpvfs: unmounting...")
	case serr := <-m.ServeErr():
		if ctx.Err() == nil {
			cancel()
			if serr != nil {
				fmt.Fprintf(os.Stderr, "\nmcpvfs: mount server exited unexpectedly: %v\n", serr)
				return serr
			}
			fmt.Fprintln(os.Stderr, "\nmcpvfs: mount detached externally; cleaning up...")
		}
	}
	return nil
}

func cmdUnmount(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: mcpvfs unmount <mountpoint>")
	}
	absMount, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	sockPath := socketPathForMount(absMount)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := rpc.Shutdown(ctx, sockPath); err == nil {
		// Wait up to 20s for unmount (incl. force/lazy fallback) + RPC drain + spill wipe + child termination + audit flush.
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, serr := os.Stat(sockPath); os.IsNotExist(serr) {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !mount.CleanDirMode(absMount) {
			_ = mount.Unmount(absMount)
		}
		return fmt.Errorf("daemon for %s did not finish shutdown within 20s", absMount)
	}
	// Daemon not reachable via UDS; clean up stale --dir-mode mount or fall back to OS unmount.
	if mount.CleanDirMode(absMount) {
		return nil
	}
	return mount.Unmount(absMount)
}

func cmdInvoke(args []string) error {
	var socketPath, server, tool string
	var pretty bool
	var timeout time.Duration
	var rawJSON string
	var hasRawJSON bool
	var stdinMode string
	var fields []string

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--socket":
			i++
			if i >= len(args) {
				return errors.New("--socket requires a path")
			}
			socketPath = args[i]
		case "--server":
			i++
			if i >= len(args) {
				return errors.New("--server requires a name")
			}
			server = args[i]
		case "--tool":
			i++
			if i >= len(args) {
				return errors.New("--tool requires a name")
			}
			tool = args[i]
		case "--pretty":
			pretty = true
		case "--timeout":
			i++
			if i >= len(args) {
				return errors.New("--timeout requires a duration")
			}
			d, err := time.ParseDuration(args[i])
			if err != nil || d <= 0 {
				return fmt.Errorf("invalid --timeout %q (expected positive duration)", args[i])
			}
			timeout = d
		case "--json":
			i++
			if i >= len(args) {
				return errors.New("--json requires a JSON object")
			}
			rawJSON = args[i]
			hasRawJSON = true
		case "-", "--stdin-or-empty":
			stdinMode = args[i]
		case "--fields":
			fields = args[i+1:]
			i = len(args)
		default:
			return fmt.Errorf("unknown invoke flag %q", args[i])
		}
	}
	if socketPath == "" || server == "" || tool == "" {
		return errors.New("invoke requires --socket, --server, and --tool")
	}

	toolArgs := make(map[string]any)
	switch {
	case len(fields) > 0:
		if len(fields)%3 != 0 {
			return errors.New("--fields expects triplets of <name> <type> <value>")
		}
		for i := 0; i < len(fields); i += 3 {
			val, err := parseTypedValue(fields[i], fields[i+1], fields[i+2])
			if err != nil {
				return err
			}
			toolArgs[fields[i]] = val
		}
	case hasRawJSON:
		if strings.TrimSpace(rawJSON) == "" {
			return errors.New("invalid JSON argument: empty string")
		}
		if err := decodeJSONUseNumber([]byte(rawJSON), &toolArgs); err != nil {
			return fmt.Errorf("invalid JSON argument: %w", err)
		}
	case stdinMode != "":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 16*1024*1024))
		if err != nil {
			return fmt.Errorf("read stdin: %w", err)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			if stdinMode == "-" {
				return errors.New("expected a JSON object on stdin (got empty input)")
			}
		} else {
			if err := decodeJSONUseNumber(trimmed, &toolArgs); err != nil {
				return fmt.Errorf("invalid JSON on stdin: %w", err)
			}
		}
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout+2*time.Second)
		defer cancel()
	}

	resp, err := rpc.Invoke(ctx, socketPath, rpc.InvokeRequest{
		Server:    server,
		Tool:      tool,
		Arguments: toolArgs,
		TimeoutMs: timeout.Milliseconds(),
	})
	if err != nil {
		return err
	}

	switch resp.Status {
	case "text":
		_, _ = io.WriteString(os.Stdout, resp.Text)
		return nil
	case "json":
		return writeJSONOutput(os.Stdout, resp.Body, pretty)
	default:
		if len(resp.Body) > 0 {
			_ = writeJSONOutput(os.Stderr, resp.Body, pretty)
			return &exitCodeError{code: 1}
		}
		return &exitCodeError{code: 1, msg: "mcpvfs: " + resp.Error}
	}
}

func parseTypedValue(name, typ, raw string) (any, error) {
	switch typ {
	case "string":
		return raw, nil
	case "integer":
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("--%s expects an integer, got %q", name, raw)
		}
		return v, nil
	case "number":
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("--%s expects a number, got %q", name, raw)
		}
		return v, nil
	case "boolean":
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("--%s expects true or false, got %q", name, raw)
		}
		return v, nil
	case "array", "object":
		var v any
		if err := decodeJSONUseNumber([]byte(raw), &v); err != nil {
			return nil, fmt.Errorf("--%s expects valid JSON %s: %w", name, typ, err)
		}
		return v, nil
	default:
		// "any" or union types: parse valid JSON if possible, otherwise keep as string.
		var v any
		if err := decodeJSONUseNumber([]byte(raw), &v); err == nil {
			return v, nil
		}
		return raw, nil
	}
}

// decodeJSONUseNumber preserves exact 64-bit integer precision (e.g. Snowflake IDs > 2^53)
// instead of losing precision through float64.
func decodeJSONUseNumber(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data after JSON value")
	}
	return nil
}

func writeJSONOutput(w io.Writer, raw json.RawMessage, pretty bool) error {
	var buf bytes.Buffer
	if pretty {
		if err := json.Indent(&buf, raw, "", "  "); err != nil {
			buf.Write(raw)
		}
	} else {
		if err := json.Compact(&buf, raw); err != nil {
			buf.Write(raw)
		}
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

func cmdSearch(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: search [--tools] [--resources] [--skills] [--] QUERY")
	}
	scriptPath := args[0]
	rest := args[1:]

	scopes := map[string]bool{}
	var query string
	parseOpts := true
	for _, a := range rest {
		if parseOpts {
			switch a {
			case "-h", "--help":
				fmt.Println("Usage: search [--tools] [--resources] [--skills] [--] QUERY")
				fmt.Println("Search mounted MCP tools, resources, and skills locally (zero network calls).")
				return nil
			case "--":
				parseOpts = false
				continue
			case "--tools":
				scopes["tools"] = true
				continue
			case "--resources":
				scopes["resources"] = true
				continue
			case "--skills":
				scopes["skills"] = true
				continue
			}
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown search option %q", a)
			}
		}
		if query != "" {
			return errors.New("expected a single search query")
		}
		query = a
	}
	if query == "" {
		return errors.New("usage: search [--tools] [--resources] [--skills] [--] QUERY")
	}
	query = strings.ToLower(query)

	f, err := os.Open(scriptPath)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "#{") {
			continue
		}
		var row script.SearchRow
		if err := json.Unmarshal([]byte(line[1:]), &row); err != nil {
			continue
		}
		if len(scopes) > 0 {
			ns := strings.SplitN(row.Path, "/", 2)[0]
			if !scopes[ns] {
				continue
			}
		}
		if strings.Contains(row.Searchable, query) {
			fmt.Println(row.Path)
		}
	}
	return scanner.Err()
}

func cmdSkill(args []string) error {
	install := false
	if len(args) > 0 && args[0] == "install" {
		install = true
		args = args[1:]
	}

	mountPath := skill.DefaultMountPath
	target := ""
	force := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			fmt.Print(`Usage:
  mcpvfs skill [--mount <path>]
  mcpvfs skill install [--mount <path>] --target <claude|codex|cursor|agents|path> [--force]

Generate or install a SKILL.md teaching AI coding agents how to use an mcpvfs mount.
`)
			return nil
		case arg == "--force":
			force = true
		case arg == "--mount":
			i++
			if i >= len(args) {
				return errors.New("--mount requires a path")
			}
			mountPath = args[i]
		case strings.HasPrefix(arg, "--mount="):
			mountPath = strings.TrimPrefix(arg, "--mount=")
		case arg == "--target":
			i++
			if i >= len(args) {
				return errors.New("--target requires a value (claude, codex, cursor, agents, or path)")
			}
			target = args[i]
		case strings.HasPrefix(arg, "--target="):
			target = strings.TrimPrefix(arg, "--target=")
		default:
			return fmt.Errorf("unknown skill option %q", arg)
		}
	}

	if !install {
		fmt.Print(skill.Render(mountPath))
		return nil
	}
	if target == "" {
		return errors.New("skill install requires --target (claude, codex, cursor, agents, or path)")
	}
	dest, err := skill.Install(mountPath, target, force)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "mcpvfs: installed skill at %s\n", dest)
	return nil
}
