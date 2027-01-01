<div align="center">

# mcpvfs

### Keep raw data & secrets on your machine — never flood cloud LLMs.

Mount any MCP server as a **read-only local filesystem** (macOS driverless NFSv3 + Linux pure-Go FUSE, single 3 MB zero-CGO binary) behind a **4-layer local privacy shield** for **Claude Code, Codex CLI, and Cursor**.

[![CI](https://img.shields.io/github/actions/workflow/status/pandacooming/mcpvfs/ci.yml?branch=main&style=flat-square&color=10B981&labelColor=111827)](https://github.com/pandacooming/mcpvfs/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pandacooming/mcpvfs?style=flat-square&color=3B82F6&labelColor=111827)](https://github.com/pandacooming/mcpvfs/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/pandacooming/mcpvfs?style=flat-square&color=6366F1&labelColor=111827)](go.mod)
[![License](https://img.shields.io/badge/license-Apache_2.0-6B7280?style=flat-square&labelColor=111827)](LICENSE)

<br />

<img src="docs/hero.png" alt="mcpvfs Local Privacy Shield — Bitwarden, Stripe, PostgreSQL with Claude Code, Codex, and Cursor" width="100%" />

<br /><br />

**[Quickstart](#quickstart)** · **[Bitwarden / Vaultwarden Recipe](examples/bitwarden-vaultwarden/README.md)** · **[Stripe Recipe](examples/stripe/README.md)** · **[PostgreSQL Recipe](examples/postgres/README.md)** · **[Threat Model](#security--threat-model)**

</div>

---

## Live Demo: Claude Code × Official `@bitwarden/mcp-server` on Self-Hosted Vaultwarden

> Official `@bitwarden/mcp-server` warns in its own README: *"When you grant an AI assistant access to this server, you are providing the ability to read passwords, modify/delete vault items, and expose credentials through AI responses."*

Below is a real macOS NFSv3 run where **Claude Code** audits a live self-hosted Vaultwarden (**59 official Bitwarden tools · 50 items · 15 logins · 3 SSH private keys**) through `mcpvfs --private`: **0 tokens upfront, 28.4 KB spilled to `0600` local disk, 83 real secrets/PII redacted with 0 passwords and 0 SSH keys leaked, `delete` blocked by a native macOS approval dialog, and temp files auto-wiped on unmount.**

<div align="center">
  <img src="docs/demo.gif" alt="Claude Code auditing live Vaultwarden via mcpvfs --private on macOS NFSv3" width="100%" />
</div>

---

## Real-World Recipes (Connect High-Stakes Tools Safely)

| Integration | What You Can Safely Ask Your Agent | How `mcpvfs --private` Protects You | Recipe |
| :--- | :--- | :--- | :--- |
| **Bitwarden / Vaultwarden** | *"Audit my vault for unorganized folders, duplicate domains, or missing notes."* | Redacts `password`, `totp`, `api_key`, and DB URLs in valid JSON; keeps `BW_*` secrets out of agent shells via `--env-from`; gates `delete_*`/`update_*` behind human approval. | [examples/bitwarden-vaultwarden](examples/bitwarden-vaultwarden/README.md) |
| **Stripe** | *"Summarize MRR by tier and list top reasons for failed invoices across 500 customers."* | Keeps `STRIPE_API_KEY` inside host daemon; spills `list_*` customer dumps to `0600` local disk for `jq` aggregation (auto-wiped on exit); prompts before `create_refund` / `cancel_subscription`. | [examples/stripe](examples/stripe/README.md) |
| **PostgreSQL** | *"Query 5,000 customer rows and summarize revenue by tier without leaking PII."* | Keeps `DATABASE_URI` out of agent shells via `--env-from`; spills large `execute_sql` results to `0600` local disk for `jq` aggregation; redacts customer PII and blocks/gates `DELETE`/`DROP`/`UPDATE`. | [examples/postgres](examples/postgres/README.md) |

---

## Why `mcpvfs`? (Keep Raw Data Out of the LLM)

Traditional MCP clients dump hundreds of tool schemas and entire megabytes of raw customer records, logs, or tokens straight into cloud LLM context windows.

`mcpvfs --private` flips the data plane to **local-first**:

1. **Raw data stays on local disk (`--max-inline-bytes` / `--spill-dir` / `--spill-always`)**
   Large or sensitive tool responses (including `isError` responses) are automatically spilled to a private `0700/0600` local file (auto-wiped on `Ctrl+C` or `mcpvfs unmount`). Under `--private`, **spilled files are also redacted by default** (pass `--raw-spill` if you explicitly want unredacted local data for exact computation). The LLM only receives a tiny receipt (`file`, `bytes`, `records`, redacted `keys`).
2. **Structured JSON-safe PII & secret redaction (`--redact` / `--redact-pattern`)**
   Recursively redacts JSON strings, sensitive object keys (`password`, `secret`, `api_key`, `access_token`, etc.), and IIN+Luhn-checked card numbers & phone numbers without ever breaking JSON syntax. Covers emails, phones, SSNs, cards, API keys (`sk-`, `rk_`, `whsec_`, `ghp_`, `glpat-`, `hf_`, `AIza`, `ya29.`, `AKIA`/`ASIA`, `xox*`, Slack webhooks), DB/token URLs with credentials, JWTs, Bearer/Basic/Cookie/Authorization headers, and full or truncated private keys — across inline outputs, error messages, and mounted `resources/`.
3. **Zero credentials in agent shells & minimal subprocess env**
   100% local single binary (no cloud login, no SaaS proxy). All MCP Bearer tokens stay inside the host daemon; `stdio` MCP subprocesses and `--policy-cmd` hooks inherit only a minimal safe env allowlist (never host secrets or `MCPVFS_BEARER_TOKEN`); tool invocations run over a `0600` Unix Domain Socket inside a `0700` directory.
4. **Human-in-the-loop approval & audit (`--policy` / `--allow` / `--deny` / `--audit-log`)**
   Native macOS confirmation dialog (or serialized, cancellable `/dev/tty` fallback) before destructive calls, plus JSONL audit logs tracking every decision, spill, and redaction count.

```text
  Cloud LLM (Control Plane ONLY: schemas, receipts, tiny summaries)
           ▲
           │ only aggregated output & redacted text
  Agent / Shell (Local)               mcpvfs daemon (Host, holds all secrets)
┌───────────────────────────┐       ┌────────────────────────────────────────────┐
│ /tmp/mcp/tools/list_cust  │       │  VFS (read-only, live list_changed reload) │
│   ─► spills raw JSON to   │◄─NFS─►│    ├─ macOS: built-in NFSv3 (no macFUSE!)  │
│      0600 local file      │  FUSE │    ├─ Linux: pure-Go /dev/fuse (CGO=0)     │
│                           │       │    └─ Fallback: --backend dir              │
│ jq 'group_by(.tier)...'   │       │                                            │
│   /tmp/mcpvfs-data/x.json │──UDS─►│  Local Privacy Shield + Policy Engine      │
│   ─► prints 3-line summary│       │    ├─ Spill > N bytes + auto-wipe on exit  │
└───────────────────────────┘       │    ├─ PII/Secret Redactor + JSONL Audit    │
                                    │    └─ Allow/Deny + macOS Approval Dialog   │
                                    └────────────────────────────────────────────┘
```

---

## Comparison with `openai/mcpfs`

| Capability | `openai/mcpfs` | `mcpvfs` |
| --- | --- | --- |
| **Local Privacy Shield (`--private`)** | None | Auto-spill raw data locally + PII/secret redaction + exit wipe |
| **macOS without macFUSE / SIP / sudo** | Linux only | Built-in loopback NFSv3 (`mount_nfs`) |
| **Linux native FUSE** | Rust FUSE 3 (needs `libfuse`/C) | Pure Go `go-fuse/v2` (`CGO_ENABLED=0`) |
| **Single binary & cross-platform fallback** | 3 Rust binaries | 1 Go binary + `--backend dir` |
| **Tool allow/deny globs & approval prompts** | None | `--allow`, `--deny`, `--policy`, `--policy-cmd` |
| **Structured audit logging** | None | `--audit-log audit.jsonl` (with `spilled` & `redacted` counts) |
| **Live `list_changed` hot-reload** | Remount required | Automatic live tree + `/search` refresh (NFS & FUSE; `--backend dir` is static) |
| **Import Claude / Cursor `mcp.json`** | Manual flags | `--from auto\|claude\|cursor\|path` |
| **One-command Agent `SKILL.md` install** | Manual | `mcpvfs skill install --target claude\|codex\|cursor` |
| **Local-first (zero cloud login)** | Yes | Yes |

---

## Quickstart

### Install

**Homebrew (macOS & Linux)**:

```bash
brew install pandacooming/tap/mcpvfs
```

**Prebuilt binaries (zero CGO, macOS & Linux `amd64`/`arm64`)**: download from [GitHub Releases](https://github.com/pandacooming/mcpvfs/releases/latest):

```bash
# Example (macOS Apple Silicon):
curl -sSL https://github.com/pandacooming/mcpvfs/releases/latest/download/mcpvfs_0.1.0_darwin_arm64.tar.gz | tar -xz mcpvfs
chmod +x mcpvfs && sudo mv mcpvfs /usr/local/bin/
```

**Or install / build with Go 1.26.12+**:

```bash
go install github.com/pandacooming/mcpvfs/cmd/mcpvfs@latest
# or from a local checkout:
make build
```

### 1. Run with `--private` (Local Privacy Shield)

```bash
./mcpvfs mount --private --audit-log /tmp/mcp-audit.jsonl \
  stdio:// /tmp/mcp-demo -- python3 testdata/mock_mcp.py
```

In a second terminal:

```bash
# Small inline output with PII -> emails, phones, and API keys are automatically redacted
/tmp/mcp-demo/tools/list_customers --count 1
# => [{"api_key":"[REDACTED:SECRET]","customer_id":"cust-0001","email":"[REDACTED:EMAIL]","phone":"[REDACTED:PHONE]","spend":100,"tier":"pro"}]

# Large output (> 2048 bytes) -> automatically spilled to a private 0600 local file!
# The LLM only sees the receipt + field keys, never the raw rows:
/tmp/mcp-demo/tools/list_customers --count 50
# => {"mcpvfs_spilled":true,"file":"/tmp/mcpvfs-data-.../list_customers-a1b2.json","bytes":9100,"records":50,"keys":["api_key","customer_id","email","phone","spend","tier"],"hint":"..."}

# Aggregate locally with jq so only a 2-line summary ever reaches the LLM:
jq 'group_by(.tier) | map({tier: .[0].tier, count: length, total_spend: (map(.spend)|add)})' /tmp/mcpvfs-data-.../list_customers-a1b2.json

# Destructive tool -> triggers native macOS approval dialog (or /dev/tty prompt):
/tmp/mcp-demo/tools/delete_order --id ord-102

# Mounted resources are redacted too:
cat /tmp/mcp-demo/resources/docs/notes/contact.txt
# => Oncall: [REDACTED:EMAIL], mobile [REDACTED:PHONE], key [REDACTED:SECRET]
```

When you press `Ctrl+C` to unmount, all temporary spilled files are automatically wiped from disk.

### 2. Mount a remote Streamable HTTP MCP server

```bash
./mcpvfs mount https://developers.openai.com/mcp /tmp/openai-docs
/tmp/openai-docs/tools/search_openai_docs --query 'Responses API streaming' --limit=1
```

### 3. Auto-import Claude / Cursor configs & install companion `SKILL.md`

```bash
./mcpvfs mount --private --from auto --partial /tmp/my-mcp

./mcpvfs skill install --mount /tmp/my-mcp --target claude
./mcpvfs skill install --mount /tmp/my-mcp --target codex
./mcpvfs skill install --mount /tmp/my-mcp --target cursor
```

---

## MCP Protocol Versions

`mcpvfs` speaks the handshake-era MCP protocol and negotiates the version on every connection: it proposes **`2025-11-25`** in `initialize` and accepts the server's counter-offer if it is one of `2025-11-25`, `2025-06-18`, or `2025-03-26` (`2024-11-05` is also accepted over stdio). A server that answers with any other version — or with no version at all — is disconnected with an error naming the version it returned, instead of silently speaking the wrong semantics. Over Streamable HTTP, every request after `initialize` carries the negotiated version in the `MCP-Protocol-Version` header (stripped on cross-host redirects, like the session id). The negotiated version is printed to stderr on connect, e.g. `mcpvfs: connected docs (protocol 2025-11-25)`.

Servers that only speak the stateless `2026-07-28` revision (no `initialize` handshake) are **not supported yet**; connecting to one fails with an error saying so. Client capabilities are declared empty (`{}`): roots, sampling, and elicitation are not implemented.

## Importing Existing MCP Configs (`--from`)

`--from auto|claude|cursor|path/to/mcp.json` imports the standard `mcpServers` format used by Claude Desktop, Claude Code, and Cursor. Two parts of that format are worth knowing: environment-variable placeholders and the optional `type` field.

```json
{
  "mcpServers": {
    "docs": {
      "type": "http",
      "url": "https://example.com/mcp",
      "headers": { "Authorization": "Bearer ${DOCS_API_TOKEN}" }
    },
    "local": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "some-mcp-server"],
      "env": { "API_MODE": "${API_MODE:-production}" }
    }
  }
}
```

### Environment-variable placeholders

Placeholders are expanded from the environment `mcpvfs` itself is launched with, at import time and **by name only** — the same posture as `--env-from` / `--bearer-token-env`, so secrets stay out of the config file, `ps`, and shell history. Expanded values are never echoed in error messages or warnings.

| Syntax | Meaning |
| --- | --- |
| `${VAR}` | Value of `VAR`. If `VAR` is **not set, import fails** (see below); set-but-empty expands to an empty string. |
| `${VAR:-default}` | Value of `VAR`, or the literal `default` when `VAR` is unset **or empty**. The default may be empty (`${VAR:-}`) and is never itself expanded. |
| `$${VAR}` | Escape: the literal text `${VAR}`, with no environment lookup. |
| `$VAR` | Left as-is. Bare `$VAR` is **not** expanded, so passwords and arguments containing `$` are not mangled. |

- **Where expansion applies:** only the fields of the selected transport — `url` and `headers` **values** for Streamable HTTP, `command`, each `args` element, and `env` **values** for stdio — including mixed forms like `Bearer ${TOKEN}` or `https://${HOST}/mcp`, and multiple placeholders per field. Fields of the unselected transport are not expanded (for example `command`/`args`/`env` when `url` wins, or `headers` on a stdio server), so an unset variable or malformed placeholder there cannot fail the import. Server names, `env`/`headers` **keys**, `type`, and unknown fields are not expanded.
- **Undefined variables fail loudly**, never silently as an empty string or a literal `${VAR}` that would fail auth later: `server "docs": headers.Authorization: environment variable "DOCS_API_TOKEN" is not set`. The message names only the server, field, and variable — never any value. With `--from auto|claude|cursor` the offending file is skipped with that warning; an explicit `--from path` fails immediately.
- **Malformed placeholders are errors**, not silently kept: `${`, `${}`, `${1X}`, `${VAR:}`, and `${VAR-default}` (missing colon) all fail import. Variable names are `[A-Za-z_][A-Za-z0-9_]*`, and expanded values are inserted verbatim without being re-expanded.
- **`disabled: true` servers are skipped entirely** — their placeholders are not expanded and their `type` is not validated, so a disabled entry with an unset variable cannot block the rest of the import.
- After expansion, a non-empty `url` must start with `http://` or `https://`, and a selected stdio `command` that expands to an empty string is an error naming the server and variable. Without a `type`, a `url` that expands to empty falls back to `command` when one is present; with no `command` to fall back to, it is an error naming the server and variable.

### The `type` field

`type` is optional (values are case-insensitive). When present it is checked against `command`/`url` before expansion, so a mismatched entry fails at import with the server and contradictory field named instead of connecting over the wrong transport:

| `type` | Requirement |
| --- | --- |
| *(omitted)* | Inferred as before: `url` means Streamable HTTP, otherwise `command` means stdio; if both are present `url` wins, if neither the entry is skipped. |
| `stdio` | `command` required, `url` must be absent. |
| `http` / `streamable-http` | `url` required, `command` must be absent. |
| `sse` / `ws` / `websocket` | **Not supported** — rejected with an explicit error suggesting Streamable HTTP (`type: "http"`) or stdio, never silently treated as HTTP. |
| anything else | Rejected, with the allowed values (`stdio`, `http`, `streamable-http`) listed. |

> **Behavior change for existing configs:** a literal `${...}` in an imported config used to be passed through untouched; it is now expanded, and an unset variable or malformed placeholder fails the import. Write `$${VAR}` where you really mean the literal text. Likewise, a non-`http(s)://` `url` (literal or expanded) is now rejected at import time rather than at connect time — without echoing the URL, which may contain an expanded secret.

---

## Local Privacy Shield Flags

| Flag | Description |
| --- | --- |
| `--private` | One-flag preset: enables `--redact`, `--redact-spilled`, `--max-inline-bytes 2048` (with auto-wiped temp spill dir), `--max-resource-bytes 262144` (256 KiB per mounted resource), and `--policy prompt-destructive`. |
| `--redact` | Structurally redacts PII, secrets, DB URLs, and sensitive JSON keys across inline outputs, error paths, and mounted `resources/`. |
| `--redact-spilled` | Also redact data written into local spill files (enabled by default under `--private`). |
| `--raw-spill` | Opt out of redacting local spill files under `--private` when you need raw local values for `jq`/`python3`. |
| `--redact-pattern NAME=REGEX` | Add custom redaction regex rules (repeatable). |
| `--max-inline-bytes N` | Spill tool outputs larger than `N` bytes to local `0600` files and return only a compact JSON receipt. |
| `--spill-always GLOB` | Always spill matching tools to local disk regardless of payload size (e.g. `--spill-always 'list_*'`). |
| `--spill-dir DIR` | Custom directory for spilled files (`0700`; auto-wiped on `Ctrl+C` or `mcpvfs unmount` unless `--keep-spill`). |
| `--keep-spill` | Keep locally spilled files on disk after unmount (never auto-reaped). |
| `--no-spill-reap` | Do not reap stale managed spill dirs left by a crashed/`SIGKILL`ed `mcpvfs` at mount startup (reaping is on by default). |

## Security & Threat Model

- **What `mcpvfs` enforces:** Keeps MCP credentials out of agent shells/environments (use `--env-from VAR` to forward existing host secrets by name only to a specific `stdio` server without exposing them in `ps` or shell history), prevents accidental context flooding with large raw payloads, structurally redacts PII/secrets across tool outputs (including nested JSON, prefixed HTTP/RPC errors, NDJSON & `isError` responses), `/search` metadata, and mounted `resources/` (with `--deny-resources` and `--max-resource-bytes` limits), records both tool calls and resource reads in `--audit-log`, and gates risky/destructive calls behind allow/deny lists or interactive confirmation.
- **What still requires OS-level sandboxing:** If you enable `--raw-spill` and run an untrusted agent under the same OS user, a prompt-injected agent with shell access can still `cat` local files readable by that UID. Likewise, mounted `resources/` are redacted under `--redact` and audited, but are read as files rather than spilled; a same-UID process can also send `POST /shutdown` to the local UDS (local DoS only, no data disclosure); and hard `SIGKILL` / sudden crashes cannot run exit spill-wipe handlers, so a managed spill dir can be left on disk until the next `mcpvfs mount` reaps it (see below). Keep default `--private` (which redacts spilled files too) and combine with an OS container/VM sandbox when defending against active prompt injection.
- **Stale spill dir reaping:** Each auto-created (managed) spill dir carries an ownership marker and a `flock` held for the daemon's lifetime. At `mount` startup, `mcpvfs` reaps leftover `mcpvfs-data-*` dirs in the OS temp dir only when it can prove they are its own and their owner is dead (marker present, `0700`, owned by your UID, lock acquirable); live instances, `--keep-spill` dirs, custom `--spill-dir` dirs, and anything without a marker are never touched. Pass `--no-spill-reap` to disable this. Leftover dirs from versions predating the marker have no marker and are therefore never auto-reaped — remove those manually (e.g. `rm -rf "${TMPDIR:-/tmp}"/mcpvfs-data-*` after confirming no `mcpvfs` is running).
- **Single-user workstation assumption on macOS NFSv3:** The macOS loopback NFSv3 backend listens on `127.0.0.1` using null RPC auth; any local process able to connect to loopback TCP could query the VFS even if blocked from the `0700` mountpoint directory. It is designed for single-user developer workstations rather than untrusted multi-user hosts.
- **Only mount MCP servers you trust.** MCP tool annotations (`readOnlyHint`, `destructiveHint`) are self-reported by servers, and `--private` defaults to `prompt-destructive` (which allows tools explicitly annotated `destructiveHint: false`, including non-destructive write/send tools). Use `--allow` / `--deny`, `--policy read-only`, or `--policy prompt-all` for untrusted servers or stricter write gating.

## Built-in Safety Policies (`--policy`)

| Preset | Behavior |
| --- | --- |
| `read-only` | Only allows tools annotated `readOnlyHint: true` (and not `destructiveHint: true`). |
| `deny-destructive` | Blocks tools annotated `destructiveHint: true` (or matching destructive prefixes like `delete_*`, `drop_*`, `rm_*`). |
| `prompt-destructive` | Auto-allows safe tools; prompts via native macOS confirmation dialog (falling back to `/dev/tty`) for destructive tools. |
| `prompt-all` | Prompts for human approval on every tool invocation. |

## Mount Backends (`--backend`)

- `auto` (default): `nfs` on macOS, `fuse` on Linux, `dir` on other Unix systems.
- `nfs`: Local `127.0.0.1` loopback NFSv3 (`actimeo=0`, read-only) — zero kernel drivers on macOS.
- `fuse`: Pure-Go Linux `/dev/fuse` (`FOPEN_DIRECT_IO`, zero attribute/entry timeout for instant hot-reload).
- `dir` (`--dir-mode`): Materializes executable scripts and files into a plain directory without OS mount syscalls (locked to `0500` dirs / `0400`–`0500` files and protected by a `.mcpvfs-dir-mode` marker so existing non-empty directories are never overwritten; note that OS permissions alone cannot stop a same-UID process from running `chmod`).

## Development & Tests

```bash
make test         # go vet + full unit, privacy guard, HTTP/SSE, hot-reload, and live macOS NFSv3 E2E tests (-race)
make cross-build  # zero-CGO builds for darwin/linux (amd64 + arm64)
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
