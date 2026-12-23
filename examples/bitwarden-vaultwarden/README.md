# Bitwarden / Vaultwarden + `mcpvfs --private`

Audit, search, and organize your Bitwarden or self-hosted Vaultwarden vault with **Claude Code / Codex / Cursor** — while keeping every plaintext password, TOTP secret, and master credential **off the cloud LLM**.

## Why `mcpvfs --private`?

Without `mcpvfs`, connecting a Bitwarden/Vaultwarden MCP server directly to a cloud LLM dumps plaintext `password`, `totp`, `api_key`, and secure note secrets straight into cloud context windows, and puts your master password / API secret in the client config environment.

With `mcpvfs --private`:
1. **Zero credentials in the agent shell**: `BW_CLIENTID`, `BW_CLIENTSECRET`, and `BW_PASSWORD` are forwarded by name only (`--env-from`) into the host daemon subprocess — never visible to the agent shell or `ps`.
2. **Automatic secret & PII redaction**: JSON fields like `password`, `totp`, `api_key`, `secret`, `token`, DB URLs, and emails are structurally redacted to `[REDACTED:SECRET]` / `[REDACTED:EMAIL]` while keeping 100% valid JSON.
3. **Local spilling for full-vault scans**: Large item lists spill to a `0600` local file (auto-wiped on unmount), so the agent uses `jq` locally to count untagged items, duplicate domains, or stale entries.
4. **Human approval gate**: Any destructive call (`delete_*`, `update_*`, `create_*`) triggers a native macOS dialog (or `/dev/tty` prompt) before executing.

## Option A: Official Bitwarden MCP Server (`@bitwarden/mcp-server`)

Prerequisites: Node.js 22+ and [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/).

```bash
export BW_SESSION="$(bw unlock --raw)"

mcpvfs mount --private \
  --env-from BW_SESSION \
  --spill-always 'list_*' \
  --audit-log /tmp/vault-audit.jsonl \
  stdio:// /tmp/vault -- npx -y @bitwarden/mcp-server
```

## Option B: Self-Hosted Vaultwarden (`@icoretech/warden-mcp`)

```bash
export BW_HOST="https://vault.example.com"
export BW_CLIENTID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export BW_CLIENTSECRET="your-api-client-secret"
export BW_PASSWORD="your-master-password"

mcpvfs mount --private \
  --env-from BW_HOST \
  --env-from BW_CLIENTID \
  --env-from BW_CLIENTSECRET \
  --env-from BW_PASSWORD \
  --spill-always '*list*' \
  --audit-log /tmp/vault-audit.jsonl \
  stdio:// /tmp/vault -- npx -y @icoretech/warden-mcp@latest --stdio
```

## Safe Workflows to Try with Your Coding Agent

```bash
# 1. Install the companion SKILL.md so Claude Code / Codex / Cursor knows how to use /tmp/vault
mcpvfs skill install --mount /tmp/vault --target claude

# 2. Discover tools lazily (zero network calls)
/tmp/vault/search --tools 'item'

# 3. Inspect a single entry -> passwords, API keys, and emails are automatically redacted:
/tmp/vault/tools/get_item --id <item-id>
# => {"name":"Prod AWS Root","username":"[REDACTED:EMAIL]","password":"[REDACTED:SECRET]","folder":null}

# 4. Ask Claude Code:
#    "Use /tmp/vault to find all login items missing a folder or sharing duplicate domains,
#     and print a summary table grouped by domain."
#    -> Large vault dumps spill locally to 0600 disk, jq aggregates locally, and zero plaintext passwords reach the LLM!

# 5. Unmount cleanly (automatically wipes all local spill files)
mcpvfs unmount /tmp/vault
```
