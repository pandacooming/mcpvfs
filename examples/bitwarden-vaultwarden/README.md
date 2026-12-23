# Bitwarden / Vaultwarden + `mcpvfs --private`

Audit, search, and organize your Bitwarden or self-hosted Vaultwarden vault with **Claude Code / Codex / Cursor** — while keeping every plaintext password, SSH private key, and master credential **off the cloud LLM**.

> **Live-tested** with official `@bitwarden/mcp-server` (`2026.7.0`, **59 tools**) against self-hosted Vaultwarden on macOS NFSv3: **50 vault items (15 logins + 32 notes + 3 SSH keys) → 83 real secrets/PII redacted, 0 passwords leaked, 0 SSH private keys leaked, `0600` local spill auto-wiped on unmount.**

## Why `mcpvfs --private`?

Without `mcpvfs`, connecting `@bitwarden/mcp-server` directly to a cloud LLM dumps 59 tool schemas plus plaintext `password`, `sshKey.privateKey`, `passwordHistory`, and secure note secrets straight into cloud context windows.

With `mcpvfs --private`:
1. **Zero credentials in the agent shell**: Unlock via Bitwarden's native OS password dialog (`/tmp/vault/tools/unlock`) or forward `BW_SESSION` via `--env-from BW_SESSION` — never visible to the agent shell or `ps`.
2. **Automatic secret & PII redaction**: JSON fields like `password`, `privateKey`, `api_key`, `secret`, `token`, DB URLs, phones, and emails are structurally redacted to `[REDACTED:SECRET]` / `[REDACTED:EMAIL]` / `[REDACTED:PHONE]` while keeping 100% valid JSON.
3. **Local spilling for full-vault scans**: `--spill-always 'list*'` writes vault dumps to a `0600` local file (auto-wiped on unmount), so the agent uses `jq` locally to audit unorganized items or duplicate domains.
4. **Human approval gate**: Destructive calls (`delete`, `edit_item`, `create_item`, `unlock`) trigger a native macOS dialog (or `/dev/tty` prompt) before executing.

## Setup (Official `@bitwarden/mcp-server`)

Prerequisites: Node.js 22+.

```bash
# Install Bitwarden CLI and official Bitwarden MCP server
# Note: for older self-hosted Vaultwarden instances that return 404 on key_id_backfill,
# pin @bitwarden/cli@2026.8.0 (or upgrade Vaultwarden to latest).
npm install -g @bitwarden/cli@2026.8.0 @bitwarden/mcp-server

# Point CLI to your self-hosted Vaultwarden (skip for Bitwarden Cloud) and log in locally:
bw config server https://vault.example.com
bw login
```

## Mount with `mcpvfs --private`

```bash
# Option 1: Mount and unlock via native OS password dialog (no BW_SESSION env needed!)
mcpvfs mount --private \
  --spill-always 'list*' \
  --audit-log /tmp/vault-audit.jsonl \
  stdio:// /tmp/vault -- mcp-server-bitwarden

# Option 2: Or pass BW_SESSION explicitly into the host daemon only
export BW_SESSION="$(bw unlock --raw)"
mcpvfs mount --private \
  --env-from BW_SESSION \
  --spill-always 'list*' \
  --audit-log /tmp/vault-audit.jsonl \
  stdio:// /tmp/vault -- mcp-server-bitwarden
```

## Verified Live Workflow

```bash
# 1. Install companion SKILL.md for Claude Code / Codex / Cursor
mcpvfs skill install --mount /tmp/vault --target claude

# 2. Unlock vault via native OS password dialog (if using Option 1)
/tmp/vault/tools/unlock

# 3. Discover any of the 59 Bitwarden tools locally (0 LLM tokens upfront)
/tmp/vault/search --tools 'item'

# 4. List all vault items -> spills locally to 0600 disk, 100% redacted by default:
RECEIPT=$(/tmp/vault/tools/list --type items)
echo "$RECEIPT" | jq '{mcpvfs_spilled, bytes, records, redacted}'
# => {"mcpvfs_spilled": true, "bytes": 28425, "records": 50, "redacted": 83}

# 5. Aggregate locally with jq (only summary counts ever reach the cloud LLM):
FILE=$(echo "$RECEIPT" | jq -r '.file')
jq '{
  total: length,
  logins: ([.[] | select(.type == 1)] | length),
  ssh_keys: ([.[] | select(.type == 5)] | length),
  unorganized: ([.[] | select(.folderId == null)] | length),
  passwords_leaked: ([.[] | select((.login.password // "") != "" and .login.password != "[REDACTED:SECRET]")] | length),
  ssh_keys_leaked: ([.[] | select((.sshKey.privateKey // "") != "" and .sshKey.privateKey != "[REDACTED:SECRET]")] | length)
}' "$FILE"
# => {"total": 50, "logins": 15, "ssh_keys": 3, "unorganized": 50, "passwords_leaked": 0, "ssh_keys_leaked": 0}

# 6. Destructive calls trigger native macOS approval dialog (default button: Deny):
/tmp/vault/tools/delete --object item --id 00000000-demo-item
# => mcpvfs: operator denied default:delete

# 7. Unmount (auto-wipes local 0600 spill file) and lock Bitwarden CLI
mcpvfs unmount /tmp/vault
bw lock
```
