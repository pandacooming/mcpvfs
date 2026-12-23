# Gmail + `mcpvfs --private`

Triage, summarize, and search your Gmail inbox with **Claude Code / Codex / Cursor** — while redacting sensitive PII/tokens in email threads and gating outbound sends/deletes behind human approval.

## Why `mcpvfs --private`?

- **Redacts sensitive data inside emails**: Emails routinely contain phone numbers, SSNs, credit card numbers, password reset tokens, Bearer tokens, and API keys — `--private` redacts them before they hit LLM context.
- **Spills large inbox dumps locally**: Bulk `search_emails` / `list_*` outputs spill to `0600` local files for local `jq`/`python3` filtering and auto-wipe on unmount.
- **Human-in-the-loop gate for outbound mail**: `send_email`, `delete_email`, and `batch_delete_emails` are gated by `--policy prompt-destructive` (or use `--policy prompt-all` / `--deny '*delete*'` for even stricter control), with every call logged to `audit.jsonl`.

## Quickstart (`@gongrzhe/server-gmail-autoauth-mcp`)

```bash
# Mount Gmail behind Local Privacy Shield, blocking all delete tools outright
# and requiring human approval before sending any email:
mcpvfs mount --private \
  --deny '*delete*' \
  --spill-always 'search_*' \
  --spill-always 'list_*' \
  --audit-log /tmp/gmail-audit.jsonl \
  stdio:// /tmp/gmail -- npx -y @gongrzhe/server-gmail-autoauth-mcp
```

## Example Agent Workflow

```bash
# Discover available Gmail tools locally
/tmp/gmail/search --tools 'email'

# Search inbox -> spills to private 0600 file; agent filters locally with jq
/tmp/gmail/tools/search_emails --query 'is:unread newer_than:7d'

# Read a sensitive email -> phone numbers, tokens, cards, and keys are redacted automatically
/tmp/gmail/tools/read_email --messageId <id>

# Outbound send_email triggers native macOS approval dialog showing full recipient & body preview
/tmp/gmail/tools/send_email --to alice@example.com --subject "Status" --body "..."

# Unmount & wipe all temporary spilled files
mcpvfs unmount /tmp/gmail
```
