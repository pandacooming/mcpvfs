# PostgreSQL + `mcpvfs --private`

Let **Claude Code / Codex / Cursor** query and analyze your PostgreSQL database — while keeping `DATABASE_URI` credentials, thousands of customer PII rows, and destructive SQL statements strictly behind a local privacy shield.

## Why `mcpvfs --private`?

- **Zero DB credentials in agent shells**: Forward `DATABASE_URI` via `--env-from DATABASE_URI` so the database password lives only inside the host daemon subprocess.
- **No customer PII floods into cloud LLMs**: Query outputs larger than 2 KB (or matching `--spill-always 'execute_sql'`) spill to private `0600` local files (auto-wiped on unmount), redacted by default, so the agent runs `jq`/`python3` locally and sends only tiny aggregate numbers back to the cloud LLM.
- **Structured PII redaction**: Emails, phone numbers, SSNs, credit cards, API keys, and sensitive keys (`password`, `token`, `secret`) are redacted cleanly without breaking JSON syntax.
- **Fail-closed mutation gate**: Run with `--policy read-only` for strict read-only analytics, or default `--private` (`prompt-destructive`) so write/DDL tools require explicit human confirmation via macOS dialog or `/dev/tty`.

## Quickstart (`crystaldba/postgres-mcp` via `uvx`)

```bash
export DATABASE_URI="postgresql://readonly_user:s3cret@localhost:5432/prod"

# Analytics with human approval gate on mutations:
mcpvfs mount --private \
  --env-from DATABASE_URI \
  --spill-always 'execute_sql' \
  --audit-log /tmp/pg-audit.jsonl \
  stdio:// /tmp/pg -- uvx postgres-mcp --access-mode=restricted

# Or strictly read-only mode (automatically blocks all write/DDL tools):
mcpvfs mount --private \
  --policy read-only \
  --env-from DATABASE_URI \
  --spill-always 'execute_sql' \
  --audit-log /tmp/pg-audit.jsonl \
  stdio:// /tmp/pg -- uvx postgres-mcp --access-mode=restricted
```

> Also works with `@bytebase/dbhub` (`npx -y @bytebase/dbhub@latest --transport stdio ...`) or `@microsoft/postgres-mcp`.

## Example Agent Workflow

```bash
# 1. Install companion SKILL.md for Claude Code / Codex / Cursor
mcpvfs skill install --mount /tmp/pg --target claude

# 2. Discover tools lazily (zero network calls)
/tmp/pg/search --tools 'sql'

# 3. Run a query returning 5,000 customer rows -> spills locally to 0600 disk!
#    The cloud LLM only sees a compact receipt:
/tmp/pg/tools/execute_sql --sql "SELECT id, email, phone, tier, spend FROM customers LIMIT 5000"
# => {"mcpvfs_spilled":true,"file":"/tmp/mcpvfs-data-.../execute_sql-a1b2.json","records":5000,"keys":["email","id","phone","spend","tier"]}

# 4. Aggregate locally with jq so only a 3-line summary ever enters cloud LLM context:
jq 'group_by(.tier) | map({tier: .[0].tier, count: length, revenue: (map(.spend)|add)})' /tmp/mcpvfs-data-.../execute_sql-a1b2.json

# 5. Unmount cleanly (automatically wipes all temporary spilled files)
mcpvfs unmount /tmp/pg
```
