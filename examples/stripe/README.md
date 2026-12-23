# Stripe + `mcpvfs --private`

Let **Claude Code / Codex / Cursor** analyze Stripe revenue, subscriptions, and failed invoices — while keeping `STRIPE_API_KEY`, raw customer PII, and refund/billing actions behind a local privacy shield.

## Why `mcpvfs --private`?

- **Zero Stripe keys in agent shells**: `--env-from STRIPE_API_KEY` isolates your key inside the host daemon only.
- **No customer PII floods into cloud LLMs**: `list_customers`, `list_charges`, and `list_invoices` spill to private `0600` local files (`--spill-always 'list_*'`), redacted by default, and auto-wiped on unmount.
- **Local `jq` analytics**: The agent aggregates MRR, churn, or failure reasons locally with `jq`/`python3` and sends only tiny summary tables back to the cloud LLM.
- **Fail-closed refund & mutation gate**: `create_refund`, `cancel_subscription`, or any write tool requires explicit human confirmation via macOS native dialog (or use `--policy read-only` for pure analytics).

## Quickstart (Official `@stripe/mcp`)

```bash
export STRIPE_API_KEY="rk_live_..." # or sk_test_...

# Analytics + human-approved writes:
mcpvfs mount --private \
  --env-from STRIPE_API_KEY \
  --spill-always 'list_*' \
  --audit-log /tmp/stripe-audit.jsonl \
  stdio:// /tmp/stripe -- npx -y @stripe/mcp --tools=all

# Or strictly read-only analytics mode (blocks all mutations automatically):
mcpvfs mount --private \
  --policy read-only \
  --env-from STRIPE_API_KEY \
  --spill-always 'list_*' \
  --audit-log /tmp/stripe-audit.jsonl \
  stdio:// /tmp/stripe -- npx -y @stripe/mcp --tools=all
```

## Example Agent Workflow

```bash
# Discover Stripe tools locally without loading all schemas into LLM context
/tmp/stripe/search --tools 'customer'

# Fetch customers -> spills locally to 0600 disk; LLM receives only a compact receipt:
/tmp/stripe/tools/list_customers --limit 100
# => {"mcpvfs_spilled":true,"file":"/tmp/mcpvfs-data-.../list_customers-a1b2.json","records":100,"keys":["created","currency","email","id","name"]}

# Aggregate locally with jq (only 2 lines of summary go to the cloud LLM):
jq 'group_by(.currency) | map({currency: .[0].currency, customers: length})' /tmp/mcpvfs-data-.../list_customers-a1b2.json

# Attempting a refund triggers macOS native approval dialog (default button: Deny):
/tmp/stripe/tools/create_refund --payment_intent pi_... --amount 240000

# Unmount & wipe all spilled files
mcpvfs unmount /tmp/stripe
```
