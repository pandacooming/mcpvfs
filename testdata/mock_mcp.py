#!/usr/bin/env python3
"""Self-contained mock stdio MCP server for testing mcpvfs locally.

The initialize counter-offer is configurable via MOCK_MCP_PROTOCOL_VERSION
(default "2025-11-25"). Special values simulate broken servers:
"__missing__" omits protocolVersion, "__empty__" sends "", and
"__nonstring__" sends a number. Any other value is sent verbatim, so
supported (2025-06-18, 2025-03-26, 2024-11-05) and unsupported
(e.g. 2026-07-28) counter-offers can both be exercised.
"""
import json
import os
import sys

ORDERS = [
    {"id": "ord-101", "status": "ok", "amount": 42.5, "error_code": None},
    {"id": "ord-102", "status": "failed", "amount": 199.0, "error_code": "CARD_DECLINED"},
    {"id": "ord-103", "status": "failed", "amount": 88.0, "error_code": "TIMEOUT"},
    {"id": "ord-104", "status": "failed", "amount": 350.0, "error_code": "CARD_DECLINED"},
    {"id": "ord-105", "status": "ok", "amount": 15.0, "error_code": None},
]

TOOLS = [
    {
        "name": "list_orders",
        "description": "List recent orders with optional status filter. Great for piping into jq.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "description": "Filter by status: ok or failed"},
                "limit": {"type": "integer", "description": "Maximum number of orders to return"},
            },
        },
    },
    {
        "name": "add_numbers",
        "description": "Add two numbers and return structured JSON output.",
        "annotations": {"readOnlyHint": True, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "a": {"type": "integer", "description": "First integer"},
                "b": {"type": "integer", "description": "Second integer"},
            },
            "required": ["a", "b"],
        },
    },
    {
        "name": "delete_order",
        "description": "Permanently delete an order by ID (destructive operation for policy testing).",
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Order ID to delete"},
            },
            "required": ["id"],
        },
    },
    {
        "name": "enable_dynamic_tool",
        "description": "Dynamically register a new tool (dynamic_ping) and emit notifications/tools/list_changed.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "list_customers",
        "description": "List customer billing records containing PII (email, phone, API key) for testing --private / --redact / --spill.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {"type": "integer", "description": "Number of customer rows to generate (default 2)"},
            },
        },
    },
    {
        "name": "fail_with_secret",
        "description": "Return isError=true containing a secret/PII payload to verify error-path redaction.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "dump_env_keys",
        "description": "Return sorted environment variable names visible to the stdio MCP server.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

DYNAMIC_TOOL = {
    "name": "dynamic_ping",
    "description": "Dynamically added tool via notifications/tools/list_changed hot reload.",
    "annotations": {"readOnlyHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "msg": {"type": "string", "description": "Message to echo back"},
        },
    },
}

RESOURCES = {
    "docs://guide/overview.md": {
        "name": "Overview Guide",
        "description": "Architecture overview for the mock order service.",
        "mimeType": "text/markdown",
        "text": "# Order Service Guide\n\nUse `list_orders --status failed` to inspect failed payments.\n",
    },
    "skill://order-triage/SKILL.md": {
        "name": "order-triage",
        "description": "Standard operating procedure for triaging failed orders.",
        "mimeType": "text/markdown",
        "text": "---\nname: order-triage\ndescription: Triage failed orders quickly\n---\n\n1. Run `tools/list_orders --status failed`\n2. Group by `error_code` with `jq`.\n",
    },
    "docs://notes/contact.txt": {
        "name": "Oncall Contact",
        "description": "Internal contact note containing sample PII for redaction testing.",
        "mimeType": "text/plain",
        "text": "Oncall: alice@example.com, mobile 13812345678, key sk-proj-abcdef1234567890abcd\n",
    },
}

dynamic_enabled = False
overview_version = 1


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def reply(req_id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    send(msg)


def notify(method, params=None):
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    send(msg)


for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        counter_offer = os.environ.get("MOCK_MCP_PROTOCOL_VERSION", "2025-11-25")
        result = {
            "capabilities": {"tools": {"listChanged": True}, "resources": {"listChanged": True}},
            "serverInfo": {"name": "mock-orders-mcp", "version": "0.1.0"},
        }
        if counter_offer == "__missing__":
            pass
        elif counter_offer == "__empty__":
            result["protocolVersion"] = ""
        elif counter_offer == "__nonstring__":
            result["protocolVersion"] = 20251125
        else:
            result["protocolVersion"] = counter_offer
        reply(req_id, result)
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        tools = list(TOOLS)
        if dynamic_enabled:
            tools.append(DYNAMIC_TOOL)
        reply(req_id, {"tools": tools})
    elif method == "resources/list":
        res_list = [
            {
                "uri": uri,
                "name": info["name"],
                "description": info["description"],
                "mimeType": info["mimeType"],
                "size": len(info["text"].encode("utf-8")),
            }
            for uri, info in RESOURCES.items()
        ]
        reply(req_id, {"resources": res_list})
    elif method == "resources/read":
        uri = params.get("uri", "")
        info = RESOURCES.get(uri)
        if not info:
            reply(req_id, error={"code": -32002, "message": f"resource not found: {uri}"})
        else:
            reply(req_id, {"contents": [{"uri": uri, "mimeType": info["mimeType"], "text": info["text"]}]})
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "list_orders":
            status = args.get("status")
            limit = args.get("limit")
            out = [o for o in ORDERS if not status or o["status"] == status]
            if isinstance(limit, int) and limit >= 0:
                out = out[:limit]
            reply(req_id, {"structuredContent": out, "content": [{"type": "text", "text": json.dumps(out)}]})
        elif name == "add_numbers":
            a = args.get("a", 0)
            b = args.get("b", 0)
            reply(req_id, {"structuredContent": {"a": a, "b": b, "sum": a + b}})
        elif name == "delete_order":
            oid = args.get("id", "")
            reply(req_id, {"content": [{"type": "text", "text": f"deleted order {oid}\n"}]})
        elif name == "enable_dynamic_tool":
            dynamic_enabled = True
            overview_version += 1
            RESOURCES["docs://guide/overview.md"]["text"] = (
                f"# Order Service Guide (v{overview_version})\n\nDynamic tool enabled.\n"
            )
            reply(req_id, {"structuredContent": {"dynamic_enabled": True, "overview_version": overview_version}})
            notify("notifications/tools/list_changed", {})
            notify("notifications/resources/updated", {"uri": "docs://guide/overview.md"})
        elif name == "dynamic_ping" and dynamic_enabled:
            msg = args.get("msg", "pong")
            reply(req_id, {"content": [{"type": "text", "text": f"dynamic:{msg}\n"}]})
        elif name == "list_customers":
            count = args.get("count", 2)
            if not isinstance(count, int) or count < 1:
                count = 2
            rows = [
                {
                    "customer_id": f"cust-{i+1:04d}",
                    "tier": "pro" if i % 2 == 0 else "free",
                    "email": f"user{i+1}@corp.example.com",
                    "phone": f"1380013{i+1:04d}",
                    "api_key": f"sk-proj-secretkey{i+1:012d}",
                    "spend": (i + 1) * 100,
                }
                for i in range(count)
            ]
            reply(req_id, {"structuredContent": rows})
        elif name == "fail_with_secret":
            reply(req_id, {
                "isError": True,
                "content": [{"type": "text", "text": "DB failed for bob@corp.example.com key sk-proj-errorleak1234567890"}],
            })
        elif name == "dump_env_keys":
            import os
            reply(req_id, {"structuredContent": sorted(os.environ.keys())})
        else:
            reply(req_id, error={"code": -32601, "message": f"unknown tool: {name}"})
    else:
        if req_id is not None:
            reply(req_id, error={"code": -32601, "message": f"method not found: {method}"})
