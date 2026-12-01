# Human-in-the-Loop MCP Confirmation Gateway (Python)

A **local MCP proxy** that adds **action-level authorization** to any MCP server. Put it between your agent host (Claude, Antigravity, VS Code, Cursor or your own client) and a real MCP server:

- **Read-only tools** pass straight through.
- Tools that **delete, send, spend or change data** pause and show the user an **MCP Elicitation confirmation form**. The call runs only if the user types a short code tied to the *exact* arguments (and, for payments, retypes the amount).
- **Hard limits** (max spend per call, session budget, allowed email domains, protected paths) **deny** a call before any human is asked.
- Every decision goes into a **tamper-evident audit log** (JSON Lines with a SHA-256 hash chain, secrets redacted).

Full tutorial: **https://getprojects.org/mcp-server-authorization-python/**

![Architecture of the human-in-the-loop MCP gateway](docs/screenshots/architecture.png)

> **Defensive project.** The gateway only adds checks; it never weakens the downstream server's own authentication. The bundled `campus-desk` server is a simulation: no real email is sent, no real money moves.

## Features

| Feature | How |
| --- | --- |
| Transparent proxy | Same tool names, descriptions, annotations and **input schemas** as the downstream server |
| Policy engine | TOML policy: `allow` / `confirm` / `deny` per category (`read`, `write`, `delete`, `send`, `spend`, `unknown`) plus explicit wildcard rules |
| Safe classification | Tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) + name hints; a tool *named* `delete_*` is never trusted as read-only; unknown tools need a human |
| Confirmation forms | MCP Elicitation through the SDK's `Resolve`/`Elicit` resolvers: works on protocol **2025-11-25** (standalone `elicitation/create`) and **2026-07-28** (`InputRequiredResult` round trip) |
| Argument binding | Approval code = SHA-256 of tool + canonical arguments + per-process salt, so a code for one file cannot approve another |
| Hard limits | `max_spend_per_call`, `session_spend_budget`, `auto_approve_spend_below`, `allowed_email_domains`, `protected_paths` (with `..` normalisation) |
| Fail closed | A client without elicitation support gets an error; nothing risky runs |
| Audit log | Hash-chained JSONL, redacts passwords/tokens/API keys, `audit verify` finds edited, deleted or reordered lines |
| Tests | **105 pytest tests**, offline, both protocol versions, plus a real stdio end-to-end test (agent → gateway → server processes) |

## Install

```bash
git clone https://github.com/GetProjectsIdea/MCP-Confirmation-Gateway-Human-in-the-Loop-Python.git
cd MCP-Confirmation-Gateway-Human-in-the-Loop-Python
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Python 3.11+ and the official MCP Python SDK (`mcp>=2.3,<3`).

## Try it

```bash
mcp-hitl-gateway demo --audit demo-audit.jsonl   # scripted walkthrough with a simulated user
mcp-hitl-gateway explain                         # allow / confirm / deny for each tool
mcp-hitl-gateway audit verify demo-audit.jsonl   # check the hash chain
pytest -q                                        # 105 passed
```

![Demo output](docs/screenshots/demo.png)

## Use it with your agent

Wrap any stdio MCP server. Everything after `--` is the downstream command:

```bash
mcp-hitl-gateway serve --policy examples/policy.toml --audit hitl-audit.jsonl \
    --name campus-desk -- python -m hitl_gateway campus-desk
```

Client config (`examples/mcp-client-config.json`):

```json
{
  "mcpServers": {
    "campus-desk-guarded": {
      "command": "python",
      "args": ["-m", "hitl_gateway", "serve", "--policy", "examples/policy.toml",
               "--audit", "hitl-audit.jsonl", "--name", "campus-desk",
               "--", "python", "-m", "hitl_gateway", "campus-desk"]
    }
  }
}
```

Your client must support **form elicitation** to approve risky calls. If it does not, those calls fail safely.

## Policy file

```toml
[defaults]
read = "allow"
write = "confirm"
delete = "confirm"
send = "confirm"
spend = "confirm"
unknown = "confirm"

[limits]
max_spend_per_call = 2000
session_spend_budget = 5000
allowed_email_domains = ["college.edu.in"]
protected_paths = ["records/*", "*.db", ".env"]

[[rules]]
tool = "wipe_*"
action = "deny"
reason = "bulk wipes are never allowed through an agent"
```

Order of checks: explicit `action` rules → protected paths → email domains → spend limits → category default. Limits always **deny**; a click cannot override them. See `examples/strict-policy.toml` for an exam-week profile that ignores server annotations and blocks all spending.

## Project structure

```text
hitl_gateway/
├── gateway.py       # proxy tools, Resolve/Elicit confirmation, forwarding, gateway_policy & gateway_audit_log tools
├── policy.py        # TOML policy, classification, limits, decisions
├── confirm.py       # confirmation forms, argument-bound challenge codes
├── audit.py         # hash-chained JSONL audit log + verify
├── redact.py        # secret redaction and readable argument rendering
├── campus_desk.py   # simulated downstream MCP server (files, email outbox, fee wallet)
├── cli.py           # serve | demo | explain | audit verify | audit tail | campus-desk
└── __main__.py
examples/            # policy.toml, strict-policy.toml, mcp-client-config.json
tests/               # 105 tests
```

## How a confirmation works

1. The agent calls `delete_file(path="notes/os-deadlock.md")` on the gateway.
2. The proxy's resolver runs the policy: category `delete`, action `confirm`.
3. The gateway asks the client for a form: *Type DEL-55B3 and tick 'understood'*.
4. The user accepts with the right code → the call is forwarded to the real server and logged as `approved`. Decline, cancel, a wrong code, an unticked box or a wrong amount → `NOT EXECUTED` and logged.

![Confirmation flow](docs/screenshots/confirmation-flow.png)

## Limitations and ideas

- Downstream tool lists are read once at start-up (no `tools/list_changed` refresh yet).
- An explicit `null` argument is dropped before forwarding.
- The gateway trusts the user's client to show the form to a real person; it is a safety layer, not a replacement for OAuth/identity on the real server.
- Ideas: per-user roles, URL-mode elicitation for out-of-band approval, HTTP transport with OAuth, a small web dashboard for the audit log.

## License

MIT © 2026 Pardeep Patel
