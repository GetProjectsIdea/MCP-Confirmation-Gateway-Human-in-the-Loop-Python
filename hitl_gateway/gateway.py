"""The gateway itself: an MCP server that proxies every tool of a downstream MCP server.

For each downstream tool we register a proxy tool with the *same name and input
schema*. Its confirmation parameter is filled by a resolver (``Resolve``) that
runs the policy first:

* ``allow``   -> nothing to ask, the call is forwarded;
* ``deny``    -> the call is refused before any human is asked;
* ``confirm`` -> an MCP Elicitation form is shown and the call is forwarded only
  if the user accepts and types the code bound to these exact arguments.

The SDK picks the transport: a standalone ``elicitation/create`` request on
protocol 2025-11-25, or an ``InputRequiredResult`` round trip on 2026-07-28.
A client that cannot show forms gets an error, so nothing risky runs (fail closed).
"""

from __future__ import annotations

import inspect
import keyword
import re
import secrets
from typing import Annotated, Any

from mcp import Client, types
from mcp.server.mcpserver import (
    AcceptedElicitation,
    Context,
    Elicit,
    ElicitationResult,
    MCPServer,
    Resolve,
)
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

from . import __version__
from .audit import AuditLog
from .confirm import ConfirmSpend, challenge, form_for, message, same_code
from .policy import Decision, Policy, default_policy

INSTRUCTIONS = (
    "Every tool here is protected by a human-in-the-loop gateway. Read-only tools run at once. "
    "Tools that delete, send, spend or change data ask the user to confirm first. "
    "If a result says NOT EXECUTED, do not retry with other wording: tell the user what was blocked and why."
)
OWN_TOOLS = {"gateway_policy", "gateway_audit_log"}


def _text(msg: str, data: dict[str, Any], is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=msg)], structured_content=data, is_error=is_error)


def _py_name(name: str, taken: set[str]) -> str:
    base = name if name.isidentifier() and not keyword.iskeyword(name) and not name.startswith("_") else "arg_" + re.sub(r"\W", "_", name)
    out, i = base, 2
    while out in taken:
        out, i = f"{base}_{i}", i + 1
    taken.add(out)
    return out


class Gateway:
    """Holds the downstream client, the policy, the audit log and per-session counters."""

    def __init__(self, downstream: Client, policy: Policy | None = None, audit: AuditLog | None = None,
                 name: str = "hitl-gateway", downstream_name: str = "downstream") -> None:
        self.downstream = downstream
        self.policy = policy or default_policy()
        self.audit = audit or AuditLog()
        self.name = name
        self.downstream_name = downstream_name
        self.salt = secrets.token_hex(8)
        self.spent = 0.0
        self.tools: dict[str, types.Tool] = {}
        self.server: MCPServer | None = None

    # ------------------------------------------------------------------ build
    async def build(self) -> MCPServer:
        mcp = MCPServer(self.name, title="Human-in-the-Loop MCP Gateway", version=__version__, instructions=INSTRUCTIONS)
        listed = (await self.downstream.list_tools()).tools
        for tool in listed:
            if tool.name in OWN_TOOLS:
                self.audit.record("startup", tool.name, "skipped", reason="name clashes with a gateway tool")
                continue
            self.tools[tool.name] = tool
            self._register_proxy(mcp, tool)
        self._register_own_tools(mcp)
        self.audit.record("startup", "*", "ready", downstream=self.downstream_name, tools=sorted(self.tools))
        self.server = mcp
        return mcp

    def explain(self) -> list[dict[str, Any]]:
        """Policy decision for each tool with empty arguments (what happens by default)."""
        rows = []
        for t in self.tools.values():
            cat, why = self.policy.classify(t)
            d = self.policy.decide(t, {}, self.spent)
            rows.append({"tool": t.name, "category": cat, "why": why, "default_action": d.action})
        return rows

    # ------------------------------------------------------------------ proxies
    def _register_proxy(self, mcp: MCPServer, tool: types.Tool) -> None:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        props: dict[str, Any] = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        taken: set[str] = {"hitl_confirmation"}
        params, wire = [], {}
        for arg in props:
            py = _py_name(arg, taken)
            wire[py] = arg
            ann = Annotated[Any, Field(alias=arg)] if py != arg else Any
            default = inspect.Parameter.empty if arg in required else None
            params.append(inspect.Parameter(py, inspect.Parameter.KEYWORD_ONLY, annotation=ann, default=default))
        gw = self

        def collect(kw: dict[str, Any]) -> dict[str, Any]:
            out = {}
            for k, v in kw.items():
                if k == "hitl_confirmation" or v is None:
                    continue
                out[wire.get(k, k)] = v
            return out

        def ask(ctx: Context) -> Elicit[BaseModel] | None:
            # The resolver reads the same arguments the tool body will forward:
            # known properties only, explicit nulls dropped (see collect()).
            raw = (ctx.request_context.params or {}).get("arguments") or {}
            args = {k: v for k, v in raw.items() if k in props and v is not None}
            d = gw.policy.decide(tool, args, gw.spent)
            if d.action == "deny":
                gw.audit.record("call", tool.name, "denied", category=d.category, reason=d.reason, args=args)
                raise ToolError(f"NOT EXECUTED: blocked by gateway policy: {d.reason}")
            if d.action == "allow":
                return None
            code = challenge(tool.name, args, d.category, gw.salt)
            return Elicit(message(d, args, code, gw.downstream_name), form_for(d))

        async def proxy(**kw: Any) -> types.CallToolResult:
            conf = kw.get("hitl_confirmation")
            args = collect(kw)
            d = gw.policy.decide(tool, args, gw.spent)
            if d.action == "deny":  # re-check: the budget may have moved since the form was shown
                gw.audit.record("call", tool.name, "denied", category=d.category, reason=d.reason, args=args)
                return _text(f"NOT EXECUTED: blocked by gateway policy: {d.reason}", {"executed": False, "outcome": "denied", "reason": d.reason}, True)
            outcome = "allowed"
            if d.action == "confirm":
                if not isinstance(conf, AcceptedElicitation):
                    action = getattr(conf, "action", "cancel")
                    outcome = "declined" if action == "decline" else "cancelled"
                    gw.audit.record("call", tool.name, outcome, category=d.category, args=args)
                    return _text(f"NOT EXECUTED: the user {outcome} '{tool.name}'.", {"executed": False, "outcome": outcome})
                form = conf.data
                expected = challenge(tool.name, args, d.category, gw.salt)
                problems = []
                if form is None or not same_code(form.confirm_code, expected):
                    problems.append("confirmation code did not match")
                if form is not None and not form.understood:
                    problems.append("'understood' was not ticked")
                if isinstance(form, ConfirmSpend) and d.amount is not None and abs(form.amount - d.amount) > 1e-9:
                    problems.append(f"typed amount {form.amount:g} differs from {d.amount:g}")
                if problems:
                    gw.audit.record("call", tool.name, "mismatch", category=d.category, problems=problems, args=args)
                    return _text("NOT EXECUTED: " + "; ".join(problems) + ".", {"executed": False, "outcome": "mismatch", "problems": problems})
                outcome = "approved"
            try:
                result = await gw.downstream.call_tool(tool.name, args)
            except Exception as exc:  # downstream crashed or went away
                gw.audit.record("call", tool.name, "downstream_error", category=d.category, approval=outcome, error=type(exc).__name__, args=args)
                return _text(f"Downstream server failed: {type(exc).__name__}", {"executed": False, "outcome": "downstream_error"}, True)
            if d.category == "spend" and d.amount is not None and not result.is_error:
                gw.spent += d.amount
            gw.audit.record("call", tool.name, outcome, category=d.category, args=args, downstream_error=bool(result.is_error),
                            **({"amount": d.amount, "spent_total": gw.spent} if d.amount is not None else {}))
            return result

        cparam = inspect.Parameter("hitl_confirmation", inspect.Parameter.KEYWORD_ONLY,
                                   annotation=Annotated[ElicitationResult[BaseModel], Resolve(ask)])
        proxy.__signature__ = inspect.Signature([*params, cparam], return_annotation=types.CallToolResult)  # type: ignore[attr-defined]
        proxy.__annotations__ = {p.name: p.annotation for p in params} | {"hitl_confirmation": cparam.annotation, "return": types.CallToolResult}
        cat, _ = self.policy.classify(tool)
        meta = dict(tool.meta or {}) | {"hitl/category": cat}
        mcp.add_tool(proxy, name=tool.name, title=tool.title, description=tool.description or "", annotations=tool.annotations, meta=meta)
        # Advertise the downstream schema unchanged (our arg model accepts it field by field).
        mcp._tool_manager.get_tool(tool.name).parameters = schema  # noqa: SLF001

    # ------------------------------------------------------------------ gateway's own tools
    def _register_own_tools(self, mcp: MCPServer) -> None:
        gw = self
        ro = types.ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

        @mcp.tool(annotations=ro)
        def gateway_policy() -> dict[str, Any]:
            """Show how the gateway treats each downstream tool (allow / confirm / deny) and the spend so far."""
            lim = gw.policy.limits
            return {"tools": gw.explain(), "spent_this_session": gw.spent,
                    "limits": {"max_spend_per_call": lim.max_spend_per_call, "session_spend_budget": lim.session_spend_budget,
                               "allowed_email_domains": lim.allowed_email_domains, "protected_paths": lim.protected_paths}}

        @mcp.tool(annotations=ro)
        def gateway_audit_log(limit: int = 10) -> dict[str, Any]:
            """Latest audit entries (allowed, approved, declined, denied, mismatch). Arguments are redacted."""
            return {"entries": gw.audit.tail(max(1, min(limit, 100)))}


async def build_gateway(downstream: Client, policy: Policy | None = None, audit: AuditLog | None = None, **kw: Any) -> Gateway:
    gw = Gateway(downstream, policy, audit, **kw)
    await gw.build()
    return gw


def decision_summary(d: Decision) -> str:
    return f"{d.tool}: {d.category} -> {d.action} ({d.reason})"
