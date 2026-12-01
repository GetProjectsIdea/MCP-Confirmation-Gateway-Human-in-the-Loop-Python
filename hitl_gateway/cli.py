"""Command line: serve | demo | explain | audit verify | audit tail | campus-desk."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import anyio
from mcp import Client, StdioServerParameters, types

from . import __version__
from .audit import AuditLog, verify_file
from .campus_desk import build_campus_desk
from .gateway import build_gateway
from .policy import Policy, PolicyError, default_policy

USE_COLOR = (sys.stdout.isatty() or os.environ.get("FORCE_COLOR") == "1") and not os.environ.get("NO_COLOR")


def c(code: str, s: str) -> str:
    return f"\x1b[{code}m{s}\x1b[0m" if USE_COLOR else s


def _policy(path: str | None) -> Policy:
    return Policy.load(path) if path else default_policy()


def _downstream(cmd: list[str]) -> StdioServerParameters:
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise SystemExit("give the downstream server command after --, e.g. -- python -m hitl_gateway campus-desk")
    return StdioServerParameters(command=cmd[0], args=cmd[1:], env=dict(os.environ))


# ---------------------------------------------------------------------- serve
async def _serve(args: argparse.Namespace) -> None:
    policy = _policy(args.policy)
    async with Client(_downstream(args.downstream)) as down:
        gw = await build_gateway(down, policy, AuditLog(args.audit), downstream_name=args.name)
        print(f"hitl-gateway {__version__}: proxying {len(gw.tools)} tools, audit -> {args.audit}", file=sys.stderr)
        await gw.server.run_stdio_async()


# ---------------------------------------------------------------------- explain
async def _explain(args: argparse.Namespace) -> None:
    policy = _policy(args.policy)
    target: Any = _downstream(args.downstream) if args.downstream else build_campus_desk()
    async with Client(target) as down:
        gw = await build_gateway(down, policy)
        colors = {"allow": "32", "confirm": "33", "deny": "31"}
        print(c("1", f"{'tool':<16}{'category':<10}{'action':<9}why"))
        for row in gw.explain():
            act = row["default_action"]
            print(f"{row['tool']:<16}{row['category']:<10}{c(colors[act], f'{act:<9}')}{row['why']}")


# ---------------------------------------------------------------------- demo
class ScriptedUser:
    """Answers confirmation forms from a script, the way a person would in a client UI."""

    def __init__(self) -> None:
        self.plan: list[str] = []

    async def __call__(self, ctx: Any, params: types.ElicitRequestFormParams) -> types.ElicitResult:
        step = self.plan.pop(0) if self.plan else "decline"
        msg = params.message
        print(c("36", "  ┌─ confirmation form shown to the user"))
        for line in msg.splitlines():
            print(c("36", "  │ ") + line)
        code = re.search(r"Type (\S+) and", msg)
        amount = re.search(r"Amount: ([0-9.]+)", msg)
        if step == "decline":
            print(c("36", "  └─ user clicks ") + c("1;31", "Decline"))
            return types.ElicitResult(action="decline")
        typed = code.group(1) if code and step == "accept" else "DEL-0000"
        content: dict[str, Any] = {"confirm_code": typed, "understood": True}
        if "amount" in params.requested_schema.get("properties", {}):
            content["amount"] = float(amount.group(1)) if amount else 0.0
        print(c("36", f"  └─ user types {typed!r}, ticks 'understood', clicks ") + c("1;32", "Accept"))
        return types.ElicitResult(action="accept", content=content)


def _show(result: types.CallToolResult) -> str:
    if result.structured_content:
        return json.dumps(result.structured_content, ensure_ascii=False)
    return " ".join(getattr(b, "text", "") for b in result.content)


async def _demo(args: argparse.Namespace) -> None:
    desk = build_campus_desk()
    audit_path = Path(args.audit) if args.audit else None
    if audit_path and audit_path.exists():
        audit_path.unlink()
    user = ScriptedUser()
    steps = [
        ("Read a note (read-only: passes straight through)", "read_file", {"path": "notes/dbms-unit3.md"}, []),
        ("Delete a note, user approves with the right code", "delete_file", {"path": "notes/os-deadlock.md"}, ["accept"]),
        ("Delete the report, user types a wrong code", "delete_file", {"path": "project/report-draft.md"}, ["wrong"]),
        ("Email the guide, user declines", "send_email", {"to": ["mehta@college.edu.in"], "subject": "Weekly update", "body": "Draft attached."}, ["decline"]),
        ("Email an outside address (policy: deny, nobody is asked)", "send_email", {"to": ["someone@gmail.com"], "subject": "Marks", "body": "see file"}, []),
        ("Pay a hackathon fee of 499, user approves", "pay_fee", {"amount_inr": 499, "purpose": "Smart India Hackathon registration"}, ["accept"]),
        ("Pay 4999 (above max_spend_per_call: deny)", "pay_fee", {"amount_inr": 4999, "purpose": "laptop"}, []),
        ("Read protected student records (deny)", "read_file", {"path": "records/../records/marks-sem5.csv"}, []),
    ]
    async with Client(desk) as down:
        gw = await build_gateway(down, _policy(args.policy), AuditLog(audit_path), downstream_name="campus-desk")
        async with Client(gw.server, elicitation_callback=user) as agent:
            print(c("1", f"Gateway in front of campus-desk: {len(gw.tools)} tools proxied\n"))
            for i, (title, tool, targs, plan) in enumerate(steps, 1):
                user.plan = list(plan)
                print(c("1;36", f"== {i}. {title} =="))
                print(f"  agent calls {tool}({json.dumps(targs, ensure_ascii=False)})")
                r = await agent.call_tool(tool, targs)
                colour = "31" if r.is_error or "NOT EXECUTED" in _show(r) or '"executed": false' in _show(r) else "32"
                print("  result: " + c(colour, _show(r)[:220]) + "\n")
    st = desk.campus
    print(c("1", "State after the demo:"), f"files={len(st.files)}, outbox={len(st.outbox)}, wallet={st.wallet:g}")
    print(c("1", "Audit log:"))
    for e in gw.audit.tail(20):
        if e["event"] == "call":
            col = {"allowed": "32", "approved": "32", "denied": "31", "mismatch": "33", "declined": "33", "cancelled": "33"}.get(e["outcome"], "0")
            out = e["outcome"]
            print(f"  #{e['seq']:<3}{e['tool']:<13}{c(col, f'{out:<9}')} hash {e['hash'][:12]}… prev {e['prev'][:12]}…")
    if audit_path:
        rep = verify_file(audit_path)
        print(c("1;32" if rep.ok else "1;31", f"audit verify {audit_path.name}: {'OK' if rep.ok else 'BROKEN'} ({rep.entries} entries)"))


# ---------------------------------------------------------------------- audit
def _audit(args: argparse.Namespace) -> int:
    if args.audit_cmd == "verify":
        rep = verify_file(args.file)
        if rep.ok:
            print(c("1;32", f"OK: {rep.entries} entries, hash chain intact"))
            return 0
        print(c("1;31", f"BROKEN at line {rep.line}: {rep.error}"))
        return 1
    lines = [json.loads(x) for x in Path(args.file).read_text(encoding="utf-8").splitlines() if x.strip()]
    for e in lines[-args.n:]:
        print(json.dumps(e, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcp-hitl-gateway", description="Human-in-the-loop MCP confirmation gateway.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the gateway over stdio in front of a downstream MCP server")
    s.add_argument("--policy", help="policy TOML (default: built-in safe policy)")
    s.add_argument("--audit", default="hitl-audit.jsonl", help="audit log path (JSON Lines)")
    s.add_argument("--name", default="downstream", help="name shown to the user in forms")
    s.add_argument("downstream", nargs=argparse.REMAINDER, help="-- command to start the downstream server")
    d = sub.add_parser("demo", help="scripted demo against the in-memory campus-desk server")
    d.add_argument("--policy")
    d.add_argument("--audit", help="also write the audit log to this file")
    e = sub.add_parser("explain", help="show allow/confirm/deny for each tool")
    e.add_argument("--policy")
    e.add_argument("downstream", nargs=argparse.REMAINDER)
    a = sub.add_parser("audit", help="verify or tail an audit log")
    asub = a.add_subparsers(dest="audit_cmd", required=True)
    av = asub.add_parser("verify")
    av.add_argument("file")
    at = asub.add_parser("tail")
    at.add_argument("file")
    at.add_argument("-n", type=int, default=10)
    sub.add_parser("campus-desk", help="run the demo downstream server over stdio")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "serve":
            anyio.run(_serve, args)
        elif args.cmd == "demo":
            anyio.run(_demo, args)
        elif args.cmd == "explain":
            anyio.run(_explain, args)
        elif args.cmd == "audit":
            return _audit(args)
        elif args.cmd == "campus-desk":
            build_campus_desk().run()
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    return 0
