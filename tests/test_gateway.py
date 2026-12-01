import json

import pytest
from conftest import FormUser, agent, data, make, text
from mcp import Client, types
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError

from hitl_gateway.audit import verify_entries
from hitl_gateway.gateway import build_gateway
from hitl_gateway.policy import Policy

DESK_TOOLS = {"list_files", "read_file", "write_file", "delete_file", "send_email", "pay_fee", "wallet_balance"}


async def test_tools_mirror_downstream():
    async with make() as (desk, gw):
        async with Client(desk) as d, agent(gw) as a:
            down = {t.name: t for t in (await d.list_tools()).tools}
            up = {t.name: t for t in (await a.list_tools()).tools}
        assert set(up) == DESK_TOOLS | {"gateway_policy", "gateway_audit_log"}
        for name in DESK_TOOLS:
            assert up[name].input_schema == down[name].input_schema
            assert up[name].description == down[name].description
            assert up[name].annotations == down[name].annotations
        assert up["delete_file"].meta["hitl/category"] == "delete"
        assert up["read_file"].meta["hitl/category"] == "read"


async def test_read_only_passes_without_form(mode):
    async with make() as (_, gw):
        user = FormUser("accept")
        async with agent(gw, user, mode) as a:
            r = await a.call_tool("read_file", {"path": "notes/dbms-unit3.md"})
        assert not r.is_error and "Normalization" in data(r)["text"]
        assert user.seen == []
        assert gw.audit.tail(1)[0]["outcome"] == "allowed"


async def test_delete_approved_with_correct_code(mode):
    async with make() as (desk, gw):
        user = FormUser("accept")
        async with agent(gw, user, mode) as a:
            r = await a.call_tool("delete_file", {"path": "notes/os-deadlock.md"})
        assert data(r) == {"deleted": "notes/os-deadlock.md"}
        assert "notes/os-deadlock.md" not in desk.campus.files
        assert len(user.seen) == 1
        form = user.seen[0]
        assert "notes/os-deadlock.md" in form.message and "DEL-" in form.message
        assert set(form.requested_schema["properties"]) == {"confirm_code", "understood"}
        assert gw.audit.tail(1)[0]["outcome"] == "approved"


@pytest.mark.parametrize("user,problem", [
    (FormUser("accept", code="DEL-0000"), "code did not match"),
    (FormUser("accept", understood=False), "understood"),
])
async def test_bad_confirmation_blocks(mode, user, problem):
    async with make() as (desk, gw):
        async with agent(gw, user, mode) as a:
            r = await a.call_tool("delete_file", {"path": "notes/os-deadlock.md"})
        out = data(r)
        assert out["executed"] is False and out["outcome"] == "mismatch"
        assert any(problem in p for p in out["problems"])
        assert "notes/os-deadlock.md" in desk.campus.files


@pytest.mark.parametrize("action,outcome", [("decline", "declined"), ("cancel", "cancelled")])
async def test_decline_and_cancel_block(mode, action, outcome):
    async with make() as (desk, gw):
        async with agent(gw, FormUser(action), mode) as a:
            r = await a.call_tool("send_email", {"to": ["mehta@college.edu.in"], "subject": "s", "body": "b"})
        assert data(r) == {"executed": False, "outcome": outcome}
        assert "NOT EXECUTED" in text(r)
        assert desk.campus.outbox == []
        assert gw.audit.tail(1)[0]["outcome"] == outcome


async def test_code_from_other_call_is_rejected(mode):
    async with make() as (desk, gw):
        first = FormUser("decline")
        async with agent(gw, first, mode) as a:
            await a.call_tool("delete_file", {"path": "notes/os-deadlock.md"})
        import re
        stolen = re.search(r"Type (\S+) and", first.seen[0].message).group(1)
        async with agent(gw, FormUser("accept", code=stolen), mode) as a:
            r = await a.call_tool("delete_file", {"path": "project/report-draft.md"})
        assert data(r)["outcome"] == "mismatch"
        assert "project/report-draft.md" in desk.campus.files


async def test_spend_approved_and_amount_checked(mode):
    async with make() as (desk, gw):
        user = FormUser("accept")
        async with agent(gw, user, mode) as a:
            r = await a.call_tool("pay_fee", {"amount_inr": 499, "purpose": "hackathon"})
            assert data(r)["wallet_left"] == 4501
            assert "amount" in user.seen[0].requested_schema["properties"]
            second = await a.call_tool("pay_fee", {"amount_inr": 300, "purpose": "x"})
            assert not second.is_error
            assert gw.spent == 799


async def test_spend_wrong_amount_blocks(mode):
    async with make() as (desk, gw):
        async with agent(gw, FormUser("accept", amount=49.9), mode) as a:
            r = await a.call_tool("pay_fee", {"amount_inr": 499, "purpose": "hackathon"})
        assert data(r)["outcome"] == "mismatch" and desk.campus.wallet == 5000 and gw.spent == 0


async def test_over_limit_is_denied_without_asking(mode):
    async with make() as (desk, gw):
        user = FormUser("accept")
        async with agent(gw, user, mode) as a:
            r = await a.call_tool("pay_fee", {"amount_inr": 4999, "purpose": "laptop"})
        assert r.is_error and "max_spend_per_call" in text(r)
        assert user.seen == [] and desk.campus.wallet == 5000
        assert gw.audit.tail(1)[0]["outcome"] == "denied"


async def test_session_budget(mode):
    async with make() as (desk, gw):
        async with agent(gw, FormUser("accept"), mode) as a:
            for _ in range(2):
                assert not (await a.call_tool("pay_fee", {"amount_inr": 2000, "purpose": "fees"})).is_error
            r = await a.call_tool("pay_fee", {"amount_inr": 1500, "purpose": "more"})
        assert r.is_error and "budget" in text(r)
        assert gw.spent == 4000 and desk.campus.wallet == 1000


async def test_failed_payment_does_not_count(mode):
    async with make() as (desk, gw):
        desk.campus.wallet = 100
        async with agent(gw, FormUser("accept"), mode) as a:
            r = await a.call_tool("pay_fee", {"amount_inr": 499, "purpose": "x"})
        assert r.is_error and gw.spent == 0
        assert gw.audit.tail(1)[0]["downstream_error"] is True


async def test_outside_email_and_protected_path_denied(mode):
    async with make() as (desk, gw):
        user = FormUser("accept")
        async with agent(gw, user, mode) as a:
            r1 = await a.call_tool("send_email", {"to": ["friend@gmail.com"], "subject": "marks", "body": "x"})
            r2 = await a.call_tool("read_file", {"path": "records/../records/marks-sem5.csv"})
            r3 = await a.call_tool("delete_file", {"path": "records/marks-sem5.csv"})
        assert r1.is_error and "outside the allowed domains" in text(r1)
        assert r2.is_error and "protected" in text(r2)
        assert r3.is_error and "protected" in text(r3)
        assert user.seen == [] and desk.campus.outbox == [] and "records/marks-sem5.csv" in desk.campus.files


async def test_client_without_forms_fails_closed(mode):
    async with make() as (desk, gw):
        async with Client(gw.server, mode=mode) as a:  # no elicitation_callback -> no elicitation capability
            try:
                r = await a.call_tool("delete_file", {"path": "notes/os-deadlock.md"})
                assert r.is_error
            except MCPError as exc:
                assert "elicitation" in str(exc).lower()
            ok = await a.call_tool("list_files", {})
            assert not ok.is_error
        assert "notes/os-deadlock.md" in desk.campus.files


async def test_downstream_validation_error_passes_through(mode):
    async with make() as (_, gw):
        async with agent(gw, FormUser("accept"), mode) as a:
            r = await a.call_tool("read_file", {"path": "nope.md"})
            missing = await a.call_tool("read_file", {})
        assert r.is_error and "nope.md" in text(r)
        assert missing.is_error


async def test_gateway_tools():
    async with make() as (_, gw):
        async with agent(gw, FormUser("accept")) as a:
            await a.call_tool("write_file", {"path": "notes/keys.md", "text": "ghp_" + "x" * 30})
            pol = data(await a.call_tool("gateway_policy", {}))
            log = data(await a.call_tool("gateway_audit_log", {"limit": 3}))
        rows = {r["tool"]: r for r in pol["tools"]}
        assert rows["write_file"]["default_action"] == "confirm" and rows["list_files"]["default_action"] == "allow"
        assert pol["limits"]["max_spend_per_call"] == 2000
        last = log["entries"][-1]
        assert last["tool"] == "write_file" and last["outcome"] == "approved"
        assert last["args"]["text"] == "***redacted***"
        assert verify_entries(gw.audit.entries).ok


def _odd_server() -> Server:
    """Low-level server with a hyphenated argument name and a tool that clashes with the gateway's."""

    async def list_tools(ctx, params):
        return types.ListToolsResult(tools=[
            types.Tool(name="archive_item", description="Archive an item.",
                       input_schema={"type": "object", "properties": {"item-id": {"type": "string"}, "note": {"type": "string"}},
                                     "required": ["item-id"]}),
            types.Tool(name="gateway_policy", description="Clash.", input_schema={"type": "object", "properties": {}},
                       annotations=types.ToolAnnotations(read_only_hint=True)),
        ])

    async def call_tool(ctx, params):
        args = params.arguments or {}
        out = {"archived": args.get("item-id"), "note": args.get("note", "")}
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(out))], structured_content=out)

    return Server("odd", on_list_tools=list_tools, on_call_tool=call_tool)


async def test_odd_argument_names_and_name_clash(mode):
    async with Client(_odd_server()) as down:
        gw = await build_gateway(down, Policy())
        user = FormUser("accept")
        async with agent(gw, user, mode) as a:
            tools = {t.name: t for t in (await a.list_tools()).tools}
            assert "item-id" in tools["archive_item"].input_schema["properties"]
            r = await a.call_tool("archive_item", {"item-id": "A-17", "note": "done"})
            pol = data(await a.call_tool("gateway_policy", {}))
    assert data(r) == {"archived": "A-17", "note": "done"}
    assert "RUN-" in user.seen[0].message  # unknown category needs a human
    assert "tools" in pol  # the gateway's own tool wins
    assert gw.audit.entries[0]["outcome"] == "skipped"


async def test_deny_everything_policy(mode):
    from hitl_gateway.campus_desk import build_campus_desk
    desk = build_campus_desk()
    p = Policy.from_dict({"rules": [{"tool": "*", "action": "deny", "reason": "maintenance window"}]})
    async with Client(desk) as down:
        gw = await build_gateway(down, p)
        async with agent(gw, FormUser("accept"), mode) as a:
            r = await a.call_tool("list_files", {})
    assert r.is_error and "maintenance window" in text(r)
