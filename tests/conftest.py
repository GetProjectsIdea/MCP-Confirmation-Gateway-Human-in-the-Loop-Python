from __future__ import annotations

import json
import re
from contextlib import asynccontextmanager
from typing import Any

import pytest
from mcp import Client, types

from hitl_gateway.audit import AuditLog
from hitl_gateway.campus_desk import build_campus_desk
from hitl_gateway.gateway import build_gateway
from hitl_gateway.policy import default_policy


class FormUser:
    """Fake person answering confirmation forms. Records every form it was shown."""

    def __init__(self, action: str = "accept", code: str | None = None, amount: float | None = None, understood: bool = True) -> None:
        self.action, self.code, self.amount, self.understood = action, code, amount, understood
        self.seen: list[Any] = []

    async def __call__(self, context, params):
        self.seen.append(params)
        if self.action != "accept":
            return types.ElicitResult(action=self.action)
        real = re.search(r"Type (\S+) and", params.message).group(1)
        content: dict[str, Any] = {"confirm_code": self.code or real, "understood": self.understood}
        if "amount" in params.requested_schema.get("properties", {}):
            shown = re.search(r"Amount: ([0-9.]+)", params.message)
            content["amount"] = self.amount if self.amount is not None else float(shown.group(1))
        return types.ElicitResult(action="accept", content=content)


def data(result) -> dict[str, Any]:
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


def text(result) -> str:
    return " ".join(getattr(b, "text", "") for b in result.content)


@pytest.fixture(params=["legacy", "auto"], ids=["proto-2025-11-25", "proto-2026-07-28"])
def mode(request):
    return request.param


@asynccontextmanager
async def make(policy=None):
    """(desk_server, gateway) with the default policy and an in-memory audit log."""
    desk = build_campus_desk()
    async with Client(desk) as down:
        gw = await build_gateway(down, policy or default_policy(), AuditLog(), downstream_name="campus-desk")
        yield desk, gw


def agent(gw, user=None, mode="auto"):
    return Client(gw.server, mode=mode, elicitation_callback=user or FormUser("decline"))
