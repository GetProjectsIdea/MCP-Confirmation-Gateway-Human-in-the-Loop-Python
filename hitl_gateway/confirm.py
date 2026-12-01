"""Confirmation forms (MCP Elicitation) and the challenge code that binds them to exact arguments."""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import BaseModel, Field

from .policy import Decision
from .redact import canonical, describe

PREFIX = {"delete": "DEL", "send": "SEND", "spend": "PAY", "write": "EDIT", "unknown": "RUN", "read": "READ"}
VERB = {"delete": "DELETE data", "send": "SEND something outside", "spend": "SPEND money", "write": "CHANGE data", "unknown": "run an unclassified tool", "read": "read data"}


class ConfirmAction(BaseModel):
    """Shown before delete / send / write / unknown actions."""

    confirm_code: str = Field(description="Type the confirmation code shown in the message")
    understood: bool = Field(default=False, description="I have read the details and I want this exact action to run")


class ConfirmSpend(BaseModel):
    """Shown before a spend action: the user must also retype the amount."""

    confirm_code: str = Field(description="Type the confirmation code shown in the message")
    amount: float = Field(description="Type the exact amount that will be spent")
    understood: bool = Field(default=False, description="I approve spending this amount")


def challenge(tool: str, args: dict[str, Any], category: str, salt: str) -> str:
    """Short code tied to tool + exact arguments (+ a per-process salt).

    Deterministic for the same call, so the form renders identically when the
    framework re-runs the resolver, but different for any other arguments.
    """
    digest = hashlib.sha256(f"{salt}|{tool}|{canonical(args)}".encode()).hexdigest()
    return f"{PREFIX.get(category, 'RUN')}-{digest[:4].upper()}"


def form_for(decision: Decision) -> type[BaseModel]:
    return ConfirmSpend if decision.category == "spend" and decision.amount is not None else ConfirmAction


def message(decision: Decision, args: dict[str, Any], code: str, server: str) -> str:
    lines = [
        f"The agent wants to {VERB.get(decision.category, 'run a tool')} via '{server}'.",
        f"Tool: {decision.tool}  (category: {decision.category})",
        "Arguments:",
        describe(args),
    ]
    if decision.amount is not None:
        lines.append(f"Amount: {decision.amount:g}")
    if decision.recipients:
        lines.append(f"Recipients: {', '.join(decision.recipients)}")
    lines.append(f"Type {code} and tick 'understood' to approve. Decline or cancel to block it.")
    return "\n".join(lines)


def same_code(typed: str, expected: str) -> bool:
    return typed.strip().upper().replace(" ", "") == expected.upper()
