"""Redaction and short, human-readable rendering of tool arguments."""

from __future__ import annotations

import json
import re
from typing import Any

SECRET_KEY = re.compile(r"(^|[_\-.])(pass(word|wd)?|secret|token|api[_-]?key|apikey|authorization|auth|otp|pin|cookie|session[_-]?id|private[_-]?key)($|[_\-.])", re.I)
# values that look like credentials even under an innocent key
SECRET_VALUE = re.compile(r"^(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\..*)$")
MASK = "***redacted***"


def redact(value: Any, key: str = "") -> Any:
    """Return a copy of ``value`` with secret-looking keys and values masked."""
    if key and SECRET_KEY.search(key):
        return MASK
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v, key) for v in value]
    if isinstance(value, str) and SECRET_VALUE.match(value.strip()):
        return MASK
    return value


def shorten(value: Any, limit: int = 120) -> Any:
    """Truncate long strings (recursively) so a confirmation form stays readable."""
    if isinstance(value, str) and len(value) > limit:
        return value[: limit - 1] + "…"
    if isinstance(value, dict):
        return {k: shorten(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [shorten(v, limit) for v in value[:20]] + (["…"] if len(value) > 20 else [])
    return value


def canonical(args: dict[str, Any]) -> str:
    """Stable JSON used to bind an approval to the exact arguments."""
    return json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def describe(args: dict[str, Any]) -> str:
    """One line per argument, redacted and shortened, for the confirmation message."""
    if not args:
        return "  (no arguments)"
    safe = shorten(redact(args))
    return "\n".join(f"  {k} = {json.dumps(v, ensure_ascii=False, default=str)}" for k, v in sorted(safe.items()))
