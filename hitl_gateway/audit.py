"""Tamper-evident audit log: append-only JSON Lines with a SHA-256 hash chain.

Every line stores the hash of the previous line, so editing or deleting an old
entry breaks the chain and ``verify`` reports the first broken line. Arguments
are redacted before they are written, so tokens and passwords never reach disk.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .redact import redact, shorten

GENESIS = "0" * 64


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


@dataclass
class VerifyReport:
    ok: bool
    entries: int
    error: str = ""
    line: int | None = None


class AuditLog:
    def __init__(self, path: str | Path | None = None, clock=None) -> None:
        self.path = Path(path) if path else None
        self.entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._last = GENESIS
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    e = json.loads(line)
                    self.entries.append(e)
                    self._last = e.get("hash", self._last)

    def record(self, event: str, tool: str, outcome: str, **details: Any) -> dict[str, Any]:
        with self._lock:
            entry: dict[str, Any] = {
                "seq": len(self.entries) + 1,
                "ts": self._clock().isoformat(timespec="seconds"),
                "event": event,
                "tool": tool,
                "outcome": outcome,
                **{k: shorten(redact(v, k), 300) for k, v in details.items()},
                "prev": self._last,
            }
            entry["hash"] = _digest(entry)
            self._last = entry["hash"]
            self.entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return entry

    def tail(self, n: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(e) for e in self.entries[-n:]]


def verify_entries(entries: list[dict[str, Any]]) -> VerifyReport:
    prev = GENESIS
    for i, e in enumerate(entries, 1):
        if e.get("prev") != prev:
            return VerifyReport(False, len(entries), "chain broken: 'prev' does not match the previous hash (line removed or reordered?)", i)
        if e.get("hash") != _digest(e):
            return VerifyReport(False, len(entries), "hash mismatch: this entry was edited", i)
        if e.get("seq") != i:
            return VerifyReport(False, len(entries), f"sequence gap: expected seq {i}", i)
        prev = e["hash"]
    return VerifyReport(True, len(entries))


def verify_file(path: str | Path) -> VerifyReport:
    entries = []
    for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            return VerifyReport(False, len(entries), "line is not valid JSON", i)
    return verify_entries(entries)
