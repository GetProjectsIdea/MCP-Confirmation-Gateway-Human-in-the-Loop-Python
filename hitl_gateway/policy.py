"""Authorization policy: classify every downstream tool call and decide allow / confirm / deny.

The policy is plain TOML so a student (or an admin) can read it in one go::

    [defaults]            # what to do per category
    read = "allow"
    write = "confirm"
    delete = "confirm"
    send = "confirm"
    spend = "confirm"
    unknown = "confirm"   # fail safe: anything we cannot classify needs a human

    [limits]
    max_spend_per_call = 2000
    session_spend_budget = 5000
    allowed_email_domains = ["college.edu.in"]
    protected_paths = ["records/*", "*.db"]

    [[rules]]             # explicit rules win over everything else
    tool = "wipe_*"
    action = "deny"
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from mcp import types

Action = Literal["allow", "confirm", "deny"]
Category = Literal["read", "write", "delete", "send", "spend", "unknown"]
ACTIONS: tuple[str, ...] = ("allow", "confirm", "deny")
CATEGORIES: tuple[str, ...] = ("read", "write", "delete", "send", "spend", "unknown")

# Name heuristics, checked in this order (spend before send so "send_payment" is spend).
NAME_HINTS: list[tuple[str, re.Pattern[str]]] = [
    ("spend", re.compile(r"(^|_)(pay|payment|purchase|buy|order|checkout|spend|transfer|refund|charge|subscribe|book)(_|$)")),
    ("delete", re.compile(r"(^|_)(delete|remove|rm|drop|destroy|purge|wipe|erase|truncate|clear|revoke|unlink)(_|$)")),
    ("send", re.compile(r"(^|_)(send|email|mail|post|publish|share|message|notify|tweet|reply|invite|forward|sms)(_|$)")),
    ("read", re.compile(r"(^|_)(get|list|read|search|find|show|view|fetch|query|describe|count|stat|stats|lookup)(_|$)")),
    ("write", re.compile(r"(^|_)(create|add|update|edit|write|set|put|move|rename|upload|insert|save|append)(_|$)")),
]

DEFAULTS: dict[str, Action] = {"read": "allow", "write": "confirm", "delete": "confirm", "send": "confirm", "spend": "confirm", "unknown": "confirm"}


class PolicyError(ValueError):
    """The policy file is invalid."""


@dataclass(frozen=True)
class Rule:
    tool: str
    action: Action | None = None
    category: Category | None = None
    reason: str = ""

    def matches(self, name: str) -> bool:
        return fnmatch.fnmatchcase(name, self.tool)


@dataclass
class Limits:
    max_spend_per_call: float | None = None
    session_spend_budget: float | None = None
    auto_approve_spend_below: float | None = None
    allowed_email_domains: list[str] = field(default_factory=list)
    protected_paths: list[str] = field(default_factory=list)
    amount_fields: list[str] = field(default_factory=lambda: ["amount", "amount_inr", "price", "total", "cost"])
    recipient_fields: list[str] = field(default_factory=lambda: ["to", "cc", "bcc", "recipient", "recipients", "email"])
    path_fields: list[str] = field(default_factory=lambda: ["path", "file", "filename", "filepath", "paths"])


@dataclass(frozen=True)
class Decision:
    tool: str
    category: Category
    action: Action
    reason: str
    amount: float | None = None
    recipients: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"tool": self.tool, "category": self.category, "action": self.action, "reason": self.reason}
        if self.amount is not None:
            d["amount"] = self.amount
        if self.recipients:
            d["recipients"] = list(self.recipients)
        return d


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [p.strip() for p in re.split(r"[;,]", value) if p.strip()]
    if isinstance(value, list | tuple):
        out: list[str] = []
        for v in value:
            out.extend(_as_list(v))
        return out
    return [str(value)]


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.replace(",", "").strip())
        except ValueError:
            return None
    return None


def _norm_path(p: str) -> str:
    # collapse "./", "a/../b" and leading slashes so "records/../records/x" cannot dodge a rule
    parts: list[str] = []
    for part in PurePosixPath(p.replace("\\", "/")).parts:
        if part in ("/", ".", ""):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


@dataclass
class Policy:
    defaults: dict[str, Action] = field(default_factory=lambda: dict(DEFAULTS))
    rules: list[Rule] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)
    trust_annotations: bool = True

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        known = {"defaults", "rules", "limits", "trust_annotations"}
        if unknown := set(data) - known:
            raise PolicyError(f"unknown policy sections: {sorted(unknown)}")
        defaults = dict(DEFAULTS)
        for cat, act in (data.get("defaults") or {}).items():
            if cat not in CATEGORIES:
                raise PolicyError(f"unknown category {cat!r} in [defaults]; use one of {CATEGORIES}")
            if act not in ACTIONS:
                raise PolicyError(f"invalid action {act!r} for {cat!r}; use allow, confirm or deny")
            defaults[cat] = act
        rules = []
        for i, r in enumerate(data.get("rules") or []):
            if "tool" not in r:
                raise PolicyError(f"rule #{i + 1} needs a 'tool' pattern")
            if r.get("action") not in (None, *ACTIONS):
                raise PolicyError(f"rule #{i + 1}: invalid action {r.get('action')!r}")
            if r.get("category") not in (None, *CATEGORIES):
                raise PolicyError(f"rule #{i + 1}: invalid category {r.get('category')!r}")
            if r.get("action") is None and r.get("category") is None:
                raise PolicyError(f"rule #{i + 1} needs an 'action' or a 'category'")
            rules.append(Rule(tool=str(r["tool"]), action=r.get("action"), category=r.get("category"), reason=str(r.get("reason", ""))))
        lim = data.get("limits") or {}
        allowed = set(Limits.__dataclass_fields__)
        if bad := set(lim) - allowed:
            raise PolicyError(f"unknown [limits] keys: {sorted(bad)}")
        limits = Limits(**lim)
        for name in ("max_spend_per_call", "session_spend_budget", "auto_approve_spend_below"):
            v = getattr(limits, name)
            if v is not None and (_number(v) is None or float(v) < 0):
                raise PolicyError(f"[limits] {name} must be a positive number")
        return cls(defaults=defaults, rules=rules, limits=limits, trust_annotations=bool(data.get("trust_annotations", True)))

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        try:
            data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise PolicyError(f"{path}: {exc}") from None
        return cls.from_dict(data)

    # ------------------------------------------------------------------ classification
    def classify(self, tool: types.Tool) -> tuple[Category, str]:
        """Return (category, why) for a downstream tool, before looking at arguments."""
        for rule in self.rules:
            if rule.category and rule.matches(tool.name):
                return rule.category, f"rule '{rule.tool}'"
        name = re.sub(r"([a-z])([A-Z])", r"\1_\2", tool.name).lower().replace("-", "_").replace(".", "_")
        ann = tool.annotations
        by_name = next((cat for cat, rx in NAME_HINTS if rx.search(name)), None)
        # Names that clearly delete/spend/send win: an annotation saying "read only" must
        # not be enough to wave through a tool called delete_everything.
        if by_name in ("spend", "delete", "send"):
            return by_name, f"tool name suggests '{by_name}'"
        if self.trust_annotations and ann is not None:
            if ann.destructive_hint:
                return "delete", "destructiveHint annotation"
            if ann.read_only_hint:
                return "read", "readOnlyHint annotation"
            if ann.open_world_hint:
                return "send", "openWorldHint annotation"
        if by_name:
            return by_name, f"tool name suggests '{by_name}'"
        return "unknown", "no annotation or name hint"

    # ------------------------------------------------------------------ decision
    def decide(self, tool: types.Tool, args: dict[str, Any], spent_so_far: float = 0.0) -> Decision:
        category, why = self.classify(tool)
        lim = self.limits
        for rule in self.rules:
            if rule.action and rule.matches(tool.name):
                return Decision(tool.name, category, rule.action, rule.reason or f"policy rule '{rule.tool}' says {rule.action}")
        action: Action = self.defaults.get(category, "confirm")
        reason = f"{category} ({why}) -> {action}"

        # Hard limits always beat a human click: they are "deny", never "confirm".
        paths = [_norm_path(p) for f in lim.path_fields for p in _as_list(args.get(f))]
        for p in paths:
            for pattern in lim.protected_paths:
                if fnmatch.fnmatchcase(p, _norm_path(pattern)) or fnmatch.fnmatchcase(PurePosixPath(p).name, pattern):
                    return Decision(tool.name, category, "deny", f"path '{p}' is protected by '{pattern}'")

        recipients = tuple(r.lower() for f in lim.recipient_fields for r in _as_list(args.get(f)))
        if recipients and lim.allowed_email_domains and category in ("send", "write", "unknown"):
            allowed = [d.lower().lstrip("@") for d in lim.allowed_email_domains]
            for r in recipients:
                domain = r.rsplit("@", 1)[-1] if "@" in r else ""
                if not domain or not any(domain == d or domain.endswith("." + d) for d in allowed):
                    return Decision(tool.name, category, "deny", f"recipient '{r}' is outside the allowed domains {allowed}", recipients=recipients)

        amount = None
        if category == "spend":
            amounts = [n for f in lim.amount_fields if (n := _number(args.get(f))) is not None]
            amount = max(amounts) if amounts else None
            if amount is None:
                return Decision(tool.name, category, "confirm" if action != "deny" else "deny", "spend tool without a readable amount: a human must check it")
            if amount < 0:
                return Decision(tool.name, category, "deny", "negative amounts are not allowed", amount=amount)
            if lim.max_spend_per_call is not None and amount > float(lim.max_spend_per_call):
                return Decision(tool.name, category, "deny", f"amount {amount:g} is above max_spend_per_call {float(lim.max_spend_per_call):g}", amount=amount)
            if lim.session_spend_budget is not None and spent_so_far + amount > float(lim.session_spend_budget):
                return Decision(tool.name, category, "deny", f"session budget {float(lim.session_spend_budget):g} would be exceeded (already approved {spent_so_far:g})", amount=amount)
            if action == "confirm" and lim.auto_approve_spend_below is not None and amount < float(lim.auto_approve_spend_below):
                return Decision(tool.name, category, "allow", f"small spend below {float(lim.auto_approve_spend_below):g}", amount=amount)
        return Decision(tool.name, category, action, reason, amount=amount, recipients=recipients)


DEFAULT_POLICY_TOML = """\
# Default policy for the human-in-the-loop MCP gateway.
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
"""


def default_policy() -> Policy:
    return Policy.from_dict(tomllib.loads(DEFAULT_POLICY_TOML))
