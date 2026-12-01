from pathlib import Path

import pytest
from mcp import types

from hitl_gateway.policy import Policy, PolicyError, default_policy

ROOT = Path(__file__).resolve().parent.parent


def tool(name, **ann):
    return types.Tool(name=name, input_schema={"type": "object"}, annotations=types.ToolAnnotations(**ann) if ann else None)


@pytest.mark.parametrize("name,ann,expected", [
    ("list_files", {"read_only_hint": True}, "read"),
    ("delete_file", {"destructive_hint": True}, "delete"),
    ("remove_user", {}, "delete"),
    ("DropTable", {}, "delete"),
    ("send_email", {}, "send"),
    ("post-message", {}, "send"),
    ("pay_fee", {}, "spend"),
    ("send_payment", {}, "spend"),
    ("create_issue", {}, "write"),
    ("get_weather", {}, "read"),
    ("frobnicate", {}, "unknown"),
    ("frobnicate", {"destructive_hint": True}, "delete"),
    ("frobnicate", {"open_world_hint": True}, "send"),
    ("frobnicate", {"read_only_hint": True}, "read"),
])
def test_classify(name, ann, expected):
    assert default_policy().classify(tool(name, **ann))[0] == expected


def test_dangerous_name_beats_read_only_annotation():
    # a server cannot hide a delete tool behind readOnlyHint
    cat, why = default_policy().classify(tool("delete_everything", read_only_hint=True))
    assert cat == "delete" and "name" in why


def test_untrusted_annotations_mode():
    p = Policy.from_dict({"trust_annotations": False})
    assert p.classify(tool("frobnicate", read_only_hint=True))[0] == "unknown"


def test_default_actions():
    p = default_policy()
    assert p.decide(tool("list_files", read_only_hint=True), {}).action == "allow"
    for name in ("delete_file", "send_email", "create_issue", "frobnicate"):
        assert p.decide(tool(name), {}).action == "confirm"


def test_rules_action_and_category():
    p = Policy.from_dict({"rules": [{"tool": "wipe_*", "action": "deny", "reason": "never"},
                                    {"tool": "sync_*", "category": "send"},
                                    {"tool": "get_*", "action": "confirm"}]})
    d = p.decide(tool("wipe_disk"), {})
    assert d.action == "deny" and d.reason == "never"
    assert p.classify(tool("sync_drive"))[0] == "send"
    assert p.decide(tool("get_weather", read_only_hint=True), {}).action == "confirm"


@pytest.mark.parametrize("path", ["records/marks.csv", "./records/marks.csv", "/records/marks.csv", "notes/../records/marks.csv",
                                  "records\\marks.csv", "backup/app.db", ".env"])
def test_protected_paths_are_denied(path):
    d = default_policy().decide(tool("read_file", read_only_hint=True), {"path": path})
    assert d.action == "deny" and "protected" in d.reason


def test_unprotected_path_allowed():
    assert default_policy().decide(tool("read_file", read_only_hint=True), {"path": "notes/a.md"}).action == "allow"


@pytest.mark.parametrize("to,ok", [
    (["guide@college.edu.in"], True),
    (["hod@cse.college.edu.in"], True),
    ("a@college.edu.in, b@college.edu.in", True),
    (["x@gmail.com"], False),
    (["x@college.edu.in.evil.com"], False),
    (["x@notcollege.edu.in"], False),
    (["guide@college.edu.in", "leak@gmail.com"], False),
    (["no-at-sign"], False),
])
def test_email_domains(to, ok):
    d = default_policy().decide(tool("send_email"), {"to": to})
    assert (d.action == "confirm") is ok
    if not ok:
        assert d.action == "deny"


def test_spend_limits():
    p = default_policy()  # max 2000 per call, budget 5000
    pay = tool("pay_fee")
    assert p.decide(pay, {"amount_inr": 499}).action == "confirm"
    assert p.decide(pay, {"amount_inr": 499}).amount == 499
    assert p.decide(pay, {"amount_inr": 2001}).action == "deny"
    assert p.decide(pay, {"amount_inr": "1,500"}).action == "confirm"
    assert p.decide(pay, {"amount_inr": -5}).action == "deny"
    assert p.decide(pay, {"amount_inr": 1500}, spent_so_far=4000).action == "deny"
    no_amount = p.decide(pay, {"purpose": "?"})
    assert no_amount.action == "confirm" and "amount" in no_amount.reason


def test_bool_is_not_an_amount():
    assert default_policy().decide(tool("pay_fee"), {"amount": True}).amount is None


def test_auto_approve_small_spend():
    p = Policy.from_dict({"limits": {"auto_approve_spend_below": 50}})
    assert p.decide(tool("pay_fee"), {"amount": 20}).action == "allow"
    assert p.decide(tool("pay_fee"), {"amount": 80}).action == "confirm"


@pytest.mark.parametrize("bad", [
    {"oops": {}},
    {"defaults": {"read": "maybe"}},
    {"defaults": {"weird": "allow"}},
    {"rules": [{"action": "deny"}]},
    {"rules": [{"tool": "x"}]},
    {"rules": [{"tool": "x", "action": "nuke"}]},
    {"rules": [{"tool": "x", "category": "magic"}]},
    {"limits": {"max_spend": 5}},
    {"limits": {"max_spend_per_call": -1}},
])
def test_invalid_policies(bad):
    with pytest.raises(PolicyError):
        Policy.from_dict(bad)


def test_load_example_policy_files(tmp_path):
    for f in (ROOT / "examples").glob("*.toml"):
        Policy.load(f)
    broken = tmp_path / "p.toml"
    broken.write_text("[defaults\nread=")
    with pytest.raises(PolicyError):
        Policy.load(broken)


def test_decision_to_dict():
    d = default_policy().decide(tool("send_email"), {"to": ["a@college.edu.in"]})
    assert d.to_dict()["recipients"] == ["a@college.edu.in"]
