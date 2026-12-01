from mcp import types

from hitl_gateway.confirm import (
    ConfirmAction,
    ConfirmSpend,
    challenge,
    form_for,
    message,
    same_code,
)
from hitl_gateway.policy import default_policy


def test_challenge_binds_to_exact_arguments():
    a = challenge("delete_file", {"path": "a.md"}, "delete", "salt")
    assert a == challenge("delete_file", {"path": "a.md"}, "delete", "salt")
    assert a.startswith("DEL-") and len(a) == 8
    assert a != challenge("delete_file", {"path": "b.md"}, "delete", "salt")
    assert a != challenge("delete_file", {"path": "a.md"}, "delete", "other-salt")
    assert a != challenge("delete_folder", {"path": "a.md"}, "delete", "salt")


def test_argument_order_does_not_matter():
    assert challenge("t", {"a": 1, "b": 2}, "write", "s") == challenge("t", {"b": 2, "a": 1}, "write", "s")


def test_prefixes():
    assert challenge("t", {}, "spend", "s").startswith("PAY-")
    assert challenge("t", {}, "send", "s").startswith("SEND-")
    assert challenge("t", {}, "unknown", "s").startswith("RUN-")


def test_same_code_is_forgiving_about_case_and_spaces():
    assert same_code(" del-ab12 ", "DEL-AB12")
    assert same_code("DEL - AB12", "DEL-AB12")
    assert not same_code("DEL-AB13", "DEL-AB12")


def test_form_and_message():
    p = default_policy()
    pay = types.Tool(name="pay_fee", input_schema={"type": "object"})
    d = p.decide(pay, {"amount_inr": 499, "purpose": "fee", "otp": "123456"})
    assert form_for(d) is ConfirmSpend
    msg = message(d, {"amount_inr": 499, "purpose": "fee", "otp": "123456"}, "PAY-1234", "desk")
    assert "Amount: 499" in msg and "PAY-1234" in msg and "123456" not in msg
    mail = p.decide(types.Tool(name="send_email", input_schema={"type": "object"}), {"to": ["a@college.edu.in"]})
    assert form_for(mail) is ConfirmAction
    assert "Recipients: a@college.edu.in" in message(mail, {"to": ["a@college.edu.in"]}, "SEND-1", "desk")
