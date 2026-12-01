import json

from hitl_gateway.audit import GENESIS, AuditLog, verify_entries, verify_file
from hitl_gateway.redact import MASK, describe, redact, shorten


def _log(tmp_path, n=4):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(n):
        log.record("call", f"tool{i}", "approved", args={"i": i})
    return log, tmp_path / "audit.jsonl"


def test_chain_ok(tmp_path):
    log, path = _log(tmp_path)
    assert log.entries[0]["prev"] == GENESIS
    assert all(b["prev"] == a["hash"] for a, b in zip(log.entries, log.entries[1:]))
    rep = verify_file(path)
    assert rep.ok and rep.entries == 4


def test_edit_is_detected(tmp_path):
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    e = json.loads(lines[1])
    e["outcome"] = "declined"
    lines[1] = json.dumps(e)
    path.write_text("\n".join(lines) + "\n")
    rep = verify_file(path)
    assert not rep.ok and rep.line == 2 and "edited" in rep.error


def test_deleted_line_is_detected(tmp_path):
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    del lines[2]
    path.write_text("\n".join(lines) + "\n")
    rep = verify_file(path)
    assert not rep.ok and rep.line == 3


def test_reorder_is_detected(tmp_path):
    log, _ = _log(tmp_path)
    entries = list(log.entries)
    entries[1], entries[2] = entries[2], entries[1]
    assert not verify_entries(entries).ok


def test_garbage_line(tmp_path):
    _, path = _log(tmp_path)
    path.write_text(path.read_text() + "not json\n")
    rep = verify_file(path)
    assert not rep.ok and "JSON" in rep.error


def test_reopen_continues_chain(tmp_path):
    _, path = _log(tmp_path, 2)
    again = AuditLog(path)
    again.record("call", "x", "denied")
    assert verify_file(path).ok and verify_file(path).entries == 3


def test_secrets_are_redacted_on_disk(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    log.record("call", "deploy", "approved", args={"api_key": "abc", "note": "sk-ABCDEFGHIJKLMNOPQRSTUVWX", "nested": {"password": "p"}, "path": "ok.txt"})
    raw = (tmp_path / "a.jsonl").read_text()
    assert "abc" not in raw and "sk-ABC" not in raw and '"p"' not in raw
    assert "ok.txt" in raw and verify_file(tmp_path / "a.jsonl").ok


def test_memory_only_log_and_tail():
    log = AuditLog()
    for i in range(30):
        log.record("call", "t", "allowed", i=i)
    assert len(log.tail(5)) == 5 and log.tail(5)[-1]["i"] == 29
    assert verify_entries(log.entries).ok


def test_redact_helpers():
    assert redact({"Authorization": "Bearer x", "list": ["ghp_" + "a" * 30, "fine"]}) == {"Authorization": MASK, "list": [MASK, "fine"]}
    assert shorten("x" * 500, 10).endswith("…") and len(shorten("x" * 500, 10)) == 10
    assert len(shorten(list(range(50)))) == 21
    assert describe({}) == "  (no arguments)"
    assert 'token = "***redacted***"' in describe({"token": "t", "a": 1})


def test_redaction_does_not_hit_innocent_keys():
    out = redact({"author": "Asha", "shipping": "fast", "access_token": "t", "db-password": "x", "OTP": "1"})
    assert out == {"author": "Asha", "shipping": "fast", "access_token": MASK, "db-password": MASK, "OTP": MASK}
