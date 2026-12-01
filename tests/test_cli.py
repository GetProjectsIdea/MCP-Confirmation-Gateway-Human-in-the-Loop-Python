import json
import os
import re
import subprocess
import sys
from pathlib import Path

from conftest import FormUser, data
from mcp import Client, StdioServerParameters

from hitl_gateway.audit import verify_file
from hitl_gateway.cli import main

ROOT = Path(__file__).resolve().parent.parent


def run(*args):
    env = {k: v for k, v in os.environ.items() if k != "FORCE_COLOR"} | {"PYTHONPATH": str(ROOT), "NO_COLOR": "1"}
    return subprocess.run([sys.executable, "-m", "hitl_gateway", *args], capture_output=True, text=True, env=env, timeout=60)


def test_demo_runs_and_verifies(tmp_path):
    audit = tmp_path / "demo.jsonl"
    p = run("demo", "--audit", str(audit))
    assert p.returncode == 0, p.stderr
    out = p.stdout
    for expected in ("approved", "mismatch", "declined", "denied", "audit verify demo.jsonl: OK", "wallet=4501"):
        assert expected in out
    assert verify_file(audit).ok


def test_explain_table():
    p = run("explain")
    assert p.returncode == 0
    assert re.search(r"delete_file\s+delete\s+confirm", p.stdout)
    assert re.search(r"list_files\s+read\s+allow", p.stdout)


def test_explain_with_strict_policy():
    p = run("explain", "--policy", str(ROOT / "examples" / "strict-policy.toml"))
    assert p.returncode == 0 and re.search(r"pay_fee\s+spend\s+deny", p.stdout)


def test_audit_cli(tmp_path, capsys):
    audit = tmp_path / "a.jsonl"
    assert run("demo", "--audit", str(audit)).returncode == 0
    assert main(["audit", "verify", str(audit)]) == 0
    assert main(["audit", "tail", str(audit), "-n", "2"]) == 0
    tail = capsys.readouterr().out.strip().splitlines()
    assert len(tail) >= 2 and json.loads(tail[-1])["event"] == "call"
    lines = audit.read_text().splitlines()
    lines[2] = lines[2].replace('"approved"', '"declined"')
    audit.write_text("\n".join(lines) + "\n")
    assert main(["audit", "verify", str(audit)]) == 1
    assert "BROKEN at line 3" in capsys.readouterr().out


def test_bad_policy_exit_code(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text('[defaults]\nread = "sometimes"\n')
    p = run("explain", "--policy", str(bad))
    assert p.returncode == 2 and "policy error" in p.stderr


async def test_stdio_end_to_end(tmp_path):
    """Real processes: agent -> gateway (stdio) -> campus-desk (stdio)."""
    audit = tmp_path / "audit.jsonl"
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    params = StdioServerParameters(command=sys.executable, env=env, args=[
        "-m", "hitl_gateway", "serve", "--audit", str(audit), "--name", "campus-desk",
        "--", sys.executable, "-m", "hitl_gateway", "campus-desk"])
    user = FormUser("accept")
    async with Client(params, elicitation_callback=user) as a:
        names = {t.name for t in (await a.list_tools()).tools}
        assert {"delete_file", "gateway_audit_log"} <= names
        r = await a.call_tool("delete_file", {"path": "notes/os-deadlock.md"})
        assert data(r) == {"deleted": "notes/os-deadlock.md"}
        files = data(await a.call_tool("list_files", {}))["files"]
        assert "notes/os-deadlock.md" not in files
        user.action = "decline"
        r2 = await a.call_tool("send_email", {"to": ["mehta@college.edu.in"], "subject": "s", "body": "b"})
        assert data(r2)["outcome"] == "declined"
    assert "campus-desk" in user.seen[0].message
    rep = verify_file(audit)
    assert rep.ok and rep.entries >= 4
    outcomes = [json.loads(x)["outcome"] for x in audit.read_text().splitlines()]
    assert outcomes[-3:] == ["approved", "allowed", "declined"]
