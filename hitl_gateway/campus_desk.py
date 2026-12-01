"""CampusDesk: a small *demo* downstream MCP server for a student project team.

Everything is simulated in memory (no real email, no real payments, no real
files outside the store), so you can safely see what the gateway protects.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from typing import Any

from mcp import types
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

SEED_FILES = {
    "notes/dbms-unit3.md": "Normalization: 1NF, 2NF, 3NF, BCNF. Remember the transitive dependency example.",
    "notes/os-deadlock.md": "Coffman conditions: mutual exclusion, hold and wait, no preemption, circular wait.",
    "project/report-draft.md": "Chapter 1: Introduction to the human-in-the-loop gateway.",
    "project/team.json": json.dumps({"guide": "Dr. Mehta", "members": ["Asha", "Rohit", "Imran"]}),
    "records/marks-sem5.csv": "roll,name,dbms,os\n101,Asha,78,81\n102,Rohit,64,59\n",
}


@dataclass
class DeskState:
    files: dict[str, str] = field(default_factory=lambda: dict(SEED_FILES))
    outbox: list[dict[str, Any]] = field(default_factory=list)
    wallet: float = 5000.0
    payments: list[dict[str, Any]] = field(default_factory=list)


def build_campus_desk() -> MCPServer:
    """Fresh in-memory demo server (state resets on every start)."""
    st = DeskState()
    mcp = MCPServer("campus-desk", title="CampusDesk (demo)", version="1.0.0",
                    instructions="Demo workspace for a student project team: files, email outbox and a fee wallet.")
    mcp.campus = st  # type: ignore[attr-defined]
    ro = types.ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

    def need(p: str) -> str:
        if p not in st.files:
            raise ToolError(f"no file called {p!r}")
        return p

    @mcp.tool(annotations=ro)
    def list_files(prefix: str = "") -> dict[str, Any]:
        """List files in the team workspace, optionally under a folder prefix."""
        return {"files": sorted(f for f in st.files if f.startswith(prefix))}

    @mcp.tool(annotations=ro)
    def read_file(path: str) -> dict[str, Any]:
        """Read one file from the team workspace."""
        return {"path": path, "text": st.files[need(path)]}

    @mcp.tool(annotations=types.ToolAnnotations(destructive_hint=False, idempotent_hint=True, open_world_hint=False))
    def write_file(path: str, text: str) -> dict[str, Any]:
        """Create or overwrite a file in the team workspace."""
        st.files[path] = text
        return {"written": path, "chars": len(text)}

    @mcp.tool(annotations=types.ToolAnnotations(destructive_hint=True, idempotent_hint=False, open_world_hint=False))
    def delete_file(path: str) -> dict[str, Any]:
        """Delete a file from the team workspace. Cannot be undone."""
        del st.files[need(path)]
        return {"deleted": path}

    @mcp.tool(annotations=types.ToolAnnotations(destructive_hint=False, open_world_hint=True))
    def send_email(to: list[str], subject: str, body: str) -> dict[str, Any]:
        """Send an email (simulated: it is only added to the outbox)."""
        msg = {"id": len(st.outbox) + 1, "to": to, "subject": subject, "body": body}
        st.outbox.append(msg)
        return {"sent": True, "id": msg["id"], "to": to}

    @mcp.tool(annotations=types.ToolAnnotations(destructive_hint=False, open_world_hint=True))
    def pay_fee(amount_inr: float, purpose: str) -> dict[str, Any]:
        """Pay a fee from the team wallet (simulated), e.g. a hackathon registration."""
        if amount_inr <= 0:
            raise ToolError("amount must be positive")
        if amount_inr > st.wallet:
            raise ToolError("insufficient balance")
        st.wallet -= amount_inr
        st.payments.append({"amount_inr": amount_inr, "purpose": purpose})
        return {"paid": amount_inr, "purpose": purpose, "wallet_left": st.wallet}

    @mcp.tool(annotations=ro)
    def wallet_balance() -> dict[str, Any]:
        """Show the wallet balance and recent payments."""
        return {"wallet": st.wallet, "payments": st.payments[-5:], "outbox": len(st.outbox)}

    return mcp


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="campus-desk", description="Demo downstream MCP server (stdio).")
    ap.parse_args(argv)
    build_campus_desk().run()


if __name__ == "__main__":
    main()
