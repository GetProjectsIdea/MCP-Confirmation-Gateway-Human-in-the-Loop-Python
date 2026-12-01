"""Human-in-the-loop MCP confirmation gateway.

A local MCP proxy that sits between an MCP client (your agent host) and a real
MCP server. Read-only tools pass straight through. Tools that delete, send,
spend or change data are held until the user approves the *exact* arguments in
an MCP Elicitation form, and every decision lands in a hash-chained audit log.
"""

__version__ = "1.0.0"
