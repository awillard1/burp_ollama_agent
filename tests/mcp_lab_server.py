"""Loopback MCP fixture with Burp-like history and request tools."""

import sys

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations


server = MCPServer("burp-agent-loopback-lab")


@server.tool(annotations=ToolAnnotations(readOnlyHint=True), structured_output=True)
def get_history() -> dict:
    return {"requests": [{
        "id": "history-1", "url": "http://127.0.0.1/lab/me",
        "raw_request": "GET /lab/me HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=lab-session\r\n\r\n",
    }]}


@server.tool(structured_output=True)
def send_request(url: str, raw_request: str) -> dict:
    if "Cookie: sid=lab-session" in raw_request and url.endswith("/lab/me"):
        return {"response": {"status": 200, "body": "user: lab-user"}}
    return {"response": {"status": 401, "body": "please sign in"}}


if __name__ == "__main__":
    server.run("streamable-http", host="127.0.0.1", port=int(sys.argv[1]),
               streamable_http_path="/mcp")
