"""Loopback MCP fixture with Burp-like history and request tools."""

import sys
import json
from urllib.parse import parse_qs, urlsplit

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations


server = MCPServer("burp-agent-loopback-lab")
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 80


@server.tool(annotations=ToolAnnotations(readOnlyHint=True), structured_output=True)
def get_history() -> dict:
    origin = f"http://127.0.0.1:{PORT}"
    host = f"127.0.0.1:{PORT}"
    return {"requests": [
        {"id": "history-1", "url": origin + "/lab/me",
         "raw_request": f"GET /lab/me HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\n\r\n"},
        {"id": "history-2", "url": origin + "/lab/me",
         "raw_request": f"GET /lab/me HTTP/1.1\r\nHost: {host}\r\nCookie: sid=role-b\r\n\r\n"},
        {"id": "history-3", "url": origin + "/lab/echo?input=old",
         "raw_request": f"GET /lab/echo?input=old HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\n\r\n"},
        {"id": "history-4", "url": origin + "/lab/step1?seed=one",
         "raw_request": f"GET /lab/step1?seed=one HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\n\r\n"},
        {"id": "history-5", "url": origin + "/lab/step2?item=zero",
         "raw_request": f"GET /lab/step2?item=zero HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\n\r\n"},
    ]}


@server.tool(annotations=ToolAnnotations(readOnlyHint=True), structured_output=True)
def is_in_scope(url: str) -> dict:
    """Synthetic Burp project scope: only /lab/ routes except /lab/blocked."""
    parsed = urlsplit(url)
    return {"in_scope": parsed.hostname == "127.0.0.1" and
            parsed.port == PORT and parsed.path.startswith("/lab/") and
            parsed.path != "/lab/blocked"}


@server.tool(structured_output=True)
def send_request(url: str, raw_request: str) -> dict:
    parsed = urlsplit(url)
    if "Cookie: sid=lab-session" in raw_request:
        user = "lab-user"
    elif "Cookie: sid=role-b" in raw_request:
        user = "role-b"
    else:
        return {"response": {"status": 401, "body": "please sign in"},
                "effective_request": raw_request}
    if parsed.path == "/lab/me":
        body = "user: " + user
    elif parsed.path == "/lab/echo":
        body = "echo: " + parse_qs(parsed.query).get("input", [""])[0]
    elif parsed.path == "/lab/step1":
        body = json.dumps({"next": "two"})
    elif parsed.path == "/lab/step2":
        body = json.dumps({"item": parse_qs(parsed.query).get("item", [""])[0]})
    else:
        body = "ok"
    return {"response": {"status": 200, "body": body},
            "effective_request": raw_request}


if __name__ == "__main__":
    server.run("streamable-http", host="127.0.0.1", port=int(sys.argv[1]),
               streamable_http_path="/mcp")
