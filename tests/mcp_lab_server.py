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
    update_body = json.dumps({"item": "zero"})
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
        {"id": "history-6", "url": origin + "/lab/resource/old-id?item=zero",
         "raw_request": f"GET /lab/resource/old-id?item=zero HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\nX-Trace: zero\r\n\r\n"},
        {"id": "history-7", "url": origin + "/lab/update/old-id",
         "raw_request": f"POST /lab/update/old-id HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\nContent-Type: application/json\r\nContent-Length: {len(update_body)}\r\n\r\n{update_body}"},
        {"id": "history-8", "url": origin + "/lab/private",
         "raw_request": f"GET /lab/private HTTP/1.1\r\nHost: {host}\r\nCookie: sid=lab-session\r\n\r\n"},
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
        entered = parse_qs(parsed.query).get("input", [""])[0]
        body = "echo: " + entered
        if entered == "activate":
            body += "\nsecurity-signal: access granted"
        if entered == "deny":
            return {"response": {"status": 403, "body": body},
                    "effective_request": raw_request}
    elif parsed.path == "/lab/step1":
        body = json.dumps({"next": "two"})
    elif parsed.path == "/lab/step2":
        body = json.dumps({"item": parse_qs(parsed.query).get("item", [""])[0]})
    elif parsed.path == "/lab/private":
        body = "protected: owner-secret-resource"
    elif parsed.path.startswith("/lab/resource/"):
        trace = next((line.split(":", 1)[1].strip() for line in raw_request.splitlines()
                      if line.lower().startswith("x-trace:")), "")
        body = json.dumps({"id": parsed.path.rsplit("/", 1)[-1],
                           "item": parse_qs(parsed.query).get("item", [""])[0],
                           "trace": trace})
    elif parsed.path.startswith("/lab/update/"):
        raw_body = raw_request.partition("\r\n\r\n")[2]
        body = json.dumps({"id": parsed.path.rsplit("/", 1)[-1],
                           "item": json.loads(raw_body)["item"]})
    else:
        body = "ok"
    return {"response": {"status": 200, "body": body},
            "effective_request": raw_request}


if __name__ == "__main__":
    server.run("streamable-http", host="127.0.0.1", port=int(sys.argv[1]),
               streamable_http_path="/mcp")
