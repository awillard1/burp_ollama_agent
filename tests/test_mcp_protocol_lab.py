"""Exercise the real MCP 2.x transport against a loopback fixture."""

import asyncio
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from workflow import AuditJournal, AuthProfile, ToolPolicy
from agent_core import ResultStore, normalized_origin
from burp_ollama_agent import execute_tool, ollama_tools


class MCPProtocolLabTests(unittest.IsolatedAsyncioTestCase):
    async def test_discovery_history_authenticated_probe_and_scope(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("mcp_lab_server.py")), str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            url = f"http://127.0.0.1:{port}/mcp"
            for _ in range(50):
                try:
                    async with httpx2.AsyncClient(timeout=1) as client:
                        await client.get(url)
                    break
                except (httpx2.ConnectError, httpx2.ConnectTimeout):
                    await asyncio.sleep(0.1)
            else:
                self.fail("Loopback MCP fixture did not start")
            async with streamable_http_client(url) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.discover()
                    listed = await session.list_tools()
                    names = {tool.name for tool in listed.tools}
                    self.assertEqual(names, {"get_history", "send_request", "is_in_scope"})
                    policy = ToolPolicy()
                    policy.classify_annotated(listed.tools)
                    policy.classify_url_tools(listed.tools)
                    self.assertEqual(policy.rules["get_history"], "read")
                    self.assertEqual(policy.rules["send_request"], "send")
                    history = await session.call_tool("get_history", arguments={})
                    self.assertIn("history-1", str(history.structured_content))
                    origin = f"http://127.0.0.1:{port}"
                    raw = (f"GET /lab/me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                           "Cookie: sid=lab-session\r\n\r\n")
                    args = {"url": origin + "/lab/me", "raw_request": raw}
                    policy.allowed_origins.add(normalized_origin(origin))
                    profile = AuthProfile({
                        "origin": origin, "probe_tool": "send_request",
                        "probe_args": args, "probe_response_path": "response.body",
                        "probe_status_path": "response.status", "expected_status": 200,
                        "expected_marker": "lab-user", "denied_marker": "please sign in",
                    })
                    policy.check("send_request", args, profile)
                    await profile.verify(session, 5)
                    with tempfile.TemporaryDirectory() as temp:
                        definitions = {t["function"]["name"]: t["function"]
                                       for t in ollama_tools(listed.tools)}
                        redacted = dict(args, raw_request=raw.replace(
                            "sid=lab-session", "[REDACTED]"))
                        output = await execute_tool(
                            session, "send_request", redacted, 5, definitions,
                            policy, profile, ResultStore(),
                            AuditJournal(Path(temp) / "audit.jsonl"))
                        self.assertIn("lab-user", output)
                        self.assertNotIn("sid=lab-session", output)
                    with self.assertRaises(ValueError):
                        policy.check("send_request", dict(args, url="http://localhost/out"), profile)
                    with self.assertRaises(ValueError):
                        policy.check("send_request", dict(args, raw_request=raw.replace(
                            "sid=lab-session", "sid=expired")), profile)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
