"""Run guided authenticated replay over a real loopback MCP transport."""

import asyncio
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from agent_core import normalized_origin
from burp_adapter import BurpAdapter, configure_adapter, replay_bound
from burp_ollama_agent import ollama_tools
from evidence import EvidenceStore
from session_guide import guide_session
from workflow import ToolPolicy


MAPPING = {
    "history_tool": "get_history", "history_items_path": "requests",
    "history_id_path": "id", "history_url_path": "url",
    "history_request_path": "raw_request", "send_tool": "send_request",
    "send_url_argument": "url", "send_request_argument": "raw_request",
    "send_status_path": "response.status", "send_body_path": "response.body",
    "effective_request_path": "effective_request",
}


class AdapterSetupTests(unittest.TestCase):
    def test_guided_mapping_uses_schema_and_rejects_secret_fixed_args(self):
        tool_map = {
            "get_history": {"parameters": {"type": "object", "properties": {}}},
            "send_request": {"parameters": {"type": "object", "properties": {
                "url": {"type": "string"}, "raw_request": {"type": "string"}}}},
        }
        config = configure_adapter(tool_map, ask=lambda _: "", show=lambda _: None)
        self.assertEqual(config["send_tool"], "send_request")
        answers = iter(["", "", '{"token":"secret"}'])
        with self.assertRaises(ValueError):
            configure_adapter(tool_map, ask=lambda _: next(answers), show=lambda _: None)

    def test_signed_out_control_disables_native_session_rules(self):
        tool_map = {
            "get_history": {"parameters": {"type": "object", "properties": {}}},
            "send_request": {"parameters": {"type": "object", "properties": {
                "url": {"type": "string"}, "raw_request": {"type": "string"},
                "apply_rules": {"type": "boolean"}}}},
        }
        adapter = BurpAdapter(dict(MAPPING, session_handling_argument="apply_rules"),
                              tool_map)
        self.assertFalse(adapter.send_arguments("https://example.test/", "GET /", False)["apply_rules"])
        self.assertTrue(adapter.send_arguments("https://example.test/", "GET /", True)["apply_rules"])


class AdapterWorkflowTests(unittest.IsolatedAsyncioTestCase):
    async def test_guided_session_replay_and_evidence(self):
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
                    tool_map = {t["function"]["name"]: t["function"]
                                for t in ollama_tools(listed.tools)}
                    adapter = BurpAdapter(MAPPING, tool_map)
                    policy = ToolPolicy()
                    policy.set_rule("send_request", "send")
                    policy.allowed_origins.add(normalized_origin(
                        f"http://127.0.0.1:{port}"))
                    answers = iter(["lab-user", "please sign in"])
                    profile, record, control = await guide_session(
                        adapter, session, "history-1", policy, 5,
                        ask=lambda _: next(answers), show=lambda _: None)
                    self.assertEqual(record.history_id, "history-1")
                    result, response, warnings = await replay_bound(
                        adapter, session, record, profile, policy, 5)
                    self.assertEqual(response["status"], 200)
                    self.assertEqual(warnings, [])
                    with tempfile.TemporaryDirectory() as temp:
                        path = EvidenceStore(temp).save_replay(
                            record, response, profile, warnings, control,
                            adapter.effective_request(result))
                        saved = path.read_text(encoding="utf-8")
                        self.assertNotIn("sid=lab-session", saved)
                        self.assertEqual(json.loads(saved)["authentication"], "verified")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    unittest.main()
