"""Discovery tests use synthetic requests and a loopback MCP server only."""

import asyncio
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from agent_core import normalized_origin
from burp_adapter import BurpAdapter
from callback_server import make_handler
from discovery_engine import compare_roles, paired_query_check, run_workflow
from discovery_store import DiscoveryStore, route_shape
from evidence import EvidenceStore
from session_guide import guide_session, without_credentials
from workflow import ToolPolicy


class CoverageAndCallbackTests(unittest.TestCase):
    def test_sources_metrics_and_callback_http(self):
        with tempfile.TemporaryDirectory() as directory:
            store = DiscoveryStore(Path(directory) / "discovery.sqlite3")
            self.assertEqual(route_shape("/api/users/123/notes"), "/api/users/{id}/notes")
            origin = "http://127.0.0.1:8000"
            keys = store.add_openapi({"paths": {
                "/api/users/{id}": {"get": {"parameters": [{"name": "view"}]}},
                "/api/new": {"post": {}}}}, origin, "analyst")
            keys += store.add_js_routes('fetch("/api/hidden")', origin, "analyst")
            self.assertEqual(len(keys), 3)
            self.assertEqual(store.report()["surfaces"], 3)
            store.record_check(keys[0], "paired_query", "candidate", 12)
            candidate = store.add_candidate(keys[0], "response_difference")
            store.review(candidate, "rejected")
            confirmed = store.add_candidate(keys[1], "manual_confirmation")
            store.review(confirmed, "confirmed")
            token = store.register_callback(keys[2])
            server = __import__("http.server", fromlist=["ThreadingHTTPServer"]).ThreadingHTTPServer(
                ("127.0.0.1", 0), make_handler(store, ""))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/c/{token}"
                with urlopen(url, timeout=3) as response:
                    self.assertEqual(response.status, 204)
                with self.assertRaises(HTTPError) as error:
                    urlopen(f"http://127.0.0.1:{server.server_port}/c/unknown", timeout=3)
                self.assertEqual(error.exception.code, 404)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
            self.assertTrue(store.callback_status(token)["observed"])
            report = store.report()
            self.assertEqual(report["coverage_fraction"], 0.333)
            self.assertEqual(report["false_positive_fraction"], 0.5)
            self.assertEqual(report["requests_per_confirmed"], 12)
            self.assertEqual(report["callbacks"]["observed"], 1)
            self.assertEqual(report["candidates"]["unreviewed"], 1)


class DiscoveryMCPTests(unittest.IsolatedAsyncioTestCase):
    async def test_roles_pairs_and_workflow(self):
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
                    tool_map = {tool.name: {"parameters": tool.input_schema}
                                for tool in listed.tools}
                    adapter = BurpAdapter(json.loads((Path(__file__).parents[1] /
                        "examples/loopback-adapter.json").read_text()), tool_map)
                    policy = ToolPolicy()
                    policy.classify_annotated(listed.tools)
                    policy.set_rule("send_request", "send")
                    policy.allowed_origins.add(normalized_origin(url))
                    with tempfile.TemporaryDirectory() as directory:
                        store = DiscoveryStore(Path(directory) / "discovery.sqlite3")
                        evidence = EvidenceStore(Path(directory) / "evidence")
                        records = await adapter.list_history(session, 5, policy.allowed_origins)
                        store.add_history(records)
                        self.assertEqual(len(records), 5)
                        self.assertEqual(store.report()["surfaces"], 4)
                        alpha_answers = iter(["lab-user", "please sign in"])
                        alpha, _, _ = await guide_session(
                            adapter, session, "history-1", policy, 5,
                            ask=lambda _: next(alpha_answers), show=lambda _: None)
                        beta_answers = iter(["role-b", "please sign in"])
                        beta, _, _ = await guide_session(
                            adapter, session, "history-2", policy, 5,
                            ask=lambda _: next(beta_answers), show=lambda _: None)
                        record = await adapter.history(session, "history-1", 5,
                                                       policy.allowed_origins)
                        matrix = await compare_roles(adapter, session, record,
                            {"alpha": alpha, "beta": beta}, policy, 5, evidence, store)
                        self.assertTrue(matrix["cross_role_difference"])
                        self.assertIsInstance(matrix["candidate_id"], int)
                        self.assertEqual(matrix["signed_out_status"], 401)
                        self.assertTrue(all(item["auth_verified"] for item in matrix["roles"].values()))
                        self.assertNotEqual(matrix["roles"]["alpha"]["body_sha256"],
                                            matrix["roles"]["beta"]["body_sha256"])
                        record = await adapter.history(session, "history-3", 5,
                                                       policy.allowed_origins)
                        record = __import__("dataclasses").replace(
                            record, raw_request=without_credentials(record.raw_request))
                        paired = await paired_query_check(adapter, session, record, alpha,
                            policy, 5, "input", evidence, store, "alpha")
                        self.assertEqual(paired["outcome"], "candidate")
                        self.assertTrue(all(item["reflected"] and item["verified"]
                                            for item in paired["signals"]))
                        store.review(paired["candidate_id"], "confirmed")
                        callback = await paired_query_check(adapter, session, record, alpha,
                            policy, 5, "input", evidence, store, "alpha",
                            callback_value="https://callback.example/c/test")
                        self.assertEqual(callback["outcome"], "pending_callback")
                        steps = [
                            {"history_id": "history-4", "capture": {"item": "next"}},
                            {"history_id": "history-5", "bind_query": {"item": "item"}},
                        ]
                        workflow = await run_workflow(adapter, session, steps, alpha,
                            policy, 5, evidence, store)
                        self.assertEqual([s["status"] for s in workflow["steps"]], [200, 200])
                        package = json.loads(Path(workflow["steps"][1]["evidence_file"]).read_text())
                        self.assertIn("two", package["response"]["body_excerpt"])
                        self.assertEqual(store.report()["requests_per_confirmed"],
                                         store.report()["target_requests"])
                        self.assertIn(paired["candidate_id"],
                            [item["id"] for item in store.report()["recent_candidates"]])
                        with self.assertRaisesRegex(ValueError, "not available"):
                            await run_workflow(adapter, session,
                                [{"history_id": "history-5", "bind_query": {"item": "missing"}}],
                                alpha, policy, 5, evidence, store)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
