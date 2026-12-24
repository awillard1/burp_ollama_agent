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

from burp_adapter import BurpAdapter
from burp_scope import BurpScope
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
    async def test_scope_tool_discovery_without_annotation(self):
        from types import SimpleNamespace

        schema = {"type": "object", "properties": {"request_url": {"type": "string"}},
                  "required": ["request_url"]}
        tool = SimpleNamespace(name="burp_isInScope", input_schema=schema,
                               annotations=SimpleNamespace(read_only_hint=None))
        checker = BurpScope.discover([tool], {"burp_isInScope": {"parameters": schema}})
        self.assertIsNotNone(checker)
        self.assertEqual(checker.url_argument, "request_url")

    async def test_auto_scope_result_accepts_nested_boolean_only(self):
        from types import SimpleNamespace

        class Session:
            async def call_tool(self, *_args, **_kwargs):
                return SimpleNamespace(is_error=False,
                    structured_content={"result": {"isInScope": True}})

        checker = BurpScope("is_in_scope", "url", "auto", {
            "is_in_scope": {"parameters": {"type": "object", "properties": {
                "url": {"type": "string"}}, "required": ["url"]}}})
        self.assertTrue(await checker.check(Session(), "http://127.0.0.1/lab/me", 5))

    async def test_scope_result_must_be_boolean(self):
        from types import SimpleNamespace

        class Session:
            async def call_tool(self, *_args, **_kwargs):
                return SimpleNamespace(is_error=False,
                                       structured_content={"in_scope": "true"})

        checker = BurpScope("is_in_scope", "url", "in_scope", {
            "is_in_scope": {"parameters": {"type": "object", "properties": {
                "url": {"type": "string"}}, "required": ["url"]}}})
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            await checker.check(Session(), "http://127.0.0.1/lab/me", 5)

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
                    policy.classify_url_tools(listed.tools)
                    self.assertEqual(policy.rules["send_request"], "send")
                    policy.require_burp_scope = True
                    policy.burp_scope = BurpScope.discover(listed.tools, tool_map)
                    self.assertIsNotNone(policy.burp_scope)
                    with self.assertRaisesRegex(ValueError, "outside Burp Suite"):
                        await policy.assert_url(session,
                            f"http://127.0.0.1:{port}/lab/blocked", 5)
                    with self.assertRaisesRegex(ValueError, "live Burp scope"):
                        policy.check("send_request", {
                            "url": f"http://127.0.0.1:{port}/lab/me",
                            "raw_request": f"GET /lab/me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"})
                    blocked_raw = (f"GET /lab/blocked HTTP/1.1\r\n"
                                   f"Host: 127.0.0.1:{port}\r\n\r\n")
                    with self.assertRaisesRegex(ValueError, "outside Burp Suite"):
                        await adapter.send(session, f"http://127.0.0.1:{port}/lab/blocked",
                                           blocked_raw, 5, policy)
                    checker = policy.burp_scope
                    policy.burp_scope = None
                    with self.assertRaisesRegex(ValueError, "neither a scope checker nor verified scope enforcement"):
                        await adapter.send(session, f"http://127.0.0.1:{port}/lab/blocked",
                                           blocked_raw, 5, policy)
                    policy.burp_scope = checker
                    with tempfile.TemporaryDirectory() as directory:
                        store = DiscoveryStore(Path(directory) / "discovery.sqlite3")
                        evidence = EvidenceStore(Path(directory) / "evidence")
                        records = await adapter.list_history(session, 5, policy)
                        store.add_history(records)
                        self.assertEqual(len(records), 8)
                        self.assertEqual(store.report()["surfaces"], 7)
                        alpha_answers = iter(["lab-user", "please sign in"])
                        alpha, _, _ = await guide_session(
                            adapter, session, "history-1", policy, 5,
                            ask=lambda _: next(alpha_answers), show=lambda _: None)
                        beta_answers = iter(["role-b", "please sign in"])
                        beta, _, _ = await guide_session(
                            adapter, session, "history-2", policy, 5,
                            ask=lambda _: next(beta_answers), show=lambda _: None)
                        record = await adapter.history(session, "history-1", 5,
                                                       policy)
                        matrix = await compare_roles(adapter, session, record,
                            {"alpha": alpha, "beta": beta}, policy, 5, evidence, store)
                        self.assertTrue(matrix["cross_role_difference"])
                        self.assertIsNone(matrix["candidate_id"])
                        self.assertEqual(matrix["signed_out_status"], 401)
                        self.assertTrue(all(item["auth_verified"] for item in matrix["roles"].values()))
                        self.assertNotEqual(matrix["roles"]["alpha"]["body_sha256"],
                                            matrix["roles"]["beta"]["body_sha256"])
                        failed_access = await compare_roles(adapter, session, record,
                            {"alpha": alpha, "beta": beta}, policy, 5, evidence, store,
                            {"owner_role": "alpha", "other_role": "beta",
                             "protected_marker": "lab-user"})
                        self.assertFalse(failed_access["access_assertion_passed"])
                        self.assertIsNone(failed_access["candidate_id"])
                        private = await adapter.history(session, "history-8", 5, policy)
                        access = await compare_roles(adapter, session, private,
                            {"alpha": alpha, "beta": beta}, policy, 5, evidence, store,
                            {"owner_role": "alpha", "other_role": "beta",
                             "protected_marker": "owner-secret-resource"})
                        self.assertTrue(access["access_assertion_passed"])
                        self.assertIsInstance(access["candidate_id"], int)
                        record = await adapter.history(session, "history-3", 5,
                                                       policy)
                        record = __import__("dataclasses").replace(
                            record, raw_request=without_credentials(record.raw_request))
                        paired = await paired_query_check(adapter, session, record, alpha,
                            policy, 5, "input", evidence, store, "alpha")
                        self.assertEqual(paired["outcome"], "signal_only")
                        self.assertIsNone(paired["candidate_id"])
                        self.assertTrue(all(item["reflected"] and item["verified"]
                                            for item in paired["signals"]))
                        with self.assertRaisesRegex(ValueError, "independent"):
                            await paired_query_check(adapter, session, record,
                                alpha, policy, 5, "input", evidence, store, "alpha",
                                control_value="ordinary", probe_value="reflected-token",
                                assertion={"type": "marker_transition",
                                           "marker": "reflected-token"})
                        asserted = await paired_query_check(adapter, session, record,
                            alpha, policy, 5, "input", evidence, store, "alpha",
                            control_value="ordinary", probe_value="activate",
                            assertion={"type": "marker_transition",
                                       "marker": "security-signal: access granted"})
                        self.assertEqual(asserted["outcome"], "candidate")
                        store.review(asserted["candidate_id"], "confirmed")
                        status_asserted = await paired_query_check(adapter, session,
                            record, alpha, policy, 5, "input", evidence, store, "alpha",
                            control_value="ordinary", probe_value="deny",
                            assertion={"type": "status_transition",
                                       "control_status": 200, "probe_status": 403})
                        self.assertEqual(status_asserted["outcome"], "candidate")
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
                        bound = await run_workflow(adapter, session, [
                            {"history_id": "history-4", "capture": {"id": "next"}},
                            {"history_id": "history-6",
                             "bind_path": {"old-id": "id"},
                             "bind_query": {"item": "id"},
                             "bind_headers": {"X-Trace": "id"},
                             "expect": {"status": 200, "json_equals": {
                                 "id": "two", "item": "two", "trace": "two"}}},
                        ], alpha, policy, 5, evidence, store)
                        self.assertEqual(bound["steps"][-1]["status"], 200)
                        with self.assertRaisesRegex(ValueError, "State-changing"):
                            await run_workflow(adapter, session, [
                                {"history_id": "history-4", "capture": {"id": "next"}},
                                {"history_id": "history-7", "bind_json": {"item": "id"}}],
                                alpha, policy, 5, evidence, store)
                        active = await run_workflow(adapter, session, [
                            {"history_id": "history-4", "capture": {"id": "next"}},
                            {"history_id": "history-7", "bind_path": {"old-id": "id"},
                             "bind_json": {"item": "id"},
                             "expect": {"status": 200, "json_equals": {
                                 "id": "two", "item": "two"}}},
                        ], alpha, policy, 5, evidence, store, allow_state_change=True)
                        self.assertEqual(active["steps"][-1]["status"], 200)
                        self.assertEqual(store.report()["requests_per_confirmed"],
                                         store.report()["target_requests"])
                        self.assertIn(asserted["candidate_id"],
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
