import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_core import normalized_origin
from burp_ollama_agent import result_text
from workflow import AuditJournal, AuthProfile, ToolPolicy, redact, redact_data


AUTH_REQUEST = "GET /api/me HTTP/1.1\r\nHost: lab.example\r\nCookie: sid=abc\r\n\r\n"


def profile():
    return AuthProfile({
        "origin": "https://lab.example", "probe_tool": "send_request",
        "probe_args": {"url": "https://lab.example/api/me", "raw_request": AUTH_REQUEST},
        "probe_response_path": "response.body", "probe_status_path": "response.status",
        "expected_status": 200, "expected_marker": "alice",
        "denied_marker": "sign in",
    })


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = ToolPolicy()
        self.policy.allowed_origins.add(normalized_origin("https://lab.example"))

    def test_unknown_and_indirect_tools_fail_closed(self):
        with self.assertRaises(ValueError):
            self.policy.check("get_history", {})
        self.policy.set_rule("send_request", "send")
        with self.assertRaises(ValueError):
            self.policy.check("send_request", {"history_id": "1"})

    def test_auto_classifies_explicit_url_tools_only(self):
        def tool(name, properties, required, read_only=False):
            return SimpleNamespace(name=name,
                input_schema={"type": "object", "properties": properties,
                              "required": required},
                annotations=SimpleNamespace(read_only_hint=read_only))
        tools = [
            tool("get_history", {}, [], True),
            tool("send_request", {"url": {"type": "string"},
                                  "raw_request": {"type": "string"}},
                 ["url", "raw_request"]),
            tool("replay_id", {"history_id": {"type": "string"}}, ["history_id"]),
            tool("send_ambiguous", {"url": {"type": "string"},
                                    "backup_url": {"type": "string"}}, ["url"]),
        ]
        self.policy.classify_annotated(tools)
        self.policy.classify_url_tools(tools)
        self.assertEqual(self.policy.rules, {"get_history": "read",
                                              "send_request": "send"})
        report = self.policy.readiness([item.name for item in tools])
        self.assertEqual(report["manual_tools"], ["replay_id", "send_ambiguous"])

    def test_authenticated_replay_must_use_bound_credentials(self):
        self.policy.set_rule("send_request", "send")
        args = {"url": "https://lab.example/a", "raw_request": AUTH_REQUEST}
        with self.assertRaises(ValueError):
            self.policy.check("send_request", args)
        self.policy.check("send_request", args, profile())
        changed = dict(args, raw_request=AUTH_REQUEST.replace("sid=abc", "sid=other"))
        with self.assertRaises(ValueError):
            self.policy.check("send_request", changed, profile())

    def test_executor_restores_only_selected_credentials(self):
        selected = profile()
        redacted = AUTH_REQUEST.replace("sid=abc", "[REDACTED]")
        prepared = selected.prepare_outbound({
            "url": "https://lab.example/a", "raw_request": redacted})
        self.assertIn("Cookie: sid=abc", prepared["raw_request"])
        self.policy.set_rule("send_request", "send")
        self.policy.check("send_request", prepared, selected)
        with self.assertRaises(ValueError):
            selected.prepare_outbound({"raw_request": AUTH_REQUEST.replace(
                "sid=abc", "sid=another")})

    def test_host_and_origin_mismatch_are_blocked(self):
        self.policy.set_rule("send_request", "send")
        with self.assertRaises(ValueError):
            self.policy.check("send_request", {
                "url": "https://lab.example/a",
                "raw_request": AUTH_REQUEST.replace("Host: lab.example", "Host: other.example"),
            }, profile())
        with self.assertRaises(ValueError):
            self.policy.check("send_request", {
                "url": "https://lab.example/a",
                "raw_request": AUTH_REQUEST.replace(
                    "Host: lab.example", "Host: lab.example\r\nHost: other.example"),
            }, profile())
        with self.assertRaises(ValueError):
            self.policy.check("send_request", {
                "url": "https://lab.example/a",
                "raw_request": AUTH_REQUEST.replace(
                    "GET /api/me", "GET https://other.example/api/me"),
            }, profile())

    def test_journal_excludes_secret_values(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "audit.jsonl"
            journal = AuditJournal(path)
            journal.record("tool_call", tool="send_request", status="ok",
                           raw_request=AUTH_REQUEST, result_id=1)
            row = json.loads(path.read_text())
            self.assertNotIn("sid=abc", json.dumps(row))
            self.assertEqual(row["result_id"], 1)
        self.assertNotIn("sid=abc", redact(AUTH_REQUEST))
        self.assertNotIn("secret", redact('{"access_token": "secret"}'))
        history = {"requests": [{"raw_request": AUTH_REQUEST}]}
        self.assertNotIn("sid=abc", json.dumps(redact_data(history)))
        result = SimpleNamespace(content=[SimpleNamespace(type="text", text=json.dumps(history))],
                                 structured_content=history, is_error=False)
        self.assertNotIn("sid=abc", result_text(result))


class AuthProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_probe_requires_status_and_marker(self):
        class Session:
            body = "alice"

            async def call_tool(self, *args, **kwargs):
                return SimpleNamespace(is_error=False, structured_content={
                    "response": {"status": 200, "body": self.body}})

        session = Session()
        await profile().verify(session, 5)
        session.body = "please sign in"
        with self.assertRaises(ValueError):
            await profile().verify(session, 5)
        signed_out = SimpleNamespace(structured_content={
            "response": {"status": 401, "body": "please sign in"}})
        self.assertIn("Authentication lost", profile().assess_active_response(signed_out))


if __name__ == "__main__":
    unittest.main()
