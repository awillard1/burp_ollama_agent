import unittest
from types import SimpleNamespace
from unittest.mock import patch

from burp_adapter import HistoryRecord
from setup_wizard import browser_login_supported, run_browser_login, run_wizard
from workflow import ToolPolicy


class WizardTests(unittest.IsolatedAsyncioTestCase):
    async def test_wizard_returns_unverified_browser_login_state(self):
        schema = {"browser": {"parameters": {"properties": {
            "action": {"enum": ["start", "inspect", "interact"]},
            "interaction": {"enum": ["fill", "click"]},
            "target": {"type": "object"}}}}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        answers = iter(["1", "http://localhost:81/", "1"])

        async def call(_name, _arguments):
            return "ok"

        async def login(_call, ask, show):
            return "login_form_remains"

        with patch("setup_wizard.run_browser_login", login):
            result = await run_wizard(None, schema, policy, None, 5, call,
                                      ask=lambda _: next(answers), show=lambda _: None)
        self.assertEqual(result.browser_login_status, "login_form_remains")

    async def test_guided_browser_login_uses_inspected_refs(self):
        schema = {"browser": {"parameters": {"properties": {
            "action": {"enum": ["start", "inspect", "interact"]},
            "interaction": {"enum": ["fill", "click"]},
            "target": {"type": "object"}}}}}
        self.assertTrue(browser_login_supported(schema))
        snapshot = '{"targets":[{"role":"textbox","ref":"user-ref","name":""},' \
                   '{"role":"textbox","ref":"pass-ref","name":""},' \
                   '{"role":"button","ref":"button-ref","name":"Login"}]}'
        calls = []

        async def call(name, arguments):
            calls.append((name, arguments))
            return snapshot if arguments["action"] == "inspect" else "ok"

        answers = iter(["1", "test-user"])
        shown = []
        status = await run_browser_login(call, ask=lambda _: next(answers),
                                         secret_ask=lambda _: "private-password",
                                         show=shown.append)
        self.assertEqual([item[1]["action"] for item in calls],
                         ["inspect", "interact", "interact", "interact", "inspect"])
        self.assertEqual(calls[1][1]["target"]["ref"], "user-ref")
        self.assertEqual(calls[2][1]["target"]["ref"], "pass-ref")
        self.assertEqual(calls[3][1]["target"]["ref"], "button-ref")
        self.assertNotIn("private-password", " ".join(shown))
        self.assertEqual(status, "login_form_remains")
        self.assertIn("not verified", " ".join(shown))

    async def test_browser_path_reuses_existing_session(self):
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        answers = iter(["1", "http://localhost:81/login.php"])
        calls = []

        async def call(name, arguments):
            calls.append((name, arguments))
            if arguments["action"] == "start":
                raise ValueError("This session already owns a browser session. "
                                 "Close it before starting another.")

        await run_wizard(None, {"browser": {}}, policy, None, 5, call,
                         ask=lambda _: next(answers), show=lambda _: None)
        self.assertEqual([item[1]["action"] for item in calls], ["start", "navigate"])
        self.assertEqual(calls[-1][1]["url"], "http://localhost:81/login.php")

    async def test_browser_path_collects_url_and_initializes_dom_invader(self):
        policy = ToolPolicy()
        policy.rules.update({"browser": "browser", "browser_dom_invader_read": "read"})
        answers = iter(["1", "not-a-url", "https://lab.example/", "1"])
        calls = []
        messages = []

        async def call(name, arguments):
            calls.append((name, arguments))

        result = await run_wizard(None, {"browser": {}, "browser_dom_invader_read": {}},
                                  policy, None, 5, call,
                                  ask=lambda _: next(answers), show=messages.append)
        self.assertIsNone(result.profile)
        self.assertEqual(calls, [
            ("browser", {"action": "start", "url": "https://lab.example/"}),
            ("browser_dom_invader_read", {"command": "tasks.list"})])
        self.assertTrue(any("full http" in message for message in messages))

    async def test_history_path_uses_numbered_selection(self):
        raw = "GET /me HTTP/1.1\r\nHost: lab.example\r\nCookie: sid=secret\r\n\r\n"
        records = [HistoryRecord("one", "https://lab.example/me", raw),
                   HistoryRecord("two", "https://lab.example/other", raw)]

        class Adapter:
            async def list_history(self, *_args, **_kwargs):
                return records

        answers = iter(["1", "2"])
        calls = []

        async def guided(_adapter, _session, history_id, _policy, _timeout,
                         ask, show):
            calls.append(history_id)
            return "profile", records[1], "control"

        policy = ToolPolicy()
        with patch("setup_wizard.guide_session", guided):
            result = await run_wizard(None, {}, policy, Adapter(), 5,
                                      lambda *_args: None,
                                      ask=lambda _: next(answers), show=lambda _: None)
        self.assertEqual(calls, ["two"])
        self.assertEqual(result.profile, "profile")
        self.assertEqual(result.history.history_id, "two")


if __name__ == "__main__":
    unittest.main()
