import unittest
from types import SimpleNamespace
from unittest.mock import patch

from burp_adapter import HistoryRecord
from setup_wizard import run_wizard
from workflow import ToolPolicy


class WizardTests(unittest.IsolatedAsyncioTestCase):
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
