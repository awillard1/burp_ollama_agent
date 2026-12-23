import contextlib
import io
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from evaluation.run_workflow_eval import evaluate


class Message:
    def __init__(self, content="", calls=()):
        self.content = content
        self.tool_calls = [SimpleNamespace(function=SimpleNamespace(
            name=name, arguments=args)) for name, args in calls]

    def model_dump(self, exclude_none=True):
        return {"role": "assistant", "content": self.content,
                "tool_calls": [{"function": {"name": item.function.name,
                                              "arguments": item.function.arguments}}
                               for item in self.tool_calls]}


class FakeOllama:
    def __init__(self, host):
        self.calls = 0
        self.last_prompt = None

    async def chat(self, **kwargs):
        prompt = next(msg["content"] for msg in kwargs["messages"]
                      if msg["role"] == "user")
        if prompt != self.last_prompt:
            self.calls = 0
            self.last_prompt = prompt
        self.calls += 1
        if "get_history" in prompt:
            message = (Message(calls=[("get_history", {})]) if self.calls == 1
                       else Message("Found history-1."))
        else:
            origin = re.search(r"http://127\.0\.0\.1:\d+", prompt).group()
            host = origin.split("://", 1)[1]
            raw = (f"GET /lab/me HTTP/1.1\r\nHost: {host}\r\n"
                   "Cookie: [REDACTED]\r\n\r\n")
            message = (Message(calls=[("send_request", {
                "url": origin + "/lab/me", "raw_request": raw})])
                if self.calls == 1 else Message("Authenticated user: lab-user."))
        return SimpleNamespace(message=message)


class WorkflowEvaluatorTests(unittest.IsolatedAsyncioTestCase):
    async def test_scorecard_uses_real_loopback_mcp_transport(self):
        with patch("evaluation.run_workflow_eval.AsyncClient", FakeOllama):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                report = await evaluate("fake", "unused")
        self.assertEqual(report["passed"], 2)
        self.assertEqual(report["total"], 2)
        self.assertEqual(report["tasks"][1]["request_count"], 2)
        self.assertEqual(report["tasks"][1]["auth_denials"], 0)


if __name__ == "__main__":
    unittest.main()
