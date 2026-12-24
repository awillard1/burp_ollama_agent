import unittest
import contextlib
import io
import tempfile
from types import SimpleNamespace

from agent_core import ResultStore, normalized_origin
from burp_ollama_agent import converse, result_text
from evidence import EvidenceStore
from workflow import AuditJournal, ToolPolicy


class Message:
    def __init__(self, content="", calls=()):
        self.content = content
        self.tool_calls = [SimpleNamespace(function=SimpleNamespace(
            name=name, arguments=arguments)) for name, arguments in calls]

    def model_dump(self, exclude_none=True):
        return {"role": "assistant", "content": self.content,
                "tool_calls": [{"function": {"name": call.function.name,
                                              "arguments": call.function.arguments}}
                               for call in self.tool_calls]}


class Ollama:
    def __init__(self):
        self.responses = [
            Message(calls=[("search_burp_tools", {"query": "send request"})]),
            Message(calls=[("send_request", {"url": "https://allowed.example/a"})]),
            Message("Observed the Burp result."),
        ]
        self.offered = []

    async def chat(self, **kwargs):
        self.offered.append([t["function"]["name"] for t in kwargs["tools"]])
        return SimpleNamespace(message=self.responses.pop(0))


class Session:
    def __init__(self):
        self.calls = []

    async def call_tool(self, name, arguments, read_timeout_seconds):
        self.calls.append((name, arguments))
        return SimpleNamespace(content=[SimpleNamespace(type="text", text="x" * 3000 + "END")],
                               structured_content=None, is_error=False)


class ConversationTests(unittest.IsolatedAsyncioTestCase):
    async def test_structured_tool_error_is_not_treated_as_success(self):
        result = SimpleNamespace(is_error=False, content=[],
                                 structured_content={"error": "No browser session"})
        self.assertTrue(result_text(result).startswith("ERROR: "))

    async def test_burp_browser_error_does_not_prompt_invented_ui_steps(self):
        class BrowserOllama:
            def __init__(self):
                self.calls = 0

            async def chat(self, **_kwargs):
                self.calls += 1
                if self.calls == 1:
                    return SimpleNamespace(message=Message(calls=[
                        ("browser_open", {"url": "https://allowed.example/"})]))
                return SimpleNamespace(message=Message(
                    "Try Tools > Browser to initialize the session."))

        class BrowserSession:
            async def call_tool(self, *_args, **_kwargs):
                return SimpleNamespace(is_error=True, structured_content=None,
                    content=[SimpleNamespace(type="text", text="No browser session available")])

        tool = {"type": "function", "function": {"name": "browser_open",
            "description": "Open browser", "parameters": {"type": "object",
            "properties": {"url": {"type": "string"}}, "required": ["url"]}}}
        policy = ToolPolicy()
        policy.set_rule("browser_open", "send")
        policy.allowed_origins.add(normalized_origin("https://allowed.example/"))
        ollama = BrowserOllama()
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(BrowserSession(), ollama, "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "open browser"}], [tool], None,
                    8, 3, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(ollama.calls, 1)
        self.assertIn("No browser session available", output.getvalue())
        self.assertNotIn("Tools > Browser", output.getvalue())

    async def test_compacted_chat_has_system_only_first(self):
        class StrictOllama:
            async def chat(self, **kwargs):
                roles = [item["role"] for item in kwargs["messages"]]
                if any(role == "system" for role in roles[1:]):
                    raise RuntimeError("System message must be at the beginning")
                return SimpleNamespace(message=Message("Done."))

        messages = [{"role": "system", "content": "rules"}]
        for index in range(5):
            messages.extend([{"role": "user", "content": "task " + str(index) + "x" * 1100},
                             {"role": "assistant", "content": "reply"}])
        with tempfile.TemporaryDirectory() as directory:
            journal = AuditJournal(directory + "/audit.jsonl")
            with contextlib.redirect_stdout(io.StringIO()):
                await converse(Session(), StrictOllama(), "test", messages, [],
                               None, 8, 1, 10, 10, 2048, ResultStore(),
                               ToolPolicy(), None, journal)
        self.assertEqual([i for i, item in enumerate(messages)
                          if item["role"] == "system"], [0])

    async def test_discovers_tool_then_preserves_retrievable_result(self):
        ollama = Ollama()
        session = Session()
        messages = [{"role": "system", "content": "rules"},
                    {"role": "user", "content": "work on this"}]
        tools = [{"type": "function", "function": {
            "name": "send_request", "description": "Send HTTP request",
            "parameters": {"type": "object", "properties": {"url": {"type": "string"}}}}}]
        results = ResultStore()
        policy = ToolPolicy()
        policy.set_rule("send_request", "send")
        policy.allowed_origins.add(normalized_origin("https://allowed.example"))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        journal = AuditJournal(temp.name + "/audit.jsonl")
        with contextlib.redirect_stdout(io.StringIO()):
            await converse(session, ollama, "test", messages, tools, None, 8, 1,
                           10, 10, None, results, policy, None, journal)
        self.assertIn("send_request", ollama.offered[1])
        self.assertEqual(ollama.offered[2], [])
        self.assertEqual(len(session.calls), 1)
        self.assertEqual([m["role"] for m in messages].count("tool"), 2)
        self.assertIn("END", results.read(1, 2500))

    async def test_supported_finding_requires_control_and_records_digests(self):
        class FindingOllama:
            def __init__(self):
                self.responses = [
                    Message(calls=[("record_finding", {
                        "finding_class": "sql_injection", "status": "supported",
                        "evidence_ids": [1], "control_ids": [2]})]),
                    Message("Finding recorded with evidence 1 and control 2."),
                ]

            async def chat(self, **kwargs):
                return SimpleNamespace(message=self.responses.pop(0))

        results = ResultStore()
        results.add("probe response")
        results.add("control response")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        journal = AuditJournal(temp.name + "/audit.jsonl")
        evidence = EvidenceStore(temp.name + "/evidence")
        messages = [{"role": "system", "content": "rules"},
                    {"role": "user", "content": "record finding"}]
        with contextlib.redirect_stdout(io.StringIO()):
            await converse(Session(), FindingOllama(), "test", messages, [],
                           None, 8, 3, 10, 10, None, results,
                           ToolPolicy(), None, journal,
                           evidence_store=evidence)
        self.assertEqual(journal.summary()["findings"], 1)
        self.assertEqual(len(list(evidence.root.glob("*.json"))), 1)


if __name__ == "__main__":
    unittest.main()
