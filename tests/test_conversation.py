import unittest
import contextlib
import io
import json
import tempfile
from types import SimpleNamespace

from agent_core import ResultStore, normalized_origin
from burp_ollama_agent import (browser_session_tools, browser_state_note,
                              converse, execute_tool, result_text)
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
    async def test_browser_interact_schema_error_points_to_guided_login(self):
        class BrowserOllama:
            async def chat(self, **_kwargs):
                return SimpleNamespace(message=Message(calls=[("browser", {
                    "action": "interact", "target": {"ref": "observed"}})]))

        class BrowserSession:
            async def call_tool(self, _name, _arguments=None, **_kwargs):
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"error": "Invalid arguments for tool "
                        "'browser_interact': missing required field 'action'."})

        tool = {"type": "function", "function": {"name": "browser",
            "description": "Burp browser", "parameters": {"type": "object",
            "properties": {"action": {"type": "string"},
                           "target": {"type": "object"}}, "required": ["action"]}}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(BrowserSession(), BrowserOllama(), "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "log in"}], [tool], None,
                    8, 3, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertIn("/browser-login", output.getvalue())

    async def test_text_wrapper_does_not_duplicate_browser_snapshot(self):
        snapshot = '{"count":2,"targets":[]}'
        result = SimpleNamespace(is_error=False,
            content=[SimpleNamespace(type="text", text=snapshot)],
            structured_content={"text": snapshot})
        output = result_text(result)
        self.assertEqual(output.count('"count"'), 1)

    async def test_irrelevant_url_is_removed_from_current_tab_inspect(self):
        class BrowserSession:
            async def call_tool(self, _name, arguments, **_kwargs):
                self.arguments = arguments
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"text": "current login page"})

        tool = {"parameters": {"type": "object", "properties": {
            "action": {"type": "string"}, "url": {"type": "string"}},
            "required": ["action"]}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        policy.browser_current_url = "http://localhost:81/login.php"
        policy.browser_target_origin = normalized_origin("http://localhost:81")
        session = BrowserSession()
        with tempfile.TemporaryDirectory() as directory:
            output = await execute_tool(session, "browser", {"action": "inspect",
                "url": "not-an-absolute-url"}, 5, {"browser": tool}, policy,
                None, ResultStore(), AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(session.arguments, {"action": "inspect"})
        self.assertIn("ignored an unrelated url", output)

    async def test_browser_fill_value_is_redacted_from_tool_output(self):
        class BrowserSession:
            async def call_tool(self, _name, arguments, **_kwargs):
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"text": arguments["value"]})

        tool = {"parameters": {"type": "object", "properties": {
            "action": {"type": "string"}, "interaction": {"type": "string"},
            "target": {"type": "object"}, "value": {"type": "string"}},
            "required": ["action"]}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        with tempfile.TemporaryDirectory() as directory:
            screen = io.StringIO()
            with contextlib.redirect_stdout(screen):
                output = await execute_tool(BrowserSession(), "browser", {
                    "action": "interact", "interaction": "fill",
                    "target": {"ref": "password-ref"}, "value": "private-password"},
                    5, {"browser": tool}, policy, None, ResultStore(),
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertNotIn("private-password", screen.getvalue() + output)

    async def test_redaction_keeps_error_status_for_short_fill_value(self):
        class BrowserSession:
            async def call_tool(self, _name, arguments, **_kwargs):
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"error": arguments["value"]})

        tool = {"parameters": {"type": "object", "properties": {
            "action": {"type": "string"}, "interaction": {"type": "string"},
            "target": {"type": "object"}, "value": {"type": "string"}},
            "required": ["action"]}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        with tempfile.TemporaryDirectory() as directory:
            with contextlib.redirect_stdout(io.StringIO()):
                output = await execute_tool(BrowserSession(), "browser", {
                    "action": "interact", "interaction": "fill",
                    "target": {"ref": "password-ref"}, "value": "E"},
                    5, {"browser": tool}, policy, None, ResultStore(),
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertTrue(json.loads(output)["text"].startswith("ERROR: "))

    async def test_repeated_inspect_stops_without_another_burp_call(self):
        class BrowserOllama:
            async def chat(self, **_kwargs):
                return SimpleNamespace(message=Message(calls=[("browser", {
                    "action": "inspect", "url": "http://localhost:81/login.php"})]))

        class BrowserSession:
            def __init__(self):
                self.calls = 0

            async def call_tool(self, _name, arguments, **_kwargs):
                self.calls += 1
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"text": '{"count":2,"targets":[]}'})

        tool = {"type": "function", "function": {"name": "browser",
            "description": "Burp browser", "parameters": {"type": "object",
            "properties": {"action": {"type": "string"}, "url": {"type": "string"}},
            "required": ["action"]}}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        policy.browser_current_url = "http://localhost:81/login.php"
        policy.browser_target_origin = normalized_origin("http://localhost:81")
        session = BrowserSession()
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(session, BrowserOllama(), "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "log in"}], [tool], None,
                    8, 6, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(session.calls, 2)
        self.assertIn("repeated the same inspection", output.getvalue())

    async def test_relative_browser_url_uses_selected_tab(self):
        class BrowserSession:
            async def call_tool(self, _name, arguments, **_kwargs):
                self.arguments = arguments
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"text": "Navigation requested"})

        tool = {"parameters": {"type": "object", "properties": {
            "action": {"type": "string"}, "url": {"type": "string"}},
            "required": ["action"]}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        policy.allowed_origins.add(normalized_origin("http://localhost:81"))
        policy.browser_current_url = "http://localhost:81/"
        policy.browser_target_origin = normalized_origin("http://localhost:81")
        policy.browser_auth_status = "login_form_remains"
        session = BrowserSession()
        with tempfile.TemporaryDirectory() as directory:
            await execute_tool(session, "browser", {"action": "navigate",
                               "url": "/login.php"}, 5, {"browser": tool}, policy,
                               None, ResultStore(), AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(session.arguments["url"], "http://localhost:81/login.php")
        self.assertEqual(policy.browser_auth_status, "login_form_remains")

    async def test_browser_state_note_excludes_query_values(self):
        policy = ToolPolicy()
        policy.browser_target_origin = normalized_origin("http://localhost:81")
        policy.browser_current_url = "http://localhost:81/login.php?token=secret"
        note = browser_state_note(policy)
        self.assertIn("http://localhost:81/login.php", note)
        self.assertNotIn("secret", note)
        policy.browser_auth_status = "login_form_remains"
        self.assertIn("login form visible", browser_state_note(policy))

    async def test_model_cross_origin_navigation_inspects_selected_tab(self):
        class BrowserOllama:
            def __init__(self):
                self.calls = 0

            async def chat(self, **_kwargs):
                self.calls += 1
                return SimpleNamespace(message=(Message(calls=[("browser", {
                    "action": "navigate", "url": "http://other.example/"})])
                    if self.calls == 1 else Message("Current page inspected.")))

        class BrowserSession:
            actions = []

            async def call_tool(self, _name, arguments, **_kwargs):
                self.actions.append(arguments["action"])
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"text": "login page"})

        tool = {"type": "function", "function": {"name": "browser",
            "description": "Burp browser", "parameters": {"type": "object",
            "properties": {"action": {"type": "string"}, "url": {"type": "string"}},
            "required": ["action"]}}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        policy.browser_current_url = "http://localhost:81/login.php"
        policy.browser_target_origin = normalized_origin("http://localhost:81")
        session = BrowserSession()
        ollama = BrowserOllama()
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(session, ollama, "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "log in"}], [tool], None,
                    8, 4, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(session.actions, ["inspect"])
        self.assertEqual(ollama.calls, 2)
        self.assertIn("Inspecting the existing selected tab", output.getvalue())

    async def test_burp_scope_rejection_keeps_existing_tab(self):
        class BrowserOllama:
            def __init__(self):
                self.calls = 0

            async def chat(self, **_kwargs):
                self.calls += 1
                return SimpleNamespace(message=(Message(calls=[("browser", {
                    "action": "navigate", "url": "http://localhost:81/blocked"})])
                    if self.calls == 1 else Message("Current page inspected.")))

        class BrowserSession:
            def __init__(self):
                self.actions = []

            async def call_tool(self, _name, arguments, **_kwargs):
                self.actions.append(arguments["action"])
                return SimpleNamespace(is_error=False, content=[],
                    structured_content=({"error": "The URL is outside Burp's current target scope."}
                        if arguments["action"] == "navigate" else
                        {"text": "current login page"}))

        tool = {"type": "function", "function": {"name": "browser",
            "description": "Burp browser", "parameters": {"type": "object",
            "properties": {"action": {"type": "string"}, "url": {"type": "string"}},
            "required": ["action"]}}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        policy.require_burp_scope = True
        policy.burp_enforces_scope = True
        policy.browser_current_url = "http://localhost:81/login.php"
        policy.browser_target_origin = normalized_origin("http://localhost:81")
        session = BrowserSession()
        ollama = BrowserOllama()
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(session, ollama, "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "log in"}], [tool], None,
                    8, 4, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(session.actions, ["navigate", "inspect"])
        self.assertEqual(ollama.calls, 2)
        self.assertEqual(policy.browser_current_url, "http://localhost:81/login.php")
        self.assertIn("project scope is unchanged", output.getvalue())

    async def test_existing_agent_browser_is_reused_after_start_refusal(self):
        class BrowserOllama:
            def __init__(self):
                self.calls = 0

            async def chat(self, **_kwargs):
                self.calls += 1
                return SimpleNamespace(message=(Message(calls=[("browser", {
                    "action": "start", "url": "http://localhost:81/login.php"})])
                    if self.calls == 1 else Message("Existing tab was navigated.")))

        class BrowserSession:
            def __init__(self):
                self.actions = []

            async def call_tool(self, _name, arguments, **_kwargs):
                self.actions.append(arguments["action"])
                if arguments["action"] == "start":
                    return SimpleNamespace(is_error=False, content=[],
                        structured_content={"error": "This session already owns a browser session. Close it before starting another."})
                return SimpleNamespace(is_error=False, content=[],
                    structured_content={"url": arguments["url"], "ok": True})

        tool = {"type": "function", "function": {"name": "browser",
            "description": "Burp browser", "parameters": {"type": "object",
            "properties": {"action": {"type": "string", "enum": ["start", "navigate"]},
                           "url": {"type": "string"}}, "required": ["action"]}}}
        policy = ToolPolicy()
        policy.rules["browser"] = "browser"
        policy.allowed_origins.add(normalized_origin("http://localhost:81"))
        session = BrowserSession()
        ollama = BrowserOllama()
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(session, ollama, "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "open login"}], [tool], None,
                    8, 3, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(session.actions, ["start", "navigate"])
        self.assertEqual(ollama.calls, 2)
        self.assertIn("Navigating its existing tab", output.getvalue())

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
                        ("browser_dom_invader_read", {"command": "tasks.list"})]))
                return SimpleNamespace(message=Message(
                    "Try Tools > Browser to initialize the session."))

        class BrowserSession:
            async def call_tool(self, *_args, **_kwargs):
                return SimpleNamespace(is_error=True, structured_content=None,
                    content=[SimpleNamespace(type="text",
                        text='{"error": "No browser session is open for this session."}')])

        tool = {"type": "function", "function": {"name": "browser_dom_invader_read",
            "description": "Read DOM Invader", "parameters": {"type": "object",
            "properties": {}}}}
        starter = {"type": "function", "function": {"name": "browser",
            "description": "Burp browser", "parameters": {"type": "object",
            "properties": {"action": {"type": "string", "enum": ["start", "navigate"]},
                           "url": {"type": "string"}}, "required": ["action"]}}}
        policy = ToolPolicy()
        policy.set_rule("browser_dom_invader_read", "read")
        ollama = BrowserOllama()
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                await converse(BrowserSession(), ollama, "test",
                    [{"role": "system", "content": "rules"},
                     {"role": "user", "content": "open browser"}], [tool, starter], None,
                    8, 3, 10, 10, None, ResultStore(), policy, None,
                    AuditJournal(directory + "/audit.jsonl"))
        self.assertEqual(ollama.calls, 1)
        self.assertIn("No browser session is open for this session", output.getvalue())
        self.assertIn('/call browser {"action":"start"', output.getvalue())
        self.assertNotIn("Tools > Browser", output.getvalue())

    async def test_browser_session_candidates_use_discovered_schemas(self):
        tools = [{"function": {"name": "browser_session_open",
                  "parameters": {"properties": {"url": {"type": "string"}},
                                 "required": ["url"]}}},
                 {"function": {"name": "browser_dom_invader_read",
                  "parameters": {"properties": {}}}},
                 {"function": {"name": "browser",
                  "parameters": {"properties": {"command": {"type": "string",
                                                  "enum": ["tabs.open", "tabs.list"]}},
                                 "required": ["command"]}}}]
        self.assertEqual(browser_session_tools(tools), [
            {"name": "browser_session_open", "possible_session_start": True,
             "required_arguments": {"url": "string"}, "actions": [], "commands": []},
            {"name": "browser_dom_invader_read", "possible_session_start": False,
             "required_arguments": {}, "actions": [], "commands": []},
            {"name": "browser", "possible_session_start": True,
             "required_arguments": {"command": "string"},
             "actions": [], "commands": ["tabs.open", "tabs.list"]}])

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
