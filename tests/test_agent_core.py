import json
import unittest

from agent_core import (ResultStore, check_tool_scope, complete_recent_turns,
                        budget_history, normalized_origin, rank_tools)


def tool(name, description=""):
    return {"function": {"name": name, "description": description}}


class AgentCoreTests(unittest.TestCase):
    def test_history_keeps_calls_and_results_together(self):
        messages = [{"role": "system", "content": "rules"}]
        for i in range(5):
            messages.extend([
                {"role": "user", "content": str(i)},
                {"role": "assistant", "tool_calls": [{"function": {"name": "get_thing"}}]},
                {"role": "tool", "tool_name": "get_thing", "content": "evidence"},
            ])
        recent = complete_recent_turns(messages, 3)
        self.assertEqual([m["content"] for m in recent if m["role"] == "user"],
                         ["2", "3", "4"])
        self.assertEqual(sum(m["role"] == "tool" for m in recent), 3)

    def test_budget_compaction_keeps_complete_recent_turn_and_result_refs(self):
        messages = [{"role": "system", "content": "rules"}]
        for i in range(4):
            messages.extend([{"role": "user", "content": "task " + str(i)},
                             {"role": "assistant", "tool_calls": [{"name": "get_history"}]},
                             {"role": "tool", "content": json.dumps({"result_id": i + 1,
                                                                        "text": "x" * 500})}])
        compact = budget_history(messages, 250)
        self.assertEqual([i for i, item in enumerate(compact)
                          if item["role"] == "system"], [0])
        self.assertEqual(compact[-3]["role"], "user")
        self.assertEqual(compact[-1]["role"], "tool")
        self.assertIn("Past Burp result IDs", compact[0]["content"])
        again = budget_history(compact + [
            {"role": "user", "content": "new task"},
            {"role": "assistant", "content": "done"}], 250)
        self.assertEqual([i for i, item in enumerate(again)
                          if item["role"] == "system"], [0])
        self.assertEqual(again[0]["content"].count("Earlier turns were compacted."), 1)

    def test_budget_repairs_legacy_second_system_message(self):
        messages = [{"role": "system", "content": "rules"},
                    {"role": "system", "content": "Earlier turns were compacted. Past Burp result IDs: 17"},
                    {"role": "user", "content": "continue"}]
        compact = budget_history(messages, 6000)
        self.assertEqual([item["role"] for item in compact], ["system", "user"])
        self.assertIn("17", compact[0]["content"])

    def test_search_can_pin_tools_needed_after_a_result(self):
        tools = [tool("list_proxy_history"), tool("send_to_repeater"),
                 tool("get_scope")]
        chosen = rank_tools("inspect scope", tools, limit=1,
                            pinned=("send_to_repeater",))
        self.assertEqual(chosen[0]["function"]["name"], "send_to_repeater")

    def test_full_result_is_retrievable_without_disk_write(self):
        store = ResultStore()
        result_id = store.add("a" * 2500 + "DECISIVE")
        first = json.loads(store.read(result_id))
        second = json.loads(store.read(result_id, first["next_offset"]))
        self.assertEqual(second["text"], "DECISIVE")

    def test_scope_requires_explicit_origin_for_actions(self):
        allowed = {normalized_origin("https://allowed.example/")}
        with self.assertRaises(ValueError):
            check_tool_scope("send_request", {"url": "https://other.example/"}, allowed)
        with self.assertRaises(ValueError):
            check_tool_scope("send_request", {"request_id": 3}, allowed)
        check_tool_scope("send_request", {"url": "https://allowed.example/a"}, allowed)

    def test_scope_checks_raw_host_and_rejects_userinfo(self):
        allowed = {normalized_origin("https://allowed.example")}
        with self.assertRaises(ValueError):
            check_tool_scope("send_request", {
                "url": "https://allowed.example/",
                "raw_request": "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
            }, allowed)
        with self.assertRaises(ValueError):
            normalized_origin("https://user:pass@allowed.example/")


if __name__ == "__main__":
    unittest.main()
