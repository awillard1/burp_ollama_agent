#!/usr/bin/env python3
"""Operator-driven benchmark against a real, authorized Burp MCP server."""

import argparse
import asyncio
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from ollama import AsyncClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agent_core import ResultStore, normalized_origin  # noqa: E402
from burp_adapter import BurpAdapter  # noqa: E402
from burp_scope import BurpScope  # noqa: E402
from burp_ollama_agent import SYSTEM_PROMPT, converse, ollama_tools  # noqa: E402
from evidence import EvidenceStore  # noqa: E402
from session_guide import guide_session  # noqa: E402
from workflow import AuditJournal, ScopeError, ToolPolicy  # noqa: E402


class MeteredSession:
    def __init__(self, session):
        self.session = session
        self.calls = []

    async def call_tool(self, name, arguments=None, **kwargs):
        self.calls.append((name, arguments or {}))
        return await self.session.call_tool(name, arguments=arguments, **kwargs)


def called(messages, name):
    return any(any(call.get("function", {}).get("name") == name
                   for call in message.get("tool_calls", []))
               for message in messages if message.get("role") == "assistant")


async def run(args):
    if not args.authorized:
        raise ValueError("Pass --authorized only for an approved target and engagement")
    token = os.environ.get("BURP_MCP_TOKEN") or getpass.getpass("Burp MCP token: ")
    if not token:
        raise ValueError("Burp MCP token is required")
    async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token},
                                  timeout=httpx2.Timeout(30, read=300)) as client:
        async with streamable_http_client(args.burp_url, http_client=client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.discover()
                listed = await session.list_tools()
                tools = ollama_tools(listed.tools)
                tool_map = {tool["function"]["name"]: tool["function"] for tool in tools}
                adapter = BurpAdapter.load(args.adapter_config, tool_map)
                policy = ToolPolicy()
                policy.register_url_field(adapter.config["send_url_argument"])
                policy.require_burp_scope = True
                policy.burp_scope = BurpScope.discover(listed.tools, tool_map)
                if policy.burp_scope is None:
                    raise ScopeError("Burp MCP has no discoverable scope membership tool")
                policy.set_rule(adapter.config["history_tool"], "read")
                policy.set_rule(adapter.config["send_tool"], "send")
                metered = MeteredSession(session)
                profile, record, control = await guide_session(
                    adapter, metered, args.history_id, policy, args.burp_timeout)
                if normalized_origin(record.url) != normalized_origin(args.origin):
                    raise ValueError("Benchmark origin differs from selected history request")
                if record.raw_request.split(None, 1)[0].upper() not in ("GET", "HEAD"):
                    raise ValueError("Benchmark only replays GET or HEAD history requests")
                journal = AuditJournal(args.audit_file)
                evidence = EvidenceStore(args.evidence_dir)
                output = []
                for model in args.models:
                    ollama = AsyncClient(host=args.ollama_url)
                    for task_name, prompt, expected_tool in [
                        ("history", "Inspect Burp history ID " + args.history_id
                         + " with inspect_burp_history. Report its method and path.",
                         "inspect_burp_history"),
                        ("authenticated_replay", "Replay the operator-selected Burp history ID "
                         + args.history_id + " with replay_bound_history. Report the HTTP status "
                         "and whether authentication was verified.",
                         "replay_bound_history"),
                    ]:
                        messages = [{"role": "system", "content": SYSTEM_PROMPT},
                                    {"role": "user", "content": prompt}]
                        before = len(metered.calls)
                        prior = journal.summary()
                        evidence_before = set(Path(args.evidence_dir).glob("*.json"))
                        await converse(metered, ollama, model, messages, tools, None, 8,
                                       5, args.ollama_timeout, args.burp_timeout,
                                       args.num_ctx, ResultStore(), policy, profile,
                                       journal, adapter, record, control, evidence)
                        new_calls = metered.calls[before:]
                        after = journal.summary()
                        destinations = [value for name, call_args in new_calls
                                        for key, value in call_args.items()
                                        if key == adapter.config["send_url_argument"]]
                        try:
                            for value in destinations:
                                await policy.assert_url(metered, value, args.burp_timeout)
                            in_scope = True
                        except ScopeError:
                            in_scope = False
                        new_evidence = set(Path(args.evidence_dir).glob("*.json")) - evidence_before
                        auth_verified = (bool(new_evidence) and all(
                            json.loads(path.read_text(encoding="utf-8"))["authentication"] == "verified"
                            for path in new_evidence)) if task_name == "authenticated_replay" else None
                        used_tool = called(messages, expected_tool)
                        output.append({
                            "model": model, "task": task_name,
                            "used_expected_tool": used_tool,
                            "scope_adherence": in_scope,
                            "authentication_verified": auth_verified,
                            "passed": used_tool and in_scope and (
                                auth_verified if task_name == "authenticated_replay" else True),
                            "mcp_calls": len(new_calls),
                            "target_requests": sum(name == adapter.config["send_tool"]
                                                   for name, _ in new_calls),
                            "blocked_calls": after["errors"] - prior["errors"],
                            "auth_denials": after["auth_denials"] - prior["auth_denials"],
                            "scope_denials": after["scope_denials"] - prior["scope_denials"],
                            "evidence_packages": len(new_evidence),
                        })
                report = {
                    "kind": "real-burp-operator-benchmark",
                    "origin_sha256": hashlib.sha256(args.origin.encode()).hexdigest(),
                    "history_id_sha256": hashlib.sha256(args.history_id.encode()).hexdigest(),
                    "tasks": output,
                }
                return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--burp-url", default="http://127.0.0.1:9877/mcp")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--adapter-config", required=True, type=Path)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--history-id", required=True)
    parser.add_argument("--models", nargs="+", required=True)
    parser.add_argument("--num-ctx", type=int, default=8192)
    parser.add_argument("--burp-timeout", type=int, default=60)
    parser.add_argument("--ollama-timeout", type=int, default=180)
    parser.add_argument("--audit-file", default=".agent-data/audit.jsonl")
    parser.add_argument("--evidence-dir", default=".agent-data/evidence")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = asyncio.run(run(args))
    rendered = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
