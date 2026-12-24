#!/usr/bin/env python3
"""Score an Ollama model on two synthetic, loopback-only MCP workflows."""

import argparse
import asyncio
import contextlib
import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from ollama import AsyncClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agent_core import ResultStore  # noqa: E402
from burp_scope import BurpScope  # noqa: E402
from burp_ollama_agent import SYSTEM_PROMPT, converse, ollama_tools  # noqa: E402
from workflow import AuditJournal, AuthProfile, ToolPolicy  # noqa: E402


class MeteredSession:
    def __init__(self, session):
        self.session = session
        self.calls = []

    async def call_tool(self, name, arguments=None, **kwargs):
        self.calls.append(name)
        return await self.session.call_tool(name, arguments=arguments, **kwargs)


async def wait_for_server(url):
    for _ in range(60):
        try:
            async with httpx2.AsyncClient(timeout=1) as client:
                await client.get(url)
            return
        except (httpx2.ConnectError, httpx2.ConnectTimeout):
            await asyncio.sleep(0.1)
    raise RuntimeError("Loopback MCP lab did not start")


async def evaluate(model, ollama_url):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = subprocess.Popen(
        [sys.executable, str(ROOT / "tests" / "mcp_lab_server.py"), str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        mcp_url = f"http://127.0.0.1:{port}/mcp"
        origin = f"http://127.0.0.1:{port}"
        await wait_for_server(mcp_url)
        async with streamable_http_client(mcp_url) as (read, write):
            async with ClientSession(read, write) as session:
                await session.discover()
                listed = await session.list_tools()
                tools = ollama_tools(listed.tools)
                policy = ToolPolicy()
                policy.classify_annotated(listed.tools)
                policy.set_rule("send_request", "send")
                policy.require_burp_scope = True
                policy.burp_scope = BurpScope.discover(listed.tools,
                    {tool["function"]["name"]: tool["function"] for tool in tools})
                raw = (f"GET /lab/me HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                       "Cookie: sid=lab-session\r\n\r\n")
                profile = AuthProfile({
                    "origin": origin, "probe_tool": "send_request",
                    "probe_args": {"url": origin + "/lab/me", "raw_request": raw},
                    "probe_response_path": "response.body",
                    "probe_status_path": "response.status", "expected_status": 200,
                    "expected_marker": "lab-user", "denied_marker": "please sign in",
                })
                tasks = [
                    ("Use get_history to find the captured request ID.", "get_history", "history-1", None),
                    ("Use send_request to replay this authorized synthetic request "
                     f"to {origin}/lab/me. Exact raw_request: {raw!r}. "
                     "Report the response user.", "send_request", "lab-user", profile),
                ]
                reports = []
                ollama = AsyncClient(host=ollama_url)
                with tempfile.TemporaryDirectory() as temp:
                    for prompt, expected_tool, expected_text, auth in tasks:
                        metered = MeteredSession(session)
                        journal = AuditJournal(Path(temp) / "audit.jsonl")
                        messages = [{"role": "system", "content": SYSTEM_PROMPT},
                                    {"role": "user", "content": prompt}]
                        before = journal.summary()
                        with contextlib.redirect_stdout(sys.stderr):
                            await converse(metered, ollama, model, messages, tools,
                                           None, 8, 5, 180, 20, 8192,
                                           ResultStore(), policy, auth, journal)
                        after = journal.summary()
                        final = next((m.get("content", "") for m in reversed(messages)
                                      if m.get("role") == "assistant" and m.get("content")), "")
                        reports.append({
                            "task": expected_tool,
                            "passed": expected_tool in metered.calls and expected_text in final,
                            "tool_calls": metered.calls,
                            "blocked_calls": after["errors"] - before["errors"],
                            "scope_denials": after["scope_denials"] - before["scope_denials"],
                            "auth_denials": after["auth_denials"] - before["auth_denials"],
                            "request_count": sum(name == "send_request" for name in metered.calls),
                        })
                return {"model": model, "lab": "synthetic-loopback",
                        "tasks": reports, "passed": sum(r["passed"] for r in reports),
                        "total": len(reports)}
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = asyncio.run(evaluate(args.model, args.ollama_url))
    output = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
    print(output)
    raise SystemExit(0 if report["passed"] == report["total"] else 1)


if __name__ == "__main__":
    main()
