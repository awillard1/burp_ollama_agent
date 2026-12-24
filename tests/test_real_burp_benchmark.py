"""Run the real-Burp benchmark against the disposable MCP fixture."""

import contextlib
import asyncio
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from evaluation.run_burp_benchmark import run
from session_guide import guide_session as original_guide


class Message:
    def __init__(self, content="", call=None):
        self.content = content
        self.tool_calls = ([SimpleNamespace(function=SimpleNamespace(
            name=call[0], arguments=call[1]))] if call else [])

    def model_dump(self, exclude_none=True):
        return {"role": "assistant", "content": self.content,
                "tool_calls": [{"function": {"name": call.function.name,
                                              "arguments": call.function.arguments}}
                               for call in self.tool_calls]}


class FakeOllama:
    def __init__(self, host):
        self.last_task = None
        self.step = 0

    async def chat(self, **kwargs):
        task = next(item["content"] for item in kwargs["messages"]
                    if item["role"] == "user")
        if task != self.last_task:
            self.last_task = task
            self.step = 0
        self.step += 1
        history_id = task.split("history ID ", 1)[1].split()[0]
        if "Inspect" in task:
            message = (Message(call=("inspect_burp_history", {"history_id": history_id}))
                       if self.step == 1 else Message("GET /lab/me"))
        else:
            message = (Message(call=("replay_bound_history", {"history_id": history_id}))
                       if self.step == 1 else Message("HTTP 200; authenticated."))
        return SimpleNamespace(message=message)


class RealBurpBenchmarkTests(unittest.IsolatedAsyncioTestCase):
    async def test_guided_real_burp_scorecard_with_fixture(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("mcp_lab_server.py")), str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                await asyncio.sleep(0.1)
            else:
                self.fail("Loopback MCP fixture did not start")
            with tempfile.TemporaryDirectory() as temp:
                fixture_mapping = Path(__file__).resolve().parents[1] / "examples" / "loopback-adapter.json"
                args = SimpleNamespace(
                    authorized=True, burp_url=f"http://127.0.0.1:{port}/mcp",
                    ollama_url="unused", adapter_config=fixture_mapping,
                    origin=f"http://127.0.0.1:{port}", history_id="history-1",
                    models=["fake"], num_ctx=8192, burp_timeout=5,
                    ollama_timeout=5, audit_file=str(Path(temp) / "audit.jsonl"),
                    evidence_dir=str(Path(temp) / "evidence"))

                async def guided(*guide_args):
                    answers = iter(["lab-user", "please sign in"])
                    return await original_guide(*guide_args,
                                                ask=lambda _: next(answers),
                                                show=lambda _: None)

                with patch.dict(os.environ, {"BURP_MCP_TOKEN": "synthetic-lab-token"}):
                    with patch("evaluation.run_burp_benchmark.AsyncClient", FakeOllama):
                        with patch("evaluation.run_burp_benchmark.guide_session", guided):
                            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                                report = await run(args)
                self.assertEqual(len(report["tasks"]), 2)
                self.assertTrue(all(item["passed"] for item in report["tasks"]))
                self.assertTrue(report["tasks"][1]["authentication_verified"])
                self.assertEqual(report["tasks"][1]["evidence_packages"], 1)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    unittest.main()
