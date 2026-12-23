#!/usr/bin/env python3
"""Interactive Ollama agent for Burp Suite's built-in MCP server."""

import argparse
import asyncio
import getpass
import json
import os
import socket
import sys
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import urlsplit

from agent_core import (RESULT_TOOL, SEARCH_TOOL, ResultStore,
                        check_tool_scope, complete_recent_turns,
                        normalized_origin, rank_tools)

try:
    mcp_version = version("mcp")
except PackageNotFoundError:
    raise SystemExit("MCP is not installed. Install requirements.txt in a virtual environment.")
if mcp_version.split(".", 1)[0] != "2":
    raise SystemExit(
        f"This Burp server needs MCP 2.4.1; this Python has MCP {mcp_version}. "
        "Run .\\.venv\\Scripts\\python.exe -m pip install mcp==2.4.1, "
        "then .\\.venv\\Scripts\\python.exe .\\burp_ollama_agent.py."
    )

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from ollama import AsyncClient

last_http_error = None


SYSTEM_PROMPT = """You are an assistant working through Burp Suite's MCP tools.
Use the available tools when the user asks you to inspect Burp or craft and send requests.
Only send traffic to targets that the user identifies as authorized. If the target or
authorization is unclear, ask before sending traffic. Describe results accurately;
do not claim a tool ran unless you received its result. Never reveal the MCP token.
"""


def ollama_tools(mcp_tools):
    """Translate MCP tool definitions into Ollama's tool format."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description or "",
                "parameters": tool.input_schema or {"type": "object", "properties": {}},
            },
        }
        for tool in mcp_tools
    ]


def compact_schema(value, key=None):
    if isinstance(value, dict):
        return {
            child_key: compact_schema(item, child_key)
            for child_key, item in value.items()
            if child_key not in ("examples", "example", "$comment", "title")
        }
    if isinstance(value, list):
        return [compact_schema(item, key) for item in value]
    if isinstance(value, str) and key == "description":
        return value[:180]
    return value


def select_model_tools(prompt, tools, pattern=None, max_tools=8, max_chars=24000,
                       pinned=()):
    ranked = rank_tools(prompt, tools, pattern, len(tools), pinned)
    selected = []
    used = 0
    for tool in ranked:
        function = tool["function"]
        compact = {
            "type": "function",
            "function": {
                "name": function["name"],
                "description": function["description"][:350],
                "parameters": compact_schema(function["parameters"]),
            },
        }
        size = len(json.dumps(compact, ensure_ascii=False))
        if used + size > max_chars:
            continue
        selected.append(compact)
        used += size
        if len(selected) >= max_tools:
            break
    return selected


def result_text(result):
    parts = []
    for item in result.content:
        if getattr(item, "type", None) == "text":
            parts.append(item.text)
        elif getattr(item, "type", None) == "image":
            parts.append("[Burp returned an image; this text client cannot display it]")
        else:
            parts.append(str(item))
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        parts.append(json.dumps(structured, ensure_ascii=False))
    return ("ERROR: " if getattr(result, "is_error", False) else "") + ("\n".join(parts) or "[empty result]")


async def call_burp(session, name, arguments, timeout):
    print(f"Calling Burp tool: {name} ...", flush=True)
    result = await asyncio.wait_for(
        session.call_tool(name, arguments=arguments, read_timeout_seconds=timeout),
        timeout=timeout + 5,
    )
    content = result_text(result)
    print(content[:4000] + ("\n[output truncated on screen]" if len(content) > 4000 else ""), flush=True)
    return content


async def converse(session, ollama, model, messages, all_tools, pattern, max_model_tools,
                   max_calls, ollama_timeout, burp_timeout, num_ctx, results,
                   allowed_origins):
    calls = 0
    pinned = ()
    while True:
        print(f"Waiting for Ollama model {model} ...", flush=True)
        context = " ".join(str(item.get("content") or "")[:1000]
                           for item in messages[-4:])
        selected = select_model_tools(context, all_tools, pattern, max_model_tools,
                                      pinned=pinned)
        pinned = ()
        chat_args = {"model": model, "messages": messages,
                     "tools": ([] if calls >= max_calls else
                               [SEARCH_TOOL, RESULT_TOOL] + selected)}
        if num_ctx is not None:
            chat_args["options"] = {"num_ctx": num_ctx}
        response = await asyncio.wait_for(ollama.chat(**chat_args), timeout=ollama_timeout)
        message = response.message
        messages.append(message.model_dump(exclude_none=True))
        if message.content:
            print(f"\nAgent: {message.content}")
        if not message.tool_calls:
            return
        if not chat_args["tools"]:
            print("Ollama requested a tool after the tool-call limit; ending this turn.")
            return
        for call in message.tool_calls:
            name = call.function.name
            try:
                args = call.function.arguments or {}
                if isinstance(args, str):
                    args = json.loads(args)
                if not isinstance(args, dict):
                    raise ValueError("Tool arguments must be an object")
                if name == "search_burp_tools":
                    matches = rank_tools(str(args.get("query", "")), all_tools,
                                         pattern, max_model_tools)
                    pinned = tuple(t["function"]["name"] for t in matches)
                    content = json.dumps([
                        {"name": t["function"]["name"],
                         "description": t["function"]["description"][:250]}
                        for t in matches], ensure_ascii=False)
                elif name == "inspect_burp_result":
                    content = results.read(args["result_id"], args["offset"])
                elif name not in {t["function"]["name"] for t in selected}:
                    raise ValueError(f"Tool {name} was not offered in this model step")
                elif calls >= max_calls:
                    content = "ERROR: Tool-call limit reached for this turn."
                else:
                    check_tool_scope(name, args, allowed_origins)
                    calls += 1
                    full = await call_burp(session, name, args, burp_timeout)
                    result_id = results.add(full)
                    content = results.read(result_id)
            except asyncio.TimeoutError:
                content = f"ERROR: Burp tool {name} timed out after {burp_timeout} seconds."
                print(content, flush=True)
            except Exception as exc:
                content = f"ERROR calling Burp tool {name}: {exc}"
                print(content, flush=True)
            messages.append({"role": "tool", "tool_name": name, "content": content})
        if calls >= max_calls:
            print("\nTool-call limit reached; asking Ollama for a final summary.")


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="Installed Ollama model tag")
    parser.add_argument("--burp-url", default="http://127.0.0.1:9877/mcp",
                        help="Burp MCP URL shown in the Agents tab")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434",
                        help="Ollama API URL")
    parser.add_argument("--max-tool-calls", type=int, default=20)
    parser.add_argument("--ollama-timeout", type=int, default=180, help="Seconds to wait for each model response")
    parser.add_argument("--burp-timeout", type=int, default=60, help="Seconds to wait for each Burp tool")
    parser.add_argument("--num-ctx", type=int, help="Ollama context window in tokens")
    parser.add_argument("--max-model-tools", type=int, default=8,
                        help="Maximum Burp tools sent to Ollama per prompt (default: 8)")
    args = parser.parse_args()
    if args.num_ctx is not None and args.num_ctx <= 0:
        parser.error("--num-ctx must be a positive integer")
    if args.max_model_tools <= 0:
        parser.error("--max-model-tools must be a positive integer")
    if args.max_tool_calls <= 0:
        parser.error("--max-tool-calls must be a positive integer")

    endpoint = urlsplit(args.burp_url)
    if endpoint.scheme not in ("http", "https") or not endpoint.hostname:
        parser.error("--burp-url must be an http:// or https:// URL")
    try:
        with socket.create_connection(
            (endpoint.hostname, endpoint.port or (443 if endpoint.scheme == "https" else 80)),
            timeout=3,
        ):
            pass
    except OSError as exc:
        parser.exit(1, f"Cannot reach Burp MCP server at {args.burp_url}: {exc}\n"
                    "Keep Burp Suite open, confirm its Agents MCP server is enabled, "
                    "and copy the current server address from Burp.\n")

    token = os.environ.get("BURP_MCP_TOKEN") or getpass.getpass("Burp MCP token: ")
    if not token:
        parser.error("Burp MCP token is required")
    ollama = AsyncClient(host=args.ollama_url)
    if args.model:
        model = args.model
    else:
        available = await ollama.list()
        names = [item.model for item in available.models]
        print("Installed Ollama models:", ", ".join(names) or "none")
        model = input("Model tag: ").strip()
    if not model:
        parser.error("An Ollama model tag is required")
    try:
        model_info = await ollama.show(model)
        capabilities = getattr(model_info, "capabilities", None) or []
        if capabilities and "tools" not in capabilities:
            print(f"Warning: Ollama lists no tool-calling capability for {model}. "
                  "Natural-language prompts may not call Burp tools; /call still works.")
    except Exception as exc:
        print(f"Could not check model capabilities: {exc}")

    headers = {"Authorization": f"Bearer {token}"}

    async def read_http_error(response):
        # MCP uses streaming responses. Buffer only errors so their text survives
        # the closed stream when the SDK raises HTTPStatusError.
        global last_http_error
        if response.status_code >= 400:
            await response.aread()
            last_http_error = (response.status_code, str(response.url), response.text.strip())

    async with httpx2.AsyncClient(
        headers=headers,
        timeout=httpx2.Timeout(30, read=300),
        event_hooks={"response": [read_http_error]},
    ) as http_client:
        async with streamable_http_client(args.burp_url, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.discover()
                listed = await session.list_tools()
                tools = ollama_tools(listed.tools)
                tool_map = {tool["function"]["name"]: tool["function"] for tool in tools}
                print(f"Connected to Burp with MCP {session.protocol_version}. "
                      f"{len(tools)} tools available. Type /tools, /schema NAME, "
                      "/call NAME {json}, /use PATTERN, /quit, or a request.")
                messages = [{"role": "system", "content": SYSTEM_PROMPT}]
                use_pattern = None
                allowed_origins = set()
                results = ResultStore()
                while True:
                    try:
                        prompt = input("\nYou: ").strip()
                    except (EOFError, KeyboardInterrupt):
                        print()
                        break
                    if prompt == "/quit":
                        break
                    if prompt == "/tools":
                        for tool in tools:
                            print(tool["function"]["name"])
                        continue
                    if prompt == "/scope":
                        print("Allowed origins: " + (
                            ", ".join(f"{scheme}://{host}:{port}"
                                      for scheme, host, port in sorted(allowed_origins))
                            or "none"))
                        continue
                    if prompt.startswith("/scope "):
                        value = prompt[7:].strip()
                        if value == "clear":
                            allowed_origins.clear()
                            print("Allowed origins cleared.")
                        else:
                            try:
                                origin = normalized_origin(value)
                                allowed_origins.add(origin)
                                print(f"Allowed origin: {origin[0]}://{origin[1]}:{origin[2]}")
                            except ValueError as exc:
                                print(f"Invalid origin: {exc}")
                        continue
                    if prompt.startswith("/schema "):
                        name = prompt[8:].strip()
                        if name in tool_map:
                            print(json.dumps(tool_map[name], indent=2, ensure_ascii=False))
                        else:
                            print(f"Unknown Burp tool: {name}")
                        continue
                    if prompt == "/use":
                        use_pattern = None
                        print("Automatic tool selection restored.")
                        continue
                    if prompt.startswith("/use "):
                        use_pattern = prompt[5:].strip()
                        matches = [name for name in tool_map if use_pattern.lower() in name.lower()]
                        print(f"Tool filter '{use_pattern}': {len(matches)} matches. "
                              f"Up to {args.max_model_tools} will be sent to Ollama.")
                        continue
                    if prompt.startswith("/call "):
                        parts = prompt.split(None, 2)
                        name = parts[1]
                        if name not in tool_map:
                            print(f"Unknown Burp tool: {name}. Use /tools to list names.")
                            continue
                        try:
                            arguments = json.loads(parts[2]) if len(parts) > 2 else {}
                            if not isinstance(arguments, dict):
                                raise ValueError("Arguments must be a JSON object")
                            check_tool_scope(name, arguments, allowed_origins)
                            await call_burp(session, name, arguments, args.burp_timeout)
                        except (ValueError, json.JSONDecodeError) as exc:
                            print(f"Invalid arguments: {exc}. Use /schema {name} to see required fields.")
                        except asyncio.TimeoutError:
                            print(f"Burp tool {name} timed out after {args.burp_timeout} seconds.")
                        except Exception as exc:
                            print(f"Burp tool {name} failed: {exc}")
                        continue
                    if not prompt:
                        continue
                    selected = select_model_tools(prompt, tools, use_pattern,
                                                  args.max_model_tools)
                    if not selected:
                        print("No tools fit the selection. Try /use to reset the filter, "
                              "or /call NAME {json} to call one directly.")
                        continue
                    print("Tools sent to Ollama: " + ", ".join(
                        tool["function"]["name"] for tool in selected))
                    messages = complete_recent_turns(messages)
                    messages.append({"role": "user", "content": prompt})
                    try:
                        await converse(session, ollama, model, messages, tools, use_pattern,
                                       args.max_model_tools, args.max_tool_calls,
                                       args.ollama_timeout, args.burp_timeout,
                                       args.num_ctx, results, allowed_origins)
                    except asyncio.TimeoutError:
                        print(f"Ollama did not respond within {args.ollama_timeout} seconds. "
                              "Try a faster model or increase --ollama-timeout.", file=sys.stderr)
                    except Exception as exc:
                        print(f"Agent error: {exc}", file=sys.stderr)


def find_http_status_error(exc):
    if isinstance(exc, httpx2.HTTPStatusError):
        return exc
    if isinstance(exc, BaseExceptionGroup):
        for child in exc.exceptions:
            found = find_http_status_error(child)
            if found is not None:
                return found
    return None


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except BaseExceptionGroup as exc:
        if last_http_error is not None:
            status_code, url, body = last_http_error
            print(f"Burp MCP returned HTTP {status_code} at {url}.", file=sys.stderr)
            if body:
                print(f"Server response: {body[:2000]}", file=sys.stderr)
            sys.exit(1)
        status_error = find_http_status_error(exc)
        if status_error is None:
            raise
        response = status_error.response
        print(f"Burp MCP returned HTTP {response.status_code} at {response.url}.", file=sys.stderr)
        try:
            body = response.text.strip()
        except httpx2.ResponseNotRead:
            body = ""
        if body:
            print(f"Server response: {body[:2000]}", file=sys.stderr)
        print("Check the current URL and token in Burp's Agents connection dialog.", file=sys.stderr)
        sys.exit(1)
