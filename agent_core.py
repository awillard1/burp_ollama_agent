"""Pure helpers for the Burp MCP client."""

import json
import re
from urllib.parse import urlsplit


SEARCH_TOOL = {
    "type": "function",
    "function": {
        "name": "search_burp_tools",
        "description": "Find Burp tools by task or name. Use this when the currently visible tools cannot perform the next step.",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
}

RESULT_TOOL = {
    "type": "function",
    "function": {
        "name": "inspect_burp_result",
        "description": "Read another part of a Burp tool result using its result_id and offset.",
        "parameters": {
            "type": "object",
            "properties": {
                "result_id": {"type": "integer"},
                "offset": {"type": "integer", "minimum": 0},
            },
            "required": ["result_id", "offset"],
        },
    },
}

FINDING_TOOL = {
    "type": "function",
    "function": {
        "name": "record_finding",
        "description": "Record a hypothesis or supported finding with Burp result IDs. Supported findings require a control result. Operator review is still required.",
        "parameters": {
            "type": "object",
            "properties": {
                "finding_class": {"type": "string"},
                "status": {"type": "string", "enum": ["hypothesis", "supported"]},
                "evidence_ids": {"type": "array", "items": {"type": "integer"}, "minItems": 1},
                "control_ids": {"type": "array", "items": {"type": "integer"}},
            },
            "required": ["finding_class", "status", "evidence_ids"],
        },
    },
}


def _words(value):
    return set(re.findall(r"[a-z0-9]+", value.lower()))


def rank_tools(query, tools, pattern=None, limit=8, pinned=()):
    """Choose compact definitions while reserving slots for discovered tools."""
    words = _words(query)
    ranked = []
    for index, tool in enumerate(tools):
        fn = tool["function"]
        name = fn["name"]
        if pattern and pattern.lower() not in name.lower():
            continue
        score = (100 if name in pinned else 0) + 4 * len(words & _words(name))
        score += len(words & _words(fn.get("description", "")[:300]))
        ranked.append((-score, index, tool))
    ranked.sort()
    return [tool for _, _, tool in ranked[:limit]]


def complete_recent_turns(messages, count=3):
    """Retain whole user turns, including assistant calls and matching results."""
    starts = [i for i, msg in enumerate(messages) if msg.get("role") == "user"]
    if len(starts) <= count:
        return messages
    return messages[:1] + messages[starts[-count]:]


class ResultStore:
    def __init__(self, max_results=20):
        self._results = {}
        self._next_id = 1
        self.max_results = max_results

    def add(self, content):
        result_id = self._next_id
        self._next_id += 1
        self._results[result_id] = content
        while len(self._results) > self.max_results:
            del self._results[next(iter(self._results))]
        return result_id

    def read(self, result_id, offset=0, limit=2500):
        if result_id not in self._results:
            raise ValueError("Result not found or expired")
        if not isinstance(offset, int) or offset < 0:
            raise ValueError("Offset must be a nonnegative integer")
        value = self._results[result_id]
        return json.dumps({
            "result_id": result_id, "offset": offset, "total_chars": len(value),
            "text": value[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(value) else None,
        }, ensure_ascii=False)

    def contains(self, result_id):
        return result_id in self._results

    def digest(self, result_id):
        import hashlib
        if result_id not in self._results:
            raise ValueError("Result not found or expired")
        return hashlib.sha256(self._results[result_id].encode()).hexdigest()


def budget_history(messages, token_budget=6000):
    """Conservatively estimate tokens and retain complete recent user turns."""
    if not messages:
        return []
    # Some Ollama chat templates allow a system message only at index zero.
    # Older compaction inserted a second system message before retained turns.
    legacy_notes = [msg.get("content", "") for msg in messages[1:]
                    if msg.get("role") == "system"]
    messages = [messages[0]] + [msg for msg in messages[1:]
                                 if msg.get("role") != "system"]
    first = dict(messages[0])
    content = str(first.get("content") or "")
    base, marker, previous_note = content.partition("\nEarlier turns were compacted. ")
    if marker:
        first["content"] = base
    previous_refs = re.findall(r"\d+", previous_note + " ".join(legacy_notes))
    if legacy_notes:
        recovered = dict(first)
        recovered["content"] = str(first.get("content") or "") + "\nEarlier turns were compacted. " + (
            "Past Burp result IDs: " + ", ".join(previous_refs[-20:])
            if previous_refs else "No past result IDs.")
        messages[0] = recovered
    starts = [i for i, msg in enumerate(messages) if msg.get("role") == "user"]
    if not starts:
        return messages
    chosen = []
    used = len(json.dumps(first, ensure_ascii=False)) // 3
    for index in reversed(range(len(starts))):
        end = starts[index + 1] if index + 1 < len(starts) else len(messages)
        turn = messages[starts[index]:end]
        cost = len(json.dumps(turn, ensure_ascii=False)) // 3 + 1
        if used + cost > token_budget and chosen:
            break
        chosen.insert(0, turn)
        used += cost
    retained = [item for turn in chosen for item in turn]
    if len(retained) == len(messages) - 1:
        return messages
    omitted = messages[1:len(messages) - len(retained)]
    refs = []
    for message in omitted:
        if message.get("role") == "tool":
            refs.extend(re.findall(r'"result_id"\s*:\s*(\d+)',
                                   str(message.get("content", ""))))
        elif message.get("role") == "system" and "Burp result IDs:" in message.get("content", ""):
            refs.extend(re.findall(r"\d+", message["content"]))
    refs = previous_refs + refs
    first["content"] = str(first.get("content") or "") + "\nEarlier turns were compacted. " + (
        "Past Burp result IDs: " + ", ".join(refs[-20:]) if refs else "No past result IDs.")
    return [first] + retained


def normalized_origin(value):
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Expected an absolute HTTP(S) URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("URL cannot contain credentials or a fragment")
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme, parsed.hostname.lower().rstrip("."), port)


def check_tool_scope(name, arguments, allowed_origins):
    """Require an explicit in-scope URL for tools that may send traffic.

    This is a conservative client-side guard, not a substitute for Burp project
    scope. Tools with indirect destinations must be assessed separately.
    """
    read_prefixes = ("list_", "get_", "search_", "query_", "inspect_", "read_")
    candidates = []

    def walk(value, key=""):
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, child_key.lower())
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
        elif isinstance(value, str) and ("url" in key or "origin" in key):
            candidates.append(value)

    walk(arguments)
    has_raw_request = any(key in arguments for key in ("raw_request", "request"))
    if not candidates and not has_raw_request and name.lower().startswith(read_prefixes):
        return
    if not candidates:
        raise ValueError("Traffic-capable tool needs an explicit URL argument and an allowed origin")
    if not allowed_origins:
        raise ValueError("Set an allowed origin with /scope before sending traffic")
    for value in candidates:
        if normalized_origin(value) not in allowed_origins:
            raise ValueError("Tool URL is outside the allowed origins")
    raw = arguments.get("raw_request") or arguments.get("request")
    if isinstance(raw, str) and "\n" in raw:
        host = re.search(r"(?im)^host:\s*([^\r\n]+)", raw)
        if host:
            allowed_hosts = {f"{host}:{port}" for _, host, port in allowed_origins}
            allowed_hosts.update(host for scheme, host, port in allowed_origins
                                 if port == (443 if scheme == "https" else 80))
            if host.group(1).strip().lower() not in allowed_hosts:
                raise ValueError("Raw request Host is outside the allowed origins")
