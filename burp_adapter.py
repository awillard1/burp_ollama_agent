"""Typed adapter over the installed Burp MCP tool schemas.

The adapter never assumes a particular Burp tool name. Operators map the
history and request tools exposed by their Burp version once per installation.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from jsonschema import validate

from agent_core import normalized_origin
from workflow import ScopeError, redact_data, request_credentials


def get_path(value, dotted):
    for component in dotted.split("."):
        if isinstance(value, list):
            value = value[int(component)]
        elif isinstance(value, dict):
            value = value[component]
        else:
            raise ValueError("Adapter response path does not exist: " + dotted)
    return value


@dataclass(frozen=True)
class HistoryRecord:
    history_id: str
    url: str
    raw_request: str
    response_status: int | None = None
    response_body: str | None = None


class BurpAdapter:
    REQUIRED = ("history_tool", "history_items_path", "history_id_path",
                "history_url_path", "history_request_path", "send_tool",
                "send_url_argument", "send_request_argument",
                "send_status_path", "send_body_path")

    def __init__(self, config, tool_map):
        missing = [key for key in self.REQUIRED if not config.get(key)]
        if missing:
            raise ValueError("Adapter is missing: " + ", ".join(missing))
        self.config = config
        self.tool_map = tool_map
        for key in ("history_tool", "send_tool"):
            if config[key] not in tool_map:
                raise ValueError("Adapter tool is unavailable: " + config[key])
        send_properties = tool_map[config["send_tool"]]["parameters"].get("properties", {})
        for key in ("send_url_argument", "send_request_argument"):
            if config[key] not in send_properties:
                raise ValueError("Adapter argument is absent from send schema: " + config[key])
        if config.get("session_handling_argument") and config["session_handling_argument"] not in send_properties:
            raise ValueError("Session handling argument is absent from send schema")

    @classmethod
    def load(cls, path, tool_map):
        return cls(json.loads(Path(path).read_text(encoding="utf-8")), tool_map)

    @staticmethod
    def schema_snapshot(tools):
        """Export descriptions and schemas only; never captured traffic."""
        return {tool["function"]["name"]: {
            "description": tool["function"].get("description", ""),
            "input_schema": tool["function"]["parameters"],
        } for tool in tools}

    def send_arguments(self, url, raw_request, session_handling=True):
        config = self.config
        args = {
            config["send_url_argument"]: url,
            config["send_request_argument"]: raw_request,
        }
        if config.get("session_handling_argument"):
            args[config["session_handling_argument"]] = bool(session_handling)
        validate(args, self.tool_map[config["send_tool"]]["parameters"])
        return args

    def _record(self, item, allowed_origins):
        config = self.config
        url = get_path(item, config["history_url_path"])
        if (not hasattr(allowed_origins, "assert_url") and
                normalized_origin(url) not in allowed_origins):
            raise ScopeError("History request is outside allowed origins")
        raw = get_path(item, config["history_request_path"])
        if not isinstance(raw, str) or not raw:
            raise ValueError("History request has no raw HTTP request")
        status_path = config.get("history_status_path")
        body_path = config.get("history_body_path")
        return HistoryRecord(str(get_path(item, config["history_id_path"])), url, raw,
                             int(get_path(item, status_path)) if status_path else None,
                             str(get_path(item, body_path)) if body_path else None)

    async def list_history(self, session, timeout, allowed_origins, limit=500):
        if (getattr(allowed_origins, "require_burp_scope", False) and
                allowed_origins.burp_scope is None and
                not allowed_origins.burp_enforces_scope):
            raise ScopeError("Burp MCP exposes neither a scope checker nor verified scope enforcement")
        config = self.config
        name = config["history_tool"]
        args = dict(config.get("history_arguments", {}))
        if config.get("history_id_argument"):
            raise ValueError("Adapter history tool requires an ID; bulk coverage needs a list tool")
        validate(args, self.tool_map[name]["parameters"])
        result = await session.call_tool(name, arguments=args,
                                         read_timeout_seconds=timeout)
        if getattr(result, "is_error", False) or result.structured_content is None:
            raise ValueError("Burp history tool did not return structured data")
        items = get_path(result.structured_content, config["history_items_path"])
        if not isinstance(items, list):
            raise ValueError("History items path must resolve to a list")
        records = []
        for item in items[:limit]:
            try:
                record = self._record(item, allowed_origins)
                if hasattr(allowed_origins, "assert_url"):
                    await allowed_origins.assert_url(session, record.url, timeout)
                records.append(record)
            except ScopeError as exc:
                if str(exc) in {"URL is outside Burp Suite project scope",
                                "History request is outside allowed origins"}:
                    continue
                raise
        return records

    async def history(self, session, history_id, timeout, allowed_origins):
        config = self.config
        name = config["history_tool"]
        args = dict(config.get("history_arguments", {}))
        if config.get("history_id_argument"):
            args[config["history_id_argument"]] = history_id
        validate(args, self.tool_map[name]["parameters"])
        result = await session.call_tool(name, arguments=args, read_timeout_seconds=timeout)
        if getattr(result, "is_error", False) or result.structured_content is None:
            raise ValueError("Burp history tool did not return structured data")
        items = get_path(result.structured_content, config["history_items_path"])
        if not isinstance(items, list):
            raise ValueError("History items path must resolve to a list")
        match = next((item for item in items
                      if str(get_path(item, config["history_id_path"])) == str(history_id)), None)
        if match is None:
            raise ValueError("History ID was not found")
        record = self._record(match, allowed_origins)
        if hasattr(allowed_origins, "assert_url"):
            await allowed_origins.assert_url(session, record.url, timeout)
        return record

    async def send(self, session, url, raw_request, timeout, policy,
                   auth_profile=None, auth_discovery=False,
                   session_handling=True):
        name = self.config["send_tool"]
        args = self.send_arguments(url, raw_request, session_handling)
        if auth_profile is not None:
            args = auth_profile.prepare_outbound(args)
        origin = await policy.authorize(session, timeout, name, args, auth_profile,
                                        auth_discovery=auth_discovery)
        if origin is None:
            raise ValueError("Adapter send tool is not classified as sending")
        if auth_profile is not None:
            if auth_profile.probe_tool != name:
                raise ValueError("Authentication probe must use the mapped send tool")
            validate(auth_profile.probe_args,
                     self.tool_map[name]["parameters"])
            await policy.authorize(session, timeout, name, auth_profile.probe_args,
                                   auth_profile)
            await auth_profile.verify(session, timeout, policy)
        result = await session.call_tool(name, arguments=args,
                                         read_timeout_seconds=timeout)
        if getattr(result, "is_error", False) or result.structured_content is None:
            raise ValueError("Burp send tool did not return structured data")
        if isinstance(result.structured_content, dict) and result.structured_content.get("error"):
            raise ScopeError("Burp send tool rejected request: " +
                             str(result.structured_content["error"])[:250])
        return result

    def response(self, result):
        value = result.structured_content
        return {
            "status": int(get_path(value, self.config["send_status_path"])),
            "body": str(get_path(value, self.config["send_body_path"])),
        }

    def effective_request(self, result):
        path = self.config.get("effective_request_path")
        if not path:
            return None
        try:
            value = get_path(result.structured_content, path)
        except (KeyError, IndexError, ValueError):
            return None
        return value if isinstance(value, str) else None

    def redacted_record(self, record):
        return redact_data({
            "history_id": record.history_id, "url": record.url,
            "raw_request_excerpt": record.raw_request[:2000],
            "response_status": record.response_status,
            "response_body_excerpt": record.response_body[:1000]
            if record.response_body else None,
        })


def configure_adapter(tool_map, ask=input, show=print):
    """Guide an operator through a mapping without editing JSON by hand."""
    names = sorted(tool_map)
    history_candidates = [name for name in names if "history" in name.lower()]
    send_candidates = [name for name in names if any(
        word in name.lower() for word in ("send", "request", "replay"))]
    show("History candidates: " + ", ".join(history_candidates))
    show("Send candidates: " + ", ".join(send_candidates))

    def answer(label, default=""):
        response = ask(label + (" [" + default + "]" if default else "") + ": ").strip()
        return response or default

    history_tool = answer("History tool name", history_candidates[0] if len(history_candidates) == 1 else "")
    send_tool = answer("Send tool name", send_candidates[0] if len(send_candidates) == 1 else "")
    if history_tool not in tool_map or send_tool not in tool_map:
        raise ValueError("Select exact tool names from /tools")
    show("History input schema: " + json.dumps(tool_map[history_tool]["parameters"]))
    show("Send input schema: " + json.dumps(tool_map[send_tool]["parameters"]))
    history_args = json.loads(answer("Nonsecret fixed history arguments JSON", "{}"))
    if not isinstance(history_args, dict):
        raise ValueError("History arguments must be a JSON object")
    if any(any(word in key.lower() for word in ("token", "secret", "cookie", "password"))
           for key in history_args):
        raise ValueError("Do not store credentials in the adapter mapping")
    config = {
        "history_tool": history_tool,
        "history_arguments": history_args,
        "history_items_path": answer("History list response path", "requests"),
        "history_id_path": answer("ID path within one item", "id"),
        "history_url_path": answer("URL path within one item", "url"),
        "history_request_path": answer("Raw request path within one item", "raw_request"),
        "send_tool": send_tool,
        "send_url_argument": answer("Send URL argument", "url"),
        "send_request_argument": answer("Send raw request argument", "raw_request"),
        "send_status_path": answer("Send response status path", "response.status"),
        "send_body_path": answer("Send response body path", "response.body"),
    }
    for key, label in (("history_id_argument", "History ID input argument (blank for list)"),
                       ("effective_request_path", "Effective outbound request path (blank if absent)"),
                       ("session_handling_argument", "Burp session handling flag (blank if absent)")):
        value = answer(label)
        if value:
            config[key] = value
    BurpAdapter(config, tool_map)
    return config


async def replay_bound(adapter, session, record, profile, policy, timeout):
    """Replay one selected history request with live identity checks on both sides."""
    if normalized_origin(record.url) != profile.origin:
        raise ScopeError("Selected history request differs from bound account origin")
    result = await adapter.send(session, record.url, record.raw_request,
                                timeout, policy, auth_profile=profile)
    response = adapter.response(result)
    warnings = []
    if profile.assess_active_response(result):
        warnings.append(profile.assess_active_response(result))
    effective = adapter.effective_request(result)
    if effective is None:
        warnings.append("Burp tool did not expose effective outbound request")
    else:
        try:
            if request_credentials(effective) != profile.credential_digest:
                warnings.append("Effective outbound credentials differ from selected session")
        except ValueError:
            warnings.append("Effective outbound credentials could not be verified")
    try:
        await profile.verify(session, timeout, policy)
    except ValueError as exc:
        warnings.append("Post-send identity probe failed: " + str(exc))
    return result, response, warnings
