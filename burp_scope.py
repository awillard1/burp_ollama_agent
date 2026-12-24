"""Read a per-URL scope decision from Burp's MCP tools."""

import re

from jsonschema import validate

from burp_adapter import get_path
from workflow import ScopeError


class BurpScope:
    """One read-only URL membership tool; no local allowlist or scope cache."""

    def __init__(self, tool_name, url_argument, result_path, tool_map):
        if tool_name not in tool_map:
            raise ValueError("Scope tool is unavailable")
        schema = tool_map[tool_name]["parameters"]
        properties = schema.get("properties", {})
        if properties.get(url_argument, {}).get("type") != "string":
            raise ValueError("Scope URL argument must be a string")
        if set(schema.get("required", [])) - {url_argument}:
            raise ValueError("Scope tool requires other arguments")
        if not result_path:
            raise ValueError("Scope result path is required")
        self.tool_name = tool_name
        self.url_argument = url_argument
        self.result_path = result_path
        self.schema = schema

    @classmethod
    def discover(cls, tools, tool_map):
        candidates = []
        for tool in tools:
            name = re.sub(r"[^a-z]", "", tool.name.lower())
            if not name.endswith(("isinscope", "isurlinscope", "checkscope",
                                  "checkurlscope", "urlinscope")):
                continue
            if getattr(getattr(tool, "annotations", None), "read_only_hint", None) is False:
                continue
            properties = (tool.input_schema or {}).get("properties", {})
            url_arg = next((key for key, definition in properties.items()
                            if key.lower() in {"url", "request_url", "target_url"}
                            and definition.get("type") == "string"), None)
            if url_arg:
                try:
                    candidates.append(cls(tool.name, url_arg, "auto", tool_map))
                except ValueError:
                    pass
        return candidates[0] if len(candidates) == 1 else None

    @staticmethod
    def server_enforces_scope(tools):
        """Recognize Burp's scope-management tool when it promises server checks.

        This tool cannot answer membership queries. In this mode Burp decides
        scope at the sending tool; the client still validates explicit URLs.
        """
        for tool in tools:
            if tool.name != "scope":
                continue
            schema = getattr(tool, "input_schema", None) or {}
            properties = schema.get("properties", {})
            actions = properties.get("action", {}).get("enum", [])
            description = (getattr(tool, "description", None) or "").lower()
            if ("action" in schema.get("required", []) and
                    {"add", "remove"} <= set(actions) and
                    properties.get("urls", {}).get("type") == "array" and
                    "target scope" in description and
                    "reject any url" in description):
                return True
        return False

    @staticmethod
    def _automatic_result(value):
        matches = []
        def walk(item, depth=0):
            if depth > 3 or not isinstance(item, dict):
                return
            for key, child in item.items():
                normalized = re.sub(r"[^a-z]", "", key.lower())
                if normalized in {"inscope", "isinscope", "isurlinscope", "urlinscope"} and type(child) is bool:
                    matches.append(child)
                elif isinstance(child, dict):
                    walk(child, depth + 1)
        walk(value)
        if len(matches) != 1:
            raise ScopeError("Burp scope result has no unambiguous boolean; use /scope-map")
        return matches[0]

    async def check(self, session, url, timeout):
        arguments = {self.url_argument: url}
        validate(arguments, self.schema)
        result = await session.call_tool(self.tool_name, arguments=arguments,
                                         read_timeout_seconds=timeout)
        if getattr(result, "is_error", False) or result.structured_content is None:
            raise ScopeError("Burp scope check did not return structured data")
        if self.result_path == "auto":
            allowed = self._automatic_result(result.structured_content)
        else:
            try:
                allowed = get_path(result.structured_content, self.result_path)
            except (KeyError, IndexError, ValueError) as exc:
                raise ScopeError("Burp scope result path is unavailable") from exc
        if type(allowed) is not bool:
            raise ScopeError("Burp scope result must be a boolean")
        if not allowed:
            raise ScopeError("URL is outside Burp Suite project scope")
        return True
