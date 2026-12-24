"""Read a per-URL scope decision from Burp's MCP tools."""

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
            name = tool.name.lower().replace("-", "_")
            if name not in {"is_in_scope", "is_url_in_scope", "check_scope"}:
                continue
            if getattr(getattr(tool, "annotations", None), "read_only_hint", False) is not True:
                continue
            properties = (tool.input_schema or {}).get("properties", {})
            url_arg = next((key for key in ("url", "request_url", "target_url")
                            if properties.get(key, {}).get("type") == "string"), None)
            if url_arg:
                try:
                    candidates.append(cls(tool.name, url_arg, "in_scope", tool_map))
                except ValueError:
                    pass
        return candidates[0] if len(candidates) == 1 else None

    async def check(self, session, url, timeout):
        arguments = {self.url_argument: url}
        validate(arguments, self.schema)
        result = await session.call_tool(self.tool_name, arguments=arguments,
                                         read_timeout_seconds=timeout)
        if getattr(result, "is_error", False) or result.structured_content is None:
            raise ScopeError("Burp scope check did not return structured data")
        try:
            allowed = get_path(result.structured_content, self.result_path)
        except (KeyError, IndexError, ValueError) as exc:
            raise ScopeError("Burp scope result path is unavailable") from exc
        if type(allowed) is not bool:
            raise ScopeError("Burp scope result must be a boolean")
        if not allowed:
            raise ScopeError("URL is outside Burp Suite project scope")
        return True
