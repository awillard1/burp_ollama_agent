"""Execution policy, authenticated replay, and redacted local audit records."""

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from agent_core import normalized_origin


SECRET_HEADER = re.compile(r"(?im)^(authorization|cookie|set-cookie|proxy-authorization):[^\r\n]*")
SECRET_JSON = re.compile(r'(?i)("(?:authorization|cookie|set-cookie|access_token|refresh_token|api_key|session_id|sessionid|csrf_token|xsrf_token|password|secret)"\s*:\s*)"[^"]*"')
URL_FIELDS = {"url", "target_url", "request_url", "origin"}


class ScopeError(ValueError):
    pass


class AuthError(ValueError):
    pass


class PolicyError(ValueError):
    pass


def redact(value):
    value = SECRET_HEADER.sub(lambda m: m.group(1) + ": [REDACTED]", value)
    return SECRET_JSON.sub(lambda m: m.group(1) + '"[REDACTED]"', value)


def redact_data(value):
    if isinstance(value, dict):
        return {key: ("[REDACTED]" if key.lower() in
                     {"authorization", "cookie", "set-cookie", "access_token",
                      "refresh_token", "api_key", "session_id", "sessionid",
                      "csrf_token", "xsrf_token", "password", "secret"}
                     else redact_data(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, str):
        return redact(value)
    return value


def request_credentials(raw_request):
    """Fingerprint only authentication headers, without storing their values."""
    if not isinstance(raw_request, str):
        raise ValueError("An explicit raw HTTP request is required")
    headers = {}
    for line in raw_request.splitlines()[1:]:
        if not line.strip():
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key in ("authorization", "cookie", "proxy-authorization"):
            if key in headers:
                raise AuthError("Duplicate authentication header is ambiguous")
            headers[key] = value.strip()
    if not headers:
        raise ValueError("Request has no Cookie or Authorization header")
    return hashlib.sha256(json.dumps(headers, sort_keys=True).encode()).digest()


def _credential_headers(raw_request):
    headers = {}
    for line in raw_request.splitlines()[1:]:
        if not line.strip():
            break
        if ":" in line:
            key, value = line.split(":", 1)
            if key.strip().lower() in ("authorization", "cookie", "proxy-authorization"):
                headers[key.strip().lower()] = value.strip()
    return headers


def _raw_request_origin(raw, url_origin):
    if not isinstance(raw, str):
        raise ScopeError("Raw HTTP request must be text")
    hosts = re.findall(r"(?im)^host:\s*([^\r\n]+)", raw)
    if len(hosts) != 1:
        raise ScopeError("Raw request must have exactly one Host header")
    scheme, hostname, port = url_origin
    valid_hosts = {f"{hostname}:{port}"}
    if port == (443 if scheme == "https" else 80):
        valid_hosts.add(hostname)
    if hosts[0].strip().lower() not in valid_hosts:
        raise ScopeError("Raw request Host differs from tool URL")
    first_line = raw.splitlines()[0].split()
    if len(first_line) != 3 or first_line[0].upper() == "CONNECT":
        raise ScopeError("Raw request line is invalid or uses CONNECT")
    target = first_line[1]
    if target.startswith(("http://", "https://")):
        if normalized_origin(target) != url_origin:
            raise ScopeError("Absolute request target differs from tool URL")
    elif not target.startswith("/") or target.startswith("//"):
        raise ScopeError("Raw request target is ambiguous")


def _nested(value, path):
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            raise ValueError("Authentication probe response path is missing")
        value = value[key]
    return value


class AuthProfile:
    """One origin and one selected credential context, held only in memory."""

    def __init__(self, config):
        self.origin = normalized_origin(config["origin"])
        self.probe_tool = config["probe_tool"]
        self.probe_args = config["probe_args"]
        self.url_field = config.get("url_field", "url")
        self.probe_response_path = config["probe_response_path"]
        self.probe_status_path = config["probe_status_path"]
        self.expected_status = int(config.get("expected_status", 200))
        self.expected_marker = config["expected_marker"]
        self.denied_marker = config.get("denied_marker", "")
        self.signed_out_status = config.get("signed_out_status")
        self.request_field = config.get("request_field", "raw_request")
        if not self.expected_marker or not (self.denied_marker or self.signed_out_status):
            raise ValueError("Expected marker and signed-out marker or status are required")
        probe_url = self.probe_args.get(self.url_field)
        if normalized_origin(probe_url) != self.origin:
            raise ValueError("Authentication probe must target the profile origin")
        raw = self.probe_args[self.request_field]
        _raw_request_origin(raw, self.origin)
        self.credential_digest = request_credentials(raw)
        self.credential_headers = _credential_headers(raw)

    def prepare_outbound(self, arguments):
        raw = arguments.get(self.request_field)
        if not isinstance(raw, str) or not raw:
            raise AuthError("Authenticated send needs an explicit raw request")
        newline = "\r\n" if "\r\n" in raw else "\n"
        head, separator, body = raw.partition(newline + newline)
        if not separator:
            raise AuthError("Raw request has no header/body separator")
        lines = head.split(newline)
        seen = set()
        prepared = [lines[0]]
        for line in lines[1:]:
            if ":" not in line:
                prepared.append(line)
                continue
            key, value = line.split(":", 1)
            lower = key.strip().lower()
            if lower in ("authorization", "cookie", "proxy-authorization"):
                if lower not in self.credential_headers:
                    raise AuthError("Request includes a credential absent from selected session")
                if value.strip() not in ("[REDACTED]", self.credential_headers[lower]):
                    raise AuthError("Request supplies different credentials")
                prepared.append(key + ": " + self.credential_headers[lower])
                seen.add(lower)
            else:
                prepared.append(line)
        for lower, value in self.credential_headers.items():
            if lower not in seen:
                prepared.append(lower.title() + ": " + value)
        result = dict(arguments)
        result[self.request_field] = newline.join(prepared) + separator + body
        return result

    def check_outbound(self, arguments):
        raw = arguments.get(self.request_field)
        if request_credentials(raw) != self.credential_digest:
            raise AuthError("Outbound credentials differ from the selected session")

    async def verify(self, session, timeout, policy=None):
        """Probe the live session immediately before an active tool call."""
        if policy is not None:
            await policy.assert_url(session, self.probe_args[self.url_field], timeout)
        result = await session.call_tool(self.probe_tool, arguments=self.probe_args,
                                         read_timeout_seconds=timeout)
        if getattr(result, "is_error", False):
            raise AuthError("Authentication probe failed")
        structured = getattr(result, "structured_content", None)
        if structured is None:
            raise AuthError("Authentication probe returned no structured response")
        body = _nested(structured, self.probe_response_path)
        if int(_nested(structured, self.probe_status_path)) != self.expected_status:
            raise AuthError("Authentication probe returned the wrong HTTP status")
        if not isinstance(body, str) or self.expected_marker not in body:
            raise AuthError("Authentication marker absent; session may have expired")
        if self.denied_marker and self.denied_marker in body:
            raise AuthError("Unauthenticated marker present in probe response")
        return True

    def assess_active_response(self, result):
        structured = getattr(result, "structured_content", None)
        if structured is None:
            return "Authentication state unknown: active result is unstructured"
        try:
            status = int(_nested(structured, self.probe_status_path))
            body = _nested(structured, self.probe_response_path)
        except (ValueError, TypeError):
            return "Authentication state unknown: active response fields are missing"
        if status == 401 or (self.signed_out_status is not None and
                             status == int(self.signed_out_status)) or (
                                 isinstance(body, str) and self.denied_marker and
                                 self.denied_marker in body):
            return "Authentication lost: active response looks signed out"
        if 300 <= status < 400:
            return "Authentication state unknown: active response redirected"
        return None


def load_auth_profile(path):
    file_path = Path(path).expanduser()
    if os.name != "nt" and file_path.stat().st_mode & 0o077:
        raise ValueError("Auth profile file must be readable only by its owner (chmod 600)")
    return AuthProfile(json.loads(file_path.read_text(encoding="utf-8")))


def load_private_json(path):
    file_path = Path(path).expanduser()
    if os.name != "nt" and file_path.stat().st_mode & 0o077:
        raise ValueError("Request file must be readable only by its owner (chmod 600)")
    value = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Request file must contain a JSON object")
    return value


class ToolPolicy:
    """Explicit per-tool classification. Unknown tools fail closed."""

    def __init__(self):
        self.rules = {}
        self.allowed_origins = set()
        self.burp_scope = None
        self.burp_enforces_scope = False
        self.require_burp_scope = False
        self.url_fields = set(URL_FIELDS)
        self.browser_current_url = None
        self.browser_target_origin = None
        self.browser_allowed_origins = set()
        self.browser_auth_status = "unknown"

    async def assert_url(self, session, url, timeout):
        normalized_origin(url)
        if self.require_burp_scope:
            if self.burp_scope is None:
                if not self.burp_enforces_scope:
                    raise ScopeError("Burp MCP exposes neither a scope checker nor verified scope enforcement")
            else:
                await self.burp_scope.check(session, url, timeout)
        elif normalized_origin(url) not in self.allowed_origins:
            raise ScopeError("URL is outside allowed origins")

    async def authorize(self, session, timeout, name, arguments,
                        auth_profile=None, auth_discovery=False,
                        browser_operator=False):
        if self.rules.get(name) == "browser":
            action = arguments.get("action")
            if action not in ("start", "navigate", "allow_origin") and "url" in arguments:
                raise PolicyError("This browser action uses the current tab; omit url")
            if action == "close" and not browser_operator:
                raise PolicyError("Only the operator may close the agent browser session")
            if action == "allow_origin":
                # Burp performs its own explicit approval and scope update.
                return self.check(name, arguments, auth_profile, auth_discovery,
                                  scope_verified=self.require_burp_scope)
            if action == "start" and not isinstance(arguments.get("url"), str):
                raise ScopeError("Browser start needs an explicit in-scope URL")
            if (action in ("start", "navigate") and
                    isinstance(arguments.get("url"), str) and
                    self.browser_target_origin is not None and not browser_operator):
                origin = normalized_origin(arguments["url"])
                if (origin != self.browser_target_origin and
                        origin not in self.browser_allowed_origins):
                    raise ScopeError("Browser URL differs from the selected application. "
                                     "Use the current agent tab or select another target "
                                     "with /wizard or direct /call.")
        urls = self._tool_urls(name, arguments)
        for url in urls:
            await self.assert_url(session, url, timeout)
        return self.check(name, arguments, auth_profile, auth_discovery,
                          scope_verified=self.require_burp_scope)

    def _urls(self, arguments):
        urls = []
        def walk(value, key=""):
            if isinstance(value, dict):
                for child_key, child in value.items():
                    walk(child, child_key.lower())
            elif isinstance(value, list):
                for child in value:
                    walk(child, key)
            elif isinstance(value, str) and (key in self.url_fields or key.endswith("_url")):
                urls.append(value)
        walk(arguments)
        return urls

    def _tool_urls(self, name, arguments):
        if self.rules.get(name) == "browser":
            value = arguments.get("url")
            return ([value] if arguments.get("action") in ("start", "navigate")
                    and isinstance(value, str) else [])
        return self._urls(arguments)

    def register_url_field(self, field):
        self.url_fields.add(field.lower())

    def set_rule(self, name, kind):
        if kind not in ("read", "send"):
            raise ValueError("Policy kind must be read or send")
        self.rules[name] = kind

    def classify_annotated(self, mcp_tools):
        for tool in mcp_tools:
            annotations = getattr(tool, "annotations", None)
            if getattr(annotations, "read_only_hint", False) is True:
                self.rules[tool.name] = "read"

    def classify_url_tools(self, mcp_tools):
        """Classify tools with one required, explicit HTTP target as sending.

        Read-only annotations win. Tools with opaque destinations or multiple
        URL fields remain unclassified for operator review.
        """
        for tool in mcp_tools:
            if tool.name in self.rules:
                continue
            schema = getattr(tool, "input_schema", None) or {}
            properties = schema.get("properties", {})
            required = set(schema.get("required", []))
            url_fields = [name for name, definition in properties.items()
                          if (name.lower() in self.url_fields or name.lower().endswith("_url"))
                          and definition.get("type") == "string"]
            if len(url_fields) != 1 or url_fields[0] not in required:
                continue
            # A bare URL may be metadata. Require an active request-shaped tool.
            name = tool.name.lower()
            if not any(word in name for word in ("send", "request", "replay", "fetch", "http")):
                continue
            self.register_url_field(url_fields[0])
            self.rules[tool.name] = "send"

    def classify_browser_tools(self, mcp_tools):
        """Recognize Burp's command-routed browser with scoped start URLs."""
        for tool in mcp_tools:
            if tool.name == "browser_dom_invader_read" and tool.name not in self.rules:
                schema = getattr(tool, "input_schema", None) or {}
                properties = schema.get("properties", {})
                commands = properties.get("command", {}).get("enum", [])
                if ("command" in schema.get("required", []) and
                        {"tasks.list", "tasks.get", "tabs.status", "findings.list"}
                        <= set(commands)):
                    self.rules[tool.name] = "read"
                continue
            if tool.name != "browser" or tool.name in self.rules:
                continue
            schema = getattr(tool, "input_schema", None) or {}
            properties = schema.get("properties", {})
            actions = properties.get("action", {}).get("enum", [])
            if ("action" in schema.get("required", []) and
                    {"start", "navigate", "inspect", "close"} <= set(actions) and
                    properties.get("url", {}).get("type") == "string"):
                self.rules[tool.name] = "browser"

    def readiness(self, tool_names):
        names = sorted(set(tool_names))
        return {
            "scope_source": (self.burp_scope.tool_name if self.burp_scope else
                             "Burp server enforcement" if self.burp_enforces_scope else None),
            "scope_ready": (bool(self.burp_scope or self.burp_enforces_scope)
                            if self.require_burp_scope else True),
            "read_tools": sorted(name for name in names if self.rules.get(name) == "read"),
            "send_tools": sorted(name for name in names if self.rules.get(name) == "send"),
            "browser_tools": sorted(name for name in names if self.rules.get(name) == "browser"),
            "manual_tools": sorted(name for name in names if name not in self.rules),
        }

    def check(self, name, arguments, auth_profile=None, auth_discovery=False,
              scope_verified=False):
        kind = self.rules.get(name)
        if kind is None:
            raise PolicyError("Tool is unclassified; set /tool-policy before calling it")
        if self.require_burp_scope and not scope_verified:
            raise ScopeError("Use live Burp scope authorization before calling a tool")
        urls = self._tool_urls(name, arguments)
        if kind == "browser":
            action = arguments.get("action")
            allowed = {"start", "navigate", "allow_origin", "inspect", "interact",
                       "script", "read_probe", "capture", "close", "show"}
            if action not in allowed:
                raise PolicyError("Unsupported Burp browser action")
            if action == "start" and not urls:
                raise ScopeError("Browser start needs an explicit in-scope URL")
            if action == "navigate" and not (urls or arguments.get("html")):
                raise ScopeError("Browser navigate needs a URL or HTML")
            if action == "allow_origin" and (not isinstance(arguments.get("urls"), list)
                    or not arguments["urls"] or not arguments.get("reason")):
                raise PolicyError("Browser origin approval needs URLs and a reason")
            if len(urls) > 1 and action != "allow_origin":
                raise ScopeError("Browser action has ambiguous URLs")
            return normalized_origin(urls[0]) if urls and action != "allow_origin" else None
        if kind == "read":
            if name == "browser_dom_invader_read" and arguments.get("command") not in {
                    "tasks.list", "tasks.get", "tabs.status", "findings.list",
                    "findings.get", "findings.wait", "violations.list", "data.list",
                    "data.get", "data.hits", "data.instrumented", "settings.get",
                    "settings.schema"}:
                raise PolicyError("DOM Invader command needs operator review before execution")
            if any(key in arguments for key in ("raw_request", "request")):
                raise PolicyError("Read-classified tool cannot accept a raw request")
            if not scope_verified and urls and not {normalized_origin(url) for url in urls} <= self.allowed_origins:
                raise ScopeError("Read tool URL is outside allowed origins")
            return None
        if not urls:
            raise ScopeError("Sending tool has no explicit URL; destination cannot be verified")
        origins = {normalized_origin(url) for url in urls}
        if not scope_verified and not origins <= self.allowed_origins:
            raise ScopeError("Tool target is outside allowed origins")
        raw = arguments.get("raw_request") or arguments.get("request")
        if isinstance(raw, str):
            if len(origins) != 1:
                raise ScopeError("Raw request requires exactly one target origin")
            _raw_request_origin(raw, next(iter(origins)))
        if auth_profile is not None:
            if origins != {auth_profile.origin}:
                raise ScopeError("Tool target differs from authenticated session origin")
            auth_profile.check_outbound(arguments)
        elif isinstance(raw, str) and not auth_discovery:
            try:
                request_credentials(raw)
            except ValueError:
                pass
            else:
                raise AuthError("Authenticated request needs /auth-load and a live probe")
        return next(iter(origins))


class AuditJournal:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch(mode=0o600)
        if os.name != "nt" and self.path.stat().st_mode & 0o077:
            raise ValueError("Audit journal must be readable only by its owner")

    def record(self, event, **fields):
        allowed = {"tool", "status", "result_id", "result_sha256", "origin_sha256",
                   "finding_class", "evidence_ids", "control_ids",
                   "evidence_digests", "control_digests", "error_kind"}
        row = {"time": datetime.now(timezone.utc).isoformat(), "event": event}
        row.update({key: value for key, value in fields.items() if key in allowed})
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, sort_keys=True) + "\n")

    def summary(self):
        counts = {"tool_calls": 0, "findings": 0, "errors": 0,
                  "scope_denials": 0, "auth_denials": 0}
        classes = set()
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("event") == "tool_call":
                counts["tool_calls"] += 1
            if row.get("event") == "finding":
                counts["findings"] += 1
                if row.get("finding_class"):
                    classes.add(row["finding_class"])
            if row.get("status") == "error":
                counts["errors"] += 1
            if row.get("error_kind") == "scope":
                counts["scope_denials"] += 1
            if row.get("error_kind") == "auth":
                counts["auth_denials"] += 1
        return dict(counts, finding_classes=sorted(classes))
