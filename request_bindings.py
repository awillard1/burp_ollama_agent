"""Constrained edits to captured requests for multi-step workflows."""

import json
import re
from dataclasses import replace
from urllib.parse import quote, urlsplit, urlunsplit


def _parts(record):
    raw = record.raw_request
    newline = "\r\n" if "\r\n" in raw else "\n"
    head, separator, body = raw.partition(newline + newline)
    if not separator:
        raise ValueError("Captured request has no header/body separator")
    lines = head.split(newline)
    request_line = lines[0].split()
    if len(request_line) != 3 or not request_line[2].startswith("HTTP/"):
        raise ValueError("Captured request line is invalid")
    return newline, lines, body, request_line


def _value(value):
    if not isinstance(value, str) or not value or len(value) > 200 or any(
            ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Workflow value must be short text without control characters")
    return value


def replace_path_segment(record, old_segment, value):
    value = _value(value)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", value):
        raise ValueError("Path binding must be an identifier")
    if not isinstance(old_segment, str) or not old_segment or "/" in old_segment:
        raise ValueError("Path binding needs one captured segment")
    parsed = urlsplit(record.url)
    segments = parsed.path.split("/")
    if segments.count(old_segment) != 1:
        raise ValueError("Path segment must occur exactly once")
    newline, lines, body, request_line = _parts(record)
    expected = parsed.path + ("?" + parsed.query if parsed.query else "")
    if request_line[1] != expected:
        raise ValueError("Captured request target differs from URL")
    segments[segments.index(old_segment)] = quote(value, safe="")
    path = "/".join(segments)
    updated = urlunsplit((parsed.scheme, parsed.netloc, path,
                          parsed.query, parsed.fragment))
    lines[0] = " ".join((request_line[0], path +
        ("?" + parsed.query if parsed.query else ""), request_line[2]))
    return replace(record, url=updated,
                   raw_request=newline.join(lines) + newline + newline + body)


def replace_header(record, name, value):
    value = _value(value)
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9-]+", name):
        raise ValueError("Header name is invalid")
    lower = name.lower()
    forbidden = {"host", "cookie", "authorization", "proxy-authorization",
                 "content-length", "transfer-encoding", "connection", "origin",
                 "referer", "forwarded"}
    if lower in forbidden or lower.startswith(("proxy-", "x-forwarded-", "x-original-")):
        raise ValueError("Workflow cannot bind a routing or authentication header")
    newline, lines, body, _ = _parts(record)
    positions = [index for index, line in enumerate(lines[1:], 1)
                 if line.partition(":")[0].strip().lower() == lower]
    if len(positions) != 1:
        raise ValueError("Header must occur exactly once in captured request")
    original_name = lines[positions[0]].partition(":")[0]
    lines[positions[0]] = original_name + ": " + value
    return replace(record, raw_request=newline.join(lines) + newline + newline + body)


def replace_json_path(record, dotted, value):
    value = _value(value)
    if not isinstance(dotted, str) or not dotted or len(dotted) > 120:
        raise ValueError("JSON binding path is invalid")
    newline, lines, body, _ = _parts(record)
    headers = [line.partition(":") for line in lines[1:]]
    if not any(key.lower() == "content-type" and
               text.strip().lower().startswith("application/json")
               for key, _, text in headers):
        raise ValueError("Captured request must have JSON Content-Type")
    if any(key.lower() == "transfer-encoding" for key, _, _ in headers):
        raise ValueError("Chunked request bodies cannot be rebound")
    try:
        document = json.loads(body)
        node = document
        components = dotted.split(".")
        for component in components[:-1]:
            node = node[int(component)] if isinstance(node, list) else node[component]
        leaf = components[-1]
        old = node[int(leaf)] if isinstance(node, list) else node[leaf]
        if isinstance(old, bool) or not isinstance(old, (str, int)):
            raise ValueError("JSON binding target must be text or integer")
        replacement = int(value) if isinstance(old, int) and value.isdecimal() else value
        if isinstance(node, list):
            node[int(leaf)] = replacement
        else:
            node[leaf] = replacement
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("JSON binding path is absent") from exc
    updated_body = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
    length = len(updated_body.encode("utf-8"))
    if length > 65536:
        raise ValueError("Bound JSON body exceeds 64 KiB")
    lengths = [index for index, line in enumerate(lines[1:], 1)
               if line.partition(":")[0].strip().lower() == "content-length"]
    if len(lengths) > 1:
        raise ValueError("Captured request has duplicate Content-Length")
    if lengths:
        lines[lengths[0]] = "Content-Length: " + str(length)
    else:
        lines.append("Content-Length: " + str(length))
    return replace(record, raw_request=newline.join(lines) + newline + newline + updated_body)
