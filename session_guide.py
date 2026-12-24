"""Guided, in-memory session binding from Burp history."""

import re
from urllib.parse import urlsplit

from workflow import AuthProfile, AuthError, redact


def without_credentials(raw_request):
    lines = raw_request.splitlines(keepends=True)
    if not lines or lines[0].split()[0].upper() not in ("GET", "HEAD"):
        raise ValueError("Identity probe must be a harmless GET or HEAD request")
    filtered = [line for line in lines if not re.match(
        r"(?i)^(cookie|authorization|proxy-authorization):", line)]
    return "".join(filtered)


def marker_suggestions(signed_in_body, signed_out_body, limit=8):
    """Show candidate identity fragments, never select one automatically."""
    tokens = re.findall(r"[A-Za-z0-9_.@-]{4,64}", signed_in_body)
    ignored = {"true", "false", "null", "html", "body", "user", "status"}
    found = []
    for token in tokens:
        if token.lower() not in ignored and token not in signed_out_body and token not in found:
            found.append(token)
    return found[:limit]


async def guide_session(adapter, session, history_id, policy, timeout,
                        ask=input, show=print):
    """Observe signed-in and signed-out responses, then bind the chosen identity."""
    record = await adapter.history(session, history_id, timeout,
                                   policy)
    if urlsplit(record.url).query:
        raise AuthError("Identity probe URL must not carry query parameters")
    if policy.rules.get(adapter.config["send_tool"]) != "send":
        raise ValueError("Classify the adapter send tool as send first")
    signed_out_raw = without_credentials(record.raw_request)
    signed_out_result = await adapter.send(session, record.url, signed_out_raw,
                                           timeout, policy, session_handling=False)
    signed_in_result = await adapter.send(session, record.url, record.raw_request,
                                          timeout, policy, auth_discovery=True)
    signed_out = adapter.response(signed_out_result)
    signed_in = adapter.response(signed_in_result)
    signed_in_status_path, signed_in_body_path = adapter.response_paths(
        signed_in_result.structured_content)
    show("Selected history ID: " + record.history_id)
    show("Signed-in status: %s; signed-out status: %s" % (
        signed_in["status"], signed_out["status"]))
    show("Signed-in response preview: " + redact(signed_in["body"][:1000]))
    show("Signed-out response preview: " + redact(signed_out["body"][:1000]))
    positive_options = marker_suggestions(signed_in["body"], signed_out["body"])
    show("Candidate identity markers: " + ", ".join(
        f"{index}. {value}" for index, value in enumerate(positive_options, 1)))
    positive = ask("Identity marker (number or exact text): ").strip()
    if positive.isdigit() and 1 <= int(positive) <= len(positive_options):
        positive = positive_options[int(positive) - 1]
    if not positive or positive not in signed_in["body"] or positive in signed_out["body"]:
        raise AuthError("Identity marker must occur only in signed-in response")
    negative_options = marker_suggestions(signed_out["body"], signed_in["body"])
    if signed_out["status"] == signed_in["status"]:
        show("Candidate signed-out markers: " + ", ".join(
            f"{index}. {value}" for index, value in enumerate(negative_options, 1)))
    negative = ask("Signed-out marker (number or exact text; blank if status differs): ").strip()
    if negative.isdigit() and 1 <= int(negative) <= len(negative_options):
        negative = negative_options[int(negative) - 1]
    if negative and (negative not in signed_out["body"] or negative in signed_in["body"]):
        raise AuthError("Signed-out marker must occur only in signed-out response")
    if not negative and signed_out["status"] == signed_in["status"]:
        raise AuthError("A distinct signed-out marker is required when statuses match")
    config = {
        "origin": record.url,
        "probe_tool": adapter.config["send_tool"],
        "probe_args": adapter.send_arguments(record.url, record.raw_request),
        "url_field": adapter.config["send_url_argument"],
        "request_field": adapter.config["send_request_argument"],
        "probe_response_path": signed_in_body_path,
        "probe_status_path": signed_in_status_path,
        "expected_status": signed_in["status"],
        "expected_marker": positive,
        "denied_marker": negative,
        "signed_out_status": signed_out["status"] if signed_out["status"] != signed_in["status"] else None,
    }
    profile = AuthProfile(config)
    await profile.verify(session, timeout, policy)
    show("Session bound in memory; no credential file was written.")
    return profile, record, signed_out
