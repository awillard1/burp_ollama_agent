"""Bounded, evidence-first discovery workflows over a Burp adapter."""

import hashlib
import json
import secrets
from dataclasses import replace
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from burp_adapter import get_path, replay_bound
from discovery_store import surface_from_record
from session_guide import without_credentials
from workflow import redact_data


def replace_query(record, parameter, value):
    if not isinstance(value, str) or len(value) > 300 or "\r" in value or "\n" in value:
        raise ValueError("Probe value must be short single-line text")
    parsed = urlsplit(record.url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not any(key == parameter for key, _ in pairs):
        raise ValueError("Parameter is absent from captured URL")
    pairs = [(key, value if key == parameter else old) for key, old in pairs]
    updated = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                          urlencode(pairs), parsed.fragment))
    first, separator, rest = record.raw_request.partition("\r\n")
    newline = "\r\n"
    if not separator:
        first, separator, rest = record.raw_request.partition("\n")
        newline = "\n"
    parts = first.split()
    if len(parts) != 3 or parts[0].upper() != "GET":
        raise ValueError("Differential query probes require a captured GET")
    target = urlsplit(updated).path + ("?" + urlsplit(updated).query if urlsplit(updated).query else "")
    raw = " ".join((parts[0], target, parts[2])) + newline + rest
    return replace(record, url=updated, raw_request=raw)


def _surface_key(store, record, role, parameter=""):
    surface = surface_from_record(record, role)
    if parameter and parameter not in surface["parameters"]:
        surface["parameters"].append(parameter)
    store.add_surface(surface)
    origin = "%s://%s:%s" % tuple(surface["origin"])
    selected = parameter or (surface["parameters"][0] if surface["parameters"] else "")
    return store.surface_key(origin, surface["path"], surface["method"], selected, role)


async def compare_roles(adapter, session, record, profiles, policy, timeout,
                        evidence_store, store):
    """Compare a captured request across verified roles and a signed-out control."""
    if not profiles or len(profiles) > 4:
        raise ValueError("Compare one to four verified roles")
    method = record.raw_request.split(None, 1)[0].upper()
    if method not in ("GET", "HEAD"):
        raise ValueError("Role comparisons require a captured GET or HEAD")
    anonymous = without_credentials(record.raw_request)
    control_result = await adapter.send(session, record.url, anonymous, timeout,
                                        policy, session_handling=False)
    control = adapter.response(control_result)
    control_key = _surface_key(store, record, "signed_out")
    store.record_check(control_key, "role_control", "no_signal", 1)
    role_results = {}
    for label, profile in profiles.items():
        role_record = replace(record, raw_request=anonymous)
        result, response, warnings = await replay_bound(
            adapter, session, role_record, profile, policy, timeout)
        path = evidence_store.save_replay(role_record, response, profile, warnings,
                                          control, adapter.effective_request(result))
        key = _surface_key(store, record, label)
        store.record_check(key, "role_comparison", "candidate" if not warnings and (
            response["status"] != control["status"] or
            response["body"] != control["body"]) else "no_signal", 3, path)
        role_results[label] = {"status": response["status"],
                               "body_sha256": hashlib.sha256(response["body"].encode()).hexdigest(),
                               "auth_verified": not warnings,
                               "warnings": warnings, "evidence_file": str(path)}
    distinct = len({(item["status"], item["body_sha256"])
                    for item in role_results.values()}) > 1
    candidate_id = None
    if distinct and all(item["auth_verified"] for item in role_results.values()):
        key = _surface_key(store, record, "role_matrix")
        candidate_id = store.add_candidate(key, "cross_role_response_difference")
    return {"signed_out_status": control["status"],
            "roles": role_results, "cross_role_difference": distinct,
            "candidate_id": candidate_id,
            "interpretation": "review_required"}


async def paired_query_check(adapter, session, record, profile, policy,
                             timeout, parameter, evidence_store, store,
                             role="selected", callback_value=None):
    """Repeat a control/probe pair; record observations, not vulnerability claims."""
    if record.raw_request.split(None, 1)[0].upper() != "GET":
        raise ValueError("Paired query checks require GET")
    token = secrets.token_hex(8)
    control_value = "CTRL_" + token
    probe_value = callback_value if callback_value is not None else "PROBE_" + token
    if len(probe_value) > 300 or "\r" in probe_value or "\n" in probe_value:
        raise ValueError("Callback probe value must be short single-line text")
    key = _surface_key(store, record, role, parameter)
    signals = []
    last = None
    for _ in range(2):
        control_record = replace_query(record, parameter, control_value)
        probe_record = replace_query(record, parameter, probe_value)
        control_result, control, control_warnings = await replay_bound(
            adapter, session, control_record, profile, policy, timeout)
        probe_result, probe, probe_warnings = await replay_bound(
            adapter, session, probe_record, profile, policy, timeout)
        warnings = control_warnings + probe_warnings
        reflected = (probe_value in probe["body"] and
                     control_value in control["body"] and
                     probe_value not in control["body"])
        normalized_control = control["body"].replace(control_value, "<CANARY>")
        normalized_probe = probe["body"].replace(probe_value, "<CANARY>")
        changed = (control["status"] != probe["status"] or
                   normalized_control != normalized_probe)
        signals.append({"reflected": reflected, "changed": changed,
                        "verified": not warnings})
        last = (probe_record, probe_result, probe, control, warnings)
    stable = all(item["verified"] for item in signals)
    observed = stable and all(item["reflected"] or item["changed"] for item in signals)
    outcome = "pending_callback" if callback_value and stable else (
        "candidate" if observed else "no_signal")
    probe_record, probe_result, probe, control, warnings = last
    path = evidence_store.save_replay(probe_record, probe, profile, warnings,
                                      control, adapter.effective_request(probe_result))
    store.record_check(key, "paired_callback" if callback_value else "paired_query",
                       outcome, 12, path)
    candidate_id = (store.add_candidate(key, "reproducible_response_difference", path)
                    if outcome == "candidate" else None)
    return {"outcome": outcome, "candidate_id": candidate_id,
            "signals": signals, "evidence_file": str(path),
            "requests": 12, "interpretation": "review_required"}


async def run_workflow(adapter, session, steps, profile, policy, timeout,
                       evidence_store, store, allow_state_change=False):
    """Replay at most ten captured steps, with bounded JSON-to-query bindings."""
    if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
        raise ValueError("Workflow must contain 1 to 10 steps")
    variables = {}
    output = []
    for step in steps:
        record = await adapter.history(session, str(step["history_id"]), timeout,
                                       policy.allowed_origins)
        method = record.raw_request.split(None, 1)[0].upper()
        if method not in ("GET", "HEAD") and not allow_state_change:
            raise ValueError("State-changing methods need explicit allow_state_change")
        for parameter, variable in step.get("bind_query", {}).items():
            if variable not in variables:
                raise ValueError("Workflow variable is not available: " + variable)
            record = replace_query(record, parameter, variables[variable])
        result, response, warnings = await replay_bound(
            adapter, session, record, profile, policy, timeout)
        path = evidence_store.save_replay(record, response, profile, warnings,
                                          effective_request=adapter.effective_request(result))
        key = _surface_key(store, record, "workflow")
        store.record_check(key, "workflow", "blocked" if warnings else "no_signal",
                           3, path)
        if warnings:
            raise ValueError("Workflow stopped after authentication warning")
        if step.get("capture"):
            try:
                parsed = json.loads(response["body"])
                for variable, dotted in step["capture"].items():
                    value = get_path(parsed, dotted)
                    if not isinstance(value, (str, int)) or len(str(value)) > 200:
                        raise ValueError("Captured workflow value is not short text")
                    variables[variable] = str(value)
            except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ValueError("Workflow capture failed") from exc
        output.append({"history_id": record.history_id, "status": response["status"],
                       "evidence_file": str(path)})
    return {"steps": output, "requests": len(output) * 3,
            "captured_variables": sorted(variables), "interpretation": "review_required"}
