"""Bounded, evidence-first discovery workflows over a Burp adapter."""

import hashlib
import json
import secrets
from dataclasses import replace
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from burp_adapter import get_path, replay_bound
from discovery_store import surface_from_record
from request_bindings import replace_header, replace_json_path, replace_path_segment
from session_guide import without_credentials
from workflow import redact_data


def replace_query(record, parameter, value, require_get=True):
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
    if len(parts) != 3 or (require_get and parts[0].upper() != "GET"):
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
                        evidence_store, store, access_assertion=None):
    """Compare a captured request across verified roles and a signed-out control."""
    if not profiles or len(profiles) > 4:
        raise ValueError("Compare one to four verified roles")
    if access_assertion is not None:
        if not isinstance(access_assertion, dict) or set(access_assertion) != {
                "owner_role", "other_role", "protected_marker"}:
            raise ValueError("Access assertion needs owner_role, other_role and protected_marker")
        owner = access_assertion["owner_role"]
        other = access_assertion["other_role"]
        marker = access_assertion["protected_marker"]
        if owner == other or owner not in profiles or other not in profiles:
            raise ValueError("Access assertion needs two distinct bound roles")
        if not isinstance(marker, str) or not 4 <= len(marker) <= 200 or "\n" in marker:
            raise ValueError("Protected marker must be 4 to 200 single-line characters")
        if marker in record.raw_request or marker in record.url:
            raise ValueError("Protected marker must not occur in the submitted request")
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
    role_bodies = {}
    for label, profile in profiles.items():
        role_record = replace(record, raw_request=anonymous)
        result, response, warnings = await replay_bound(
            adapter, session, role_record, profile, policy, timeout)
        path = evidence_store.save_replay(role_record, response, profile, warnings,
                                          control, adapter.effective_request(result))
        key = _surface_key(store, record, label)
        store.record_check(key, "role_comparison", "signal_only" if not warnings and (
            response["status"] != control["status"] or
            response["body"] != control["body"]) else "no_signal", 3, path)
        role_bodies[label] = response["body"]
        role_results[label] = {"status": response["status"],
                               "body_sha256": hashlib.sha256(response["body"].encode()).hexdigest(),
                               "auth_verified": not warnings,
                               "warnings": warnings, "evidence_file": str(path)}
    distinct = len({(item["status"], item["body_sha256"])
                    for item in role_results.values()}) > 1
    assertion_passed = False
    candidate_id = None
    if access_assertion is not None:
        first_pass = (marker in role_bodies[owner] and
            marker in role_bodies[other] and marker not in control["body"] and
            role_results[owner]["status"] < 400 and role_results[other]["status"] < 400 and
            all(role_results[label]["auth_verified"] for label in (owner, other)))
        second_control_result = await adapter.send(session, record.url, anonymous,
                                                   timeout, policy, session_handling=False)
        second_control = adapter.response(second_control_result)
        second = {}
        for label in (owner, other):
            role_record = replace(record, raw_request=anonymous)
            result, response, warnings = await replay_bound(
                adapter, session, role_record, profiles[label], policy, timeout)
            path = evidence_store.save_replay(role_record, response, profiles[label],
                                              warnings, second_control,
                                              adapter.effective_request(result))
            second[label] = {"status": response["status"], "body": response["body"],
                             "verified": not warnings, "evidence_file": str(path)}
        assertion_passed = (first_pass and marker not in second_control["body"] and
            all(marker in second[label]["body"] and second[label]["status"] < 400 and
                second[label]["verified"] for label in (owner, other)))
        key = _surface_key(store, record, other)
        store.record_check(key, "access_assertion",
                           "candidate" if assertion_passed else "assertion_failed", 7,
                           second[other]["evidence_file"])
        if assertion_passed:
            candidate_id = store.add_candidate(key, "cross_role_protected_marker",
                                               second[other]["evidence_file"])
    return {"signed_out_status": control["status"],
            "roles": role_results, "cross_role_difference": distinct,
            "candidate_id": candidate_id, "access_assertion_passed": assertion_passed,
            "interpretation": "review_required"}


async def paired_query_check(adapter, session, record, profile, policy,
                             timeout, parameter, evidence_store, store,
                             role="selected", callback_value=None,
                             control_value=None, probe_value=None, assertion=None):
    """Repeat a control/probe pair; record observations, not vulnerability claims."""
    if record.raw_request.split(None, 1)[0].upper() != "GET":
        raise ValueError("Paired query checks require GET")
    token = secrets.token_hex(8)
    control_value = control_value if control_value is not None else "CTRL_" + token
    probe_value = (callback_value if callback_value is not None else
                   probe_value if probe_value is not None else "PROBE_" + token)
    for value in (control_value, probe_value):
        if not isinstance(value, str) or not value or len(value) > 300 or "\r" in value or "\n" in value:
            raise ValueError("Probe values must be short single-line text")
    if control_value == probe_value:
        raise ValueError("Control and probe values must differ")
    if assertion is not None:
        if callback_value is not None or not isinstance(assertion, dict):
            raise ValueError("A paired assertion requires a direct probe")
        if assertion.get("type") == "status_transition":
            if set(assertion) != {"type", "control_status", "probe_status"} or any(
                    type(assertion[key]) is not int or not 100 <= assertion[key] <= 599
                    for key in ("control_status", "probe_status")):
                raise ValueError("Status assertion needs two HTTP statuses")
            if assertion["control_status"] == assertion["probe_status"]:
                raise ValueError("Status assertion needs a transition")
        elif assertion.get("type") == "marker_transition":
            if set(assertion) != {"type", "marker"} or not isinstance(assertion["marker"], str) or not (
                    4 <= len(assertion["marker"]) <= 200):
                raise ValueError("Marker assertion needs a 4 to 200 character marker")
            if assertion["marker"] in control_value or assertion["marker"] in probe_value:
                raise ValueError("Assertion marker must be independent of submitted values")
        else:
            raise ValueError("Unsupported paired assertion type")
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
        assertion_passed = False
        if assertion is not None:
            if assertion["type"] == "status_transition":
                assertion_passed = (control["status"] == assertion["control_status"] and
                                    probe["status"] == assertion["probe_status"])
            else:
                marker = assertion["marker"]
                assertion_passed = marker not in control["body"] and marker in probe["body"]
        signals.append({"reflected": reflected, "changed": changed,
                        "verified": not warnings, "assertion_passed": assertion_passed})
        last = (probe_record, probe_result, probe, control, warnings)
    stable = all(item["verified"] for item in signals)
    observed = stable and all(item["reflected"] or item["changed"] for item in signals)
    asserted = stable and assertion is not None and all(item["assertion_passed"] for item in signals)
    outcome = ("pending_callback" if callback_value and stable else
               "candidate" if asserted else
               "assertion_failed" if assertion is not None else
               "signal_only" if observed else "no_signal")
    probe_record, probe_result, probe, control, warnings = last
    path = evidence_store.save_replay(probe_record, probe, profile, warnings,
                                      control, adapter.effective_request(probe_result))
    store.record_check(key, "paired_callback" if callback_value else "paired_query",
                       outcome, 12, path)
    candidate_id = (store.add_candidate(key, "asserted_" + assertion["type"], path)
                    if outcome == "candidate" else None)
    return {"outcome": outcome, "candidate_id": candidate_id,
            "signals": signals, "assertion_passed": asserted,
            "evidence_file": str(path),
            "requests": 12, "interpretation": "review_required"}


async def run_workflow(adapter, session, steps, profile, policy, timeout,
                       evidence_store, store, allow_state_change=False):
    """Replay at most ten captured steps with constrained value bindings."""
    if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
        raise ValueError("Workflow must contain 1 to 10 steps")
    available = set()
    records = []
    for step in steps:
        if not isinstance(step, dict) or not isinstance(step.get("history_id"), (str, int)) or (
                set(step) - {"history_id", "bind_query", "bind_path", "bind_headers",
                             "bind_json", "capture", "expect"}):
            raise ValueError("Workflow step has unsupported fields")
        for field in ("bind_query", "bind_path", "bind_headers", "bind_json", "capture"):
            if field in step and (not isinstance(step[field], dict) or len(step[field]) > 10 or
                                  any(not isinstance(k, str) or not isinstance(v, str)
                                      for k, v in step[field].items())):
                raise ValueError("Workflow bindings and captures must be small text maps")
        expectation = step.get("expect", {})
        if not isinstance(expectation, dict) or set(expectation) - {
                "status", "body_contains", "json_equals"}:
            raise ValueError("Unsupported workflow expectation")
        if ("status" in expectation and (type(expectation["status"]) is not int or
                not 100 <= expectation["status"] <= 599)):
            raise ValueError("Workflow expected status must be an HTTP status")
        if ("body_contains" in expectation and
                (not isinstance(expectation["body_contains"], str) or
                 not 1 <= len(expectation["body_contains"]) <= 200)):
            raise ValueError("Workflow expected marker must be short text")
        if "json_equals" in expectation and (
                not isinstance(expectation["json_equals"], dict) or
                len(expectation["json_equals"]) > 10 or
                any(not isinstance(k, str) or not isinstance(v, (str, int, bool))
                    for k, v in expectation["json_equals"].items())):
            raise ValueError("Workflow JSON expectations must be a small map")
        for field in ("bind_query", "bind_path", "bind_headers", "bind_json"):
            if set(step.get(field, {}).values()) - available:
                raise ValueError("Workflow variable is not available before this step")
        available.update(step.get("capture", {}))
        record = await adapter.history(session, str(step["history_id"]), timeout, policy)
        method = record.raw_request.split(None, 1)[0].upper()
        if method not in ("GET", "HEAD") and not allow_state_change:
            raise ValueError("State-changing methods need explicit allow_state_change")
        records.append(record)
    variables = {}
    output = []
    for step, record in zip(steps, records):
        for segment, variable in step.get("bind_path", {}).items():
            record = replace_path_segment(record, segment, variables[variable])
        for parameter, variable in step.get("bind_query", {}).items():
            record = replace_query(record, parameter, variables[variable], require_get=False)
        for name, variable in step.get("bind_headers", {}).items():
            record = replace_header(record, name, variables[variable])
        for dotted, variable in step.get("bind_json", {}).items():
            record = replace_json_path(record, dotted, variables[variable])
        result, response, warnings = await replay_bound(
            adapter, session, record, profile, policy, timeout)
        path = evidence_store.save_replay(record, response, profile, warnings,
                                          effective_request=adapter.effective_request(result))
        key = _surface_key(store, record, "workflow")
        expectation = step.get("expect", {})
        expectation_met = True
        if "status" in expectation:
            expectation_met &= response["status"] == expectation["status"]
        if "body_contains" in expectation:
            expectation_met &= (isinstance(expectation["body_contains"], str) and
                                expectation["body_contains"] in response["body"])
        if "json_equals" in expectation:
            try:
                parsed_response = json.loads(response["body"])
                expectation_met &= all(get_path(parsed_response, dotted) == expected
                                       for dotted, expected in expectation["json_equals"].items())
            except (ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError):
                expectation_met = False
        store.record_check(key, "workflow", "blocked" if warnings else
                           "assertion_failed" if not expectation_met else "no_signal",
                           3, path)
        if warnings:
            raise ValueError("Workflow stopped after authentication warning")
        if not expectation_met:
            raise ValueError("Workflow stopped after expectation failed")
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
