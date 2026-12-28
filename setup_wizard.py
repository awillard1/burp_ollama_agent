"""Small task-first setup wizard; Burp remains the source of scope and sessions."""

import getpass
import json
from dataclasses import dataclass
from urllib.parse import urlsplit

from agent_core import normalized_origin
from session_guide import guide_session
from workflow import request_credentials


@dataclass
class WizardResult:
    profile: object = None
    history: object = None
    signed_out_control: object = None
    browser_login_status: str | None = None


def browser_login_supported(tool_map):
    schema = tool_map.get("browser", {}).get("parameters", {})
    fields = schema.get("properties", {})
    return ("interact" in fields.get("action", {}).get("enum", []) and
            {"fill", "click"} <= set(fields.get("interaction", {}).get("enum", [])) and
            "target" in fields)


def _choose(ask, show, choices):
    for index, label in enumerate(choices, 1):
        show(f"  {index}. {label}")
    while True:
        answer = ask("Choose a number: ").strip()
        if answer.isdigit() and 1 <= int(answer) <= len(choices):
            return int(answer) - 1
        show("Enter one of the numbers shown above.")


async def run_browser_login(call, ask=input, secret_ask=getpass.getpass, show=print):
    """Fill an inspected login form without asking the model to invent refs."""
    snapshot = await call("browser", {"action": "inspect"})
    try:
        targets = json.loads(snapshot)["targets"]
    except (ValueError, TypeError, KeyError):
        raise ValueError("Browser inspection did not return form controls")
    fields = [item for item in targets if item.get("role") == "textbox" and
              isinstance(item.get("ref"), str)]
    buttons = [item for item in targets if item.get("role") == "button" and
               isinstance(item.get("ref"), str)]
    if len(fields) < 2 or not buttons:
        raise ValueError("The current page has no unambiguous two-field login form")
    show("Choose the username field from the current page:")
    username_field = fields[_choose(ask, show, [
        item.get("name") or f"Unnamed field {index}" for index, item in
        enumerate(fields, 1)])]
    remaining = [item for item in fields if item is not username_field]
    if len(remaining) == 1:
        password_field = remaining[0]
        show("Using the remaining field for the password.")
    else:
        show("Choose the password field:")
        password_field = remaining[_choose(ask, show, [
            item.get("name") or f"Unnamed field {index}" for index, item in
            enumerate(remaining, 1)])]
    login_buttons = [item for item in buttons if "login" in item.get("name", "").lower()]
    if len(login_buttons) == 1:
        submit = login_buttons[0]
    else:
        show("Choose the login button:")
        submit = buttons[_choose(ask, show, [item.get("name") or "Unnamed button"
                                             for item in buttons])]
    username = ask("Username: ").strip()
    password = secret_ask("Password (hidden): ")
    if not username or not password:
        raise ValueError("Username and password are required")
    await call("browser", {"action": "interact", "interaction": "fill",
                           "target": {"ref": username_field["ref"]}, "value": username})
    await call("browser", {"action": "interact", "interaction": "fill",
                           "target": {"ref": password_field["ref"]}, "value": password})
    await call("browser", {"action": "interact", "interaction": "click",
                           "target": {"ref": submit["ref"]}})
    after = await call("browser", {"action": "inspect"})
    try:
        after_targets = json.loads(after)["targets"]
    except (ValueError, TypeError, KeyError):
        show("Login was submitted, but the resulting page could not be inspected. "
             "Authentication is not verified.")
        return "unverified"
    login_form_remains = (sum(item.get("role") == "textbox" for item in after_targets) >= 2
                          and any(item.get("role") == "button" and
                                  "login" in item.get("name", "").lower()
                                  for item in after_targets))
    if login_form_remains:
        show("The login form is still visible after submission. Authentication "
             "is not verified. Check the entered username and password before "
             "treating later tests as authenticated.")
        return "login_form_remains"
    show("The login form is no longer visible, but the intended account is not "
         "verified. Inspect an account marker before authenticated testing.")
    return "unverified"


async def run_wizard(session, tool_map, policy, adapter, timeout, call,
                     ask=input, show=print):
    """Ask for intent first; use only already-discovered capabilities."""
    choices = []
    scoped = policy.readiness(tool_map)["scope_ready"]
    if not scoped:
        show("Burp did not advertise verifiable scope checks. Active tests need "
             "that connection capability before they can run.")
    if scoped and policy.rules.get("browser") == "browser" and "browser" in tool_map:
        choices.append(("Open an in-scope Burp agent browser", "browser"))
    if scoped and adapter is not None:
        choices.append(("Bind an authenticated request from Burp history", "auth"))
    elif scoped:
        show("Authenticated replay needs a history/send mapping for this Burp version. "
             "Run /setup for the specific gap.")
    choices.append(("Continue to chat with Burp tools", "chat"))
    show("What would you like to do?")
    mode = choices[_choose(ask, show, [item[0] for item in choices])][1]
    if mode == "chat":
        return WizardResult()
    if mode == "browser":
        while True:
            url = ask("In-scope target URL for the agent browser: ").strip()
            try:
                normalized_origin(url)
                break
            except ValueError:
                show("Enter a full http:// or https:// URL already in Burp scope.")
        try:
            await call("browser", {"action": "start", "url": url})
            show("The agent browser is open.")
        except ValueError as exc:
            if "this session already owns a browser session" not in str(exc).lower():
                raise
            show("This MCP session already has an agent browser. Reusing its tab.")
            await call("browser", {"action": "navigate", "url": url})
        show("Sign in there if needed, then return control to the agent. "
             "Burp checks the URL against project scope.")
        next_steps = []
        if browser_login_supported(tool_map):
            next_steps.append("Sign in using the visible form")
        if "browser_dom_invader_read" in tool_map and policy.rules.get(
                "browser_dom_invader_read") == "read":
            next_steps.append("Initialize DOM Invader")
        next_steps.append("Continue to chat")
        choice = (next_steps[_choose(ask, show, next_steps)]
                  if len(next_steps) > 1 else next_steps[0])
        if choice == "Sign in using the visible form":
            policy.browser_auth_status = "unverified"
            login_status = await run_browser_login(call, ask=ask, show=show)
            return WizardResult(browser_login_status=login_status)
        elif choice == "Initialize DOM Invader":
                await call("browser_dom_invader_read", {"command": "tasks.list"})
                show("Navigate or reload the agent tab before reading DOM Invader findings.")
        return WizardResult()
    records = await adapter.list_history(session, timeout, policy, limit=500)
    candidates = []
    for record in records:
        lines = record.raw_request.splitlines()
        first = lines[0].split() if lines else []
        if (len(first) < 2 or first[0].upper() not in ("GET", "HEAD") or
                urlsplit(record.url).query):
            continue
        try:
            request_credentials(record.raw_request)
        except ValueError:
            continue
        candidates.append(record)
        if len(candidates) == 20:
            break
    if not candidates:
        show("No suitable GET or HEAD identity request is in Burp history yet. "
             "Sign in through Burp, visit a harmless account page, then run /wizard again.")
        return WizardResult()
    show("Choose a captured request that identifies the account you intend to use:")
    labels = [f"{item.history_id}: {item.raw_request.split()[0]} {item.url}"
              for item in candidates]
    record = candidates[_choose(ask, show, labels)]
    profile, selected, signed_out = await guide_session(
        adapter, session, record.history_id, policy, timeout, ask=ask, show=show)
    return WizardResult(profile, selected, signed_out)
