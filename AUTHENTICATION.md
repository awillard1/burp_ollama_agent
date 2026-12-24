# Authenticated request workflow

Burp history records a request as it was captured. A Cookie or Authorization
header in that record does not prove the session is still active or that a
replay will use the intended account. This client therefore requires an
operator-selected session profile and a fresh authentication probe before each
authenticated send.

The preferred setup is now `/session-guide HISTORY_ID` with a validated
[Burp adapter](BURP_ADAPTER.md). It compares live signed-in and signed-out
responses and binds the selected account in memory. The file-based procedure
below remains available when a direct adapter mapping is not yet configured.

## Establish the profile after signing in

1. Sign in through Burp to the authorized target. In Burp project scope, keep
   only the approved origin. Select a harmless history request that returns
   account identity, such as a profile or `me` endpoint. Export the exact raw
   request to a local private file; do not commit it.
2. Inspect the same endpoint while signed out, or with an intentionally invalid
   session, to find a reliable negative marker. Choose a positive marker that
   identifies the intended user or role, not a generic page title. The
   endpoint and markers are target-specific; discover them during the
   engagement.
3. In the agent, run `/setup` to verify that Burp scope and the request tool
   were detected (see the README). If the tool has an unusual schema, classify
   it with `/tool-policy send TOOL_NAME`. Use `/schema TOOL_NAME`
   to see its current arguments. Send the captured request with
   `/auth-discover TOOL_NAME @/private/path/probe-args.json`. This command is
   for the operator's discovery step and is never available to the model.
4. Save a profile JSON file readable only by your account. On macOS/Linux,
   run `chmod 600 /private/path/auth-profile.json`. Then run
   `/auth-load /private/path/auth-profile.json`. The client does not write
   credentials to its audit file.

Example shape, using placeholder values only:

```json
{
  "origin": "https://target.example",
  "probe_tool": "TOOL_NAME",
  "probe_args": {
    "url": "https://target.example/api/me",
    "raw_request": "GET /api/me HTTP/1.1\r\nHost: target.example\r\nCookie: REPLACE_WITH_THE_SELECTED_LIVE_REQUEST\r\n\r\n"
  },
  "request_field": "raw_request",
  "probe_response_path": "response.body",
  "probe_status_path": "response.status",
  "expected_status": 200,
  "expected_marker": "THE_INTENDED_USER_OR_ROLE",
  "denied_marker": "THE_SIGNED_OUT_RESPONSE_MARKER"
}
```

The response paths must match the structured result returned by the selected
Burp MCP tool. If the tool returns only unstructured text, this profile cannot
verify the session and the client blocks authenticated sends. Use a tool with
a structured response or add a validated adapter for its response shape.

## What the client checks

Before every authenticated send, the client fills redacted or missing Cookie
and Authorization headers from the selected profile. It rejects different
credentials supplied by the model. It checks the explicit target URL, raw
request Host, and a fingerprint of the completed headers against the selected
profile. It then sends the harmless probe through the same MCP
session and requires the expected status and positive marker while rejecting
the signed-out marker. A missing or mismatched value blocks the active call.
After the send, a 401, signed-out marker, redirect, or missing structured
response is flagged so the agent does not treat the result as authenticated
evidence.

History results sent to Ollama have credential headers redacted. This proves
the selected credentials worked for the probe at that moment. It
cannot prove that a different endpoint grants the same permissions, or that a
session remains active indefinitely. Inspect the actual outbound request in
Burp Logger, especially if Burp session-handling rules or macros rewrite
cookies. Revalidate after an account change, logout, or session refresh.

Use `/auth-clear` when switching accounts. An authenticated raw request without
a loaded profile is blocked; unauthenticated requests remain possible when
in Burp project scope and the sending tool is classified.
