# Burp tool adapter

Burp's built-in MCP tools can change names and schemas between versions. The
client discovers the installed schemas and attempts an in-memory mapping for
the two operations it needs: resolve a history ID, and send an explicit raw
request. Type `/setup` to retry and see what is missing. Discovery reads one
read-only history listing when its schema is unambiguous; it sends no target
request and does not save the listing. Response paths are resolved from the
first send result. The mapping is intentionally skipped when several tools or
fields match.
It refuses to infer the target of a tool that accepts only a stored ID.

If automatic mapping is skipped, run `/adapter-snapshot burp-tools.json` to export tool names,
descriptions, and input schemas. This snapshot contains no history requests or
credentials. Inspect `/schema TOOL_NAME` for candidate tools. Create a mapping
using [the loopback example](examples/loopback-adapter.json) as a shape guide,
or run `/adapter-setup /path/to/mapping.json` for guided prompts. Then run
`/adapter-load /path/to/mapping.json`. The mapping is validated against
the installed tool names and input arguments. Dotted response paths such as
`response.status` are checked against real tool responses when used.

`history_items_path` points to a list; the ID, URL, raw request, and optional
response paths are relative to each item. If Burp has a direct get-by-ID tool,
set `history_id_argument` to its ID parameter name and `history_arguments` to
any nonsecret fixed arguments. Use a direct `/call HISTORY_TOOL {...}` against
your authorized project to inspect the structured response before choosing
the response paths. `send_url_argument` and `send_request_argument` identify
the explicit target and raw request inputs. The send tool must return
structured status and body fields for live authentication checks.

If the send tool exposes Burp's effective outbound request after session
handling, set `effective_request_path`. The agent checks its credential
fingerprint against the selected session. Without that field, replay evidence
is marked **authentication unverified**. If the tool exposes a boolean option
to apply Burp session-handling rules, set `session_handling_argument` to that
input name; the adapter passes `true` for signed-in probes and replays, and
`false` for the signed-out control. Do not invent either capability in a
mapping when Burp does not expose it.

## Guided replay

1. Authenticate through Burp and capture a harmless `GET` or `HEAD` identity
   request in Proxy history. Its URL should have no query string.
2. Configure Burp project scope. In the agent, run `/scope` to check the Burp
   scope tool mapping, then `/adapter-load ...`,
   and `/session-guide HISTORY_ID`. The guide resolves the ID, sends a signed-out
   control and a signed-in probe, shows candidate identity fragments, and asks
   you to choose the intended user's marker. It keeps the credentials in
   memory and writes no profile file.
3. Run `/replay HISTORY_ID` or ask the model to use `replay_bound_history`.
   The model tool accepts `GET` and `HEAD` only. The replay checks identity
   before and after the send and writes an owner-only redacted evidence package
   under `.agent-data/evidence/`.
4. Use `/session-clear` before changing accounts. Inspect Burp Logger to verify
   how session-handling rules affected the actual request.

The identity probe proves that the selected account was live for the probe.
It cannot prove that every endpoint grants the same permissions. A missing
effective request, changed credential fingerprint, redirect, or signed-out
response is recorded as unverified and must be reviewed.

## Benchmarks

`evaluation/run_workflow_eval.py` runs against a synthetic loopback MCP server.
After mapping your actual Burp tools, use
`evaluation/run_burp_benchmark.py --authorized --adapter-config mapping.json
--origin https://approved.example --history-id ID --models MODEL_TAG` on the
Burp computer. It prompts for the MCP token and for identity markers, runs
only the selected `GET` or `HEAD` history request, and reports task completion,
target requests, scope denials, authentication warnings, and evidence packages.
The report hashes the origin and history ID.
