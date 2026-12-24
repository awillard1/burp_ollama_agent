# Discovery workflow

These commands build an inventory of testable HTTP surfaces and run bounded,
reviewable checks through the configured Burp MCP adapter. Configure Burp Suite
project scope, map its scope membership tool if needed (see the README),
classify the adapter send tool as `send`, and load the adapter before sending.
The agent checks each URL against Burp scope, including path exclusions.

## Coverage

`/coverage-build` imports up to 500 in-scope history requests when the mapped
history tool lists requests. The index stores origin, normalized path, method,
parameter name, role label and source, without parameter values or credentials.
Numeric and UUID path segments become `{id}`. If the history tool requires an
ID, import a source file instead or configure a listing tool.

`/coverage-openapi FILE ORIGIN` imports routes, methods, named parameters, and
top-level JSON request body property names from an OpenAPI JSON file.
`/coverage-js FILE ORIGIN` imports route strings from a JavaScript file as
possible GET surfaces. This JavaScript extraction is a heuristic; review methods
and false matches manually. Both file commands check imported paths against
Burp scope and limit input to 1 MiB. `/coverage` lists recent untested surfaces; `/metrics`
shows the same report with check counts and review quality metrics.

## Role comparisons

Bind each role from a harmless identity request in Burp history:

```text
/role-bind analyst history-id-for-analyst-me
/role-bind reviewer history-id-for-reviewer-me
/compare-roles history-id-to-compare
```

Each binding repeats the guided signed in/signed out comparison. Enter an
identity marker visible only to that role. Profiles live in memory. The
comparison accepts a captured GET or HEAD, sends a signed out control, then
replays with each role's own credentials. Every authenticated send probes its
identity before and after, checks effective outbound credentials when Burp
exposes them, and saves private evidence. A difference is a candidate for
review, not a claim of a vulnerability.

## Paired checks and callbacks

After `/session-guide HISTORY_ID` or `/role-bind ROLE HISTORY_ID`, run:

```text
/paired-query history-id-with-query input
/paired-callback history-id-with-query input https://your-callback.example
/callback-status TOKEN
```

The query check accepts only a captured GET with the named query parameter.
It sends two control/probe pairs, each with fresh canary text, under the
selected live session. A candidate requires both pairs to show a repeatable
response signal and valid authentication. Reflection alone can be harmless;
review the evidence file before marking it confirmed.

The callback check inserts a unique URL and returns a token with
`pending_callback`. It does not claim a callback until the collector receives
the matching token. Run the optional collector on a host you control:

```sh
.venv/bin/python callback_server.py --host 127.0.0.1 --port 8769
```

It accepts `GET /c/TOKEN`. For an external target, put a trusted HTTPS reverse
proxy in front of the collector and set the callback base to that public HTTPS
address. You may also send authorized collaborator events to `POST /events`
with a JSON `token` and `Authorization: Bearer ...`; configure the secret in
`BURP_CALLBACK_INGEST_TOKEN`. Tokens expire after 24 hours. The database stores
an event digest and observation time, not the raw event. Restrict collector
access and review callbacks before treating them as a vulnerability.

## Multi-request workflows

Save a JSON file with up to ten ordered steps:

```json
{
  "steps": [
    {"history_id": "step-one", "capture": {"item": "next.id"}},
    {"history_id": "step-two", "bind_query": {"item": "item"}}
  ]
}
```

`/workflow-run FILE` replays captured GET or HEAD requests and can bind a short
JSON response value from one step into a later GET query parameter. It checks
the selected identity around each step and stops on an authentication warning.
`/workflow-run --active FILE` also permits captured state-changing methods;
use it only for an authorized workflow whose effects you understand.
Workflow execution records outcomes and evidence but does not automatically
mark a vulnerability candidate.

## Review and data

The report counts origin/path/method/parameter/role surfaces, tested surfaces,
target requests, candidate review labels, rejected fraction among decided
candidates, and requests per confirmed candidate. Review a candidate with
`/review CANDIDATE_ID confirmed|rejected|inconclusive`. Metrics reflect operator
decisions; an unreviewed candidate is never a confirmed finding.

The private database is `.agent-data/discovery.sqlite3`; evidence files are in
`.agent-data/evidence/`. These contain target metadata and redacted response
excerpts, so keep `.agent-data` private and do not commit it. Live behavior
depends on the Burp tool schemas and active session in your installation; the
repository's automated tests use only a synthetic loopback MCP server.
