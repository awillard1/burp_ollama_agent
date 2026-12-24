# Discovery workflow

These commands build an inventory of testable HTTP surfaces and run bounded,
reviewable checks through the configured Burp MCP adapter. Configure Burp Suite
project scope, check `/setup`, and load the adapter before discovery commands.
The adapter classifies its send tool automatically; unusual Burp scope tools
can be mapped once as described in the README.
When Burp exposes a scope checker, the agent checks each URL against it.
With Burp's add/remove scope tool, Burp itself rejects excluded paths at the
target tools.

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
exposes them, and saves private evidence. `/compare-roles` records response
differences as observations only. To test a specific access-control hypothesis,
save a JSON assertion file and run `/access-check FILE`:

```json
{
  "history_id": "resource-history-id",
  "owner_role": "analyst",
  "other_role": "reviewer",
  "protected_marker": "unique-owner-resource-marker"
}
```

The protected marker must come from the response, not the submitted request.
The check repeats the signed-out, owner, and other-role comparisons. It creates
a review candidate only when both authenticated roles see the marker, the
signed-out control does not, and live identity verification passes. This is
evidence of unintended access only if the operator knows the second role
should not see that resource.

## Paired checks and callbacks

After `/session-guide HISTORY_ID` or `/role-bind ROLE HISTORY_ID`, run:

```text
/paired-query history-id-with-query input
/paired-callback history-id-with-query input https://your-callback.example
/callback-status TOKEN
```

The query check accepts only a captured GET with the named query parameter.
It sends two control/probe pairs, each with fresh canary text, under the
selected live session. Reflection or a generic response difference is recorded
as `signal_only`, without a finding candidate. To test an explicit response
hypothesis, save a JSON assertion file and run `/finding-check FILE`:

```json
{
  "history_id": "query-history-id",
  "parameter": "input",
  "control_value": "ordinary",
  "probe_value": "alternate",
  "assertion": {
    "type": "marker_transition",
    "marker": "independent-response-marker"
  }
}
```

`marker_transition` requires the marker in both probe responses and neither
control response; the marker cannot be part of the submitted values. You can
also use `{"type":"status_transition","control_status":200,"probe_status":403}`.
Both repeated pairs must pass with valid authentication before a candidate is
created. A candidate still requires operator review to establish security impact.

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
    {
      "history_id": "step-two",
      "bind_path": {"old-id": "item"},
      "bind_query": {"item": "item"},
      "bind_headers": {"X-Trace": "item"},
      "bind_json": {"payload.item": "item"},
      "expect": {"status": 200, "json_equals": {"id": "two"}}
    }
  ]
}
```

`/workflow-run FILE` replays captured GET or HEAD requests and can bind a short
JSON response value into a later path segment, query parameter, existing safe
header, or existing JSON body field. A path binding must be an identifier;
credential, Host, and routing headers cannot be rebound. JSON body edits update
`Content-Length`. The workflow validates step structure and methods before
sending, checks the selected identity around each step, and stops on an
authentication warning or failed `expect` assertion. `expect` supports `status`,
`body_contains`, and `json_equals`.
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

For a local review dashboard, run:

```sh
.venv/bin/python dashboard.py
```

Open the URL printed by the command, including its token fragment. The server
binds to `127.0.0.1` only. The dashboard shows coverage, checks, candidates,
and redacted evidence, and lets an operator set a review label. Its API
requires the token; it never exposes raw credential files or arbitrary paths.

The private database is `.agent-data/discovery.sqlite3`; evidence files are in
`.agent-data/evidence/`. These contain target metadata and redacted response
excerpts, so keep `.agent-data` private and do not commit it. Live behavior
depends on the Burp tool schemas and active session in your installation; the
repository's automated tests use only a synthetic loopback MCP server.
