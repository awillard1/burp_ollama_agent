# Burp Suite Agents + Ollama

This local command-line agent connects an Ollama model to **Burp Suite's built-in Agents MCP server**. It discovers Burp tools, lets the model call them, and accepts natural-language prompts for Burp tasks. Burp Suite and Ollama must run on the same computer as this script unless you supply reachable URLs.

## Quick start

Install Ollama and pull a tool-capable model, then enable Burp's Agents MCP
connection. Set the target in **Burp project scope**. Start this agent from the
repository folder:

```text
Windows:       .\start.cmd
macOS / Linux: sh start.sh
```

The launcher creates the Python environment and installs dependencies. The
agent uses the only installed Ollama model automatically; if there are several,
it asks which one to use. Paste the MCP token when prompted. If Burp shows a
different MCP URL, pass `--burp-url URL` to the launcher. A numbered wizard
then asks whether you want an agent browser, authenticated replay, or chat.
For the browser it asks only for an in-scope URL and can initialize DOM Invader.
For replay it shows suitable captured identity requests so you can choose one
by number, then offers identity markers from the observed responses. Run
`/wizard` again at any time, or pass `--no-wizard` to start in chat. Type
`/setup` to see what Burp supplied and the next useful step. Browser tools work without an
adapter. For authenticated replay, the agent tries to map a compatible history
and request sender from their schemas and a passive history listing. Then use
`/session-guide HISTORY_ID` for one harmless identity request. You choose the
identity marker after the agent compares signed-in and signed-out responses.

The agent never writes the MCP token or history credentials to a mapping file.
It does not change Burp scope. If it cannot map a tool unambiguously, `/setup`
reports the remaining gap; `/setup-details` shows all tool classifications.

## Manual setup

1. Install [Ollama](https://ollama.com/) and pull a model that supports tool calling: `ollama pull MODEL_TAG`.
2. In Burp Suite, open **Agents → Connect MCP agent → Other clients**. Copy the server URL and token. The screenshot's URL is `http://127.0.0.1:9877/mcp`; check your Burp window in case it changes. Keep the token private.
3. Install Python 3.10 or later. In this folder, create an environment and install dependencies:

   **Windows PowerShell**

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe burp_ollama_agent.py --model MODEL_TAG
   ```

   **macOS / Linux**

   ```sh
   python3 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   .venv/bin/python burp_ollama_agent.py --model MODEL_TAG
   ```

4. Paste the Burp token at the hidden prompt. Then type a task, for example: `List the available Burp tools and tell me what you can do.` For authorized testing, name the target and ask for the request you want crafted or sent.

Configure the approved target in **Burp Suite project scope**. The agent reads
Burp's per-URL scope decision when an MCP checker is available. With Burp's
`scope` add/remove tool, Burp enforces project scope on target tools;
the agent validates explicit URLs and lets Burp reject excluded paths.
Scope is configured once in Burp, not separately for each tool. At startup,
the agent detects the scope mechanism and classifies tools with a clear,
required URL as sending; Burp's read-only annotations identify read tools.
Type `/setup` to see what is ready and `/scope` to see the scope source
(`Burp server enforcement` for the add/remove tool).
If Burp's scope tool has an unusual name or response shape, map it once with
`/scope-map NAME URL_ARGUMENT BOOLEAN_RESULT_PATH`; use `/tool-policy read NAME`
first if the tool is not classified read-only. If Burp MCP exposes neither a
scope membership tool nor server-enforced scope, active requests are blocked:
history and a local origin list cannot prove Burp's path exclusions. Tools
with opaque destinations or ambiguous schemas remain unclassified and can be
reviewed with `/tool-policy`.
Sending tools require a verifiable URL and a matching raw HTTP Host.
Tools that send traffic using only stored IDs are blocked because their
destination is opaque. For captured authenticated requests, follow
[the session workflow](AUTHENTICATION.md); the client verifies a live probe
before each authenticated send.

For Burp versions whose schemas cannot be mapped automatically, map the tools
as described in [Burp tool adapter](BURP_ADAPTER.md), then run
`/session-guide HISTORY_ID`. The typed `replay_bound_history` model tool
resolves the selected history request and saves a redacted evidence package.

For route coverage, role comparisons, paired control/probe checks, callback
correlation, multi-request workflows, and review metrics, follow the
[discovery workflow](DISCOVERY.md). These operator commands use the same scope
and live authentication checks as bound history replay.
Explicit `/access-check FILE` and `/finding-check FILE` assertions provide
stronger candidate evidence; generic response differences remain observations.
The local `dashboard.py` serves a private review dashboard on loopback.

Omit `--model` to choose from installed Ollama models at startup. Use `--burp-url` or `--ollama-url` if either endpoint differs. Type `/tools` to list tool names, `/schema NAME` to inspect one tool's arguments, `/call NAME {}` to call a no-argument tool directly, or `/quit` to exit. For tools with arguments, use `/call NAME {"argument":"value"}` following the displayed schema. Direct `/call` bypasses Ollama, which helps distinguish a slow or incompatible model from a Burp MCP issue. The script prints `Waiting for Ollama...` before model generation and `Calling Burp tool...` before MCP calls. The default timeouts are 180 seconds for each model response and 60 seconds for each Burp tool; change them with `--ollama-timeout` and `--burp-timeout`. The default limit is 20 Burp tool calls per prompt; change it with `--max-tool-calls`.

Set Ollama's context window for this agent with `--num-ctx`, for example `--num-ctx 8192`. The script passes it as Ollama's `options.num_ctx` on every model call. Larger values use more memory and can slow responses. If omitted, Ollama uses the model or server default.

Burp can expose enough tool schemas to exceed a model's context window. The agent
sends at most eight compact Burp tool definitions per model call, reselects them
after each result, and offers a local `search_burp_tools` helper when it needs a
different tool. Use `/use proxy` or `/use scope` to restrict Burp tools by name;
`/use` resets that filter. Recent conversations retain complete tool exchanges.
Full tool results stay in process memory; the model sees the first 2,500
characters and can use `inspect_burp_result` to read more. Results are not saved
to disk and the oldest expire after twenty results. The agent compacts earlier
conversation turns using a conservative token estimate while keeping recent
tool exchanges intact. A private `.agent-data/audit.jsonl` file stores tool
names, result digests, and finding references without request bodies or tokens.
Use `/audit` for its summary. Use `/schema NAME` to inspect
an exact schema or `/call NAME {}` to call it directly. Increase
`--max-model-tools` only if your Ollama context can accommodate more schemas.

Use `/call NAME @/private/path/arguments.json` for a request containing
credentials. The file must have owner-only permissions on macOS/Linux. The
agent's `record_finding` helper records hypotheses and findings supported by
control results in redacted evidence packages; only an operator can confirm a
vulnerability.

The Burp token is entered at runtime and is never written to a project file. If you shared a screenshot containing a live token, rotate it in Burp before using this script.

Use the virtual environment's Python shown above for both installation and running the agent. This Burp server requires MCP protocol `2026-07-28`, supplied by the pinned `mcp==2.4.1`. The agent uses the newer `server/discover` exchange required by this protocol. Semgrep 1.172.0 requires MCP 1.23.3, so keep the agent in a separate virtual environment if you also use Semgrep.

Run the local checks with `.venv/bin/python -m unittest discover -s tests -q`
(or `.\\.venv\\Scripts\\python.exe -m unittest discover -s tests -q` on Windows).
They include a synthetic loopback MCP 2.x server and do not contact Burp or
Ollama. To score an installed Ollama model on the synthetic workflows, run
`.venv/bin/python evaluation/run_workflow_eval.py --model MODEL_TAG`. This
reports task completion, tool calls, blocked calls, and request count. Neither
check proves compatibility with your installed Burp version: validate the
connection, tool schemas, and scope behavior in your local Burp setup before
using the agent on a target.
For an operator-driven benchmark against Burp itself, follow
[Burp tool adapter](BURP_ADAPTER.md#benchmarks).

## Ollama chat template error

If Ollama reports `System message must be at the beginning`, update to the
latest agent. Older conversation compaction inserted a second system message;
the agent now keeps a single system message at the start of every model call.

## Burp browser tool errors

For Burp's `browser` tool, an ordinary open browser window does not create the
agent tab owned by this MCP session. Start it at an authorized URL already in
Burp project scope:

```text
/call browser {"action":"start","url":"https://YOUR_IN_SCOPE_TARGET/"}
/call browser_dom_invader_read {"command":"tasks.list"}
```

Use the returned DOM Invader tasks and `tabs.status` to guide the test. Its
first call starts instrumentation; navigate or reload the tab afterward so
the loaded page is instrumented. Use `/browser-tools` and `/schema browser`
to check the tools and arguments advertised by your Burp version. If a call
fails, the agent prints Burp's exact error without guessing a menu path.

If Burp says **"This session already owns a browser session"**, the agent and
wizard reuse that session and navigate its tab to your requested URL. To
inspect or navigate it directly, use:

```text
/call browser {"action":"inspect"}
/call browser {"action":"navigate","url":"http://localhost:81/login.php"}
```

Burp may refuse navigation to another origin or an out-of-scope URL. The
agent will show that refusal and will not close an existing browser or discard
its login state automatically. Only use `browser` action `close` when you
intend to discard that agent session and start a fresh one.

The wizard's URL becomes the selected application origin for model-driven
browser calls. Run `/browser-state` to see that origin and the last accepted
page. Relative model paths resolve against that page. If the model proposes a
different origin or Burp rejects a path, the agent keeps Burp scope unchanged
and inspects the selected tab so the task can continue. Direct operator
`/call browser ...` navigation can select a different in-scope origin.

For a login form, run `/browser-login` on the current agent tab. The guide
inspects visible controls, lets you choose the username and password fields by
number, asks for the password with hidden input, fills the selected fields,
clicks the observed login button, and inspects the resulting page. It reports
submission separately from authentication verification. The startup wizard
offers the same path when Burp advertises the required browser interactions.
Filled values are redacted if Burp echoes them in tool output. If Burp rejects
the interaction schema, the guide stops and shows the failure; it does not
retry a submitted login.
If the login form remains visible after submission, the guide reports that
authentication is unverified. Later agent turns carry that state and label
browser testing as unauthenticated. A changed page alone does not prove the
intended account; inspect an account marker before relying on authenticated
findings.

`browser` actions such as `inspect` and `interact` always use the current tab.
If a model unnecessarily adds `url` to one of those actions, the client drops
that field and reports what it did. Repeated identical inspections stop after
two results, with a prompt to inspect a specific selector or use a model with
more reliable tool calling. To distinguish unnamed login fields directly:

```text
/call browser {"action":"inspect","selector":"input","all_matches":true}
```

## Connection refused on Windows


If you see `All connection attempts failed` or `Cannot reach Burp MCP server`, the script could not connect to Burp's local port. Keep Burp Suite open and verify the **server address** in **Agents → Connect MCP agent → Other clients**. In PowerShell, test the port shown there (9877 in the earlier screenshot):

```powershell
Test-NetConnection 127.0.0.1 -Port 9877
```

`TcpTestSucceeded: False` means nothing is listening on that address and port. Confirm the agent is enabled in Burp and use the current address with `--burp-url` if it changed. Run the script on the same Windows computer as Burp; `127.0.0.1` always means the computer running the script. A bad token would produce an authentication error **after** a connection succeeds.

If the server responds with **HTTP 400**, the port is reachable but Burp rejected the MCP request. Use the latest script to display Burp's response text. Recheck the full URL (including `/mcp`) and copy a fresh token from Burp. Do not post the token when sharing diagnostic output.
