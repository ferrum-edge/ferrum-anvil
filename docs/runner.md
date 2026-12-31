# Collection runner (`anvil-runner`)

The collection runner executes saved requests in order, as a scenario or a
folder, with datasets, chained extraction and assertions, and writes
JSON, JUnit and HTML reports.

## Parity with manual Send

Every step is one call to `Engine::execute(&ctx, EventCtx::none(), cancel)`:
the same preparation, variable resolution, body serialization, per-send auth
(fresh HMAC nonces, DPoP proofs, JWT time claims), TLS policy, connection
pool, cookie jar, redaction, diagnostics and assertion evaluation as the
request editor. The runner does not read storage. A `StepProvider`
(implemented by `anvil-app`) yields the frozen `ExecutionContext` of each
saved request, built by the same `App::build_context` a manual Send uses.

The app snapshots every request of the run once, at run start, so edits to
the environment or a request during the run do not affect it. Each step
records the exact request revision it executed.

The runner never retries a step. Retries remain the engine's decision under
the request's retry policy, and the engine never replays a request that may
have been processed unless the method is idempotent.

## What can be run

* **Scenario**: a saved `Scenario` with ordered `steps` (request, enabled,
  `delay_ms` think time before the step), an optional `dataset_id`,
  `iterations` and `stop_on_failure`.
* **Folder**: every request of a folder subtree (or the whole workspace) in
  sidebar order: at each level subfolders first, then requests, each by
  `sort_key`. Folder runs default to `stop_on_failure = false`.

A scenario or folder run has at most 1,000 steps, and `delay_ms` is at most
600,000 (10 minutes).

### Trust

Imported scenarios arrive with `trusted = false`, and nothing runs on
import. The runner refuses an untrusted scenario with `RunError::Untrusted`
before any traffic unless the caller sets `allow_untrusted`, which UIs set
only after the user confirmed that specific run. The override is recorded in
the report (`source.untrusted_override`, a note, and a banner in the HTML
summary) and does not trust the scenario for later runs.

- `App::trust_scenario` / `anvil scenario trust` marks a reviewed scenario
  trusted.
- Scenarios created locally (`App::create_scenario`, `anvil scenario create`)
  are trusted.
- Folder runs are an explicit user action over the user's own saved requests.

## Variables and precedence

The provider's context carries the normal chain (low → high): workspace →
selected environment → ancestor folders. The runner appends run-local layers,
which therefore always win:

1. `run`: `{{anvil.iteration}}` (0-based) and `{{anvil.step}}` (0-based
   position in the scenario). Treat the `anvil.` prefix as reserved.
2. `dataset '<name>' row N`: the iteration's dataset row.
3. `extracted (this iteration)`: values extracted by earlier steps of the
   same iteration (a later extraction of the same name replaces the earlier
   one). Extracted values never cross iterations and are never persisted.

A step under an imported collection's import root that the user has not
opened to the workspace (see [import.md](import.md#persisting-an-import-anvil-app))
gets neither the dataset row nor values extracted by steps outside that
root, and values it extracts are handed only to later steps under the same
root (`ExecutionContext::scope`).

Because run-local layers win, a dataset column or an extracted value named
like a variable of a request's scheme, host or port (directly or through
another variable), its Host header or another connection setting changes
where that request goes with its saved auth. The desktop app checks this
before a run sends anything: when such a name can change where, or with
what, a request that carries vault authority (auth, a secret variable, a
gateway lookup) connects, it asks in its own native dialog, which groups the
requests by where they go today and names the dataset columns and extracted
values that can change it. A run whose values only fill paths, queries,
ordinary headers or bodies is not asked about, unless a request that carries
vault authority sees more than 64 run values: that request is asked about
without the check. The check of one run works out at most 4,096 bindings;
past that, each remaining request that carries vault authority and sees a
run value is asked about without the check. The command-line runner does not
ask.

An unresolved variable fails preparation (`unresolved_variable`, nothing
sent), for example when an earlier extraction matched nothing. The step then
fails on the transport dimension, and its record says which variable and
which scopes were searched. Extraction misses also appear in the step's
`message`.

When the context has a seed, each step gets a seed derived from it, the
iteration and the step, so `{{$randomInt}}` / `{{$randomFrom}}` are
reproducible per step and still differ between iterations. See
[Dynamic variables](requests.md#dynamic-variables) for all of them.

## Datasets

CSV (header row, then records) or a JSON array of flat objects, parsed by
the same code as the load engine. JSON strings are used as-is, other scalars
use their JSON text, `null` becomes an empty string, and a key missing from
a row leaves that variable *undefined* for that row (not empty).

Bounds: 16 MiB, 100,000 rows, 256 columns and the load engine's budget of
4 Mi cells (rows × columns); rows and cells are checked while parsing,
before the rows are stored. A JSON cell's raw text is limited to 1 MiB.
Empty, duplicate or
brace-containing column names are rejected, and a dataset must have at least
one row.

Iterations: the explicit run override, else the scenario's `iterations`
when non-zero, else one per dataset row, else 1 (at most 10,000). Iteration
*i* uses row *i mod rows*: rows are reused in order when there are more
iterations than rows, and later rows are unused when there are fewer. The
report notes both cases.

Values in `sensitive_columns` are secrets. They enter the engine as secret
variables (redacted wherever the engine substitutes them) and are added to
the run's exact-value redactor, and the column names are added to the
redaction name list for that run. The report shows only the dataset's name,
format, SHA-256, row count and column names. A sensitive column that is not
in the dataset is reported (and rejected by `App::create_dataset` and the
CLI), never silently ignored. A workspace bundle never writes such a dataset's data as a
plaintext entry: an encrypted transfer seals it in the vault, and a
share-safe bundle leaves it out (see
[storage-and-recovery.md](storage-and-recovery.md)).

## Step outcome and "failed"

Each executed step keeps the engine's three independent dimensions:

| Dimension | Failed when |
|---|---|
| transport | `outcome.transport` is not `completed` (failed before a response, incomplete body, local preparation failure, unknown) |
| application | `outcome.application` is `failure` (HTTP ≥ 400, gRPC non-OK, SOAP fault, GraphQL errors, WebSocket error close), or the response is a redirect Anvil did not follow (`redirect_not_followed` warning, application `not_evaluated`: the API the redirect points to was never called): one it refused, one past the request's redirect limit (a loop, or a longer chain), one whose `Location` is not an http(s) URL, or one whose hop could not be prepared; or the request stopped at an interactive login (`auth.browser_session_required` finding, application `not_evaluated`) |
| assertions | `outcome.assertions` is `fail` (an enabled assertion failed or could not be evaluated) |

A step's `message` is the reason a redirect was not followed and its last
attempt's failure (either one, or both joined by `; `, the refusal first, each
kept within its share of the message); failing both, the first extraction
misses. The refusal is in fixed words (a body holding a secret, the proxy
route, the TLS settings, the redirect limit, a `Location` that is not an
http(s) URL, or a hop that could not be prepared, and the redirect's status), never the target or a
preparation error, so no redaction of the run's secrets can mask or extend
it. A JUnit failure for a refused redirect carries the reason in its
`message` attribute too. When an oversized sensitive extraction discards a
refused redirect's response data, the refusal keeps its cause, followed by
the extraction-limit reason.

`failed_dimensions` lists every dimension that failed. `FailOn { transport,
application, assertions }` decides which of them make the step **failed**;
the default counts all three. Counting is independent of reporting: a
dimension that is not counted is still listed and still counted in the
per-dimension totals.

Step statuses:

| Status | Meaning |
|---|---|
| `passed` | executed; no counted dimension failed |
| `failed` | executed; at least one counted dimension failed |
| `error` | not sent: the provider could not supply the request (deleted, belongs to another workspace, a referenced secret is missing). Always counts as failed |
| `skipped` | not sent: disabled in the scenario, or the iteration stopped at an earlier failure |
| `canceled` | canceled in flight (has a record; `dispatch` says whether the peer may have processed it) or not started because the run was canceled/aborted |

`stop_on_failure` ends the **iteration** at its first failed/error step; the
remaining steps of that iteration are `skipped` and the next iteration runs.
An iteration is `passed`, `failed` (any failed/error step) or `incomplete`
(the run was canceled or aborted during it).

## How assertions compare

The same rules apply in Send, collection runs and load. An assertion reads one
value from the response as text and compares it with the expected text:

| Comparison | Passes when |
|---|---|
| `exists` / `not_exists` | the value is present / absent |
| `equals` / `not_equals` | the text is / is not exactly the expected text (an absent value is not equal) |
| `contains` / `not_contains` | the text contains / does not contain the expected text as a substring (an absent value contains nothing) |
| `matches` | the text matches the expected regular expression (anywhere unless anchored with `^…$`) |
| `less_than` / `greater_than` | both parse as numbers and compare that way (otherwise the assertion fails). Two whole numbers of up to 64 bits compare exactly if both are written without a decimal point and an exponent; otherwise the numbers are rounded to floating point first, so two that are almost equal can count as equal |

What the value is depends on the kind:

- **Status**: the status code as text (`200`).
- **JSONPath**: the selected node as text, a string as its content and a
  number, boolean, `null`, object or array as its JSON. The JSON type is not
  compared: `$.id equals 123` passes for both `"id": 123` and `"id": "123"`,
  and `$.active equals true` for both `true` and `"true"`. To check a type,
  use a JSON Schema assertion (`{"properties":{"id":{"type":"integer"}}}`). A
  path that selects several nodes is compared as their JSON array; one that
  selects nothing is an absent value. See [JSONPath limits](#jsonpath-limits).
- **Header** and **trailer**: the **first** value of the field (names are
  case-insensitive). Later lines of a repeated field (a second `Set-Cookie`,
  a second `X-Mode`) are not read, so `not_contains` and `not_exists` do not
  check them and `contains Secure` checks only the first cookie. Where every
  value of a repeated field matters, check it another way (for example on a
  request that returns it once), not with a header assertion.
- **Body**: the whole body as UTF-8 text (invalid bytes replaced).
- **XPath**: the first match in document order (a text node, an attribute
  value or an element's text content); see [XPath subset](#xpath-subset).

`status_in`, `latency_ms`, JSON Schema and the protocol-specific kinds (gRPC
status, message counts) compare their own values as their names say.

The result of a JSONPath, XPath or JSON Schema assertion shows at most 65,536
characters of the value; the comparison reads all of it.

## JSONPath limits

JSONPath assertions and extractions follow RFC 9535, with limits on what one
evaluation may do:

| Limit | Value |
|---|---|
| The path | 16 KiB, 64 segments (also for each path in a filter), filters, parentheses and functions 8 deep |
| Steps (a value looked at, or 32 bytes of text compared) | 100,000,000 |
| Selected values | 1,000,000 |
| Several selected values as a JSON array | 16 MiB, or the size of the body if that is larger |
| A regular expression in `match()` or `search()`, compiled | 4 MiB |

A path with one `..` looks at each value of the body once, whatever its size.
Each further `..` looks again at everything below each value the one before
selected, and a value selected twice counts twice, so `$..*..*..*..*` can reach
a limit on a small but deeply nested body. A path over a limit is an evaluation
error that names the limit: the assertion fails whatever its comparison, and an
extraction fails.

## XPath subset

XPath assertions and extractions (in Send, collection runs and load) use a
small, strictly parsed subset of XPath 1.0 over a DTD-free XML parse:

| Syntax | Selects |
|---|---|
| `/a/b` | child elements named `b` of the `a` root element |
| `//b` | elements named `b` anywhere below the context (descendant-or-self, then child) |
| `*` | any element, e.g. `/a/*` |
| `b[n]` | the n-th matching `b` child of each parent, counting from 1; a position past the last match selects nothing |
| `.../@attr` | the attribute on the selected elements (`//@attr`: on any element below) |
| `.../text()` | the text-node children of the selected elements (`//text()`: of any element below) |

Names match **local names**: a namespace prefix in the path (`s:Body`,
`@xml:lang`) is ignored rather than resolved, so `/Envelope/Body` and
`/soap:Envelope/soap:Body` select the same elements whatever namespace the
document uses. A name in the path starts with a Unicode letter or `_` and
continues with Unicode letters, digits, `_`, `-` and `.` (`/données/é[1]`
works). Some characters XML allows in names, such as `·` (U+00B7) and
combining marks, are not accepted: a path that uses them is an error, never
a different selection. `//` selects below the context, never the context
itself (`/b//b` skips the outer `b`), and each node is selected at most once
(`//a//b` with nested `a` elements). The value is that of the first selected
node in document order: an element's full text content, an attribute value
or one text node (`//text()` on `<r><b>y</b>z</r>` is `y`).
An empty selection is "no value" (`exists` fails, `not_exists` passes, an
extraction matches nothing).

Anything else is an evaluation error, reported as "could not evaluate" (the
assertion fails whatever its comparison) or as a failed extraction, never a
step that silently selects other nodes: predicates other than a single
positive position (`[@id='x']`, `[last()]`, `[1][2]`), `[0]`, unbalanced
brackets, empty steps (`/a//`, `/a/`), axes (`child::`, `..`, `.`), node
tests and functions (`node()`, `@*`), a prefixed wildcard (`p:*`), unions
(`|`), a relative path, `/@attr` or `/text()` as the first step (use
`//@attr` or `//text()`), a step after `@attr` or `text()`, and whitespace
between path parts (`/a / b`, `b [1]`; spaces inside a position, `[ 1 ]`,
are allowed). The path is checked before the body is parsed. A failed
extraction names its variable (`extraction for 'id': …`).

The body is also checked before it is parsed, because the XML parser's work
on namespaces and attributes can grow faster than the body. A body is not
evaluated when any of these holds:

- it has more than 8192 `xmlns` declarations;
- any element has more than 128 declarations in scope (its own and its
  ancestors'; a prefix declared again counts again);
- the squares of the declarations in scope, summed over the elements that
  declare one, exceed 2^26;
- any element has more than 256 attributes;
- the whole document has more than 2^22 attribute pairs (n·(n−1)/2 for an
  element with n attributes);
- an attribute name is over 256 bytes, a namespace prefix over 64 bytes or
  a namespace URI over 512 bytes;
- it has more than 4,000,000 nodes.

The assertion then fails with "could not evaluate: XML too complex to
evaluate safely (…)", naming the limit, and an extraction from it fails the
same way. A service that declares the same prefix again on each of many
sibling elements stays well within the scope bounds, but every declaration
counts toward the 8192.

## Cancellation, lock and abort

The run's `CancellationToken` is passed to every engine execution and to the
think-time wait, so a cancel takes effect promptly. The in-flight step
finishes as `canceled` with its record; the remaining steps of the iteration
are reported as `canceled` (not started); no further iteration starts. If
the canceled request may have reached the peer (`sent`, `may_have_been_sent`,
`unknown`), a note says so — it is not retried.

A provider may report a fatal condition (`StepError::Fatal`); the app does so
when the vault is locked (runs stop on lock). The run ends `aborted` with
`abort_reason`, the rest of the iteration is `canceled`, and the partial
report is returned (the app adds a note if it could not be saved because the
store is locked). `completion` is `completed`, `canceled` or `aborted`;
`partial` is true for the latter two.

## Live events

`RunEvent` (contract schema `RunEvent.schema.json`): `run_started`,
`iteration_started`, `step_started`, `step_finished`, `iteration_finished`,
`run_finished`. The sink must not block. Delivery is bounded:

* `run_started` and `run_finished` are always delivered;
* events about failed/error steps and non-passing iterations are delivered up
  to 1 000 per run regardless of rate;
* everything else passes a token bucket (burst 200, then 20 events/s).

Dropped events are counted in `run_finished.dropped_events`. Every
`step_finished` / `iteration_finished` / `run_finished` carries a
`RunProgress` snapshot (steps done/total/failed, iterations done/total), so
coalescing loses detail, never totals. The final report is authoritative.

## Report (`RunReport`, contract schema `RunReport.schema.json`)

Versioned by `report_version` (currently 1) plus the object `schema_version`
and `runner_version`. It records the source (scenario id/name and override,
or folder id/path), environment, dataset identity, `fail_on`,
`stop_on_failure`, timings (`started_at`, `finished_at`, `duration_ms`),
`completion`, `partial`, `abort_reason`, totals, notes and per iteration:
index, dataset row, start, duration, status, `stopped_at_step`, steps.

Per step: position, request id, **revision id**, name, protocol, method,
redacted URL, status, `failed_dimensions`, **execution record id** (the
history entry), transport/application/assertion states, dispatch state,
HTTP (or handshake) status, gRPC status, redacted summary and message,
wall-clock `duration_ms`, `exchange_ms` (sum of attempt durations, including
redirect hops, retries and protocol fallback; a `latency_ms` assertion
evaluates this same exchange time),
`delay_ms` (the think time waited, which is shorter than the planned one when
the run was canceled during it), assertion results (redacted, ≤ 50), top
findings (code, title, confidence, severity; highest severity first, ≤ 5) and
the names of extracted variables. Never response bodies or extracted values.

Totals balance: `steps_executed = steps_passed + steps_failed +
steps_canceled_in_flight`, and every planned step of a started iteration is
exactly one of executed, `steps_errored`, `steps_skipped`, `steps_canceled`.
`transport_failures`, `application_failures` and `assertion_failures` count
executed steps per failed dimension (independent, may overlap);
`assertions_passed/failed` count individual results.

Memory is bounded: the runner keeps summaries only (each execution's body is
dropped after the step), strings are clipped, and at most 10 000 step
summaries are kept — beyond that passing and skipped summaries are omitted
(`steps_omitted` per iteration plus a note) while failed, error and canceled
ones get 2 000 more. Totals always count everything.

The app stores reports encrypted as `run_report` objects (newest 100 per
workspace; deleted with the workspace) and records each executed step in
history exactly like a Send (subject to the history policy). The desktop's
Reports list receives only each report's id, name, start time, completion and
totals; the whole report is read when one is opened or exported.

### Exports

* **JSON** — `anvil_runner::to_json`: the report itself.
* **JUnit XML** — `anvil_runner::to_junit`: one `<testsuite>` per iteration
  (named with the dataset row), one `<testcase>` per retained step.
  Counted transport failures and `error` steps are `<error>` (the test
  could not be carried out); failures only on application status and/or
  assertions are `<failure>` with `type` naming the dimensions; skipped and
  canceled steps are `<skipped>`. Run facts (run id, completion, partial,
  runner version) are suite properties. Every value is escaped and
  characters XML 1.0 cannot carry are replaced with U+FFFD.
* **HTML** — `anvil_runner::to_html`: one standalone file, inline CSS only,
  no scripts, no external requests (an embedded
  `Content-Security-Policy: default-src 'none'` enforces this), every value
  escaped — response-derived text such as assertion values is untrusted.
  Iterations are `<details>` elements, failed ones open.

## Redaction

The engine already redacts sensitive names and the secret variable values it
substituted. The runner adds a run-level exact-value redactor fed by
sensitive dataset values and by values extracted with `sensitive: true` —
which first appear in the response of the step that extracts them, before
any variable carries them. Before a step is recorded in history, its record
(URLs, headers, trailers, failure messages, assertion values, findings,
warnings, stream previews) is scrubbed, and so is the captured response body.
URL values are redacted as URLs, so an encoded run value is caught too: the
DPoP `htu` target among the prepared request's notes, and URL-valued finding
evidence (with its copy in the finding's explanation).
Compressed bytes cannot be scrubbed in place, so while the run holds any such
value a content-encoded body is kept in history only when it was decoded
completely and the decoded content does not contain one; a body whose
decoding was truncated, failed or unsupported, or that was not decoded
because decompression is off, is dropped (raw and decoded) and a run note
says so. Every report string is scrubbed again. The redactor
remembers at most 4 096 values (oldest first out; the current iteration's
values are always present).

## Application and CLI

```rust
app.run_scenario(&scenario_id, RunSettings { .. }, cancel).await? -> RunReport
app.run_folder(&workspace_id, Some(folder_id) /* None = root */, settings, cancel).await?
app.run_plan(plan, settings, cancel).await?
app.run_reports(&ws)? / run_report(&id)? / delete_run_report(&id)?
app.create_scenario / update_scenario / find_scenario / trust_scenario / delete_scenario
app.create_dataset(&ws, name, DatasetFormat::Csv, bytes, sensitive_columns)? // read by a run of a scenario that names it
app.find_folder(&ws, "Orders/Refunds")?
```

`RunSettings`: `environment`, `iterations`, `stop_on_failure`, `fail_on`,
`allow_untrusted`, `dataset` (overrides the scenario's), `record_history`
(default true), `persist_report` (default true), `seed`, `events`, `run_id`.

```
anvil run <workspace> (--scenario <name|id> | --folder <path>) [--env <name>]
          [--dataset <file.csv|file.json> [--dataset-format csv|json] [--sensitive-column NAME]...]
          [--iterations N] [--stop-on-failure | --continue-on-failure]
          [--fail-on transport,application,assertions] [--allow-untrusted] [--no-history]
          [--json FILE] [--junit FILE] [--html FILE] [-q]
anvil scenario create <workspace> <name> --step <request>... [--iterations N] [--stop-on-failure]
          [--delay-ms MS] [--dataset FILE [--sensitive-column NAME]...]
anvil scenario list <workspace>
anvil scenario show <workspace> <scenario>
anvil scenario trust <workspace> <scenario>
```

`anvil run` exit codes follow the CLI convention (see
[Exit codes](cli.md#exit-codes) for `anvil send` and the other commands):

| Code | When |
|---|---|
| 0 | every step passed |
| 1 | a step failed or was not sent, or the run was canceled or aborted |
| 2 | a step failed an assertion (and assertions are counted) |
| 3 | the run could not start: untrusted scenario, invalid scenario, dataset or folder, locked profile, usage error |

Ctrl-C cancels and still writes the partial report files. Live progress goes
to stderr (`-q` silences it); the summary and failing steps go to stdout.
Both escape control characters and bidirectional overrides in everything
that comes from the collection or the traffic (names, URLs, summaries,
assertion and failure messages, findings, notes), as `anvil send` does, and
break the GitHub Actions workflow-command introducers with a visible
backslash: `::` prints as `:\:` and `##[` as `#\#[` (so an IPv6 URL such as
`http://[::1]/` prints as `http://[:\:1]/`). A response, or a folder,
scenario or request name, cannot start a CI workflow command (`::error::`),
hold a legacy one (`##[error]`) or send the terminal an escape sequence.
Text with none of these prints unchanged. JSON printed to stdout (`anvil
send --json` and the other JSON views) escapes C1 controls, line separators,
bidirectional overrides and the `[` of `##[` as `\uXXXX`, keeping the parsed
value. The `--json`, `--junit` and `--html` files are unchanged.

## Tests

Real fixture sockets and the real engine throughout:

* `crates/anvil-runner/tests/runner.rs`: chaining and `anvil.*` builtins,
  CSV and JSON dataset iterations, sensitive values redacted in JUnit, HTML
  and history, `stop_on_failure` and `FailOn`, assertion vs transport
  failures, untrusted refusal with no traffic, cancellation with a partial
  report, hostile names in JUnit, HTML escaping of response content,
  report and event bounds, provider errors and fatal aborts.
* `crates/anvil-app/tests/runner.rs`: runs through the store (history
  records linked from the report, report encrypted at rest), export → import
  → refused until trusted or allowed, folder order, stored datasets, and a
  lock mid-run aborting with nothing sent afterwards.
* `crates/anvil-cli/tests/cli_run.rs`: the `anvil` binary: scenario commands,
  every export, exit codes 0/1/2/3, `--fail-on`, `--allow-untrusted`, stored
  and file datasets.

## Limitations

* Steps run sequentially; there is no concurrency within a run (use the load
  engine for concurrent traffic).
* No scripting: extraction and assertions are declarative. There are no
  conditional steps, loops or step-level retries.
* Session protocols (WebSocket, gRPC streams, SSE, TCP, UDP) run exactly as
  a Send of the saved request runs them (its saved messages and stop
  conditions); there is no interactive session step.
* Only "matched nothing" extraction misses are surfaced in a step's
  `message`; other extraction errors (for example a body that is not JSON)
  are in the step's execution record warnings.
* Exact-value redaction ignores values shorter than 4 characters (the
  engine's rule, to avoid shredding ordinary text); name-based redaction
  still applies. Like every detector, it cannot recognize secrets that were
  never marked as secret. A username or API key name that took a secret
  variable is hidden by where it came from, whatever its length, in every
  structured place Anvil writes or reads it back: the auth label
  (`prepared.auth_label`, the preview's `auth`) and auth refusals; a header
  name or value, a `Cookie` or `Set-Cookie` cookie name, and a URL path
  segment or query or fragment name, value or bare part equal to it (as
  written, percent-decoded, form-decoded or doubly encoded, in any letter
  case, with or without surrounding whitespace), in the record and the
  preview; and the WS-Security `wsse:Username` in the preview's body. A
  response cookie named by it is not kept in the cookie jar. The whole
  parameter is hidden, even when its template adds literal text
  (`svc-{{user}}`). The request sent is unchanged; free text (a diagnostic,
  a response body) keeps the 4-character rule.
* Response bodies are not part of any report; they live only in history,
  subject to the history policy.
