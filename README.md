# API Sentinel

**API security research toolkit for authorized environments: BOLA regression testing, GraphQL and API schema analysis, authentication posture review, and role/resource/action authorization analysis.**

**Current development release: 0.31.1 (2026-12-01).** The runtime uses the Python standard library only. The package declares Python 3.9 or newer; this release was validated in the available Python 3.13.5 Linux environment. Windows and macOS have not been independently verified.

The 0.30.0 stable line froze JSON report schema 5 and plugin API 1.0. The report validator continues to accept supported schema 3 and 4 reports. Stable means the release gate and compatibility suite passed; it does not mean that every API vulnerability can be detected or that a report is proof of exploitability. See [the 0.31.1 release notes](docs/RELEASE_0.31.1.md) for the implemented changes and verification limits.

API Sentinel answers one question for an API: *can an identity that does not own a resource read or change it?*
You give it two or more identities (for example Alice and Bob), the resources each one owns, and the URL of the
endpoint. It requests each resource as the other identities and reports only what the evidence supports.

It is a command-line tool written in Python with the standard library only. GraphQL, API schema, authentication, and authorization-intelligence modes analyze local files offline and do not contact a target.

> **Authorization warning.** Use API Sentinel only against systems you own or are explicitly authorized to test.
> The stateful mode creates, modifies and deletes resources on the target. Use it only on a disposable environment.
> `--yes-i-am-authorized` is a deliberate attestation that stops accidental runs. It is not a security control. Pass
> `--allow-host` with each host you are authorized to test: without it, the tool contacts whatever host the URLs name.

## What it detects

- **Cross-identity reads of a resource** (`GET /orders/{id}`). Alice's order can be read by Bob.
- **Responses that disclose the record despite a 403.** A "forbidden" body that still carries the owner's data.
- **Text responses (HTML, XML, plain text).** The owner's page is compared with the other identity's. An identical or
  near-identical copy that still names the resource is a leak, even under an error status. A similar page that is not a
  copy is undetermined. A page that does not name the resource is not evidence.
- **Caller-specific parents in nested routes.** `/users/{user_id}/orders/{id}`: the accessor's own `user_id` is
  substituted, so a server that checks the parent but not the order's owner is caught.
- **Collection endpoints.** `GET /orders` returns another user's order inside the list.
- **Binary file responses.** PDFs, common images, archives, Office files and media are identified and fingerprinted;
  matching complete content is surfaced for manual review rather than automatically confirmed.
- **Write verbs, through the opt-in stateful flow.** A PATCH, PUT or DELETE by a non-owner is reported only when the
  owner's own read afterwards shows the change or the deletion, and a second read of the owner's record shows it again.
  The write is sent once. A `200` or `204` alone is never a finding. A write the target rejects as malformed (`400` or
  `422`) is UNDETERMINED, not a pass.
- **POST sub-actions, through the opt-in stateful flow (`--actions FILE`).** An operation such as
  `POST /orders/{id}/cancel`, declared in a file, is sent once by each non-owner. It is reported only when the owner's own
  record afterwards shows the result that the file declares. A status code alone is never a finding.

Each result is one of: **confirmed** (the evidence rules were met and a second pass reproduced them; a lead for human
validation, not proof), **undetermined** (the tool declined to decide, including a leak that did not reproduce),
**incomplete** (a check could not run), **residue** (a resource the scan created was left on the target), or **info**
(for example, a write that had no effect). A cleanup result may also be **residue_or_unknown** when the tool cannot
prove that a created resource was removed.

## Response and cleanup safety (0.11.0)

- HTTP response bodies are capped at **2 MiB** by default. Larger responses are marked `truncated`; incomplete JSON is
  never parsed, and truncated text or other representations are treated as **undetermined**, not as a confirmed leak
  or a clean result. The report trail includes the `truncated` flag.
- JSON shape summaries stop at a bounded nesting depth, and malformed/deep JSON is handled as unevaluable rather than
  crashing the run.
- Stateful cleanup runs even when a baseline or an individual test raises a transport error. A non-2xx cleanup
  pre-check is not treated as proof that the resource is absent. After DELETE, the tool reads the resource again and
  accepts cleanup only on an explicit `404` or `410`; otherwise it reports `residue_or_unknown` for manual inspection.
- The identities loader rejects malformed `owns` values and identical header sets under different identity names.
  Different token strings still do not prove that the credentials belong to different accounts: verify that separately.
- The secret-bearing example workflow runs only on manual `workflow_dispatch`. Do not add `pull_request` to it unless
  untrusted pull-request code is separated from all jobs that receive API credentials.

## Request safety budget (0.15.0)

Every outbound HTTP request is counted by one run-wide controller. Same-origin redirects are counted as separate
requests too; a redirect cannot bypass the cap or the pacing interval.

- `--max-requests N` sets the hard ceiling for all HTTP requests in a run (default **500**; allowed range 1–100,000).
- `--rate-limit RPS` applies one global request rate across identities, routes, pages and redirects (default **5**;
  allowed range 0.1–20 requests per second).
- `--total-timeout SECONDS` stops the run after the wall-clock deadline (default **900 seconds**). The remaining
  deadline also caps each request's socket timeout and is checked while reading bounded response chunks.
- `--timeout SECONDS` remains the per-request timeout (default **15 seconds**); the smaller of it and the remaining
  total scan time is used.
- In `--stateful` mode, `--cleanup-reserve N` keeps request slots at the end of the hard cap for cleanup and
  post-delete verification (default **20**, minimum **3**). Normal testing stops before using those slots; cleanup
  still counts against the same hard cap. The reserve must be smaller than `--max-requests`, and at least two normal
  request slots must remain. If cleanup itself cannot complete within the reserve or deadline, the report records
  `residue_or_unknown` rather than claiming the resource was removed.

Example for an authorized staging environment:

```bash
api-sentinel --yes-i-am-authorized \
  --allow-host staging.example.test \
  --url "https://staging.example.test/orders/{id}" \
  --identities identities.json \
  --max-requests 500 --rate-limit 5 --total-timeout 900
```

If a request cap or deadline stops a run, API Sentinel exits with code `3` and writes a partial JSON report. Its
`request_safety` object records the exact HTTP request count, cleanup and normal request counts, remaining slots,
rate, elapsed time and stop reason. Review partial coverage; it is not a clean pass.

## Reporting & calibration (0.17.0)

Version 0.17.0 separates **severity** (provisional impact) from **confidence** (strength of the observed evidence).
A repeatable cross-identity read or state change is reported at no higher than High automatically: one tested object
cannot establish data sensitivity, tenant-wide reach, privilege impact or business criticality. Critical severity is
therefore never inferred by the scanner. Analysts should validate those impact factors before assigning Critical.

- The JSON schema is now **3** and includes `calibration`, `severity_summary` and `confidence_summary`.
- Confirmed findings carry a per-finding calibration note explaining the evidence basis, impact limitations, confidence
  basis and why Critical was not inferred.
- Without a reproduced second pass, a confirmed lead's confidence is capped at **Medium** and its evidence score at
  **70**. A reproduced result can retain High confidence. Discovery-inferred ownership remains Medium confidence.
- The numeric `score` is an evidence heuristic, **not CVSS**, not a probability and not a business-impact score.
- `--markdown-output FILE` writes a copy-ready report with summary, evidence, assessment and recommended verification.
  Values returned by the API are escaped before entering the Markdown output.
- `--report-dir DIR` writes JSON, HTML, SARIF and Markdown together under one unique timestamped name; no existing
  report is overwritten. SARIF continues to include confirmed results only, with calibration metadata in properties.

Example:

```bash
api-sentinel --yes-i-am-authorized \
  --allow-host staging.example.test \
  --url "https://staging.example.test/orders/{id}" \
  --identities identities.json \
  --report-dir ./sentinel-reports
```

A confirmed result is still a lead for human validation, not proof of a vulnerability. Severity must be assessed using
the actual data sensitivity, affected population, privilege boundary, attacker preconditions and business impact.

## Response Intelligence (0.16.0)

API Sentinel now classifies common API response formats using the declared media type and a bounded file-signature
check. It recognises PDF, common image formats (PNG, JPEG, GIF, WebP, BMP and TIFF), common archives, Office files,
and audio/video media. PNG, GIF, BMP and WebP dimensions are read from a small header prefix only.

- `--max-response-bytes BYTES` controls both the maximum HTTP wire bytes read and the maximum decoded body size
  (default **2 MiB**, CLI range **1 KiB–16 MiB**). The hard maximum prevents a caller from disabling response bounds.
- `gzip` and `deflate` HTTP content encodings are decoded with the same output cap. Unsupported encodings (for example
  Brotli when no decoder is installed), malformed streams and decompression expansion beyond the cap are marked
  unevaluable or truncated; the tool does not parse the undecoded bytes as JSON or text.
- Complete binary responses receive a SHA-256 fingerprint. The raw file bytes are not included in JSON, HTML, SARIF,
  console output or request trails. Reports include only a short digest prefix, detected format, decoded size and,
  when available, image dimensions.
- When both identities receive byte-identical binary content for the same declared resource, the result is
  **undetermined** with a comparison signal, not a confirmed BOLA finding. Identical images or documents can be public,
  shared or generic; an operator must confirm the authorization policy.
- PDF text, image pixels, archive members and Office document contents are **not** extracted. Archives are never
  unpacked, and no OCR or document parser is invoked. This avoids unbounded parsing and archive/decompression bombs.

Example, with the default 2 MiB limit:

```bash
api-sentinel --yes-i-am-authorized \
  --allow-host staging.example.test \
  --url "https://staging.example.test/files/{id}" \
  --identities identities.json \
  --max-response-bytes 2097152
```

## Identity independence preflight (0.12.0)

Different token strings do **not** prove that two credentials belong to different accounts. To verify the authenticated
principal before the authorization matrix runs, configure a read-only identity/profile endpoint and the JSON field that
contains its stable account identifier:

```json
{
  "identities": [
    { "name": "alice", "headers": { "Authorization": "Bearer ${ALICE_TOKEN}" },
      "principal_id": "42", "owns": [1001] },
    { "name": "bob", "headers": { "Authorization": "Bearer ${BOB_TOKEN}" },
      "principal_id": "91", "owns": [2001] }
  ]
}
```

Run the scan with:

```bash
python3 api_sentinel.py --yes-i-am-authorized \
  --url "https://api.example.test/orders/{id}" \
  --identities identities.json \
  --identity-check-url "https://api.example.test/v1/me" \
  --identity-check-field "data.user.id" \
  --principal-owner-field user_id \
  --allow-host api.example.test
```

API Sentinel sends one GET to the identity endpoint per identity, checks that the configured `principal_id` matches the
returned value, and refuses to start authorization tests if a check fails. Expected principal IDs must be unique. The
field path uses dot notation; it does not walk arrays. The request trail records only whether each check matched, not
the returned principal value. `principal_id` may also use `${ENV_NAME}`. When the resource's owner field is known,
`--principal-owner-field user_id` binds that verified principal ID to `user_id` on resource records; a mismatch makes
the ownership judgement undetermined rather than treating the record as owned by that identity.

Without these options, the report explicitly records `identity_verification.status = not_configured` and the CLI warns
that account independence is unverified. The scanner cannot safely infer account separation from different tokens,
headers, names, or owner records alone.

## Explicit authorization policy (0.13.0)

An API can intentionally allow access to a public record, a record shared with the caller, or a record read by a support
or administrator role. Without application-specific rules, a cross-account read cannot always be classified correctly.
The optional `--authorization-policy` file lets the operator declare these read rules. It is deliberately conservative:
missing or contradictory owner evidence becomes **undetermined**, not a confirmed issue or a clean pass.

Add the application's roles and stable principal IDs to the identities file:

```json
{
  "identities": [
    { "name": "alice", "headers": { "Authorization": "Bearer ${ALICE_TOKEN}" },
      "principal_id": "42", "roles": ["user"], "owns": [1001] },
    { "name": "bob", "headers": { "Authorization": "Bearer ${BOB_TOKEN}" },
      "principal_id": "91", "roles": ["support"], "owns": [2001] }
  ]
}
```

The policy file describes the resource representation:

```json
{
  "version": 1,
  "resource": {
    "owner_field": "user_id",
    "public_field": "visibility",
    "public_values": ["public"],
    "shared_with_field": "shared_with",
    "read_any_roles": ["admin", "support"]
  }
}
```

`owner_field` must contain the owner's verified principal ID. `public_field` plus `public_values` declares public
records. `shared_with_field` must be a JSON list of principal IDs. `read_any_roles` are roles allowed to read any record
of this resource type. Role names are normalized to lowercase. Omit rules that do not exist in the API.

Run with the identity preflight enabled:

```bash
python3 api_sentinel.py --yes-i-am-authorized \
  --url "https://api.example.test/orders/{id}" \
  --identities identities.json \
  --identity-check-url "https://api.example.test/v1/me" \
  --identity-check-field "data.user.id" \
  --authorization-policy examples/authorization-policy.json \
  --allow-host api.example.test
```

When a role, public value, or shared principal explicitly permits the read, the matrix does not report it as BOLA.
When the verified owner field shows a different principal, the policy expects denial and normal evidence rules still
apply. If the owner's record cannot be tied to its verified principal, the outcome is undetermined. Policy evaluation
applies only to the read-only authorization matrix; it does not govern the separate stateful write checks. The operator
must verify that the policy matches the target application's actual access-control rules.

## What it does NOT detect

- **Resources nobody declares or lists.** The matrix tests the ids in `owns`, plus the ids that `--discover` or plan mode attribute from a listing. It does not guess ids: there is no neighbour probing and no enumeration.
- **Undeclared access rules.** Without `--authorization-policy`, it cannot tell a legitimate admin override, a shared
  resource or a public resource from a broken access check. With a policy, only the explicit rules in that file are
  evaluated; hidden business rules still need human review.
- **Undeclared POST operations.** Only the actions in an `--actions` file are sent, and the tool never discovers one. A
  declared action that returns data and changes nothing in the owner's record cannot be judged either: such a leak is not
  seen.
- **Binary response contents.** Format detection and bounded SHA-256 comparison support PDF, image, archive, Office,
  audio and video responses, but do not extract document text, image pixels, archive members or embedded Office data.
  Byte-identical content is a review signal and remains undetermined, not a confirmed authorization leak.
- **Partial views.** A response that carries only part of the record (for example a status) is not judged.
- **Same-principal identities.** Two tokens of one account are treated as two identities.
- **Unauthenticated access, token or JWT claims, GraphQL, gRPC, rate limits, race conditions, business-logic
  authorization, and tenant scoping** beyond the fields you name in `--ownership-fields`.

A clean result does not prove that an API is secure.

## Requirements and installation

The distribution is modular. `api_sentinel.py` provides the main CLI and scan engine; the adjacent Python modules provide
GraphQL/schema/authentication/authorization analysis, plugins, the local dashboard, CI evaluation, and performance
helpers. Install or keep the complete source distribution together; copying only `api_sentinel.py` is not sufficient.
The tests, synthetic authorization matrix, demo API, and GitHub Action examples are development/integration material.

- Runtime requirement: Python 3.9 or newer (as declared in `pyproject.toml`). The 0.30.2 baseline was exercised on Python 3.13.5/Linux. Version 0.31.0 added a GitHub Actions matrix for Python 3.9–3.13 on Ubuntu and macOS; local source parsing is not a substitute for completed hosted jobs.
- Runtime dependencies: Python standard library only.
- Development tests: `pytest` is required. Install it with `pip install -e '.[dev]'` when working from source.

Run it from the source directory without installing:

```bash
python3 api_sentinel.py --help
```

Or install the project into a virtual environment, which provides the `api-sentinel` command. A source install may need
the PEP 517 build backend (`setuptools>=68`) to be available. Installing the prebuilt wheel does not need a build step:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install ./dist/api_sentinel-0.31.1-py3-none-any.whl
api-sentinel --version
api-sentinel --help
```

## Quick start

The repository includes a deliberately vulnerable demo API and a matching identities file. Start the demo in one
terminal:

```bash
python3 examples/vulnerable_api.py          # http://127.0.0.1:8000 (vulnerable mode)
```

In a second terminal, run the matrix (read-only: it only sends GET):

```bash
python3 api_sentinel.py --yes-i-am-authorized \
  --url "http://127.0.0.1:8000/orders/{id}" \
  --identities examples/identities.json
```

Expected result: two confirmed findings (Bob reads Alice's order 1001, and Alice reads Bob's order 2001), and exit
code `1`. The summary line reads `confirmed=2`.

Add the stateful flow to test writes. This sends PATCH, PUT and DELETE to the demo and therefore needs the opt-in:

```bash
python3 api_sentinel.py --yes-i-am-authorized --allow-destructive \
  --url "http://127.0.0.1:8000/orders/{id}" \
  --identities examples/identities.json \
  --stateful --collection-url "http://127.0.0.1:8000/orders"
```

Expected result: five confirmed findings (the two from the matrix, and GET, PATCH and DELETE by Bob on the order that
Alice creates), exit code `1`, and `residue=0`.

### The secure demo

Stop the vulnerable demo and start the secure one with `SECURE=1`. Run the same two commands:

```bash
SECURE=1 python3 examples/vulnerable_api.py
```

Expected result: `confirmed=0` for both commands, and exit code `0`.

## Command-line usage

```text
api-sentinel --yes-i-am-authorized --url URL --identities FILE [options]
```

| Option | Meaning |
|---|---|
| `--yes-i-am-authorized` | Required. Attests that you are authorized to test the target. |
| `--url URL` | Endpoint template containing `{id}`. Other `{names}` are filled from identity `params`. |
| `--identities FILE` | JSON file describing two or more identities (see below). |
| `--allow-host HOST` | Host name the tool may contact, for example `staging.example.com`. Repeatable. Every URL is checked before the first request, and a run that names another host is refused with exit `2` before anything is sent. Matches the host name only (no scheme, port or path). See *Scope and secrets*. |
| `--allow-destructive` | Opt-in for `--stateful`: allows create, PATCH, PUT and DELETE on the target, and the POST actions of `--actions`. |
| `--stateful --collection-url URL` | Also run the create-then-cross-access flow. Needs `--allow-destructive`. |
| `--actions FILE` | Also send the POST sub-actions declared in FILE, in the stateful flow. Needs `--stateful` and `--allow-destructive`. See *POST sub-actions*. |
| `--fail-on {none,high,critical}` | Exit `1` when a confirmed finding is at or above this severity. Default: `high`. |
| `--ci-evaluate REPORT [--ci-policy FILE]` | Evaluate a saved, integrity-validated JSON report offline against a CI policy. |
| `--ci-format {github,gitlab,json} --ci-output FILE` | Write a GitHub Job Summary, GitLab Code Quality artifact, or machine-readable gate decision. |
| `--max-matrix-checks N` | Preflight cap for distinct owner/resource/accessor comparisons (default `10000`, hard maximum `1000000`). |
| `--performance-output FILE` | Write privacy-preserving runtime and workload metrics after an active scan. |
| `--output FILE` | JSON report (default `api-sentinel-report.json`). |
| `--html-output FILE`, `--sarif-output FILE`, `--markdown-output FILE` | Optional HTML, SARIF and copy-ready Markdown reports. |
| `--method GET` | Only GET is accepted. Any other method is refused before a request is sent. |
| `--baseline-ids a,b,c`, `--fuzz` | Behavioral baseline. Deviations are reported as undetermined anomalies only. They cannot run alone: a run with no authorization check is refused (exit 2). |
| `--token-a T --token-b T --test-id ID` | Two-identity shorthand: token A owns `ID`; token B must not read it. |
| `--openapi FILE [--graph]` | List the operations in an OpenAPI (JSON) file, or print a heuristic resource graph. It tests nothing: exit `0` only means the file was read. |
| `--graphql-schema FILE [--graphql-query FILE]` | Analyze GraphQL SDL or introspection JSON and optionally validate a query/mutation document. Offline only; no introspection request is sent. |
| `--graphql-output FILE` | Optional JSON report for GraphQL Intelligence. Requires `--graphql-schema`. |
| `--schema-audit FILE [--schema-baseline FILE]` | Audit OpenAPI/Swagger JSON and optionally compare it with a prior schema for breaking changes. Offline only. |
| `--schema-output FILE` | Optional JSON report for API Schema Intelligence. Requires `--schema-audit`. |
| `--ownership-fields a,b,c` | Response fields treated as ownership signals. |
| `--identity-check-url URL` | Optional read-only endpoint returning the authenticated principal for each identity. |
| `--identity-check-field PATH` | Dotted JSON field containing the principal ID; requires `--identity-check-url` and `principal_id` on every identity. |
| `--principal-owner-field FIELD` | Bind the verified `principal_id` to this resource owner field, so owner records are checked against the authenticated account. |
| `--authorization-policy FILE` | Apply an explicit version-1 read policy for ownership, public records, sharing and role-based access. Requires identity verification. |
| `--auth-header NAME` | Header that carries the token (default `Authorization`). |
| `--create-body JSON` | JSON object used to create a resource in the stateful flow (default `{"item": "API Sentinel test item", "total": 9.99}`). |
| `--timeout SECONDS`, `--debug` | Per-request timeout; tracebacks for errors. |
| `--max-requests N` | Hard cap for all HTTP requests in a run, including same-origin redirects and cleanup (default `500`). |
| `--max-response-bytes BYTES` | Maximum wire and decompressed bytes per response (default `2097152`; range `1024`–`16777216`). |
| `--rate-limit RPS` | Global request rate across the entire run, including redirects (default `5`; range `0.1`–`20`). |
| `--total-timeout SECONDS` | Wall-clock deadline for the whole scan (default `900`). |
| `--cleanup-reserve N` | In stateful mode, number of request slots reserved for cleanup and verification (default `20`; minimum `3`). |
| `--discover` | Read each identity's own listing (`--collection-url`, one GET per identity) and test the ids it shows. See *Ownership discovery*. |
| `--report-dir DIR` | Write JSON, HTML, SARIF and Markdown reports into DIR under one unique, timestamped name. Existing reports are never overwritten. Not allowed with individual output flags. |
| `--openapi FILE --base-url URL [--plan-only]` | Build a test plan from an OpenAPI file against URL and run it. `--plan-only` prints and saves the plan and sends nothing. See *OpenAPI test plan*. |
| `--version` | Print the version and exit. |
| `--id-field FIELD` | Name of the response field that carries the resource id, for example `book_title`. Used for matching records and for discovery. Replaces the default id names for the run. |
| `--no-recheck` | Skip the second pass. A single-pass result may still be reported as a confirmed lead, but report calibration caps it at Medium confidence and a 70-point evidence score. See *Confirmation: the second pass* and *Reporting & calibration*. |

### Identities file

```json
{
  "identities": [
    { "name": "alice", "headers": { "Authorization": "Bearer alice-token" }, "owns": [1001], "roles": ["user"] },
    { "name": "bob",   "headers": { "Authorization": "Bearer bob-token" },   "owns": [2001], "roles": ["user"] }
  ]
}
```

- `owns` lists the resource ids the identity owns. An identity with no `owns` can still be an accessor. The stateful
  flow creates its own resources, so `owns` is not needed there.
- `params` fills `{name}` placeholders in the URL for that identity, for example `{"user_id": "42"}`.
- `owner_values` declares ownership values, for example `{"user_id": 42}`. If the owner's record contradicts the
  declaration, the result is undetermined, not confirmed.
- `roles` lists the application's roles for that identity. These are used only when an explicit authorization policy
  declares `read_any_roles`; without a policy, roles do not change the scan.
- `${NAME}` in a header, `params` or `owner_values` value is replaced with the environment variable `NAME` when the file
  is loaded. An unset or empty variable is refused with exit `2`, and the message names the variable, never its value.

**Keep tokens out of git.** Put the token in the environment, not in the file: write `"Bearer ${ALICE_TOKEN}"` and set
`ALICE_TOKEN` when you run the tool. In CI, set it from repository secrets (see the GitHub Actions section). A root-level
`identities.json` is listed in `.gitignore` as a second line of defence.

## Scope and secrets

- **Allowlist.** `--allow-host` names the hosts the tool may contact. It is checked for every URL the run is given (the
  target, the collection URL, the base URL and the URLs of any `--actions` file) before the first request, so a refused run sends nothing. Host names are
  compared as written in the URL and are not resolved, so a name that points at another address is not caught. Without
  `--allow-host` the tool contacts any host the URLs name, which is why CI runs should set it.
- **Only http and https.** Any other scheme is refused before a request is sent.
- **Redirects stay in their origin.** A redirect is followed only when it keeps the scheme, host and port of the request
  that was sent. Any other redirect is not followed: the 3xx response is recorded as the response, and nothing is sent to
  the location it names. The `Authorization` header therefore never travels to a host the identity was not configured for.
- **Values from the environment are masked.** Everything read through `${NAME}` is replaced with `[redacted:NAME]` in the
  JSON, HTML and SARIF reports and on the console. The mask matches the value wherever it occurs. Use environment
  variables for secrets, and literal values for identifiers you want to see in reports: a one-character identifier taken
  from the environment would be masked wherever that character occurs.

## Confirmation: the second pass

A single response is not enough to confirm an authorization violation. Responses can differ between identical requests
for reasons unrelated to authorization: a cache, a race, a rate limit that briefly opened. So after the first matrix
pass, every confirmed finding is checked again:

- The whole read-only matrix runs a second time, with the same identities, resources and URLs.
- The stateful flow has its own second pass. A read is repeated. A write is not sent again: the owner's record is read
  once more, and the change (or, for a DELETE, the missing record) must still be there. A POST action from `--actions`
  is handled the same way: it is never sent again.
- A finding stays **confirmed** only if the second pass reproduces it: the same owner, accessing identity, resource and URL.
- Otherwise it becomes **undetermined**, and its evidence says why:
  - *did not reproduce*: the same request returned a different result, or the owner's record no longer showed the write;
  - *could not be rechecked*: the owner's own baseline failed on the second pass, so the request could not be repeated;
  - *seen only on the second pass*: the first pass did not confirm it, and one observation is not confirmation. If the
    first pass had judged the same request undetermined, that reason stays in the evidence.

If the target stops answering during the second pass, every candidate that was not repeated is reported as *could not
be rechecked*, with the error, and the first-pass evidence stays in the report. The run then exits `6`, not `4`.

The second pass runs only when the first pass has something to confirm, so a run with no finding sends no extra requests.
Its requests count in `requests sent` in the coverage section. A check that both passes ran counts once, and a check that
only the second pass ran (its owner's baseline failed on the first pass) counts as a check. The stateful flow has no
"seen only on the second pass" case: its second pass only re-reads what the first observation saw. Each stateful check
creates and removes its own resource, so no second pass depends on an earlier one. `--no-recheck` turns the second pass
off, in both parts. A single-pass result can be shown as a confirmed lead, but its report confidence is capped at
Medium and its evidence score at 70; this does not assert repeatability.

A server that leaks on every request is confirmed. A server that leaks only sometimes is reported as undetermined, not
as confirmed: the tool cannot prove an intermittent leak from one response.

## POST sub-actions (`--actions`)

Some operations change a resource through a POST rather than a PATCH, PUT or DELETE, for example
`POST /orders/{id}/cancel`. `--actions FILE` declares such actions for the stateful flow. They are sent only there, so
they need `--stateful`, and therefore `--allow-destructive`. The tool never discovers an action: an action that is not in
the file is never sent.

```json
{
  "actions": [
    {
      "name": "cancel",
      "url": "https://staging.example.com/orders/{id}/cancel",
      "body": {},
      "expect": { "status": "cancelled" }
    }
  ]
}
```

- `name` labels the action in the report. It starts with a letter, holds letters, digits, `_` or `-` (up to 64
  characters), and is neither an HTTP method name (`GET`, `PATCH`, `PUT`, `DELETE` or `POST`) nor a name already used.
- `url` must contain `{id}`, and it is checked against `--allow-host` before the first request. Other `{names}` are filled
  from each identity's `params`, as for `--url`. A nested route such as `/users/{user_id}/orders/{id}/cancel` is tried with
  the owner's `user_id` and with the accessor's own, as the verbs are.
- `body` is the JSON object sent with the POST. It defaults to `{}`.
- `expect` gives the values the owner's record must show once the action has taken effect, for example
  `{"status": "cancelled"}`. It is required, it must not be empty, and no value may be `null`.

The whole file is checked before any request is sent. Each action is then judged like a write, from the owner's record and
never from the status code:

- If the owner's record already shows every `expect` value before the request, the action is **not sent**. Its effect could
  not be seen, so the result is UNDETERMINED.
- Otherwise the action is sent once, with the non-owner's headers, and the owner's record is read. If the record now shows
  every `expect` value, the action is **confirmed**, whatever status the target answered: a 403 or a 202 that changed the
  record is still confirmed.
- A success status with no change to the record is **no effect**: information, not a finding. Its advice names the `expect`
  values to check.
- A 202 with no change is UNDETERMINED, because the effect may come later. So is a 400 or 422 with no change. Any other
  refusal is not a finding.
- The second pass reads the owner's record again. The action is not sent again. If the record no longer shows the result,
  the finding is UNDETERMINED (*did not reproduce*).

```bash
python3 api_sentinel.py --yes-i-am-authorized --allow-destructive \
  --url "https://staging.example.com/orders/{id}" \
  --identities identities.json \
  --stateful --collection-url "https://staging.example.com/orders" \
  --actions actions.json
```

The demo API has no action endpoint, so this command is for a target that has one. The feature is tested in
`tests/test_post_actions.py` and in the matrix (scenario `S27`).

Limits of the judgement:

- Only declared actions are tried. An undeclared POST is never sent.
- The owner's record is the only evidence. A change made by someone else between the request and the read looks the same,
  and the second read cannot tell the two apart.
- The tool removes only the resource it created. An action that creates another resource leaves that one on the target,
  and the tool does not report it. Run the stateful flow only on a disposable environment.
- A declared action that returns data without changing the record cannot be judged.

## Ownership discovery (`--discover`)

`--discover` reads each identity's own collection listing (`--collection-url`) and tests the ids it shows. It follows a bounded number of same-origin pages, defaulting to five per identity. Pagination can be advertised with an RFC-style `Link: <...>; rel="next"` header or a URL-valued JSON `next` / `links.next` field. Common collection envelopes include `data.items`, `items`, `results`, `records` and OData `value`.

Set `--discovery-max-pages N` to change the per-identity page limit (1–25). Cross-origin links, URL credentials, loops, unreadable pages, truncated responses, opaque cursor tokens and items without recognised IDs are not silently treated as complete: the report records an **incomplete** discovery result. Cursor tokens are not followed because their required query parameter cannot be inferred safely.

Ownership is attributed conservatively:

- a declared id stays with the identity that declared it;
- an item whose ownership field equals that identity's `owner_values` belongs to it (`owner-field`), even when a leaky listing shows the item to everybody;
- an id that exactly one identity can see belongs to that identity (`listing`);
- anything else is ambiguous and is **not tested**. The report lists those ids.

Use `--id-field` when records are keyed by a field other than `id`, such as `book_title`. Discovered ids go through the same evidence rules as declared ids. A finding on a discovered id is capped at **medium** confidence, and its evidence says how the ownership was inferred. The report's `discovery` section shows what each listing gave.

```bash
python3 api_sentinel.py --yes-i-am-authorized --discover \
  --url "https://staging.example.com/orders/{id}" \
  --collection-url "https://staging.example.com/orders" \
  --discovery-max-pages 5 \
  --identities identities.json
```

## OpenAPI test plan (`--openapi --base-url`)

Plan mode builds a test plan from an OpenAPI JSON file and runs it against the server you name:

```bash
python3 api_sentinel.py --yes-i-am-authorized --openapi openapi.json \
  --base-url "https://staging.example.com" --plan-only     # print and save the plan; sends nothing
python3 api_sentinel.py --yes-i-am-authorized --openapi openapi.json \
  --base-url "https://staging.example.com" --identities identities.json
```

- A route whose last segment is an identity parameter and that has a GET (for example `/orders/{orderId}`) is tested when the document has a GET collection for its parent (`/orders`, or `/users/{uid}/orders` for a nested route). Ownership is discovered from that collection, as with `--discover`.
- A nested route such as `/users/{uid}/orders/{id}` needs each identity to declare its own value for every parent parameter in `params` (for example `{"uid": "42"}`). Requests for that route use each identity's own parent value, so a server that checks the parent but not the item's owner is caught. An identity without the value makes the route incomplete (exit `3`), and no request is sent for it.
- Every other route appears in the plan with the reason it is not tested: a placeholder inside a path segment (such as `{id}.json`), a parent parameter named `id`, and a collection under a parameter.
- Declared `owns` are ignored in plan mode, because they do not say which resource type they belong to.
- A tested route where discovery attributes no id at all is reported as **incomplete** (exit 3), not as a pass.
- Partial pagination or an unparseable page also creates an incomplete report finding, even when IDs from earlier pages were tested.

## GraphQL Intelligence (0.22.0)

GraphQL Intelligence reads a local GraphQL schema in SDL (`.graphql`) or introspection JSON format. An optional
operation document can be checked against the schema. The analysis records operation type/name, selected-field count,
maximum selection depth, aliases, fragment spreads, introspection-field references, and potential sensitive field names.
It checks unknown fields and arguments, missing required arguments, and scalar/composite selection-set rules.

```bash
# Inspect a GraphQL schema only
api-sentinel --graphql-schema schema.graphql --graphql-output graphql-schema-report.json

# Validate a saved query/mutation document against the schema
api-sentinel --graphql-schema schema.graphql \
  --graphql-query operations.graphql --graphql-output graphql-report.json
```

This mode is **offline and static**: it does not send introspection requests, execute queries, use credentials or contact a
GraphQL endpoint. References to `__schema` or `__type` in a query file are reported as references in that file, not proof
that a live server permits introspection. Sensitive-looking field names and mutations are review notes, not vulnerability
claims. The lightweight parser supports common SDL, introspection JSON, operations and fragments; advanced schema features
should be checked with the GraphQL implementation's official validator as part of release review.

## API Schema Intelligence (0.23.0)

API Schema Intelligence audits local OpenAPI 3.x or Swagger 2.0 JSON documents. It checks path templates and parameter
declarations, operation IDs, response declarations, local JSON Pointer references, security-scheme references, and selected
schema constraints. Potentially sensitive property names and unbounded strings/arrays are reported as review notes only.
External `$ref` documents are **not fetched**; the report records that the reference was skipped to preserve offline behavior.

```bash
# Audit one API contract
api-sentinel --schema-audit openapi.json --schema-output schema-report.json

# Compare a new contract against the prior version for compatibility changes
api-sentinel --schema-audit openapi-current.json \
  --schema-baseline openapi-previous.json --schema-output compatibility-report.json
```

Removed operations, parameters, response codes, schema components and schema properties are marked as breaking changes.
New operations, parameters and properties are marked as non-breaking; parameter type changes are marked for review. A detected
breaking change returns exit code `1` for CI gating. Structural errors return `2`. Static schema findings do not prove the
runtime enforces authentication or authorization; verify those behaviors against an authorized test environment with the
active scanner and a controlled identity set.

All four offline intelligence modes (GraphQL, API Schema, Authentication, and Authorization Deep Analysis) are independent of the active scanner. They cannot be combined in the same invocation with target URLs, credentials, or active-scan options, and do not require `--yes-i-am-authorized` because no target requests are made.

## Offline report validation and regression comparison (0.18.0–0.19.0)

API Sentinel can validate an existing JSON report without contacting any target or requiring
`--yes-i-am-authorized`. Schema checks recalculate the category/severity/confidence summaries from the
findings instead of trusting the values already in the report. Schema 4 reports also include a SHA-256
fingerprint for each finding and for the complete report.

```bash
# Validate schema, summary consistency and integrity hashes
python3 api_sentinel.py --validate-report api-sentinel-report.json

# Compare the current report with a previously saved report
python3 api_sentinel.py --validate-report current.json --compare-report previous.json
```

The comparison groups findings by check, method, endpoint, owner/accessor identities and resource ID, then
reports **new**, **resolved**, **changed** and **unchanged** results. A newly appearing finding returns exit
code `1` so CI can fail on a regression; a valid comparison with no new finding returns `0`. Invalid or
unsupported reports return `2`. The input file is limited to 32 MiB, duplicate JSON keys and non-standard numeric
values are rejected, and the validator makes no network requests.

The hashes are unkeyed integrity checks: they help detect accidental changes and edits where hashes were not
recomputed, but they are **not digital signatures** and cannot prove the report's origin or prevent a determined
editor from recalculating them. They are computed after environment-secret redaction. Schema 3 reports remain
readable for backward compatibility, but the validator warns that they have no report-level integrity metadata.

## False-positive controls and coverage intelligence (0.20.0–0.21.0)

Text responses are compared after whitespace normalization and, for a small allowlist of known request-scoped
fields, value normalization (for example CSRF/XSRF tokens and nonce/trace metadata). Resource IDs and ordinary
business values are never normalized. A page that remains highly similar but differs outside those fields is
reported as **undetermined** for review rather than confirmed from similarity alone. A list response is compared
at the requested item level; an identical list without owner-specific corroboration is not a confirmed finding.

Schema 5 reports show the configured owner/resource/accessor pairs expected, pairs tested, pairs not run and the
resulting percentage. They also show owner-baseline attempts/successes/failures, logged requests by kind and response
status buckets. Rechecks and repeated URL variants do not inflate the unique access-pair count. The percentage is
limited to the configured identity/resource pairs: it does not measure every route, HTTP method, role, or business
rule in the API.

## Report files (`--report-dir`)

`--report-dir DIR` writes JSON, HTML, SARIF and Markdown reports together under one unique name, such as `api-sentinel-20261130T180000Z-1a2b3c.json`. Each run gets its own name and nothing is overwritten. Use it in CI or on a machine where the working directory is temporary.

## Reports

A run that completes (exit 0, 1, 3 or 6) writes a JSON report. A refused run (exit 2), an unreachable target (exit 4) and an internal error (exit 5) write none. `--html-output`, `--sarif-output` and `--markdown-output` add the other formats.

### JSON

The report has `schema_version` (currently 5), `version`, `status` (`complete` or `incomplete`), `summary`, `severity_summary`, `confidence_summary`, `calibration`, `coverage`, `baseline`, the `findings` list and a `disclaimer`. Each finding has a `category`: `confirmed`, `undetermined`,
`incomplete`, `residue` or `info`. The summary counts the same categories, so the counts always agree with the list. The `status` of a confirmed finding
is `confirmed`: it means the evidence rules were met, not that the vulnerability was proven. Each confirmed finding
includes `details.calibration`, which explains its severity basis, confidence basis, impact limitations and second-pass
status. A report's `score` is a heuristic evidence score, not CVSS.

`coverage` shows what actually ran: identities, owned resources tested, requests sent, checks run, checks passed,
confirmed, undetermined and incomplete. Schema 5 also includes planned, tested and unrun owner/resource/accessor
pairs, a pair-coverage percentage, owner-baseline failures and response/request-kind counts. A pair is counted once
even if a second pass or more than one URL variant was requested. A 100% number applies only to the configured
identity/resource pairs; it does not prove all API endpoints or authorization rules were tested.

Text-response comparison now normalizes only recognized request-scoped values (such as CSRF tokens and nonces).
Exact copies and copies that differ only in those values can remain strong signals. High lexical similarity with
other content differences is downgraded to manual review, not automatically confirmed. List responses are judged at
the requested item level and need owner-specific corroboration; identical lists alone do not establish a leak.

`recheck` shows the second pass: `totals` (candidates, reproduced, not_reproduced, not_rechecked, second_pass_only) and
`runs`, one entry per matrix pass and one for the stateful flow when it runs. Each entry has its `scope` (`matrix`,
`test-id` or `stateful`), its counts, and `interrupted` (the error that stopped the second pass, or `null`). `enabled` is
the setting: it is `false` with `--no-recheck`. A pass with no candidate sends no second pass, and its entry says
`ran: false`.

### HTML

A single page. Confirmed findings are labelled `CONFIRMED`, and undetermined and incomplete results are labelled
separately. The header shows category, severity and confidence counts; each confirmed finding explains its severity
basis and confidence basis.

### Markdown

A copy-ready report with an executive summary, severity/confidence totals, coverage, evidence, recommended verification
and limitations. API-returned values are escaped before being placed in the Markdown report.

### SARIF 2.1.0

Contains **confirmed findings only**; undetermined and incomplete results are not code-scanning alerts. The tool version
is in `tool.driver.version`. The artifact location is the identities file (or the report path when no identities file
is given), and the endpoint is recorded as a logical location.

The SARIF output includes confidence, the heuristic evidence score and calibration metadata in result properties. It
was checked for its required structure, but has not been validated against the official schema or uploaded to GitHub
code scanning from this environment.

## Exit codes

| Code | Meaning | What to do |
|---:|---|---|
| `0` | Clean: no confirmed finding at or above `--fail-on`, nothing undetermined, nothing incomplete. A confirmed finding below `--fail-on` leaves the exit code unchanged but stays in the report. | None. |
| `1` | A confirmed BOLA finding at or above `--fail-on`; a breaking schema change; a new report finding versus a baseline; or an unexpected allow in `--authz-audit`. Offline mismatches are review leads, not confirmed vulnerabilities. | Validate the evidence and policy assumptions before treating it as a security issue. |
| `2` | Configuration problem, refused operation, invalid saved report, or structural error in Authentication Intelligence input. | Fix the input. Offline analysis modes send nothing to a target. |
| `3` | Incomplete: setup failed, an owner's own resource could not be read, or the request cap / total scan deadline stopped the run. A safety stop writes a partial report with `scan_aborted` and `request_safety`. | Review partial coverage and any `residue_or_unknown` cleanup result. Adjust the budget only when the authorized environment can safely handle it. This is not a pass. |
| `4` | Transport failure: the target refused or reset the connection, or timed out. | Check the URL and the network. |
| `5` | Internal error (a bug in this tool). The message says so; `--debug` shows the traceback. | Report it. |
| `6` | Undetermined: nothing confirmed or incomplete, but some results need human review. This includes leaks that did not reproduce on the second pass. | Review the undetermined results. |

`--fail-on none` reports without failing: confirmed findings then leave the exit code unchanged.

## GitHub Actions

The repository contains a composite action (`action.yml`) and a sample workflow
(`examples/github-workflow.yml`). The action passes its inputs through environment variables, not through the script
text. It writes the SARIF file even when the scan stops early, so the upload step does not fail.

Inputs: `url`, `identities`, `collection-url`, `stateful`, `allow-destructive`, `actions` (path to a POST sub-actions file, relative to the repository root; needs `stateful` and `allow-destructive`), `allow-host` (comma-separated host names), `max-requests` (default `500`), `rate-limit` (default `5` requests/second), `total-timeout` (default `900` seconds), `cleanup-reserve` (default `20` in stateful mode), `fail-on` (default `high`), `fail-on-undetermined` (default `false`), `max-matrix-checks` (default `10000`), `performance-output`, `sarif-output`, `json-output`, `markdown-output`. Outputs: `exit-code`, `sarif`, `performance`.

**Verification status.** The action's shell script was executed locally with the environment that GitHub passes, for a
confirmed finding (exit 1), a clean run (exit 0), an undetermined result (exit 0 by default, exit 6 when
`fail-on-undetermined` is `true`), a connection error (exit 4) and two kinds of invalid configuration (exit 2). Each
run left a structurally valid SARIF file. The `allow-host` input was run the same way: an unlisted host gave exit 2
before any request, and a listed host, written with a space after the comma, passed the check. The `actions` input was run the same way. Without `stateful` it gave exit 2 from the command line's own message, before any request. With `stateful`, `allow-destructive` and `actions`, the script passed the file to the command line, which announced one POST action, and the secure demo gave exit 0. That demo has no action endpoint, so the action's request got a 404 and found nothing: the run shows the wiring, not that actions detect anything. The repository self-test workflow at `.github/workflows/api-sentinel-selftest.yml` has been run on a GitHub-hosted `ubuntu-latest` runner. Workflow run #3 completed successfully. The workflow runs the action from the repository root and checks the configured test scenarios. One step uploads the vulnerable scan's SARIF to the Security tab when code scanning is enabled; that upload does not decide the result. Validate it in your
repository before relying on it.


### CI quality gates (0.28.0)

A saved report can be evaluated again without contacting the target. The CI evaluator first validates the report schema,
summary consistency and SHA-256 integrity block, then applies a strict JSON policy. The default policy fails on High or
Critical confirmed findings, undetermined results, incomplete checks and cleanup residue. A minimum access-pair
coverage can be required explicitly:

```bash
python3 api_sentinel.py --ci-evaluate api-sentinel-report.json \
  --ci-policy examples/ci/ci-policy.json \
  --ci-format github --ci-output "$GITHUB_STEP_SUMMARY"
```

Supported artifacts are GitHub Job Summary Markdown (`github`), GitLab Code Quality JSON (`gitlab`) and a machine-readable
gate result (`json`). The GitLab artifact intentionally omits endpoint identifiers and evidence; inspect the protected
JSON report for manual triage. Exit codes follow the tool contract: `0` pass, `1` severity threshold, `3` incomplete or
coverage gate, `6` human review required, and `2` invalid policy/report. A passing policy gate is not proof of security.

Manual-only example workflows are in `examples/ci/`. Keep identity tokens in protected CI secrets/variables, refer to
them in the identities file as `${NAME}`, pin third-party actions according to your organization policy, and never make
secrets available to untrusted pull-request code.

### Performance and scalability (0.29.0)

The read-only authorization matrix now deduplicates repeated resource IDs per owner before sending requests. Before a
matrix starts, API Sentinel estimates distinct owner/resource/accessor comparisons and enforces `--max-matrix-checks`
(default `10000`, hard maximum `1000000`). The estimate is a lower bound: URL variants and second-pass rechecks can add
requests; `--max-requests`, `--rate-limit` and `--total-timeout` remain the hard network safety controls. Discovery is
re-estimated after its bounded listing phase and before matrix requests begin.

`--performance-output FILE` writes Python/platform, wall and CPU time, request counts, matrix work estimates and observed
throughput. It deliberately excludes URLs, hostnames, credentials, request bodies and resource identifiers. The local
dashboard selects at most 200 lexicographically earliest report names using bounded selection memory rather than
loading and sorting every directory entry into a full list. Large reports remain subject to the 32 MiB validation limit.

Example:

```bash
api-sentinel --yes-i-am-authorized --allow-host staging.example.test \
  --url "https://staging.example.test/orders/{id}" --identities identities.json \
  --max-matrix-checks 10000 --performance-output api-sentinel-performance.json
```

The tool does not parallelize target requests: the single run-wide request budget and rate limiter remain authoritative.

## Testing

The unit suite uses pytest fixtures. The runner launches each test file in its own Python process so local HTTP fixtures, nested CLI processes and process-wide monkeypatches stay isolated, especially on resource-constrained environments:

```bash
python3 tests/run_all.py --group false-positive
python3 tests/run_all.py --group engine
python3 tests/run_all.py --group authorization
python3 tests/run_all.py --group response
python3 tests/run_all.py --group outputs
python3 tests/run_all.py --group intelligence
python3 tests/run_all.py --group auth-intelligence
python3 tests/run_all.py --group extensions
python3 tests/run_all.py --group ci-performance
python3 tests/run_all.py --group security-hardening
python3 tests/authz_matrix/run_matrix.py --write
```

Without `--group`, `tests/run_all.py` runs all ten unit groups (each test file in its own process) and then the synthetic matrix. The matrix is kept as a separate process because it starts local servers and nested CLI processes.

The 0.26.0–0.27.0 release adds an explicit plugin interface and a loopback-only read-only report dashboard. The 0.24.0–0.25.0 release adds offline authentication posture review (OpenAPI schemes and saved HTTP observations), role/resource/action authorization policy comparison, matrix coverage accounting, secret-value redaction, and dedicated regression tests. The 0.22.0–0.23.0 release adds offline GraphQL SDL/introspection and operation analysis, OpenAPI structural/security-posture checks, compatibility comparison, and regression tests. The 0.20.0–0.21.0 release adds focused tests for dynamic-field normalization, high-similarity review downgrades,
item-level list comparison, coverage gap accounting and schema 5 validation. Schema 3 and 4 reports remain readable.
The test runner uses pytest because the suite relies on fixtures. Each group can be run independently. Version 0.31.0 added an automated Python 3.9–3.13 / Ubuntu–macOS compatibility matrix; its hosted results are required before cross-platform support is marked verified.
Run the full suite
and the synthetic matrix before relying on changes in a different runtime or environment. The matrix baseline is a
characterization corpus, not proof that every API authorization flaw can be detected.

The suite covers the evidence rules, the POST sub-actions, the CLI exit codes and refusals, the report and SARIF outputs,
and the vulnerable and secure demos run as separate processes. The matrix under `tests/authz_matrix/` is a synthetic corpus
of 67 cases (186 accesses). Run it with:

```bash
python3 tests/authz_matrix/run_matrix.py --write
```

The synthetic matrix runner itself uses the standard library. `--write` also writes `tests/authz_matrix/results.csv` (per-access results; ignored by git).

`python3 tests/emulate_selftest.py` runs the self-test workflow's steps locally, in order, with the action's own script. It is an emulator, not GitHub: it needs PyYAML, Linux with bash, and port 8000 free, and it proves nothing that depends on GitHub itself.

## Outcome glossary (the matrix and the tests)

The matrix gives every access one outcome. Its oracle label is the truth about the fixture, checked by a direct probe.

| Outcome | Meaning |
|---|---|
| TP | The access must be denied and the tool confirmed it. |
| TN | The access must be denied and the tool stayed silent. |
| FP | The access must be denied, but the tool confirmed it: a false alarm. |
| FN | The access must be denied, but the tool stayed silent: a miss. |
| UNDETERMINED | The tool declined to decide. It is not FP or FN. Counted separately, because a vulnerable access it cannot decide is lost recall. |
| UNDECIDABLE_FLAGGED / UNDECIDABLE_SILENT | The truth itself cannot be decided from the input (admin override, sharing, public resource, two tokens of one account). Not FP or FN. |
| NEEDS_INPUT | The check did not run: refused, setup failed, skipped, or the target was unreachable. Never a pass, never an FN. |
| ERROR | The harness or the tool crashed. Never a pass. |

PASS = TP or TN. FAIL = FP, FN or ERROR. NOT DECIDED = everything else. A check that did not run is never counted as a pass.

The current matrix records 66 TP, 92 TN, 0 FP, 0 FN, 9 UNDETERMINED, 12 UNDECIDABLE_FLAGGED, 1 UNDECIDABLE_SILENT, 6 NEEDS_INPUT and 0 ERROR across 186 accesses. Verdicts: PASS 158, FAIL 0, NOT DECIDED 28. The standalone matrix runner checks every oracle with independent probes, compares each access against `tests/authz_matrix/baseline.json`, validates gap annotations and CLI exit contracts, and fails on any FP, FN, crash or leftover test data. It sends 805 requests to local fixtures, including verification and second passes. These results describe a small characterization corpus, not a production detection-rate claim.

## Architecture

- `api_sentinel.py`: main CLI, scan engine, HTTP layer, identity handling, evidence rules, stateful flow and report builders.
- `graphql_intelligence.py`, `api_schema_intelligence.py`, `authentication_intelligence.py`, and
  `authorization_intelligence.py`: offline API-definition, authentication and authorization analysis.
- `plugin_architecture.py`, `dashboard.py`, `ci_cd_integration.py`, and `performance_scalability.py`: extension,
  local reporting, CI quality gates, and workload/metrics components.
- `examples/`: the vulnerable and secure demo API (`examples/vulnerable_api.py`), the identities and OpenAPI examples, and the
  sample workflow.
- `action.yml`: the composite GitHub Action.
- `tests/`: the pytest unit suite and `run_all.py`, which can run an individual isolated test group or the full workflow.
- `tests/authz_matrix/`: the synthetic corpus. `fixtures.py` holds the fixture APIs, `scenarios.py` the cases and their
  labels, `harness.py` the outcome logic and the independent oracle probes, and `baseline.json` the pinned outcomes.
- `docs/TEST_MATRIX_RESULTS.md`: the matrix results, generated by `run_matrix.py --write`.

## Limitations

- **The second pass runs once.** A leak that appears in only some requests can be missed by both passes, or reported as not reproduced. Repeating more often would multiply the requests; that is not implemented.
- **Writes are not repeated.** The stateful second pass reads the owner's record again instead of sending the write a second time. A write is confirmed only when its effect is visible on both reads.
- **POST sub-actions.** The stateful flow tries GET, PATCH, PUT and DELETE, and the actions declared with `--actions`. It
  never discovers an action. Otherwise POST is used only to create the test resource.
- **Resources without a known resource id.** A representation with no id the tool recognises (`id`, `orderId`, `order_id`, `resource_id`, `uuid`) cannot be attributed to a resource. The tool reports it as UNDETERMINED rather than guessing; on the matrix this costs 4 vulnerable accesses of recall.
- **Destructive operations.** The only write path is `--stateful`, which needs `--allow-destructive`. `--actions` runs inside
  it and adds no write path of its own.

- The matrix corpus is small and written by hand. Its counts are not detection rates for real APIs.
- The first measurement against a third-party app covers one endpoint family of one deliberately vulnerable API: 12 cross-user pairs, with the secure twin as the negative control. See `docs/measurements/vampi/` for the results and how to reproduce them. In 0.5.0 the second pass reproduced all 12 pairs, with no false positives on either instance.
- On that corpus the tool has no false positives and no false negatives among the clear cases. Four vulnerable accesses
  are undetermined because their representations carry no resource id
  the tool recognises; the tool abstains there instead of guessing.
- Binary responses are classified and fingerprinted, but their contents are not extracted. Complete owner/accessor payloads that are byte-identical produce an undetermined comparison signal, not a confirmed finding. Text is compared as text, with heuristic thresholds: a copy at 0.9 word similarity or more is a leak, and a similar 2xx page at 0.5 or more is undetermined. These thresholds are checked only against the suite's fixtures. Collections are judged only as JSON.
- Resources must be declared or listed. Discovery reads the first page of one listing per identity. It does not enumerate ids and does not probe neighbouring ids.
- `--ownership-fields` is a list of names. Owner fields outside the default list still detect a leak through the
  identical-record rule, but they are not used as ownership evidence.
- The stateful flow writes to the target: it creates resources, patches a field of them, sends any declared POST actions and
  deletes them. It removes
  what it created, and reports anything it could not remove as residue.
- The OpenAPI graph is a heuristic and reads JSON only.
- The version is printed by `--version`, written to the report, and declared in the package metadata.

## Troubleshooting

- **Exit 2 with "nothing to test".** No authorization check is configured. Give two identities with `owns`, `--test-id` with both tokens, or `--stateful` with `--allow-destructive`. `--baseline-ids` and `--fuzz` alone never show authorization.
- **Exit 2 with "refusing to run".** Add `--yes-i-am-authorized`.
- **Exit 2 with "--method ... is not supported".** The baseline, fuzz and matrix checks are read-only. Use `--stateful`.
- **Exit 2 with "--stateful creates, modifies and deletes".** Add `--allow-destructive`, and only on a disposable target.
- **Exit 2 with "--actions sends POST requests inside the stateful flow".** Add `--stateful`, with `--allow-destructive`,
  `--collection-url` and `--identities`.
- **Exit 2 about the actions file** (for example "needs an 'expect' object" or "is not readable JSON"). The whole file is
  checked before any request, so nothing was sent. Fix the named action and re-run.
- **"already shows the result ... No request was sent" (undetermined).** The owner's record had the `expect` values before
  the action. Choose an `expect` value that the new resource does not already have, and re-run.
- **"but the owner's record did not change" (information).** The target accepted the request, but the record does not show
  the `expect` values afterwards. Check that `expect` names a field the record really carries, with the value it takes after
  the action.
- **Exit 2 with "is not in --allow-host".** The URL names a host that `--allow-host` does not list. Nothing was sent. Add the host if you are authorized to test it, or correct the URL.
- **Exit 2 with "is not set (or is empty) in the environment".** An identity refers to `${NAME}` and that variable is missing or empty. Export it in the shell, or in the CI job's environment.
- **Exit 2 with "declares no 'owns' resources".** Each identity that owns something needs an `owns` list, or run with `--discover` to take the ids from each identity's own listing.
- **Exit 2 with "has no params.user_id".** A URL placeholder has no value for that identity. Add `params`.
- **Exit 3 with "could not establish its own resource".** The owner cannot read its own resource: check the token and the
  id. A truncated or unsupported-encoding response, or a text page that does not name the resource id, also prevents a baseline.
- **Exit 3 with "create ... did not create a resource".** The create endpoint must return a recognised id in its JSON body or a same-origin `Location` header identifying one direct child of the collection. A cross-origin or nested-action Location is rejected.
- **Exit 4 with "failed: Connection refused".** Nothing is listening at that address.
- **Exit 6.** Open the JSON report, find the `undetermined` entries and read their evidence.
- **Exit 6 with "did not reproduce" in the evidence.** The same request gave a different answer on the second pass, or, for a write, the owner's record no longer showed the change. Look for caching, race conditions, rate limiting or a replica lagging behind the target, then re-run. `--no-recheck` shows the single-response result, but it is not a verdict.


## Authentication Intelligence (0.24.0)

Authentication Intelligence runs offline against either an OpenAPI/Swagger JSON document or a saved HTTP observation
JSON file. It reviews declared security schemes, operation-level security overrides, sensitive-looking operations with
no effective security requirement, API keys placed in query parameters, legacy OAuth flows, and HTTP server URLs used
alongside authentication schemes. A saved HTTP observation can also be used to review authentication-related cookie
flags, credential-like query parameter names, cache policy hints, 401 challenge headers, and HSTS presence.

```bash
# Static review of OpenAPI / Swagger
api-sentinel --auth-audit ./openapi.json --auth-output ./auth-review.json

# Review one previously saved request/response observation (values are redacted from the report)
api-sentinel --auth-audit ./http-observation.json --auth-output ./http-auth-review.json
```

For an HTTP observation, use this shape:

```json
{
  "request": {
    "url": "https://staging.example.test/account",
    "headers": {"Authorization": "Bearer REDACTED"}
  },
  "response": {
    "status": 200,
    "headers": {
      "Set-Cookie": "session=REDACTED; Path=/; Secure; HttpOnly; SameSite=Lax",
      "Cache-Control": "private, no-store"
    }
  }
}
```

The analyzer reports only the recognized authorization scheme, JWT metadata-presence flags, cookie names, and
sensitive query parameter names; it never includes credential, cookie, query parameter, or JWT claim values. For a
Bearer JWT it parses the bounded header and claim objects to review the declared algorithm and the presence/type of
`exp`, `iss`, and `aud`. It does **not** verify the signature, evaluate whether the token is currently valid, or prove
that the server accepts it. Static findings are review signals, not proof that a live deployment is vulnerable, and
no network requests are sent.

## Authorization Deep Analysis (0.25.0)

Authorization Deep Analysis compares an explicit role/resource/action policy with explicit observations from an
authorized test. It generates the full expected matrix, reports observed unexpected allows and denies, marks unknown
observations as undetermined, and reports untested combinations as coverage gaps rather than passes. It sends no
requests. An HTTP status code alone is not an authorization outcome; record `allow`, `deny`, or `unknown` only after
reviewing the response evidence.

```bash
api-sentinel --authz-audit ./authorization-matrix.json --authz-output ./authz-review.json
```

Matrix input example:

```json
{
  "version": 1,
  "principals": [
    {"name": "alice", "roles": ["user"]},
    {"name": "bob", "roles": ["user"]},
    {"name": "support", "roles": ["support"]}
  ],
  "resources": [
    {"id": "order-1", "owner": "alice", "visibility": "private", "shared_with": ["bob"]}
  ],
  "actions": ["read", "update", "delete", "export"],
  "policy": {
    "owner_actions": ["read", "update", "delete", "export"],
    "public_actions": ["read"],
    "shared_actions": ["read"],
    "role_permissions": {"support": ["read", "export"]}
  },
  "observations": [
    {"principal": "bob", "resource": "order-1", "action": "read", "outcome": "allow"},
    {"principal": "bob", "resource": "order-1", "action": "delete", "outcome": "deny"}
  ]
}
```

`owner_actions` defaults to `read`; `public_actions` and `shared_actions` default to `read`; role permissions default to
none. Permission grants are combined as an allow if any explicit owner, role, public, or shared rule grants the action.
A mismatch is a review lead based on the supplied policy and observation, not automatic proof of exploitability. Role
names and principal/resource identifiers are case-sensitive. Matrix expansion is capped at 100,000 combinations to
protect the local analyzer from oversized inputs. All unobserved combinations remain visible in the matrix and reduce
the coverage percentage.


## Plugin Architecture (0.31.1)

API Sentinel exposes a versioned Python plugin contract through the `api_sentinel.plugins`
entry-point group. Plugins provide a `PluginManifest` and an `analyze(payload)` method that
accepts and returns JSON-compatible objects. The built-in `report-overview` plugin runs
in-process and returns aggregate counts only.

```bash
# List plugin metadata without importing third-party code
api-sentinel --plugin-list

# Run the built-in report overview plugin
api-sentinel --plugin-run report-overview --plugin-input ./api-sentinel-report.json \
  --plugin-output ./overview.json

# Explicitly run a third-party plugin inside an available OS sandbox
api-sentinel --plugin-run my-analyzer --plugin-input ./input.json --allow-sandboxed-plugins
```

External plugin entry points are never loaded by the parent API Sentinel process. When
explicitly enabled, an eligible plugin runs in a separate interpreter under bubblewrap on Linux
or Apple's Seatbelt (`sandbox-exec`) on macOS. The inherited environment is cleared and Python
site initialization is disabled (`-S`). Linux uses isolated mount, PID, network, IPC, UTS and
user namespaces, drops capabilities, hides the host interpreter's shared site-packages, limits
`/tmp` to 64 MiB, and installs a seccomp filter before plugin import to deny socket/network
syscalls, process creation/exec, namespace changes and selected high-risk kernel interfaces.
macOS uses a default-deny Seatbelt profile, blocks network and process-fork operations, explicitly
denies reads from shared site-packages, permits only the configured Python executable, and
confines writes to a separate temporary work directory. Both paths apply a wall-clock limit plus
CPU, address-space, file-size, core-dump and open-file limits.

Before launching the worker, API Sentinel stages only the selected plugin distribution and its
transitive declared dependencies into a private temporary directory. Distribution file inventories,
dependency markers and version constraints are validated; unrelated packages from the host
`site-packages` are not copied or mounted. Staging is bounded to 20,000 files and 256 MiB and
fails closed for missing metadata, missing/incompatible dependencies, unsafe paths, conflicts,
or unavailable dependency-validation support. The `packaging` library is declared as a runtime
dependency for this validation. The staged tree is mounted read-only inside the OS sandbox and
discarded after execution. If a supported sandbox cannot start or staging fails, execution is
refused; there is no unsandboxed fallback. Windows currently fails closed for third-party plugins.
The legacy spelling `--allow-unsafe-plugins` is retained only as an alias for the sandboxed path;
it no longer enables in-process execution. Listing installed plugins does not import them.
The legacy spelling `--allow-unsafe-plugins` is retained only as an alias for the sandboxed path;
it no longer enables in-process execution. Listing installed plugins does not import them.

This is defense-in-depth, not a formal proof against every kernel or sandbox escape. Review
plugin source before installation. Plugin input is limited to 4 MiB and serialized output to
1 MiB. Plugin mode is offline and cannot be combined with target scanning or credentials.
The 0.31.1 verification run directly exercised the Linux seccomp filter, but the live
Bubblewrap integration was skipped because Bubblewrap is not installed on that host; the
Seatbelt integration is also pending a macOS runner. Do not interpret command/profile unit
tests as proof that either OS sandbox has passed its live containment tests.
A distributable plugin declares an entry point similar to:

```toml
[project.entry-points."api_sentinel.plugins"]
my-analyzer = "my_package.plugin:MyAnalyzer"
```

The class exposes `manifest = PluginManifest(name="my-analyzer", version="1.0.0",
api_version="1.0", description="...")` and implements `analyze(payload)`.

## Local Dashboard (0.27.0)

The dashboard reads validated JSON reports from a local directory. It is read-only,
serves no report files directly, skips invalid reports, and binds only to `127.0.0.1`
(no network-interface binding option is provided). It uses no external scripts, styles,
CDNs, or analytics. Reports are delivered in cursor-based pages of up to 100; the page
cursor keeps memory bounded independently of how many reports have already been loaded.

```bash
# Serve JSON reports in the current directory
api-sentinel --dashboard

# Or choose a report directory and port
api-sentinel --dashboard ./sentinel-reports --dashboard-port 8765
```

Open `http://127.0.0.1:8765/` on the same device. Keep the process running while using
the dashboard; stop it with Ctrl+C. The displayed cards contain aggregate counts and
short finding labels only—not response bodies, evidence, tokens, query strings, or
resource identifiers. Use **Load more reports** to fetch later pages. The dashboard does
not run scans or modify report files.

## CI and compatibility

The GitLab and GitHub examples use `examples/ci/create_identities.py` to serialize masked/protected
secret environment variables into a temporary JSON file. The helper uses JSON escaping, writes
with owner-only permissions on POSIX systems, and never prints secret values. The GitLab job is
restricted to protected refs. These examples still need to be run on actual hosted pipelines before
claiming provider-level integration verification.

`.github/workflows/compatibility.yml` defines Python 3.9–3.13 jobs on Ubuntu and macOS. A local
Python 3.9 grammar parse is included in the unit suite, but it does not replace running the workflow
on each interpreter and operating system.

Not implemented yet, and not claimed anywhere else in this document:

- Neighbour probing of IDs and broad enumeration. API Sentinel deliberately does not guess or enumerate identifiers.
- Semantic evaluation of PDF, image, archive and Office file contents.
- Endpoint-level coverage inferred from live traffic or runtime instrumentation; current coverage reports only configured identity/resource pairs and recorded requests.
- Independent verification across Windows and macOS.

## License

MIT. See `LICENSE`.
