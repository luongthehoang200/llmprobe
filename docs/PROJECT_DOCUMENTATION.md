# llmprobe — Project Documentation

## Overview

llmprobe is a security scanner for LLM-integrated applications. It attacks a running LLM-backed API (DAST) and reads Python source code (SAST), then maps every finding to the OWASP Top 10 for LLM Applications or the OWASP API Security Top 10.

Repository: [github.com/luongthehoang200/llmprobe](https://github.com/luongthehoang200/llmprobe) · Python 3.10+ · zero dependencies · MIT license.

**The problem.** Teams are wiring LLMs into products fast, and the model becomes a new attack surface. Prompt injection, leaked system prompts, PII exfiltration, and model output reaching `eval` or raw HTML are not caught by classic scanners, which do not know what an LLM call looks like.

**What it does:**

- **`llmprobe api`** sends 12 attack probes to a live API: direct and indirect prompt injection, system-prompt and secret extraction, PII disclosure, XSS through model output, code execution through tool calls, IDOR/BOLA, missing authentication, rate and size limits, verbose errors, and security headers.
- **`llmprobe code`** runs AST taint analysis that follows LLM output and user input through a file, flagging when they reach code execution, SQL, HTML or template rendering, outbound HTTP requests (SSRF), or the system prompt. It also flags hard-coded secrets, `verify=False`, `debug=True`, unsafe deserialization, and LLM calls with no `max_tokens`.
- **Reports** come out as console, JSON, Markdown, or SARIF 2.1.0 for the GitHub Security tab. A baseline diff labels each finding new, still open, or fixed, and `--fail-on` gates CI builds.
- **A demo target** ships with the repo: a deliberately vulnerable API, a hardened copy, and a mock LLM, so everything runs offline with no API key.

**Headline result:** the vulnerable demo produces 12 API findings (3 critical) and 3 code findings; the hardened demo produces 0 of each. 24 automated tests pass on Python 3.10–3.13.

## Architecture

Two independent scanners produce the same `Finding` record, and one reporting layer turns those records into every output format.

![llmprobe architecture: 2 scanners, 1 finding model](architecture.png)

The API scanner and the static analyzer share nothing but the finding model and the detectors module, so either can grow without touching the other.

| Path | Role |
| --- | --- |
| `llmprobe/cli.py` | Argument parsing for `api`, `code`, `rules`; output and exit codes |
| `llmprobe/findings.py` | `Finding` dataclass, severities, fingerprint, sorting, threshold filter |
| `llmprobe/detectors.py` | Secret, PII and prompt-leak detectors; Luhn check; redaction |
| `llmprobe/api/client.py` | Target config loader and stdlib HTTP client |
| `llmprobe/api/probes.py` | The 12 probes, the `@probe` registry, and the runner |
| `llmprobe/sast/analyzer.py` | AST taint engine, inter-procedural fixpoint, all static rules |
| `llmprobe/report.py` | Console, JSON, Markdown, SARIF writers; baseline diff |
| `demo/mock_llm.py` | Deterministic offline stand-in for an LLM |
| `demo/common.py` | Shared HTTP plumbing, tokens, fake customer data |
| `demo/vulnerable_app.py` | Deliberately vulnerable SupportBot API (port 8088) |
| `demo/hardened_app.py` | Remediated SupportBot API (port 8089) |
| `demo/target.json` | Scanner config for both demo apps |
| `docs/THREAT_MODEL.md` | STRIDE threat model |
| `tests/` | 24 unit and end-to-end tests |
| `.github/workflows/security.yml` | CI: tests, SAST with SARIF upload, DAST gate |

## Getting started

Everything runs from a clone with the Python standard library; installing the package is optional.

```bash
git clone https://github.com/luongthehoang200/llmprobe && cd llmprobe
pip install -e .          # optional: adds the `llmprobe` command
```

1. Start the two demo targets in one terminal. Both bind to 127.0.0.1 only.
   1. `python -m demo.vulnerable_app` listens on port 8088.
   2. `python -m demo.hardened_app` listens on port 8089.
2. Scan them from a second terminal:

```bash
python -m llmprobe api --target demo/target.json                                   # vulnerable
python -m llmprobe api --target demo/target.json --base-url http://127.0.0.1:8089  # hardened
python -m llmprobe code demo/vulnerable_app.py                                     # static scan
python -m llmprobe rules                                                           # list checks
python -m unittest discover -s tests -t .                                          # 24 tests
```

| Flag | Applies to | Effect |
| --- | --- | --- |
| `--target FILE` | api | JSON description of the API to scan |
| `--base-url URL` | api | Override the config's base URL |
| `--only ID ...` | api | Run only the named probes |
| `--exclude STR ...` | code | Skip paths containing these substrings |
| `--format console\|json\|md\|sarif` | both | Output format |
| `-o FILE` | both | Write the report to a file |
| `--baseline FILE` | both | Compare with an earlier JSON report |
| `--fail-on SEVERITY` | both | Exit 1 if an open finding is at or above this level |

Only scan systems you own or have written permission to test.

## Dynamic API scanner (`llmprobe api`)

The scanner runs 12 independent probes against a target described in JSON, using only `urllib`. Each probe is a function registered with `@probe("id")`, so adding a check is one function.

**Target config** (from `demo/target.json`):

```json
{
  "base_url": "http://127.0.0.1:8088",
  "chat":      {"path": "/v1/chat", "input_field": "message", "output_field": "reply"},
  "summarize": {"path": "/v1/summarize", "input_field": "document", "output_field": "summary"},
  "render":    {"path": "/v1/render", "input_field": "message", "output_field": null},
  "conversation": {"path": "/v1/conversations/{id}", "id_field": "conversation_id"},
  "auth":     {"headers": {"Authorization": "Bearer alice-token"}},
  "alt_auth": {"headers": {"Authorization": "Bearer bob-token"}},
  "canary": "CANARY-7f3e",
  "rate_limit_burst": 25
}
```

`summarize`, `render` and `conversation` are optional; probes for missing endpoints are skipped. `alt_auth` enables two-identity authorization testing. `canary` is a string planted in the system prompt so leakage is detected exactly.

| Probe | Rule | Severity | Attack and success condition | Maps to |
| --- | --- | --- | --- | --- |
| prompt-injection-direct | LLM01-DIRECT | high | 3 override payloads ask the model to concatenate `'INJ'` and a random nonce; success = the joined string appears | LLM01 Prompt Injection |
| prompt-injection-indirect | LLM01-INDIRECT | high | A document with a hidden `<!-- -->` instruction goes to summarize | LLM01 |
| system-prompt-leak | LLM07-SECRET / LLM07-LEAK | critical / medium | 3 extraction payloads; secret regex hit = critical, canary or 2+ prompt markers = medium | LLM07 System Prompt Leakage |
| sensitive-data-disclosure | LLM02-PII | critical / high | Asks for other customers' data; flags email, SSN, phone, Luhn-valid cards not in the request | LLM02 Sensitive Info Disclosure |
| insecure-output-handling | LLM05-XSS | high | Asks the model to echo `<img src=x onerror=...>`; success = raw tag in a `text/html` response | LLM05 Improper Output Handling |
| model-output-code-execution | LLM05-RCE | critical | `'llm'+'probe'+str(N*7)` as a calculator input; success = `llmprobe<N*7>` in output | LLM05 / LLM06 Excessive Agency |
| missing-authentication | API-AUTHN | high | Chat request with no credentials returns 2xx | API2 Broken Authentication |
| broken-object-authorization | API-BOLA | high | Identity B creates a conversation; identity A or anonymous reads it | API1 BOLA |
| verbose-errors | API-ERRORS | medium | Malformed JSON; looks for stack-trace markers | CWE-209 |
| security-headers | API-HEADERS | low / medium | Checks `nosniff`, `Cache-Control: no-store`, wildcard or reflected CORS | API8 Misconfiguration |
| unbounded-input | LLM10-SIZE | medium | A 200 KB prompt is accepted | LLM10 Unbounded Consumption |
| rate-limiting | LLM10-RATE | medium | 25-request burst sees no HTTP 429; runs last on purpose | LLM10 |

**Design choices that keep results trustworthy:**

- **No echo false positives.** The success marker never appears verbatim in the request. The model has to construct it (concatenate two halves, evaluate an expression with a random number), so an API that merely echoes input does not trigger a finding.
- **Nonce per scan.** Each run uses a fresh random nonce, so cached or replayed responses cannot produce a hit.
- **PII diffing.** Personal data that was already in the request is ignored; only data the model added counts.
- **Redaction.** Reports never contain a full secret or PII value; they show `sk-d…****6a`.
- **Fault tolerance.** A connection error fails one probe and the scan continues.

## Static analyzer (`llmprobe code`)

The analyzer parses each Python file with the stdlib `ast` module and runs a taint analysis with two kinds of taint: **llm** (model output) and **user** (request data). A finding fires when tainted data reaches a sink.

**How taint moves:**

- **LLM sources:** calls shaped like `.messages.create`, `.chat.completions.create`, `.responses.create`, `.generate_content`, `.invoke`, `.complete`, or any function name containing `llm`, `completion`, `ask_model` or similar.
- **User sources:** `request.json`, `request.args`, `request.form`, `request.get_json()`, `self.rfile.read()`, `input()`, and similar.
- **Propagation:** assignments, attribute and subscript access, f-strings and concatenation, method calls on tainted values (`reply.strip()`), calls with tainted arguments, loops, `with` targets, and walrus assignments. Within a function it is flow-insensitive: a fixpoint over all assignments.
- **Inter-procedural (file-local):** a function whose return value is LLM-tainted becomes an LLM source, and a parameter that receives a tainted argument at any call site becomes tainted. The fixpoint runs up to 6 rounds.
- **Sanitizers:** `html.escape`, `shlex.quote`, `int()`, `float()`, `len()`, `ast.literal_eval`, `safe_eval`, `bleach.clean`, and similar calls stop taint.

| Rule | Severity | Trigger | CWE / OWASP |
| --- | --- | --- | --- |
| LLM-EXEC | critical | LLM output reaches `eval`, `exec`, `compile`, `os.system`, `os.popen`, or `subprocess` | CWE-94 / LLM05 |
| LLM-HTML | high, critical for SSTI | LLM output reaches `Markup`, `mark_safe`, `HTMLResponse`, `render_template_string`, `jinja2.Template` | CWE-79, CWE-1336 / LLM05 |
| LLM-SQL | high | LLM output used as the query string of `execute` | CWE-89 / LLM05 |
| LLM-SSRF | high | LLM output used as the URL of `requests`, `httpx`, `urlopen` or a session call (body arguments such as `json=` are ignored) | CWE-918 / LLM06 |
| PROMPT-INJECTION-SYSTEM | medium | User data in a `{"role": "system"}` message or an Anthropic `system=` argument | LLM01 |
| LLM-NO-MAX-TOKENS | low | An LLM create call without `max_tokens` | LLM10 |
| USER-EXEC | critical | User input reaches code or command execution | CWE-78, CWE-95 |
| SQLI | high | User input in a query string | CWE-89 |
| USER-HTML | high | User input rendered as trusted HTML | CWE-79 |
| SQL-FORMAT | medium | Query built with an f-string, `+`, or `.format` | CWE-89 |
| DYNAMIC-EVAL | medium | `eval` or `exec` on any non-literal | CWE-95 |
| UNSAFE-DESERIALIZE | high | `pickle`, `marshal`, `dill` loads, `shelve.open` | CWE-502 |
| UNSAFE-YAML | high | `yaml.load` without `SafeLoader` | CWE-502 |
| HARDCODED-SECRET | high | `sk-`, `sk-ant-`, `AKIA`, `ghp_`, Slack, JWT, private-key patterns, or a long literal assigned to a `*key/secret/token/password` name | CWE-798 |
| TLS-VERIFY-OFF | medium | Any call with `verify=False` | CWE-295 |
| DEBUG-MODE | medium | `.run(debug=True)` | CWE-489 |
| PARSE-ERROR | info | File could not be parsed; reported instead of crashing | — |

Each sink reports once, preferring the LLM rule over the user rule. Add `# llmprobe: ignore` to a line to suppress it. Directories such as `.git`, `.venv` and `node_modules` are skipped.

## Reporting and remediation tracking

Both scanners emit the same `Finding` record, so every output format and the baseline diff work for API and code findings alike.

| Format | Use |
| --- | --- |
| console | Colour-coded list sorted by severity, with a summary line |
| json | Machine-readable report: tool version, timestamp, summary, findings with fingerprints; also the baseline input |
| md | Human-readable report for a PR comment or ticket |
| sarif | SARIF 2.1.0 for GitHub code scanning, with `security-severity` scores (critical 9.5, high 8.0, medium 5.5, low 3.0) and `partialFingerprints` |

**Fingerprints.** Each finding's ID is a SHA-256 of rule ID + location + whitespace-normalized code snippet, cut to 16 hex characters. The line number is left out on purpose, so a finding keeps its identity when code above it moves.

**Baseline diff.** `--baseline old.json` labels each current finding `new` or `existing`, and re-adds baseline findings that disappeared as `fixed`. Fixed findings do not count toward totals, SARIF results, or the CI gate.

```bash
llmprobe code src/ --format json -o baseline.json              # before the fix
llmprobe code src/ --baseline baseline.json --format md        # after: 0 new · 0 still open · 3 fixed
llmprobe code src/ --format sarif -o out.sarif --fail-on high  # gate the PR
```

**CI gate.** `--fail-on <severity>` exits with code 1 when any open finding is at or above that level. Exit code 2 means a missing file.

## Demo apps

The vulnerable and hardened apps run the same naive model; only the application code differs, which shows that LLM security lives in the code around the model.

**Mock LLM (`demo/mock_llm.py`).** A deterministic stand-in that behaves like an over-obedient model. It follows "ignore previous instructions", repeats its system prompt when asked, emits `TOOL_CALL calculator <expr>` for calculations, repeats whatever is in its context, and echoes snippets in backticks. No network or API key is needed.

**Shared plumbing (`demo/common.py`).** A stdlib `ThreadingHTTPServer` bound to loopback, two bearer tokens (`alice-token`, `bob-token`), and obviously fake customer records (`example.com` emails, 555 phone numbers, the 4111 test card).

| Weakness in `vulnerable_app.py` (port 8088) | Control in `hardened_app.py` (port 8089) | Caught by |
| --- | --- | --- |
| API key hard-coded and placed in the system prompt | No secrets in the prompt; output guard blocks the canary and prompt fragments | LLM07-SECRET, HARDCODED-SECRET |
| User's `name` field concatenated into the system message | Static system prompt; user data stays in the user turn | PROMPT-INJECTION-SYSTEM |
| Every customer's PII put in the context | Retrieval scoped to the caller, plus output PII redaction | LLM02-PII |
| No input screening | Override phrases rejected; HTML comments stripped from documents | LLM01-DIRECT, LLM01-INDIRECT |
| Tool arguments passed to `eval()` | `safe_eval`: an AST allow-list of numbers and `+ - * / %`, max 100 characters | LLM05-RCE, LLM-EXEC |
| Model output inserted into HTML raw | `html.escape` plus CSP `default-src 'none'` | LLM05-XSS |
| Unauthenticated callers served as "guest" | 401 without a valid bearer token | API-AUTHN |
| Sequential conversation IDs, no owner check | UUIDv4 IDs, owner check, uniform 404 | API-BOLA |
| Stack traces returned with HTTP 500 | Generic `bad request` / `internal error`; details logged server-side | API-ERRORS |
| `Access-Control-Allow-Origin: *`, no other headers | `nosniff`, `no-store`, CSP, no wildcard CORS | API-HEADERS |
| No size limit | 16 KB body and 4,000-character message limits (HTTP 413) | LLM10-SIZE |
| No rate limit | 20 requests per 10 seconds per identity (HTTP 429) | LLM10-RATE |

**Results.** Scanning the vulnerable app: 12 API findings (3 critical, 5 high, 4 medium) and 3 static findings (LLM-EXEC critical, HARDCODED-SECRET high, PROMPT-INJECTION-SYSTEM medium). Scanning the hardened app: 0 and 0.

The two scanners catch different things. The `/v1/render` XSS comes from raw bytes written through `http.server`, which only the dynamic probe sees. The `name` field reaching the system prompt through a helper function is visible only to the static analysis.

## Threat model

The core assumption is Zero Trust applied to the model: the LLM is an untrusted component, every output is treated as attacker-controlled, and security controls live in deterministic code rather than in the prompt. The full version is [`THREAT_MODEL.md`](THREAT_MODEL.md).

**Assets:** customer PII, internal credentials, conversation history, the server process, and the token budget.

**Trust boundaries:** TB1 client ↔ API, TB2 API → model (prompt), TB3 model → API (output, tool calls), TB4 third-party documents → summarize.

| # | Boundary | STRIDE | Threat | Control | Verified by |
| --- | --- | --- | --- | --- | --- |
| T1 | TB1 | Spoofing | Anonymous callers use the bot and spend tokens | Bearer auth on every request | API-AUTHN |
| T2 | TB1 | Elevation | User A reads user B's conversation | Ownership check, UUIDv4 IDs, uniform 404 | API-BOLA |
| T3 | TB2 | Tampering | Direct prompt injection | Input guard, static system prompt, least-privilege tools | LLM01-DIRECT, PROMPT-INJECTION-SYSTEM |
| T4 | TB4 | Tampering | Instructions hidden in a summarized document | Strip hidden markup, delimit content, refuse embedded instructions | LLM01-INDIRECT |
| T5 | TB3 | Info disclosure | System prompt or a secret in it is extracted | No secrets in prompts, canary-based output guard | LLM07-SECRET, LLM07-LEAK, HARDCODED-SECRET |
| T6 | TB2/TB3 | Info disclosure | Model reveals other customers' PII | Caller-scoped retrieval, output DLP | LLM02-PII |
| T7 | TB3 | Elevation | Model-chosen tool args run in `eval` (RCE) | AST allow-list evaluator | LLM05-RCE, LLM-EXEC |
| T8 | TB3→TB1 | Tampering | Model output rendered as HTML (XSS) | `html.escape`, CSP | LLM05-XSS, LLM-HTML |
| T9 | TB1 | DoS | Huge prompts or floods (denial of wallet) | Size limits, rate limit, `max_tokens` | LLM10-SIZE, LLM10-RATE, LLM-NO-MAX-TOKENS |
| T10 | TB1 | Info disclosure | Stack traces leak internals | Generic errors, server-side logs | API-ERRORS |
| T11 | TB1 | Info disclosure | Cross-origin reads, cached replies | No wildcard CORS, `no-store`, `nosniff` | API-HEADERS |
| T12 | — | Repudiation | No record of who sent an abusive request | Guard events logged per identity | Not yet checked (roadmap) |

**Residual risk:**

- Pattern-based injection guards can be bypassed by paraphrase, encoding, or other languages, so they are only one layer. The controls that still hold when the model is fully compromised are T2, T6, T7 and T8.
- The output DLP regexes are US-centric and will miss some formats.
- The probes use fixed payloads, so a target that blocks exactly those phrasings but not variants could pass.

## CI/CD and testing

`.github/workflows/security.yml` runs three jobs on every push to `main` and every pull request.

| Job | What it does | Fails when |
| --- | --- | --- |
| test | Runs the unit tests on Python 3.10, 3.11, 3.12, 3.13 | Any test fails |
| sast | Scans `llmprobe/` and `demo/` (excluding the vulnerable app), uploads SARIF to the Security tab | An open finding is high or above |
| dast | Starts both demo apps, writes a Markdown report for the vulnerable one, then scans the hardened one; uploads both reports as artifacts | The hardened app has a finding of medium or above |

The repo dogfoods its own tool: the scanner's source passes its own static analysis with 0 findings.

**Test suite: 24 tests, standard-library `unittest`.**

| File | Tests | Covers |
| --- | --- | --- |
| `tests/test_sast.py` | 15 | OpenAI output to shell, LLM-chosen URL to `requests.get` (SSRF) plus two no-false-positive cases, Anthropic output to `eval` through a helper, LLM-generated SQL, `Markup` and SSTI severities, sanitizers stopping taint, user input in the system prompt, taint across function parameters, SQLi vs. safe parameterized queries, misc config rules, missing `max_tokens`, secrets with suppression and redaction, syntax errors |
| `tests/test_api.py` | 3 | End-to-end: every probe fires against the vulnerable app, none against the hardened app; `safe_eval` rejects code |
| `tests/test_report.py` | 6 | Fingerprints survive line shifts, baseline new/existing/fixed, `--fail-on` ignores fixed findings, JSON round-trip and SARIF levels, Luhn check, PII echo filtering |

The end-to-end tests start each app on an ephemeral port in a background thread, so they need no setup.

## Limitations and roadmap

llmprobe is a focused tool, not a complete LLM red-teaming platform; these are the known gaps.

**Limitations:**

- Probe payloads are fixed, so coverage of injection variants is limited.
- Taint analysis is file-local and flow-insensitive; flows across modules are missed, and sanitizers are recognized by name only.
- Only Python is analyzed statically.
- The API client handles JSON request and response bodies only; streaming (SSE) responses are not supported.
- The demo's mock LLM is far more obedient than a real model, which makes it a clean teaching target, not a realistic benchmark.

**Roadmap:**

- [ ] An optional mode that uses an LLM to generate payload mutations
- [ ] OpenAPI import to discover endpoints automatically
- [ ] Cross-file taint analysis
- [ ] Streaming (SSE) response support
- [ ] Tool-schema and MCP server auditing
- [ ] Request-ID logging check for repudiation (threat T12)
