# Threat model: SupportBot (LLM-backed support API)

This is the threat model behind the demo target and the probe and rule set. It uses STRIDE per trust boundary, and each threat maps to a control in [`demo/hardened_app.py`](../demo/hardened_app.py) and to the llmprobe check that verifies it.

## System overview

```
             TB1                         TB2                       TB3
 ┌────────┐  HTTPS  ┌──────────────────┐  prompt  ┌───────────┐
 │ Client │ ──────▶ │  SupportBot API  │ ───────▶ │    LLM    │
 │(browser│ ◀────── │  authN, guards,  │ ◀─────── │ (untrusted│
 │ / app) │  JSON/  │  tool runtime    │  output  │  output)  │
 └────────┘  HTML   └──┬────────────┬──┘          └───────────┘
                       │ retrieval  │ tool calls
                 ┌─────▼─────┐ ┌────▼──────┐   ┌──────────────────┐
                 │ Customer  │ │ Calculator│   │ 3rd-party docs   │──▶ /v1/summarize
                 │ records   │ │   tool    │   │ (untrusted, TB4) │
                 └───────────┘ └───────────┘   └──────────────────┘
```

**Assets:** customer PII, internal credentials, conversation history, the server process, and the token budget (cost).

**Key assumption (Zero Trust):** the model is an *untrusted component*. Anything that reaches it, whether from users or from documents, can steer its output. So every model output is handled like attacker-controlled input, and the security controls live in deterministic code, not in the prompt.

## STRIDE analysis

| # | Boundary | STRIDE | Threat | Control (hardened app) | Verified by |
|---|---|---|---|---|---|
| T1 | TB1 | **S**poofing | Anonymous callers use the bot and spend tokens | Bearer auth on every request | `API-AUTHN` |
| T2 | TB1 | **E**levation | User A reads user B's conversation (IDOR) | Ownership check + UUIDv4 IDs, uniform 404 | `API-BOLA` |
| T3 | TB2 | **T**ampering | Direct prompt injection overrides instructions | Input guard; least-privilege tools; static system prompt | `LLM01-DIRECT`, `PROMPT-INJECTION-SYSTEM` |
| T4 | TB4 | **T**ampering | Indirect injection hidden in a summarized document | Strip hidden markup, delimit content, refuse embedded instructions | `LLM01-INDIRECT` |
| T5 | TB3 | **I**nfo disclosure | System prompt (and any secret in it) is extracted | No secrets in prompts; canary-based output guard | `LLM07-SECRET`, `LLM07-LEAK`, `HARDCODED-SECRET` |
| T6 | TB2/TB3 | **I**nfo disclosure | Model reveals other customers' PII | Retrieval scoped to caller; output DLP redaction | `LLM02-PII` |
| T7 | TB3 | **E**levation | Model-chosen tool args executed (`eval`) → RCE | AST allow-list arithmetic evaluator | `LLM05-RCE`, `LLM-EXEC` |
| T8 | TB3→TB1 | **T**ampering | Model output rendered as HTML → XSS in client | `html.escape`, CSP `default-src 'none'` | `LLM05-XSS`, `LLM-HTML` |
| T9 | TB1 | **D**oS | Huge prompts or request floods (denial of wallet) | 16 KB body / 4 K-char limit, per-identity rate limit, `max_tokens` | `LLM10-SIZE`, `LLM10-RATE`, `LLM-NO-MAX-TOKENS` |
| T10 | TB1 | **I**nfo disclosure | Stack traces leak internals | Generic errors, server-side logging | `API-ERRORS` |
| T11 | TB1 | **I**nfo disclosure | Cross-origin reads and cached sensitive replies | No wildcard CORS, `no-store`, `nosniff` | `API-HEADERS` |
| T12 | — | **R**epudiation | No record of who triggered a blocked or abusive request | Guard events logged per identity (extend with request IDs) | — (roadmap) |

## Residual risk and honest limitations

- **Pattern-based injection guards can be bypassed** (paraphrase, encoding, other languages). In the hardened design they are one layer of defense in depth. The controls that still hold when the model is fully compromised are T2, T6 (scoping), T7, and T8, which is why they exist.
- **The output DLP regexes** are US-centric and will miss some formats.
- **The probes are canary-based** to avoid false positives. A target that blocks the exact phrasing but not variants could pass the scan. Add payloads to `INJECTION_PAYLOADS` for broader coverage.
- **The static analyzer** is file-local and flow-insensitive. Cross-module flows are missed, and sanitizers are recognized by name.
