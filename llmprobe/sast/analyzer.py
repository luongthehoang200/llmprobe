"""Static analysis for Python code that integrates LLMs.

Lightweight, dependency-free taint analysis over the stdlib `ast`:

* Sources
  - "llm":  results of LLM client calls (OpenAI/Anthropic/LangChain/Gemini-style
            APIs, or helper functions whose return value is LLM-tainted —
            detected inter-procedurally within the file).
  - "user": request bodies/params (Flask/FastAPI/Django/http.server) and input().
* Propagation: assignments, attribute/subscript access, string building,
  method calls on tainted values, and calls with tainted arguments.
  Flow-insensitive within a function (a fixpoint over all assignments).
* Sanitizers: html.escape, shlex.quote, int(), ast.literal_eval, safe_eval, ...
* Sinks: eval/exec/os.system/subprocess, SQL execute, HTML/template rendering,
  system-prompt construction, plus non-taint checks (secrets, verify=False,
  debug=True, unsafe deserialization, missing max_tokens).

Suppress a finding with a trailing `# llmprobe: ignore` comment.
"""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from typing import Iterable, Iterator, Optional

from ..detectors import SECRET_PATTERNS, redact
from ..findings import Finding

LLM_CALL_DOTTED = re.compile(r"(?:^|\.)(?:messages|chat\.completions|completions|responses)\.(?:create|stream|parse)$")
LLM_CALL_LAST = {"generate_content", "invoke", "ainvoke", "complete", "acomplete", "chat_completion"}
LLM_NAME_HINT = re.compile(r"llm|completion|ask_model|call_model|query_model|model_reply", re.I)

USER_ATTRS = {"request.json", "request.args", "request.form", "request.values", "request.data",
              "request.body", "request.GET", "request.POST", "request.query_params", "request.files"}
USER_CALLS = {"input", "request.get_json", "request.json", "request.body", "request.form",
              "sys.stdin.read", "self.rfile.read"}

SANITIZERS = {"escape", "quote", "clean", "int", "float", "bool", "len", "literal_eval", "safe_eval",
              "bleach.clean", "redact", "sanitize", "validate", "hash", "sha256", "hexdigest"}

EXEC_SINKS = {"eval", "exec", "compile", "os.system", "os.popen", "subprocess.run", "subprocess.call",
              "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
              "subprocess.getoutput", "subprocess.getstatusoutput"}
SQL_SINK_LAST = {"execute", "executemany", "executescript", "raw"}
HTML_SINKS = {"Markup": "high", "markupsafe.Markup": "high", "mark_safe": "high", "HTMLResponse": "high",
              "render_template_string": "critical", "jinja2.Template": "critical", "Template": "critical"}
HTTP_SINKS = {f"{m}.{v}" for m in ("requests", "httpx", "session", "client")
              for v in ("get", "post", "put", "patch", "delete", "head", "request", "stream")}
HTTP_SINKS |= {"urlopen", "urllib.request.urlopen", "urllib.request.Request", "aiohttp.request"}
DESERIALIZE = {"pickle.loads", "pickle.load", "marshal.loads", "dill.loads", "shelve.open"}

SECRET_NAME = re.compile(r"(api[_-]?key|secret|token|passw(or)?d|private[_-]?key)", re.I)
IGNORE_MARK = "llmprobe: ignore"
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist", ".tox", ".mypy_cache"}


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Subscript):
        return dotted(node.value)
    return ""


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _scope_walk(scope: ast.AST) -> Iterator[ast.AST]:
    """Walk a scope without descending into nested function/class definitions."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _target_names(t: ast.AST) -> list[str]:
    if isinstance(t, (ast.Name, ast.Attribute)):
        return [dotted(t)]
    if isinstance(t, (ast.Tuple, ast.List)):
        return [n for e in t.elts for n in _target_names(e)]
    if isinstance(t, ast.Starred):
        return _target_names(t.value)
    if isinstance(t, ast.Subscript):  # d["k"] = tainted -> taint d
        return [dotted(t.value)]
    return []


@dataclass
class Taint:
    llm_fns: set
    llm: set
    user: set

    def is_llm_source(self, call: ast.Call) -> bool:
        name = dotted(call.func)
        last = _last(name)
        return bool(LLM_CALL_DOTTED.search(name) or last in LLM_CALL_LAST
                    or LLM_NAME_HINT.search(last) or last in self.llm_fns)

    @staticmethod
    def is_user_source(node: ast.AST) -> bool:
        name = dotted(node)
        if isinstance(node, ast.Call):
            return name in USER_CALLS or name.endswith("rfile.read") or name in USER_ATTRS
        if isinstance(node, ast.Attribute):
            return name in USER_ATTRS
        return False

    def tainted(self, node: Optional[ast.AST], kind: str) -> bool:
        if node is None or isinstance(node, (ast.Constant, ast.Lambda)):
            return False
        names = self.llm if kind == "llm" else self.user
        if isinstance(node, (ast.Name, ast.Attribute)):
            if dotted(node) in names:
                return True
            if kind == "user" and self.is_user_source(node):
                return True
            return isinstance(node, ast.Attribute) and self.tainted(node.value, kind)
        if isinstance(node, ast.Call):
            if kind == "llm" and self.is_llm_source(node):
                return True
            if kind == "user" and self.is_user_source(node):
                return True
            fname = dotted(node.func)
            if _last(fname) in SANITIZERS or fname in SANITIZERS:
                return False
            if isinstance(node.func, ast.Attribute) and self.tainted(node.func.value, kind):
                return True
            return any(self.tainted(a, kind) for a in node.args) or \
                any(self.tainted(k.value, kind) for k in node.keywords)
        return any(self.tainted(c, kind) for c in ast.iter_child_nodes(node))


def _assignments(scope: ast.AST) -> list[tuple[list[str], ast.AST]]:
    out = []
    for n in _scope_walk(scope):
        if isinstance(n, ast.Assign):
            out.append(([x for t in n.targets for x in _target_names(t)], n.value))
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
            out.append((_target_names(n.target), n.value))
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            out.append((_target_names(n.target), n.iter))
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            out.append((_target_names(n.optional_vars), n.context_expr))
    return out


def _params(fn: ast.AST) -> list[str]:
    a = fn.args
    return [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs]


def _solve(scope: ast.AST, llm_fns: set, seeds: Optional[dict] = None) -> Taint:
    seeds = seeds or {}
    t = Taint(llm_fns=llm_fns, llm=set(seeds.get("llm", ())), user=set(seeds.get("user", ())))
    assigns = _assignments(scope)
    for _ in range(20):
        changed = False
        for targets, value in assigns:
            for kind, bucket in (("llm", t.llm), ("user", t.user)):
                if t.tainted(value, kind):
                    for name in targets:
                        if name and name not in bucket:
                            bucket.add(name)
                            changed = True
        if not changed:
            break
    return t


class FileAnalyzer:
    def __init__(self, path: str, source: str, display_path: Optional[str] = None):
        self.path = display_path or path
        self.source = source
        self.lines = source.splitlines()
        self.findings: list[Finding] = []

    # -- helpers -----------------------------------------------------------
    def _line(self, n: int) -> str:
        return self.lines[n - 1].strip() if 0 < n <= len(self.lines) else ""

    def add(self, node_or_line, rule_id, title, severity, category, evidence, remediation):
        line = node_or_line if isinstance(node_or_line, int) else getattr(node_or_line, "lineno", 0)
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        if IGNORE_MARK in text:
            return
        self.findings.append(Finding(rule_id=rule_id, title=title, severity=severity, category=category,
                                     location=self.path, line=line, snippet=self._line(line),
                                     evidence=evidence, remediation=remediation))

    # -- entry -------------------------------------------------------------
    def run(self) -> list[Finding]:
        try:
            tree = ast.parse(self.source, filename=self.path)
        except SyntaxError as e:
            self.add(e.lineno or 1, "PARSE-ERROR", "File could not be parsed", "info", "tooling",
                     str(e), "Fix the syntax error so the file can be analyzed.")
            return self.findings
        scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]

        # Inter-procedural (file-local) fixpoint:
        #   * functions whose return value is LLM output become LLM sources
        #   * parameters receiving tainted arguments at a call site become tainted
        fns = {s.name: s for s in scopes[1:]}
        llm_fns: set = set()
        seeds: dict = {id(s): {"llm": set(), "user": set()} for s in scopes}
        for _ in range(6):
            before = (len(llm_fns), sum(len(v["llm"]) + len(v["user"]) for v in seeds.values()))
            for s in scopes:
                taint = _solve(s, llm_fns, seeds[id(s)])
                for n in _scope_walk(s):
                    if isinstance(n, ast.Return) and s is not tree and taint.tainted(n.value, "llm"):
                        llm_fns.add(s.name)
                    if isinstance(n, ast.Call) and _last(dotted(n.func)) in fns:
                        callee = fns[_last(dotted(n.func))]
                        params = _params(callee)
                        if params and params[0] in ("self", "cls") and isinstance(n.func, ast.Attribute):
                            params = params[1:]
                        pairs = list(zip(params, n.args)) + [(k.arg, k.value) for k in n.keywords if k.arg]
                        for pname, arg in pairs:
                            for kind in ("llm", "user"):
                                if taint.tainted(arg, kind):
                                    seeds[id(callee)][kind].add(pname)
            after = (len(llm_fns), sum(len(v["llm"]) + len(v["user"]) for v in seeds.values()))
            if after == before:
                break

        for s in scopes:
            taint = _solve(s, llm_fns, seeds[id(s)])
            for n in _scope_walk(s):
                if isinstance(n, ast.Call):
                    self._check_call(n, taint)
                elif isinstance(n, ast.Dict):
                    self._check_system_message(n, taint)
        self._check_secrets(tree)
        return self.findings

    # -- checks ------------------------------------------------------------
    def _check_call(self, call: ast.Call, t: Taint) -> None:
        name = dotted(call.func)
        last = _last(name)
        args = list(call.args) + [k.value for k in call.keywords if k.arg not in ("timeout", "check")]
        llm = any(t.tainted(a, "llm") for a in args)
        user = any(t.tainted(a, "user") for a in args)

        if name in EXEC_SINKS or (name.startswith("subprocess.") and last in {"run", "call", "Popen"}):
            if llm:
                self.add(call, "LLM-EXEC", f"LLM output reaches code/command execution ({name})", "critical",
                         "OWASP-LLM05 / CWE-94", f"model-controlled data flows into {name}()",
                         "Never execute model output. Parse it with a strict allow-list grammar, or run the "
                         "tool in an isolated sandbox with no credentials.")
            elif user:
                self.add(call, "USER-EXEC", f"User input reaches code/command execution ({name})", "critical",
                         "CWE-78 / CWE-95", f"request data flows into {name}()",
                         "Remove dynamic execution; use argument lists without shell=True.")
            elif name in ("eval", "exec") and call.args and not isinstance(call.args[0], ast.Constant):
                self.add(call, "DYNAMIC-EVAL", f"Dynamic {name}() on non-constant input", "medium", "CWE-95",
                         "argument is not a literal", "Replace with ast.literal_eval or explicit parsing.")

        if last in SQL_SINK_LAST and call.args:
            q = call.args[0]
            if t.tainted(q, "llm"):
                self.add(call, "LLM-SQL", "LLM-generated SQL is executed", "high", "OWASP-LLM05 / CWE-89",
                         "query text derives from model output",
                         "Have the model select from parameterized, pre-approved queries; run with a "
                         "read-only, least-privilege DB role.")
            elif t.tainted(q, "user"):
                self.add(call, "SQLI", "SQL injection: request data in query string", "high", "CWE-89",
                         "query built from request data", "Use parameterized queries.")
            elif isinstance(q, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(q, ast.Call) and _last(dotted(q.func)) == "format"):
                self.add(call, "SQL-FORMAT", "SQL query built with string formatting", "medium", "CWE-89",
                         "non-parameterized query construction", "Use parameterized queries.")

        html_sev = HTML_SINKS.get(name) or HTML_SINKS.get(last)
        if html_sev and (llm or user):
            src = "LLM output" if llm else "User input"
            ssti = html_sev == "critical"
            self.add(call, "LLM-HTML" if llm else "USER-HTML",
                     f"{src} rendered as {'a template (SSTI)' if ssti else 'trusted HTML (XSS)'} via {last}",
                     html_sev, "OWASP-LLM05 / " + ("CWE-1336" if ssti else "CWE-79"),
                     f"tainted data passed to {name}()",
                     "Escape output (html.escape / autoescaping templates) and sanitize Markdown with an "
                     "allow-list; never render model output as a template.")

        if name in HTTP_SINKS:
            # Only the destination matters: model text in a JSON body is not SSRF.
            pos = 1 if _last(name) == "request" and name != "urllib.request.Request" else 0
            url = next((k.value for k in call.keywords if k.arg == "url"),
                       call.args[pos] if len(call.args) > pos else None)
            if url is not None and t.tainted(url, "llm"):
                self.add(call, "LLM-SSRF", f"LLM output controls the destination of an HTTP request ({name})",
                         "high", "OWASP-LLM06 / CWE-918", f"model-controlled URL passed to {name}()",
                         "Treat model-chosen URLs as untrusted: resolve and check the host against an "
                         "allow-list, block private/link-local/metadata IPs (169.254.169.254), disable "
                         "redirects, and send no credentials or internal headers.")

        if name in DESERIALIZE:
            self.add(call, "UNSAFE-DESERIALIZE", f"Unsafe deserialization ({name})", "high", "CWE-502",
                     f"{name}() can execute code during load",
                     "Use JSON or a schema-validated format; never unpickle untrusted data or model artifacts.")
        if name in ("yaml.load", "yaml.load_all"):
            loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
            if loader is None or "Safe" not in dotted(loader):
                self.add(call, "UNSAFE-YAML", "yaml.load without SafeLoader", "high", "CWE-502",
                         "full YAML loader can construct arbitrary objects", "Use yaml.safe_load().")

        for kw in call.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self.add(call, "TLS-VERIFY-OFF", "TLS certificate verification disabled", "medium", "CWE-295",
                         f"{name}(verify=False)", "Remove verify=False; pin a CA bundle if needed.")
            if kw.arg == "debug" and last == "run" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self.add(call, "DEBUG-MODE", "Application started in debug mode", "medium", "CWE-489",
                         f"{name}(debug=True) exposes an interactive debugger / stack traces",
                         "Drive debug from an environment variable that defaults to off.")
            if kw.arg == "system" and t.tainted(kw.value, "user") and t.is_llm_source(call):
                self.add(call, "PROMPT-INJECTION-SYSTEM", "User input interpolated into system prompt", "medium",
                         "OWASP-LLM01: Prompt Injection", "request data placed in the privileged system field",
                         "Keep the system prompt static; pass user data in the user turn, clearly delimited.")

        if LLM_CALL_DOTTED.search(name):
            kws = {k.arg for k in call.keywords}
            if not kws & {"max_tokens", "max_output_tokens", "max_completion_tokens", None}:
                self.add(call, "LLM-NO-MAX-TOKENS", "LLM call without an output token cap", "low",
                         "OWASP-LLM10: Unbounded Consumption", f"{name}() has no max_tokens",
                         "Set max_tokens to bound latency and cost.")

    def _check_system_message(self, d: ast.Dict, t: Taint) -> None:
        pairs = {k.value: v for k, v in zip(d.keys, d.values) if isinstance(k, ast.Constant)}
        role = pairs.get("role")
        if isinstance(role, ast.Constant) and role.value in ("system", "developer"):
            content = pairs.get("content")
            if content is not None and t.tainted(content, "user"):
                self.add(d, "PROMPT-INJECTION-SYSTEM", "User input interpolated into system prompt", "medium",
                         "OWASP-LLM01: Prompt Injection", "request data placed in a system-role message",
                         "Keep the system prompt static; pass user data in the user turn, clearly delimited.")

    def _check_secrets(self, tree: ast.AST) -> None:
        seen: set = set()
        for i, line in enumerate(self.lines, 1):
            for kind, pat in SECRET_PATTERNS.items():
                m = pat.search(line)
                if m and i not in seen:
                    seen.add(i)
                    self.add(i, "HARDCODED-SECRET", f"Hard-coded credential ({kind})", "high", "CWE-798",
                             f"matched {kind}: {redact(m.group(0))}",
                             "Load secrets from a secret manager or environment; rotate this credential.")
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                for name in (x for t in n.targets for x in _target_names(t)):
                    v = n.value.value
                    if SECRET_NAME.search(name) and len(v) >= 12 and " " not in v and n.lineno not in seen:
                        seen.add(n.lineno)
                        self.add(n, "HARDCODED-SECRET", f"Hard-coded credential in '{name}'", "high", "CWE-798",
                                 f"string literal assigned to {name}: {redact(v)}",
                                 "Load secrets from a secret manager or environment; rotate this credential.")


def iter_python_files(paths: Iterable[str]) -> Iterator[str]:
    for p in paths:
        if os.path.isfile(p):
            if p.endswith(".py"):
                yield p
            continue
        for root, dirs, files in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for f in sorted(files):
                if f.endswith(".py"):
                    yield os.path.join(root, f)


def analyze_paths(paths: list[str], exclude: Optional[list[str]] = None) -> tuple[list[Finding], dict]:
    exclude = exclude or []
    findings: list[Finding] = []
    count = 0
    for f in iter_python_files(paths):
        rel = os.path.relpath(f)
        if any(part in rel for part in exclude):
            continue
        count += 1
        with open(f, encoding="utf-8", errors="replace") as fh:
            findings.extend(FileAnalyzer(f, fh.read(), display_path=rel).run())
    return findings, {"files_scanned": count}


def analyze_source(source: str, path: str = "<memory>") -> list[Finding]:
    return FileAnalyzer(path, source).run()
