"""Command-line interface.

    llmprobe api   --target target.json   [--format md|json|sarif] [-o FILE] [--baseline old.json] [--fail-on high]
    llmprobe code  PATH [PATH ...]         [same output options]
    llmprobe rules
"""
from __future__ import annotations

import argparse
import sys

from . import __version__, report
from .findings import SEVERITIES, at_or_above


def _add_output_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=["console", "json", "md", "sarif"], default="console")
    p.add_argument("-o", "--output", help="write report to file (default: stdout)")
    p.add_argument("--baseline", help="previous JSON report; marks findings new/existing/fixed")
    p.add_argument("--fail-on", choices=SEVERITIES, default=None,
                   help="exit 1 if any open finding is at or above this severity (for CI)")
    p.add_argument("--no-color", action="store_true")


def _emit(findings, meta, args) -> int:
    if args.baseline:
        findings = report.diff_baseline(findings, report.load_json(args.baseline))
    if args.format == "console" and not args.output:
        report.print_console(findings, meta, color=not args.no_color and sys.stdout.isatty())
    else:
        fmt = "json" if args.format == "console" else args.format
        text = {"json": report.to_json, "md": report.to_markdown, "sarif": report.to_sarif}[fmt](findings, meta)
        if args.output:
            with open(args.output, "w") as fh:
                fh.write(text + "\n")
            print(f"[+] wrote {fmt} report to {args.output} ({report.summary(findings)['total']} open findings)",
                  file=sys.stderr)
        else:
            print(text)
    if args.fail_on and at_or_above(findings, args.fail_on):
        print(f"[!] failing: findings at or above '{args.fail_on}'", file=sys.stderr)
        return 1
    return 0


def cmd_api(args) -> int:
    from .api.client import Target
    from .api.probes import run_probes

    target = Target.load(args.target)
    if args.base_url:
        target.base_url = args.base_url.rstrip("/")
    log = (lambda m: print(m, file=sys.stderr)) if not args.quiet else (lambda m: None)
    log(f"[+] scanning {target.base_url}")
    findings, meta = run_probes(target, only=args.only, log=log)
    meta.update(mode="api", target=target.base_url)
    return _emit(findings, meta, args)


def cmd_code(args) -> int:
    from .sast.analyzer import analyze_paths

    findings, meta = analyze_paths(args.paths, exclude=args.exclude)
    meta.update(mode="code", paths=args.paths)
    print(f"[+] scanned {meta['files_scanned']} Python file(s)", file=sys.stderr)
    return _emit(findings, meta, args)


def cmd_rules(_args) -> int:
    from .api.probes import PROBES

    print("API probes:")
    for pid, _fn in PROBES:
        print(f"  {pid}")
    print("\nStatic rules: LLM-EXEC, LLM-SQL, LLM-HTML, LLM-SSRF, PROMPT-INJECTION-SYSTEM, LLM-NO-MAX-TOKENS, USER-EXEC,")
    print("  SQLI, SQL-FORMAT, USER-HTML, DYNAMIC-EVAL, UNSAFE-DESERIALIZE, UNSAFE-YAML, TLS-VERIFY-OFF,")
    print("  DEBUG-MODE, HARDCODED-SECRET")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="llmprobe", description="Security testing for LLM-integrated APIs and code")
    ap.add_argument("--version", action="version", version=f"llmprobe {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("api", help="dynamically probe a running LLM API (DAST)")
    a.add_argument("--target", required=True, help="target JSON config (see demo/target.json)")
    a.add_argument("--base-url", help="override base_url from the config")
    a.add_argument("--only", nargs="+", metavar="PROBE", help="run only these probe ids")
    a.add_argument("-q", "--quiet", action="store_true")
    _add_output_opts(a)
    a.set_defaults(fn=cmd_api)

    c = sub.add_parser("code", help="statically analyze Python LLM-integration code (SAST)")
    c.add_argument("paths", nargs="+")
    c.add_argument("--exclude", nargs="*", default=[], help="path substrings to skip")
    _add_output_opts(c)
    c.set_defaults(fn=cmd_code)

    r = sub.add_parser("rules", help="list probes and rules")
    r.set_defaults(fn=cmd_rules)

    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
