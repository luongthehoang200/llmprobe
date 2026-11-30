"""Report writers (console, JSON, Markdown, SARIF) and baseline diffing for remediation tracking."""
from __future__ import annotations

import datetime as dt
import json
from collections import Counter

from . import __version__
from .findings import SEVERITIES, Finding, sort_findings

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "none"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
COLOR = {"critical": "\033[1;35m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def diff_baseline(current: list[Finding], baseline: list[Finding]) -> list[Finding]:
    """Mark findings new/existing and re-add baseline findings that disappeared as `fixed`."""
    base = {f.fingerprint: f for f in baseline}
    cur_fps = set()
    for f in current:
        f.status = "existing" if f.fingerprint in base else "new"
        cur_fps.add(f.fingerprint)
    fixed = []
    for fp, f in base.items():
        if fp not in cur_fps and f.status != "fixed":
            f.status = "fixed"
            fixed.append(f)
    return current + fixed


def summary(findings: list[Finding]) -> dict:
    active = [f for f in findings if f.status != "fixed"]
    c = Counter(f.severity for f in active)
    s = {"total": len(active), "by_severity": {k: c.get(k, 0) for k in reversed(SEVERITIES)}}
    st = Counter(f.status for f in findings)
    if st.get("new") or st.get("existing") or st.get("fixed"):
        s["remediation"] = {"new": st.get("new", 0), "existing": st.get("existing", 0), "fixed": st.get("fixed", 0)}
    return s


def to_json(findings: list[Finding], meta: dict) -> str:
    return json.dumps({
        "tool": "llmprobe", "version": __version__,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "meta": meta, "summary": summary(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }, indent=2)


def load_json(path: str) -> list[Finding]:
    with open(path) as fh:
        return [Finding.from_dict(d) for d in json.load(fh)["findings"]]


def to_markdown(findings: list[Finding], meta: dict) -> str:
    s = summary(findings)
    out = ["# llmprobe security report", ""]
    out.append(f"_Mode: {meta.get('mode', '?')} · generated {dt.date.today().isoformat()}_")
    out.append("")
    out.append("| Severity | Count |\n|---|---|")
    out += [f"| {k} | {v} |" for k, v in s["by_severity"].items()]
    if "remediation" in s:
        r = s["remediation"]
        out += ["", f"**Remediation tracking:** {r['new']} new · {r['existing']} still open · {r['fixed']} fixed"]
    out += ["", "## Findings", ""]
    for f in sort_findings(findings):
        loc = f"{f.location}:{f.line}" if f.line else f.location
        tag = f" `{f.status}`" if f.status != "open" else ""
        out += [f"### [{f.severity.upper()}] {f.title}{tag}",
                f"- **Rule:** `{f.rule_id}` — {f.category}",
                f"- **Location:** `{loc}`"]
        if f.snippet:
            out.append(f"- **Code:** `{f.snippet[:140]}`")
        out += [f"- **Evidence:** {f.evidence}", f"- **Fix:** {f.remediation}", ""]
    if not findings:
        out.append("No findings. ✅")
    return "\n".join(out)


def to_sarif(findings: list[Finding], meta: dict) -> str:
    rules, results = {}, []
    for f in sort_findings(findings):
        if f.status == "fixed":
            continue
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "name": f.rule_id.replace("-", ""),
            "shortDescription": {"text": f.title},
            "help": {"text": f.remediation},
            "properties": {"tags": ["security", f.category], "security-severity": SARIF_SCORE[f.severity]},
        })
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": f.location}}}
        if f.line:
            loc["physicalLocation"]["region"] = {"startLine": f.line}
        results.append({
            "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.evidence}"},
            "locations": [loc],
            "partialFingerprints": {"llmprobe/v1": f.fingerprint},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "llmprobe", "version": __version__,
                                      "informationUri": "https://github.com/luongthehoang200/llmprobe", "rules": list(rules.values())}},
                  "results": results}],
    }, indent=2)


def print_console(findings: list[Finding], meta: dict, color: bool = True) -> None:
    def c(sev: str, text: str) -> str:
        return f"{COLOR[sev]}{text}\033[0m" if color else text

    print()
    for f in sort_findings(findings):
        loc = f"{f.location}:{f.line}" if f.line else f.location
        tag = f" ({f.status})" if f.status != "open" else ""
        print(f"{c(f.severity, f'[{f.severity.upper():8}]')} {f.rule_id:24} {f.title}{tag}")
        print(f"           {loc}")
        print(f"           ↳ {f.evidence}")
    s = summary(findings)
    parts = [c(k, f"{k}: {v}") for k, v in s["by_severity"].items() if v]
    print("\n" + ("Summary: " + ", ".join(parts) if parts else "Summary: no findings ✅"))
    if "remediation" in s:
        r = s["remediation"]
        print(f"Remediation: {r['new']} new, {r['existing']} still open, {r['fixed']} fixed")
