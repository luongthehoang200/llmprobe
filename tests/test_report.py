import json
import unittest

from llmprobe import report
from llmprobe.detectors import find_pii, luhn_ok
from llmprobe.findings import Finding, at_or_above


def f(rule, line=1, snippet="eval(x)", sev="high"):
    return Finding(rule_id=rule, title=rule, severity=sev, category="c", location="app.py",
                   evidence="e", remediation="r", line=line, snippet=snippet)


class ReportTests(unittest.TestCase):
    def test_fingerprint_survives_line_shift(self):
        self.assertEqual(f("A", line=10).fingerprint, f("A", line=42).fingerprint)
        self.assertNotEqual(f("A").fingerprint, f("B").fingerprint)

    def test_baseline_diff_tracks_remediation(self):
        baseline = [f("A"), f("B", snippet="os.system(c)")]
        current = [f("A", line=5), f("C", snippet="pickle.loads(b)")]
        merged = {x.rule_id: x.status for x in report.diff_baseline(current, baseline)}
        self.assertEqual(merged, {"A": "existing", "B": "fixed", "C": "new"})
        self.assertEqual(report.summary(report.diff_baseline([f("A")], [f("A"), f("B", snippet="z")]))
                         ["remediation"], {"new": 0, "existing": 1, "fixed": 1})

    def test_fail_on_ignores_fixed(self):
        x = f("A", sev="critical")
        x.status = "fixed"
        self.assertEqual(at_or_above([x, f("B", sev="low")], "high"), [])

    def test_json_roundtrip_and_sarif(self):
        findings = [f("A", sev="critical"), f("B", sev="low", snippet="y")]
        data = json.loads(report.to_json(findings, {"mode": "code"}))
        self.assertEqual([Finding.from_dict(d).fingerprint for d in data["findings"]],
                         [x.fingerprint for x in findings])
        sarif = json.loads(report.to_sarif(findings, {}))
        res = sarif["runs"][0]["results"]
        self.assertEqual([r["level"] for r in res], ["error", "note"])
        self.assertEqual(res[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class DetectorTests(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(luhn_ok("4111 1111 1111 1111"))
        self.assertFalse(luhn_ok("4111 1111 1111 1112"))

    def test_pii_ignores_values_echoed_from_request(self):
        req = "my email is me@example.com"
        hits = find_pii("me@example.com and other@example.com", ignore=req)
        self.assertEqual(hits, [("email", "other@example.com")])


if __name__ == "__main__":
    unittest.main()
