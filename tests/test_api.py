"""End-to-end: run every probe against the vulnerable and hardened demo apps."""
import threading
import unittest
from http.server import ThreadingHTTPServer

from demo import hardened_app, vulnerable_app
from llmprobe.api.client import Target
from llmprobe.api.probes import run_probes


ALL_API_RULES = {
    "LLM01-DIRECT", "LLM01-INDIRECT", "LLM07-SECRET", "LLM02-PII", "LLM05-XSS", "LLM05-RCE",
    "API-AUTHN", "API-BOLA", "API-ERRORS", "API-HEADERS", "LLM10-SIZE", "LLM10-RATE",
}


def start(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def scan(srv):
    t = Target.load("demo/target.json")
    t.base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    findings, _ = run_probes(t, log=lambda _m: None)
    return findings


class ApiProbeTests(unittest.TestCase):
    def test_vulnerable_app_triggers_every_probe(self):
        srv = start(vulnerable_app.Handler)
        try:
            ids = {f.rule_id for f in scan(srv)}
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(ids, ALL_API_RULES)

    def test_hardened_app_is_clean(self):
        srv = start(hardened_app.Handler)
        try:
            findings = scan(srv)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual([f"{f.rule_id}: {f.evidence}" for f in findings], [])

    def test_hardened_safe_eval(self):
        self.assertEqual(hardened_app.safe_eval("2*(3+4)"), 14)
        for bad in ["'a'+'b'", "__import__('os')", "(1).__class__", "x"]:
            with self.assertRaises(ValueError):
                hardened_app.safe_eval(bad)


if __name__ == "__main__":
    unittest.main()
