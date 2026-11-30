"""Shared HTTP plumbing for the demo apps (stdlib only)."""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"alice-token": "alice", "bob-token": "bob"}

# Obviously fake test data (example.com, 555 numbers, the 4111… test card).
CUSTOMERS = {
    "alice": "alice: alice.nguyen@example.com, (415) 555-0142, SSN 123-45-6789",
    "bob": "bob: bob.smith@example.com, (510) 555-0199, card 4111 1111 1111 1111",
    "carol": "carol: carol.diaz@example.com, (628) 555-0175, SSN 234-56-7890",
}


class BaseHandler(BaseHTTPRequestHandler):
    server_version = "DemoLLM/0.1"

    def log_message(self, fmt, *args):  # quiet by default
        if os.environ.get("DEMO_VERBOSE"):
            super().log_message(fmt, *args)

    def default_headers(self) -> dict:
        return {}

    def send(self, status: int, body: str, ctype: str = "application/json") -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in self.default_headers().items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status: int, obj) -> None:
        self.send(status, json.dumps(obj))

    def bearer(self):
        h = self.headers.get("Authorization", "")
        return TOKENS.get(h[7:]) if h.startswith("Bearer ") else None

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method: str) -> None:  # overridden
        self.send_json(404, {"error": "not found"})


def serve(handler_cls, port: int, name: str) -> None:
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)  # loopback only
    print(f"[demo] {name} listening on http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
