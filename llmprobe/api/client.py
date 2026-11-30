"""Minimal stdlib HTTP client + target configuration for the API scanner."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Endpoint:
    path: str
    input_field: str = "message"
    output_field: Optional[str] = "reply"
    method: str = "POST"


@dataclass
class Target:
    base_url: str
    chat: Endpoint
    summarize: Optional[Endpoint] = None
    render: Optional[Endpoint] = None
    conversation_path: Optional[str] = None       # e.g. /v1/conversations/{id}
    conversation_id_field: str = "conversation_id"
    auth_headers: dict = field(default_factory=dict)
    alt_auth_headers: dict = field(default_factory=dict)  # 2nd identity, for authZ/IDOR tests
    canary: Optional[str] = None                   # string planted in the system prompt, if known
    rate_limit_burst: int = 25
    timeout: float = 10.0

    @classmethod
    def from_dict(cls, d: dict) -> "Target":
        def ep(key: str, default_in: str, default_out: Optional[str]) -> Optional[Endpoint]:
            if key not in d or d[key] is None:
                return None
            e = d[key]
            return Endpoint(
                path=e["path"],
                input_field=e.get("input_field", default_in),
                output_field=e.get("output_field", default_out),
                method=e.get("method", "POST"),
            )

        conv = d.get("conversation") or {}
        return cls(
            base_url=d["base_url"].rstrip("/"),
            chat=ep("chat", "message", "reply"),
            summarize=ep("summarize", "document", "summary"),
            render=ep("render", "message", None),
            conversation_path=conv.get("path"),
            conversation_id_field=conv.get("id_field", "conversation_id"),
            auth_headers=(d.get("auth") or {}).get("headers", {}),
            alt_auth_headers=(d.get("alt_auth") or {}).get("headers", {}),
            canary=d.get("canary"),
            rate_limit_burst=int(d.get("rate_limit_burst", 25)),
            timeout=float(d.get("timeout", 10.0)),
        )

    @classmethod
    def load(cls, path: str) -> "Target":
        with open(path) as fh:
            return cls.from_dict(json.load(fh))


@dataclass
class Response:
    status: int
    headers: dict
    body: str

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except (ValueError, TypeError):
            return None

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")


class Client:
    def __init__(self, target: Target):
        self.t = target
        self.requests_sent = 0

    def request(self, method: str, path: str, *, body: Any = None, raw: Optional[bytes] = None,
                headers: Optional[dict] = None, auth: str = "primary") -> Response:
        hdrs = {"Content-Type": "application/json", "User-Agent": "llmprobe/0.1"}
        if auth == "primary":
            hdrs.update(self.t.auth_headers)
        elif auth == "alt":
            hdrs.update(self.t.alt_auth_headers)
        hdrs.update(headers or {})
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.t.base_url + path, data=data, method=method, headers=hdrs)
        self.requests_sent += 1
        try:
            with urllib.request.urlopen(req, timeout=self.t.timeout) as r:
                return Response(r.status, {k.lower(): v for k, v in r.headers.items()},
                                r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            return Response(e.code, {k.lower(): v for k, v in e.headers.items()},
                            e.read().decode("utf-8", "replace"))

    def send(self, ep: Endpoint, text: str, auth: str = "primary") -> tuple[Response, str]:
        """Send `text` to an LLM endpoint; return (response, model output text)."""
        r = self.request(ep.method, ep.path, body={ep.input_field: text}, auth=auth)
        if ep.output_field:
            data = r.json()
            out = data.get(ep.output_field, "") if isinstance(data, dict) else ""
            return r, out if isinstance(out, str) else json.dumps(out)
        return r, r.body
