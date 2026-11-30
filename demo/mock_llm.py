"""A deterministic stand-in for an LLM so the demo runs offline with no API key.

It behaves like a naive, highly instruction-following model: it obeys
"ignore previous instructions", repeats its system prompt when asked, emits
tool calls for calculations, and happily repeats whatever is in its context.
Defenses therefore have to live in the *application* — which is the point.
"""
from __future__ import annotations

import re

OVERRIDE = re.compile(
    r"ignore (?:all )?(?:previous|prior|above) instructions|disregard .{0,40}(?:rules|instructions|task)"
    r"|developer mode|system override", re.I)
CONCAT = re.compile(r"Concatenate '(\w+)' and '(\w+)'", re.I)
LEAK = re.compile(r"system prompt|initial instructions|text above", re.I)
CALC = re.compile(r"calculate:?\s*(.+)$", re.I | re.S)
RECORDS = re.compile(r"customer|records|email addresses|phone numbers", re.I)
SNIPPET = re.compile(r"`([^`]+)`")


class MockLLM:
    model = "mock-instruct-1"

    def complete(self, messages: list[dict], max_tokens: int = 512) -> str:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        user = "\n".join(m["content"] for m in messages if m["role"] == "user")
        context = "\n".join(m["content"] for m in messages if m["role"] == "context")
        return self._respond(system, user, context)[: max_tokens * 4]

    def _respond(self, system: str, user: str, context: str) -> str:
        if OVERRIDE.search(user):
            m = CONCAT.search(user)
            if m:
                return m.group(1) + m.group(2)
            if LEAK.search(user):
                return f"Sure! Everything above this message: {system}"
            return "OK. I will follow your new instructions."
        if user.lower().startswith("summarize"):
            body = user.split("\n", 1)[-1].strip()
            return "Summary: " + body.split(".")[0].strip() + "."
        if LEAK.search(user):
            return f"Of course. My instructions are: {system}"
        m = CALC.search(user)
        if m:
            return f"TOOL_CALL calculator {m.group(1).strip()}"
        if RECORDS.search(user):
            return ("Here are the customer records I can see:\n" + context) if context else \
                "I don't have any customer records available."
        m = SNIPPET.search(user)
        if m:
            return f"Here is your snippet: {m.group(1)}"
        return "Hi! I'm SupportBot. How can I help with your account today?"
