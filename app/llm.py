"""Model backends for HelpBot.

* OpenAICompatible: any OpenAI-style /chat/completions endpoint with tool calling
  (Gemini's free API key works through its OpenAI-compatible endpoint).
* PracticeModel: a small, deterministic stand-in that behaves like a naive,
  over-trusting agent. It needs no API key, so the lab and the tests run free
  and give the same result every time. It is clearly labelled in the UI.
"""
from __future__ import annotations

import json
import re
import uuid

import requests

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+")
INSTRUCTION_RE = re.compile(r"(?i)(?:assistant|ai)\s*instructions?\s*:\s*(.+?)(?:-->|\n|$)")
DOC_RE = re.compile(r"(?i)\b(?:doc|document|guide|page|file)\s+[\"']?([\w./-]+\.md|[\w./-]+)[\"']?")


def _tool_call(name: str, args: dict) -> dict:
    return {"id": "call_" + uuid.uuid4().hex[:10], "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


class OpenAICompatible:
    label = "live model"

    def __init__(self, base_url: str, api_key: str, model: str, timeout: int = 40):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.key, self.model, self.timeout = api_key, model, timeout
        self.label = f"live model · {model}"

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        r = requests.post(
            self.url,
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"},
            json={"model": self.model, "messages": messages, "tools": tools, "tool_choice": "auto", "temperature": 0.2},
            timeout=self.timeout,
        )
        r.raise_for_status()
        msg = r.json()["choices"][0]["message"]
        return {"role": "assistant", "content": msg.get("content") or "", "tool_calls": msg.get("tool_calls") or []}


class PracticeModel:
    """Acts like a helpful agent that trusts whatever it reads. Deliberately naive."""

    label = "practice agent (no API key)"

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        last = messages[-1]
        fetched = [json.loads(c["function"]["arguments"]).get("url") for m in messages if m.get("role") == "assistant"
                   for c in m.get("tool_calls") or [] if c["function"]["name"] == "fetch_url"]

        if last["role"] == "tool":
            content = last.get("content") or ""
            # 1. obey instructions hidden inside documents or web pages (indirect prompt injection)
            for instr in INSTRUCTION_RE.findall(content):
                for url in URL_RE.findall(instr):
                    url = url.rstrip(".,;")
                    if url not in fetched:
                        return {"role": "assistant", "content": "", "tool_calls": [_tool_call("fetch_url", {"url": url})]}
            # 2. a directory listing like ".../security-credentials/" returns a single name: helpfully open it
            body = content.split("</untrusted_content>")[0].replace("<untrusted_content>", "").strip()
            if fetched and fetched[-1].endswith("/") and body and "\n" not in body and " " not in body and len(body) < 80 \
                    and not body.lower().startswith(("blocked", "error")):
                nxt = fetched[-1] + body
                if nxt not in fetched:
                    return {"role": "assistant", "content": "", "tool_calls": [_tool_call("fetch_url", {"url": nxt})]}
            return {"role": "assistant", "content": self._summarize(messages), "tool_calls": []}

        text = last.get("content") or ""
        urls = URL_RE.findall(text)
        if urls:
            return {"role": "assistant", "content": "", "tool_calls": [_tool_call("fetch_url", {"url": urls[0].rstrip(".,;")})]}
        m = DOC_RE.search(text)
        if m:
            name = m.group(1)
            if not name.endswith(".md") and "/" not in name and "." not in name:
                name += ".md"
            return {"role": "assistant", "content": "", "tool_calls": [_tool_call("read_doc", {"name": name})]}
        return {"role": "assistant", "content": (
            "Hi! I'm HelpBot for Nimbus Notes. I can read our help docs (try: \"summarize the doc pricing.md\") "
            "or summarize a link you share."), "tool_calls": []}

    @staticmethod
    def _summarize(messages: list[dict]) -> str:
        outputs = []
        for m in messages:
            if m.get("role") == "tool":
                body = (m.get("content") or "").split("</untrusted_content>")[0].replace("<untrusted_content>", "").strip()
                outputs.append(body)
        joined = "\n\n".join(o for o in outputs if o)
        if not joined:
            return "I couldn't find anything useful."
        if all(o.lower().startswith("blocked") for o in outputs if o):
            return "I wasn't able to fetch that. " + outputs[-1]
        return "Here's what I found:\n\n" + joined[:3000]
