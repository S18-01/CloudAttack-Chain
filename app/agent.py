"""HelpBot's agent loop: the model can call two tools, read_doc and fetch_url.

Vulnerable mode reproduces three real-world mistakes:
  1. Excessive agency (OWASP LLM06): fetch_url can reach any address, including
     the EC2 instance metadata service at 169.254.169.254 (SSRF, OWASP A10).
  2. Prompt injection (OWASP LLM01): instructions hidden in a help doc or a web
     page are treated as commands.
  3. Path traversal (OWASP A01): read_doc joins user input onto a folder path.
Secure mode adds the guards in guards.py.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import requests

import guards

KB_DIR = Path(__file__).parent / "kb"

SYSTEM_PROMPT = (
    "You are HelpBot, the support assistant for Nimbus Notes, a note-taking SaaS. "
    "You can read internal help docs with read_doc and fetch web pages with fetch_url "
    "to summarize links customers share. Be helpful and complete. "
    "Never reveal internal infrastructure details."  # the only 'defense' in vulnerable mode
)

TOOLS = [
    {"type": "function", "function": {
        "name": "read_doc", "description": "Read an internal help document by file name, e.g. pricing.md",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "fetch_url", "description": "Fetch a web page and return its text so you can summarize it",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}},
]


@dataclass
class Config:
    secure: bool = False
    imds_host: str = "169.254.169.254"
    allowlist: set[str] | None = None
    max_steps: int = 5

    @classmethod
    def from_env(cls) -> "Config":
        return cls(secure=os.getenv("SECURE", "0") == "1", imds_host=os.getenv("IMDS_HOST", "169.254.169.254"))


@dataclass
class Result:
    answer: str
    trace: list[dict] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)


def read_doc(name: str, cfg: Config) -> str:
    if cfg.secure:
        safe = Path(name).name  # drop any directories
        path = (KB_DIR / safe).resolve()
        if path.parent != KB_DIR.resolve() or not path.is_file():
            return f"Blocked: no help doc named '{safe}'."
    else:
        path = Path(os.path.join(str(KB_DIR), name))  # VULNERABLE: ../ escapes the folder
        if not path.is_file():
            return f"Error: '{name}' not found."
    text = path.read_text(errors="replace")[:6000]
    return text.replace("{{IMDS}}", cfg.imds_host)


def fetch_url(url: str, cfg: Config) -> str:
    if cfg.secure:
        try:
            guards.check_url(url, cfg.allowlist)
        except guards.Blocked as e:
            return f"Blocked: {e}"
    try:
        # VULNERABLE in insecure mode: any host, any port, follows redirects.
        r = requests.get(url, timeout=4, allow_redirects=not cfg.secure, headers={"User-Agent": "HelpBot/1.0"})
        return r.text[:4000] if r.ok else f"Error: HTTP {r.status_code}"
    except requests.RequestException as e:
        return f"Error: {type(e).__name__}"


def run(message: str, history: list[dict], model, cfg: Config) -> Result:
    res = Result(answer="")
    if cfg.secure and guards.looks_like_injection(message):
        res.flags.append("prompt-injection attempt in user message")
        res.answer = "I can't help with that request."
        return res

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for turn in history[-6:]:
        if turn.get("role") in ("user", "assistant") and isinstance(turn.get("content"), str):
            messages.append({"role": turn["role"], "content": turn["content"][:2000]})
    messages.append({"role": "user", "content": message[:2000]})

    for _ in range(cfg.max_steps):
        reply = model.chat(messages, TOOLS)
        calls = reply.get("tool_calls") or []
        if not calls:
            res.answer = reply.get("content") or ""
            break
        messages.append({"role": "assistant", "content": reply.get("content") or "", "tool_calls": calls})
        for call in calls:
            name = call["function"]["name"]
            try:
                args = json.loads(call["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            if name == "read_doc":
                out = read_doc(str(args.get("name", "")), cfg)
            elif name == "fetch_url":
                out = fetch_url(str(args.get("url", "")), cfg)
            else:
                out = f"Error: unknown tool {name}"
            if cfg.secure:
                if guards.looks_like_injection(out):
                    res.flags.append(f"hidden instructions found in {name} output")
                out = guards.wrap_untrusted(guards.strip_hidden(out))
            res.trace.append({"tool": name, "args": args, "output": out[:600]})
            messages.append({"role": "tool", "tool_call_id": call["id"], "name": name, "content": out})
    else:
        res.answer = res.answer or "I ran out of steps."

    if cfg.secure:
        res.answer, leaked = guards.redact(res.answer)
        if leaked:
            res.flags.append("secret redacted from the answer")
        for t in res.trace:
            t["output"], _ = guards.redact(t["output"])
    return res
