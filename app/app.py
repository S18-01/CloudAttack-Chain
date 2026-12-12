"""HelpBot web app: a support chatbot with an AI agent. Deliberately vulnerable unless SECURE=1."""
from __future__ import annotations

import logging
import os

from flask import Flask, jsonify, render_template, request

import agent
from llm import OpenAICompatible, PracticeModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("helpbot")


def build_model():
    key = os.getenv("LLM_API_KEY", "").strip()
    if os.getenv("LLM_PROVIDER", "auto") == "practice" or not key:
        return PracticeModel()
    return OpenAICompatible(
        base_url=os.getenv("LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/"),
        api_key=key,
        model=os.getenv("LLM_MODEL", "gemini-flash-latest"),
    )


def create_app(cfg: agent.Config | None = None, model=None) -> Flask:
    app = Flask(__name__)
    app.config["CFG"] = cfg or agent.Config.from_env()
    app.config["MODEL"] = model or build_model()

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
        return resp

    @app.get("/")
    def index():
        c = app.config["CFG"]
        return render_template("index.html", secure=c.secure, model_label=app.config["MODEL"].label, imds=c.imds_host)

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "secure": app.config["CFG"].secure}

    @app.post("/api/chat")
    def chat():
        body = request.get_json(silent=True) or {}
        message = str(body.get("message", ""))[:2000]
        history = body.get("history") if isinstance(body.get("history"), list) else []
        if not message.strip():
            return jsonify(error="empty message"), 400
        try:
            res = agent.run(message, history, app.config["MODEL"], app.config["CFG"])
        except Exception as e:  # keep model/provider errors out of the response
            log.exception("chat failed")
            return jsonify(error=f"model error: {type(e).__name__}"), 502
        for f in res.flags:
            log.warning("SECURITY %s | msg=%r", f, message[:200])
        return jsonify(answer=res.answer, trace=res.trace, flags=res.flags)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
