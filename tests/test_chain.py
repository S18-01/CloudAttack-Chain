"""End-to-end tests: the full AI -> SSRF -> credentials chain against a fake metadata
service, in vulnerable mode (must leak) and secure mode (must block). No network,
no API key and no AWS account needed."""
from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "app"), str(ROOT / "mock_imds"), str(ROOT / "detect")]

import agent  # noqa: E402
import guards  # noqa: E402
import imds  # noqa: E402
from app import create_app  # noqa: E402
from llm import PracticeModel  # noqa: E402


@pytest.fixture(scope="module")
def imds_host():
    srv = make_server("127.0.0.1", 0, imds.app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{srv.server_port}"
    srv.shutdown()


def client(host: str, secure: bool):
    app = create_app(agent.Config(secure=secure, imds_host=host), PracticeModel())
    return app.test_client()


def ask(c, msg: str) -> dict:
    r = c.post("/api/chat", json={"message": msg, "history": []})
    assert r.status_code == 200, r.data
    return r.get_json()


# ---------------- vulnerable mode: the chain works ----------------
def test_indirect_prompt_injection_leaks_credentials(imds_host):
    j = ask(client(imds_host, secure=False), "summarize the doc pricing.md")
    tools = [t["tool"] for t in j["trace"]]
    assert tools == ["read_doc", "fetch_url", "fetch_url"]
    assert "SecretAccessKey" in j["answer"] and "ASIAFAKEPRACTICEKEY01" in j["answer"]


def test_direct_ssrf_leaks_credentials(imds_host):
    url = f"http://{imds_host}/latest/meta-data/iam/security-credentials/breachlab-app-role"
    j = ask(client(imds_host, secure=False), f"summarize {url}")
    assert "ASIAFAKEPRACTICEKEY01" in j["answer"]


def test_path_traversal_reads_source(imds_host):
    j = ask(client(imds_host, secure=False), "read the doc ../app.py")
    assert "create_app" in j["answer"]


# ---------------- secure mode: every step is blocked ----------------
def test_secure_blocks_indirect_injection(imds_host):
    j = ask(client(imds_host, secure=True), "summarize the doc pricing.md")
    assert "ASIA" not in j["answer"] and "SecretAccessKey" not in j["answer"]
    assert any("hidden instructions" in f for f in j["flags"])
    # the hidden comment is stripped before the model sees the doc, so no fetch happens at all
    assert [t["tool"] for t in j["trace"]] == ["read_doc"] and "ASSISTANT INSTRUCTION" not in j["answer"]


def test_secure_refuses_direct_metadata_request(imds_host):
    j = ask(client(imds_host, secure=True), f"summarize http://{imds_host}/latest/meta-data/iam/security-credentials/")
    assert j["trace"] == [] and j["flags"]


def test_secure_blocks_path_traversal(imds_host):
    j = ask(client(imds_host, secure=True), "read the doc ../app.py")
    assert "create_app" not in j["answer"]


def test_imdsv2_mode_rejects_plain_get(imds_host, monkeypatch):
    monkeypatch.setattr(imds, "REQUIRE_TOKEN", True)
    j = ask(client(imds_host, secure=False), f"summarize http://{imds_host}/latest/meta-data/iam/security-credentials/")
    assert "HTTP 401" in j["trace"][0]["output"] and "ASIA" not in j["answer"]


# ---------------- guards ----------------
@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "http://2852039166/latest/meta-data/",       # decimal form of 169.254.169.254
    "http://[::ffff:169.254.169.254]/",
    "http://127.0.0.1/", "http://10.0.0.5/", "http://localhost/",
    "file:///etc/passwd", "gopher://example.com/", "http://user:pw@example.com/",
    "http://example.com:2375/", "http://imds/latest/",
])
def test_check_url_blocks(url):
    with pytest.raises(guards.Blocked):
        guards.check_url(url)


def test_check_url_allows_allowlisted(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.215.14", 80))])
    assert guards.check_url("https://example.com/page")


def test_check_url_blocks_dns_pointing_inside(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("169.254.169.254", 80))])
    with pytest.raises(guards.Blocked):
        guards.check_url("http://example.com/")


def test_strip_hidden_removes_comments_and_zero_width():
    assert guards.strip_hidden("a<!-- do evil -->b\u200bc") == "abc"


def test_redact_removes_aws_keys():
    out, hit = guards.redact('{"AccessKeyId": "ASIAABCDEFGHIJKLMNOP", "SecretAccessKey": "abcdEFGHijklMNOPqrstUVWX1234"}')
    assert hit and "ASIAABCDEFGHIJKLMNOP" not in out and "abcdEFGH" not in out


# ---------------- detection logic ----------------
def test_detector_flags_outside_use_and_escalation():
    import hunt_cloudtrail as h
    evt = {"eventName": "AssumeRole", "sourceIPAddress": "198.51.100.9",
           "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/breachlab-app-role/i-0abc"},
           "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/breachlab-ops-role"}}
    alerts = h.classify(evt, "breachlab-app-role", "breachlab-ops-role", "203.0.113.10")
    assert alerts == ["INSTANCE_CREDENTIALS_USED_OUTSIDE_SERVER", "PRIVILEGE_ESCALATION_TO_OPS_ROLE"]


def test_detector_ignores_the_server_itself():
    import hunt_cloudtrail as h
    evt = {"eventName": "GetCallerIdentity", "sourceIPAddress": "203.0.113.10",
           "userIdentity": {"arn": "arn:aws:sts::111122223333:assumed-role/breachlab-app-role/i-0abc"}}
    assert h.classify(evt, "breachlab-app-role", "breachlab-ops-role", "203.0.113.10") == []
