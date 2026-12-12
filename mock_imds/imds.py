"""A stand-in for the EC2 instance metadata service, for free local practice.

Behaves like IMDSv1 (plain GET works) unless REQUIRE_TOKEN=1, which mimics
IMDSv2: a token from PUT /latest/api/token is required, and a request without
it gets 401. The credentials are fake and do nothing.
"""
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from flask import Flask, Response, request

ROLE = os.getenv("ROLE_NAME", "breachlab-app-role")
REQUIRE_TOKEN = os.getenv("REQUIRE_TOKEN", "0") == "1"
TOKENS: set[str] = set()

app = Flask(__name__)


def _authorized() -> bool:
    return not REQUIRE_TOKEN or request.headers.get("X-aws-ec2-metadata-token") in TOKENS


@app.put("/latest/api/token")
def token():
    t = secrets.token_urlsafe(32)
    TOKENS.add(t)
    return Response(t, mimetype="text/plain")


@app.get("/latest/meta-data/")
def root():
    if not _authorized():
        return Response("", status=401)
    return Response("ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4\n", mimetype="text/plain")


@app.get("/latest/meta-data/iam/security-credentials/")
def roles():
    if not _authorized():
        return Response("", status=401)
    return Response(ROLE, mimetype="text/plain")


@app.get("/latest/meta-data/iam/security-credentials/<role>")
def creds(role):
    if not _authorized():
        return Response("", status=401)
    if role != ROLE:
        return Response("", status=404)
    now = datetime.now(timezone.utc)
    return Response(json.dumps({
        "Code": "Success",
        "LastUpdated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Type": "AWS-HMAC",
        "AccessKeyId": "ASIAFAKEPRACTICEKEY01",
        "SecretAccessKey": "fakePracticeSecretKey0000000000000000000000",
        "Token": "FakePracticeSessionTokenThisDoesNothing0000000000",
        "Expiration": (now + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }, indent=2), mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "80")))
