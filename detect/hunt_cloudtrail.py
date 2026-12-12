"""Detect the breach from CloudTrail, for free.

CloudTrail Event history keeps 90 days of management events at no cost, and
LookupEvents reads it. This script looks for the same signal GuardDuty calls
InstanceCredentialExfiltration.OutsideAWS: the server's role credentials being
used from an IP address that is not the server. It also flags the privilege
escalation into the ops role.

    pip install boto3
    python detect/hunt_cloudtrail.py --instance-ip $(terraform -chdir=terraform output -raw instance_public_ip)

Run it with your own admin/read credentials, not the stolen ones.
Note: CloudTrail can take about 5 to 15 minutes to show new events.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone


WATCH = ["GetCallerIdentity", "ListRoles", "GetRole", "AssumeRole", "ListBuckets"]


def classify(evt: dict, app_role: str, ops_role: str, instance_ip: str) -> list[str]:
    """Return alert names for one CloudTrail record (pure function, unit-tested)."""
    alerts = []
    ident = evt.get("userIdentity", {})
    arn = ident.get("arn", "")
    src = evt.get("sourceIPAddress", "")
    from_server_role = f":assumed-role/{app_role}/i-" in arn
    aws_internal = src.endswith(".amazonaws.com") or src == "AWS Internal"
    if from_server_role and src != instance_ip and not aws_internal:
        alerts.append("INSTANCE_CREDENTIALS_USED_OUTSIDE_SERVER")
    if from_server_role and evt.get("eventName") in ("ListRoles", "GetRole"):
        alerts.append("RECON_FROM_APP_ROLE")
    if evt.get("eventName") == "AssumeRole" and from_server_role:
        target = (evt.get("requestParameters") or {}).get("roleArn", "")
        if target.endswith(f":role/{ops_role}"):
            alerts.append("PRIVILEGE_ESCALATION_TO_OPS_ROLE")
    return alerts


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--instance-ip", required=True, help="public IP of the lab server")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--hours", type=int, default=6)
    ap.add_argument("--app-role", default="breachlab-app-role")
    ap.add_argument("--ops-role", default="breachlab-ops-role")
    a = ap.parse_args()
    try:
        import boto3
    except ImportError:
        sys.exit("Install boto3 first: pip install boto3")

    ct = boto3.client("cloudtrail", region_name=a.region)
    start = datetime.now(timezone.utc) - timedelta(hours=a.hours)
    found = []
    for name in WATCH:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}], StartTime=start)
        for page in pages:
            for e in page["Events"]:
                rec = json.loads(e["CloudTrailEvent"])
                for alert in classify(rec, a.app_role, a.ops_role, a.instance_ip):
                    found.append((rec["eventTime"], alert, rec["eventName"], rec.get("sourceIPAddress", "?")))

    if not found:
        print(f"No suspicious activity in the last {a.hours}h (events can take ~15 min to appear).")
        return
    print(f"{'time':<22} {'alert':<42} {'event':<18} source IP")
    for t, alert, ev, ip in sorted(set(found)):
        print(f"{t:<22} {alert:<42} {ev:<18} {ip}")
    sys.exit(2)


if __name__ == "__main__":
    main()
