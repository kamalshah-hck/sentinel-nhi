"""Correlate one verified Lambda invocation with its AWS activity record."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from sentinel_nhi.activity import DATABASE
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

REPORT = SNAPSHOT.with_name("lambda-trace.json")


def correlate(invocation, inventory, db_path):
    project = inventory["project_id"]
    region = inventory["region"]
    if (invocation["account"], invocation["region"]) != (project, region):
        raise ValueError("The invocation is outside the saved inventory scope.")
    role_arn = invocation["role_arn"]
    roles = [role for role in inventory["identities"] if role["kind"] == "role" and role["arn"] == role_arn]
    if len(roles) != 1:
        raise ValueError("The function's role could not be identified in the saved inventory.")
    bindings = [function for function in roles[0].get("lambda_workloads", [])
                if function["name"] == invocation["function"]]
    if len(bindings) != 1:
        raise ValueError("The Lambda function's current role binding has not been observed.")

    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        matches = [json.loads(record) for (record,) in db.execute("""
            SELECT evidence FROM events
            WHERE origin = 'event_history' AND project = ? AND region = ?
              AND json_extract(evidence, '$.request_id') = ?
        """, (project, region, invocation["sts_request_id"]))]
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError("More than one CloudTrail event matched the STS request ID.")
    match = matches[0]
    expected = {
        "service": "sts.amazonaws.com", "api": "GetCallerIdentity", "outcome": "no_error_reported",
        "principal_arn": invocation["session_arn"], "session_issuer_arn": role_arn,
        "role_arn": role_arn, "attribution": "matched_role_issuer",
    }
    if any(match.get(key) != value for key, value in expected.items()):
        raise ValueError("The matching CloudTrail event did not confirm the expected role session.")

    return {
        "status": "verified", "project": project, "region": region,
        "binding": bindings[0], "role_arn": role_arn, "invocation_id": invocation["invocation_id"],
        "request_id": invocation["sts_request_id"], "event_id": match["event_id"],
        "event_time": match["event_time"], "source": match["source"], "action": "sts:GetCallerIdentity",
    }


def main():
    require_live_confirmation(mutating=False, module="sentinel_nhi.lab.trace_lambda_probe")
    parser = argparse.ArgumentParser(description="Verify the live Lambda role-to-activity trace")
    add_confirmation_argument(parser)
    parser.add_argument("invocation", type=Path)
    parser.add_argument("--inventory", type=Path, default=SNAPSHOT)
    args = parser.parse_args()
    try:
        invocation = json.loads(args.invocation.read_text(encoding="utf-8-sig"))
        inventory = json.loads(args.inventory.read_text(encoding="utf-8-sig"))
        report = correlate(invocation, inventory, DATABASE)
        if report is None:
            print("Waiting for the matching CloudTrail Event History record.")
            return 2
        REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
        parser.exit(1, f"Lambda trace failed: {exc}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
