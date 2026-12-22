"""Small live Simulator comparison; not the final accuracy evaluation."""

import json
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from sentinel_nhi import paths
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.engine import evaluate
from sentinel_nhi.lab.seed_lab import FIXTURES, REGION, project
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation


def main():
    require_live_confirmation(mutating=False, module="sentinel_nhi.lab.check_engine")
    PROJECT = project()
    session = boto3.Session(profile_name=paths.profile(), region_name=REGION)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    if session.client("sts", config=config).get_caller_identity()["Account"] != PROJECT:
        raise RuntimeError("Unexpected AWS project")
    iam = session.client("iam", config=config)
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if snapshot["project_id"] != PROJECT:
        raise RuntimeError("Snapshot belongs to a different project")
    base = f"arn:aws:s3:::sentinelnhi-lab-{PROJECT}-{REGION}"
    cases = [
        ("allowed_read", "s3:GetObject", "/examples/file.txt", PROJECT),
        ("explicit_deny", "s3:GetObject", "/examples/private/file.txt", PROJECT),
        ("wrong_action", "s3:PutObject", "/examples/file.txt", PROJECT),
        ("wrong_resource", "s3:GetObject", "/other/file.txt", PROJECT),
        ("wrong_resource_owner", "s3:GetObject", "/examples/file.txt", "000000000000"),
    ]
    report = {"checked_at": datetime.now(timezone.utc).isoformat(), "rows": [], "errors": [],
              "scope": "Supplied collected identity policies only; five cases per fixture, not live authorization"}
    for name, _, _ in FIXTURES:
        identity = next(i for i in snapshot["identities"] if i["name"] == name)
        collection = identity["permission_policies"]
        if collection["status"] != "collected":
            raise RuntimeError(f"Incomplete policy collection for {name}")
        policies = [p["document"] for p in collection["documents"]
                    if p["kind"] == "inline" or (p["kind"] == "managed" and p["is_default"])]
        for case, action, suffix, owner in cases:
            local = evaluate(policies, action, base + suffix, {"s3:ResourceAccount": owner})
            try:
                result = iam.simulate_custom_policy(
                    PolicyInputList=[json.dumps(p) for p in policies], ActionNames=[action],
                    ResourceArns=[base + suffix], ContextEntries=[
                        {"ContextKeyName": "s3:ResourceAccount", "ContextKeyValues": [owner], "ContextKeyType": "string"}])
                if result.get("IsTruncated"):
                    raise RuntimeError("Unexpected truncated single-request simulator result")
                aws = result["EvaluationResults"][0]["EvalDecision"]
                normalized = "Allow" if aws == "allowed" else "Deny"
                report["rows"].append({"role": name, "case": case, "engine": local["decision"],
                                        "aws": aws, "matched": local["decision"] == normalized})
            except ClientError as exc:
                report["errors"].append({"operation": "SimulateCustomPolicy", "code": exc.response["Error"]["Code"],
                                         "message": exc.response["Error"]["Message"]})
                break
        if report["errors"]:
            break
    report["matched"] = sum(row["matched"] for row in report["rows"])
    report["compared"] = len(report["rows"])
    (SNAPSHOT.parent / "engine-simulator-check.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["compared"] == 15 and report["matched"] == 15 and not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
