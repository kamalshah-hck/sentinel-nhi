"""Read-only comparison of independent boundary configurations with AWS."""

import json
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from sentinel_nhi import paths
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.engine import ENGINE_VERSION, evaluate
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation


def policy(effect="Allow", action="s3:GetObject", resource="*", condition=None):
    statement = {"Effect": effect, "Action": action, "Resource": resource}
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def main():
    require_live_confirmation(mutating=False, module="sentinel_nhi.lab.check_boundaries")
    PROJECT = project()
    session = boto3.Session(profile_name=paths.profile(), region_name=REGION)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    if session.client("sts", config=config).get_caller_identity()["Account"] != PROJECT:
        raise RuntimeError("Unexpected AWS project")
    iam = session.client("iam", config=config)
    resource = f"arn:aws:s3:::sentinelnhi-lab-{PROJECT}-{REGION}/examples/file.txt"
    cases = [
        ("both_allow", policy(), policy(), "Allow"),
        ("boundary_excludes_action", policy(), policy(action="s3:PutObject"), "Deny"),
        ("boundary_explicit_deny", policy(), policy("Deny"), "Deny"),
        ("identity_explicit_deny", policy("Deny"), policy(), "Deny"),
        ("boundary_cannot_grant", policy(action="s3:PutObject"), policy(), "Deny"),
        ("boundary_excludes_resource", policy(), policy(resource="arn:aws:s3:::other-bucket/*"), "Deny"),
        ("boundary_condition_true", policy(), policy(condition={"StringEquals": {"s3:ResourceAccount": PROJECT}}), "Allow"),
        ("boundary_condition_false", policy(), policy(condition={"StringEquals": {"s3:ResourceAccount": "000000000000"}}), "Deny"),
        ("deny_only_boundary", policy(), policy("Deny", "s3:DeleteObject"), "Deny"),
    ]
    report = {"engine_version": ENGINE_VERSION, "checked_at": datetime.now(timezone.utc).isoformat(),
              "scope": "Nine supplied identity/boundary configurations; no resource-based grants or live authorization", "rows": [], "errors": []}
    for name, identity, boundary, expected in cases:
        local = evaluate([identity], "s3:GetObject", resource, {"s3:ResourceAccount": PROJECT}, boundary)
        try:
            aws_result = iam.simulate_custom_policy(PolicyInputList=[json.dumps(identity)],
                PermissionsBoundaryPolicyInputList=[json.dumps(boundary)], ActionNames=["s3:GetObject"],
                ResourceArns=[resource], ContextEntries=[{"ContextKeyName": "s3:ResourceAccount",
                "ContextKeyValues": [PROJECT], "ContextKeyType": "string"}])
            if aws_result.get("IsTruncated"):
                raise RuntimeError("Unexpected truncated single-request result")
            aws = aws_result["EvaluationResults"][0]["EvalDecision"]
            if aws not in {"allowed", "implicitDeny", "explicitDeny"}:
                raise RuntimeError(f"Unexpected simulator decision: {aws}")
            normalized = "Allow" if aws == "allowed" else "Deny"
            report["rows"].append({"case": name, "identity_policy": identity, "boundary_policy": boundary,
                "expected": expected, "engine": local["decision"], "aws": aws,
                "matched": local["decision"] == normalized == expected})
        except ClientError as exc:
            report["errors"].append({"code": exc.response["Error"]["Code"], "message": exc.response["Error"]["Message"]})
            break
    report["compared"] = len(report["rows"])
    report["matched"] = sum(row["matched"] for row in report["rows"])
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    (SNAPSHOT.parent / "boundary-simulator-check.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"engine_version": ENGINE_VERSION, "compared": report["compared"], "matched": report["matched"],
                      "errors": report["errors"], "cases": [{"case": row["case"], "aws": row["aws"], "engine": row["engine"]} for row in report["rows"]]}, indent=2))
    return 0 if report["matched"] == len(cases) and not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
