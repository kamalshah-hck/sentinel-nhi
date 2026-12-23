"""Read-only AWS Simulator comparison for the initial IAM operator matrix."""

from datetime import datetime, timezone
import json

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi import paths
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.engine import ENGINE_VERSION, evaluate
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

BUCKET = "arn:aws:s3:::sentinelnhi-engine-fixture"
PUBLIC = BUCKET + "/examples/file.txt"
PRIVATE = BUCKET + "/private/file.txt"
READ = "s3:GetObject"
WRITE = "s3:PutObject"
CONTEXT_TYPES = {"aws:SecureTransport": "boolean", "aws:SourceIp": "ip"}


def document(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def cases():
    object_access = {"Effect": "Allow", "Action": "s3:*", "Resource": BUCKET + "/*"}
    allow_except = {"Effect": "Allow", "NotAction": ["s3:Delete*", WRITE], "Resource": BUCKET + "/*"}
    deny_except = {"Effect": "Deny", "NotAction": READ, "Resource": BUCKET + "/*"}
    only_examples = {"Effect": "Deny", "Action": READ, "NotResource": [BUCKET + "/examples/*", BUCKET + "/docs/*"]}
    skip_private = {"Effect": "Allow", "Action": READ, "NotResource": BUCKET + "/private/*"}
    buckets = {"Effect": "Allow", "NotAction": "s3:DeleteBucket", "Resource": BUCKET}
    region_like = {"Effect": "Allow", "Action": READ, "Resource": BUCKET + "/*",
                   "Condition": {"StringLike": {"aws:RequestedRegion": ["ap-southeast-?", "eu-west-1"]}}}
    secure = {"Effect": "Deny", "Action": READ, "Resource": BUCKET + "/*",
              "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    network = {"Effect": "Allow", "Action": READ, "Resource": BUCKET + "/*",
               "Condition": {"IpAddress": {"aws:SourceIp": ["192.0.2.0/24", "2001:db8::/32"]}}}
    # Confused-deputy guards and principal tags (engine 0.8.0). The
    # account/ARN/tag values are synthetic context entries, as with
    # the region/IP cases above; no real account is referenced.
    source_account = {"Effect": "Allow", "Action": READ, "Resource": BUCKET + "/*",
                      "Condition": {"StringEquals": {"aws:SourceAccount": "111111111111"}}}
    source_arn = {"Effect": "Allow", "Action": READ, "Resource": BUCKET + "/*",
                  "Condition": {"ArnLike": {"aws:SourceArn":
                                            "arn:aws:cloudtrail:*:111111111111:trail/*"}}}
    source_arn_string = {"Effect": "Allow", "Action": READ, "Resource": BUCKET + "/*",
                         "Condition": {"StringEquals": {"aws:SourceArn":
                                                        "arn:aws:cloudtrail:ap-southeast-2:111111111111:trail/sentinel-trail"}}}
    principal_tag = {"Effect": "Allow", "Action": READ, "Resource": BUCKET + "/*",
                     "Condition": {"StringEquals": {"aws:PrincipalTag/Team": "Blue"}}}
    return [
        ("not_action_allowed", document(allow_except), READ, PUBLIC, {}, None),
        ("not_action_excluded", document(allow_except), WRITE, PUBLIC, {}, None),
        ("not_action_wildcard_excluded", document(allow_except), "s3:DeleteObject", PUBLIC, {}, None),
        ("not_action_wrong_resource", document(allow_except), READ, "arn:aws:s3:::another-fixture/key", {}, None),
        ("not_action_explicit_deny", document(object_access, deny_except), WRITE, PUBLIC, {}, None),
        ("not_action_deny_exception", document(object_access, deny_except), READ, PUBLIC, {}, None),
        ("not_action_bucket_allowed", document(buckets), "s3:ListBucket", BUCKET, {}, None),
        ("not_action_bucket_excluded", document(buckets), "s3:DeleteBucket", BUCKET, {}, None),
        ("not_resource_first_exception", document(object_access, only_examples), READ, PUBLIC, {}, None),
        ("not_resource_second_exception", document(object_access, only_examples), READ, BUCKET + "/docs/file.txt", {}, None),
        ("not_resource_explicit_deny", document(object_access, only_examples), READ, PRIVATE, {}, None),
        ("not_resource_allow", document(skip_private), READ, PUBLIC, {}, None),
        ("not_resource_allow_excluded", document(skip_private), READ, PRIVATE, {}, None),
        ("string_like_wildcard", document(region_like), READ, PUBLIC, {"aws:RequestedRegion": REGION}, None),
        ("string_like_list_alternative", document(region_like), READ, PUBLIC, {"aws:RequestedRegion": "eu-west-1"}, None),
        ("string_like_nonmatch", document(region_like), READ, PUBLIC, {"aws:RequestedRegion": "us-west-2"}, None),
        ("bool_insecure_deny", document(object_access, secure), READ, PUBLIC, {"aws:SecureTransport": "false"}, None),
        ("bool_secure_allowed", document(object_access, secure), READ, PUBLIC, {"aws:SecureTransport": "true"}, None),
        ("ip_ipv4_allowed", document(network), READ, PUBLIC, {"aws:SourceIp": "192.0.2.12"}, None),
        ("ip_ipv6_allowed", document(network), READ, PUBLIC, {"aws:SourceIp": "2001:db8::a"}, None),
        ("ip_outside_denied", document(network), READ, PUBLIC, {"aws:SourceIp": "198.51.100.15"}, None),
        ("boundary_not_resource_deny", document(object_access), READ, PRIVATE, {}, document(skip_private)),
        ("boundary_not_resource_allow", document(object_access), READ, PUBLIC, {}, document(skip_private)),
        ("source_account_allowed", document(source_account), READ, PUBLIC,
         {"aws:SourceAccount": "111111111111"}, None),
        ("source_account_foreign_denied", document(source_account), READ, PUBLIC,
         {"aws:SourceAccount": "222222222222"}, None),
        ("source_arn_arnlike_allowed", document(source_arn), READ, PUBLIC,
         {"aws:SourceArn": "arn:aws:cloudtrail:ap-southeast-2:111111111111:trail/sentinel-trail"}, None),
        ("source_arn_arnlike_foreign_denied", document(source_arn), READ, PUBLIC,
         {"aws:SourceArn": "arn:aws:cloudtrail:ap-southeast-2:222222222222:trail/sentinel-trail"}, None),
        ("source_arn_string_equals_allowed", document(source_arn_string), READ, PUBLIC,
         {"aws:SourceArn": "arn:aws:cloudtrail:ap-southeast-2:111111111111:trail/sentinel-trail"}, None),
        ("principal_tag_allowed", document(principal_tag), READ, PUBLIC,
         {"aws:PrincipalTag/Team": "Blue"}, None),
        ("principal_tag_mismatch_denied", document(principal_tag), READ, PUBLIC,
         {"aws:PrincipalTag/Team": "Red"}, None),
    ]


def engine_label(result):
    if result["decision"] == "Allow":
        return "allowed"
    if result["decision"] == "Deny":
        return "explicitDeny" if result["reason"].endswith("_explicit_deny") else "implicitDeny"
    return "Conditional"


def main():
    require_live_confirmation(mutating=False, module="sentinel_nhi.lab.check_operators")
    PROJECT = project()
    session = boto3.Session(profile_name=paths.profile(), region_name=REGION)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    if session.client("sts", config=config).get_caller_identity()["Account"] != PROJECT:
        raise RuntimeError("Unexpected AWS project.")
    iam = session.client("iam", config=config)
    scenarios = cases()
    report = {
        "engine_version": ENGINE_VERSION, "checked_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Seeded request-level S3 identity and boundary tests using supplied context. No live permission changes.",
        "expected_cases": len(scenarios), "rows": [], "errors": [],
    }
    for name, policy, action, resource, context, boundary in scenarios:
        local = engine_label(evaluate([policy], action, resource, context, boundary))
        arguments = {
            "PolicyInputList": [json.dumps(policy)], "ActionNames": [action], "ResourceArns": [resource],
        }
        if context:
            arguments["ContextEntries"] = [
                {"ContextKeyName": key, "ContextKeyValues": [value],
                 "ContextKeyType": CONTEXT_TYPES.get(key, "string")} for key, value in context.items()
            ]
        if boundary:
            arguments["PermissionsBoundaryPolicyInputList"] = [json.dumps(boundary)]
        try:
            response = iam.simulate_custom_policy(**arguments)
            rows = response["EvaluationResults"]
            if response.get("IsTruncated") or len(rows) != 1 or rows[0].get("MissingContextValues"):
                raise ValueError("The comparison did not yield one decision with sufficient context.")
        except (BotoCoreError, ClientError, ValueError) as exc:
            report["errors"].append({"case": name, "message": str(exc)})
            continue
        oracle = rows[0]["EvalDecision"]
        report["rows"].append({"case": name, "action": action, "resource": resource, "context": context,
                               "policy": policy, "boundary": boundary, "engine": local, "aws": oracle,
                               "matched": local == oracle})
    report["compared"] = len(report["rows"])
    report["matched"] = sum(row["matched"] for row in report["rows"])
    path = SNAPSHOT.with_name("engine-operators-simulator-check.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"compared": report["compared"], "matched": report["matched"],
                      "mismatches": [row["case"] for row in report["rows"] if not row["matched"]],
                      "errors": report["errors"], "report": str(path)}, indent=2))
    return 0 if report["matched"] == len(scenarios) else 1


if __name__ == "__main__":
    raise SystemExit(main())
