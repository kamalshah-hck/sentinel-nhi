"""Controlled policy fixture harness, separate from read-only discovery."""

import json

import boto3
from botocore.config import Config

from sentinel_nhi import paths
from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.policies import policy_record
from sentinel_nhi.lab.seed_lab import FIXTURES, REGION, project
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

POLICY_NAME = "SentinelNHI-Lab-ReadExample"


def fixture_policy():
    PROJECT = project()
    # A synthetic, project-specific target: this harness does not create an S3 bucket.
    bucket = f"arn:aws:s3:::sentinelnhi-lab-{PROJECT}-{REGION}"
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "ReadTestObjects", "Effect": "Allow", "Action": "s3:GetObject", "Resource": bucket + "/examples/*",
         "Condition": {"StringEquals": {"s3:ResourceAccount": PROJECT}}},
        {"Sid": "DenyPrivateExamples", "Effect": "Deny", "Action": "s3:GetObject", "Resource": bucket + "/examples/private/*"},
    ]}


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.seed_policies")
    PROJECT = project()
    session = boto3.Session(profile_name=paths.profile(), region_name=REGION)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    if session.client("sts", config=config).get_caller_identity()["Account"] != PROJECT:
        raise RuntimeError("Wrong project; no policies changed")
    iam = session.client("iam", config=config)
    expected = fixture_policy()
    # Validate all role ownership and conflicts before the first write.
    for name, _, _ in FIXTURES:
        role = iam.get_role(RoleName=name)["Role"]
        tags = {t["Key"]: t["Value"] for t in role.get("Tags", [])}
        if tags.get("SentinelNHILab") != "discovery-v1":
            raise RuntimeError(f"Role {name} is not an owned lab fixture")
        try:
            existing = iam.get_role_policy(RoleName=name, PolicyName=POLICY_NAME)
        except iam.exceptions.NoSuchEntityException:
            continue
        if policy_record(existing["PolicyDocument"])["sha256"] != policy_record(expected)["sha256"]:
            raise RuntimeError(f"Policy conflict on {name}; existing policy left unchanged")
    progress = []
    path = SNAPSHOT.parent / "lab-policy-verification.json"
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    for name, _, _ in FIXTURES:
        iam.put_role_policy(RoleName=name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(expected))
        progress.append({"role": name, "policy_name": POLICY_NAME, "attached": True})
        path.write_text(json.dumps({"setup": progress, "verification": "pending"}, indent=2), encoding="utf-8")
    result = scan()
    SNAPSHOT.write_text(json.dumps(result, default=str, indent=2), encoding="utf-8")
    for row in progress:
        identity = next(i for i in result["identities"] if i["name"] == row["role"])
        policies = identity["permission_policies"]
        row["retrieved_exactly"] = any(p["kind"] == "inline" and p["source"] == POLICY_NAME
                                       and p["sha256"] == policy_record(expected)["sha256"] for p in policies["documents"])
        row["policy_collection_status"] = policies["status"]
    report = {"setup": progress, "all_matched": all(r["retrieved_exactly"] for r in progress),
              "inventory_errors": result["errors"]}
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["all_matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
