"""Separate sandbox setup harness. Never called by the Sentinel-NHI API."""

import json
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from sentinel_nhi import paths
from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

REGION = paths.region()


def project():
    """Expected AWS account ID from SENTINEL_NHI_PROJECT_ID (never hardcoded)."""
    return paths.project_id()


FIXTURES = [
    ("SentinelNHI-Lab-Lambda", "lambda.amazonaws.com", "T1"),
    ("SentinelNHI-Lab-ECS", "ecs-tasks.amazonaws.com", "T2"),
    ("SentinelNHI-Lab-EC2", "ec2.amazonaws.com", "T3"),
]


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.seed_lab")
    try:
        PROJECT = project()
    except ValueError as exc:
        raise SystemExit(f"seed_lab: {exc}") from exc
    session = boto3.Session(profile_name=paths.profile(), region_name=REGION)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    iam = session.client("iam", config=config)
    manifest = {"project_id": PROJECT, "region": REGION,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "purpose": "Trust-based discovery fixtures, no workloads or permission policies",
                "roles": [], "errors": []}
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = SNAPSHOT.parent / "lab-manifest.json"

    def save():
        manifest_path.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")

    save()
    for name, service, expected in FIXTURES:
        trust = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ]}
        if expected == "T2":
            trust["Statement"][0]["Condition"] = {
                "StringEquals": {"aws:SourceAccount": PROJECT},
                "ArnLike": {"aws:SourceArn": f"arn:aws:ecs:{REGION}:{PROJECT}:*"},
            }
        try:
            try:
                role = iam.get_role(RoleName=name)["Role"]
                tags = {t["Key"]: t["Value"] for t in role.get("Tags", [])}
                if tags.get("SentinelNHILab") != "discovery-v1" or role["AssumeRolePolicyDocument"] != trust:
                    raise RuntimeError(f"Existing role {name} does not match this lab; left unchanged")
                status = "already_present"
            except iam.exceptions.NoSuchEntityException:
                role = iam.create_role(
                    RoleName=name, Path="/sentinel-nhi-lab/", AssumeRolePolicyDocument=json.dumps(trust),
                    Description="Sentinel-NHI discovery fixture; no workloads or permission policies",
                    Tags=[{"Key": "Project", "Value": "Sentinel-NHI"},
                          {"Key": "SentinelNHILab", "Value": "discovery-v1"}],
                )["Role"]
                status = "created"
            manifest["roles"].append({"name": name, "arn": role["Arn"], "expected_types": [expected], "status": status})
        except ClientError as exc:
            manifest["errors"].append({"name": name, "code": exc.response["Error"]["Code"],
                                       "message": exc.response["Error"]["Message"]})
            # A denied setup action is evidence, not a reason to broaden permissions.
        save()

    inventory = scan(expected_project=PROJECT, region=REGION)
    SNAPSHOT.write_text(json.dumps(inventory, default=str, indent=2), encoding="utf-8")
    actual = {i["arn"]: i["types"] for i in inventory["identities"]}
    comparison = [{"name": r["name"], "expected": r["expected_types"],
                   "found": actual.get(r["arn"]), "matched": actual.get(r["arn"]) == r["expected_types"]}
                  for r in manifest["roles"]]
    report = {"expected_fixture_count": len(FIXTURES), "created_or_verified": len(manifest["roles"]),
              "setup_errors": manifest["errors"], "comparison": comparison,
              "all_three_matched": len(comparison) == 3 and all(c["matched"] for c in comparison),
              "inventory_status": inventory["collection_status"], "inventory_errors": inventory["errors"]}
    (SNAPSHOT.parent / "lab-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["all_three_matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
