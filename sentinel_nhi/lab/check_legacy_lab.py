"""Exercise the T4 inventory path with a temporary, permissionless test identity."""

from datetime import datetime, timezone
import json
from time import sleep
from uuid import uuid4

import boto3
from botocore.exceptions import ClientError

from sentinel_nhi.lab.check_compute_lab import tag_list
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.check_legacy_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    iam = session.client("iam", config=config)
    name = f"SentinelNHI-Lab-Legacy-{uuid4().hex[:10]}"
    path = SNAPSHOT.with_name("legacy-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = {"kind": "legacy", "project": PROJECT, "region": REGION, "status": "started",
              "workload_id": name, "started_at": datetime.now(timezone.utc).isoformat()}
    try:
        user = iam.create_user(UserName=name, Path="/sentinel-nhi-lab/", Tags=tag_list(name))["User"]
        report["identity_arn"] = user["Arn"]
        try:
            key = iam.create_access_key(UserName=name)["AccessKey"]
            try:
                for _ in range(12):
                    if iam.generate_credential_report()["State"] == "COMPLETE":
                        break
                    sleep(2)
                else:
                    raise RuntimeError("IAM did not generate the credential report in time.")
                for attempt in range(3):
                    snapshot = scan()
                    candidates = [row for row in snapshot["identities"] if row["arn"] == user["Arn"]]
                    if len(candidates) == 1 and candidates[0].get("types") == ["T4"]:
                        break
                    relevant = [error for error in snapshot["errors"]
                                if name in json.dumps(error["subject"])]
                    if relevant or attempt == 2:
                        report["discovery_errors"] = relevant
                        report["observed_classification"] = candidates[0]["classification"] if candidates else "missing"
                        raise RuntimeError(f"T4 discovery is {report['observed_classification']}: {relevant}")
                    sleep(3)
                report["console_access_source"] = candidates[0]["console_access_source"]
                save_json(SNAPSHOT.with_name("legacy-lab-inventory.json"), snapshot)
                sts = boto3.client("sts", region_name=REGION, config=config,
                                   aws_access_key_id=key["AccessKeyId"],
                                   aws_secret_access_key=key["SecretAccessKey"])
                for attempt in range(5):
                    try:
                        result = sts.get_caller_identity()
                        break
                    except ClientError as exc:
                        if attempt == 4 or exc.response["Error"]["Code"] not in {"InvalidClientTokenId", "UnrecognizedClientException"}:
                            raise
                        sleep(3)
                if result["Account"] != PROJECT or result["Arn"] != user["Arn"]:
                    raise RuntimeError("The STS response did not match the temporary user.")
                report["request_id"] = result["ResponseMetadata"]["RequestId"]
                report["status"] = "workload_verified"
            finally:
                iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
        finally:
            iam.delete_user(UserName=name)
    except Exception as exc:
        report.update(status="incomplete", error=str(exc))
        save_json(path, report)
        raise
    try:
        iam.get_user(UserName=name)
    except iam.exceptions.NoSuchEntityException:
        report.update(status="verified", cleanup_completed=True)
    else:
        raise RuntimeError("The temporary user was still visible after cleanup.")
    save_json(path, report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
