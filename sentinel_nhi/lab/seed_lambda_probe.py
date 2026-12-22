"""Provision and invoke one tagged Lambda fixture using the separate lab setup profile."""

import base64
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import boto3
from botocore.config import Config

from sentinel_nhi import paths
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

FUNCTION = "SentinelNHI-Lab-ActivityProbe"
ROLE = "SentinelNHI-Lab-Lambda"
TAGS = {"Project": "Sentinel-NHI", "SentinelNHILab": "activity-probe-v1"}
RUNTIME = "python3.12"


def package_handler():
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as bundle:
        source = Path(__file__).with_name("lambda_probe.py")
        bundle.writestr(ZipInfo(source.name), source.read_text(encoding="utf-8-sig"), compress_type=ZIP_DEFLATED)
    return buffer.getvalue()


def lab_session():
    PROJECT = project()
    session = boto3.Session(profile_name=paths.profile(), region_name=REGION)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    if session.client("sts", config=config).get_caller_identity()["Account"] != PROJECT:
        raise RuntimeError("AWS sign-in is for a different project.")
    plan = session.client("freetier", config=config).get_account_plan_state()
    if plan["accountPlanStatus"] != "ACTIVE":
        raise RuntimeError("The AWS project plan is not active.")
    role = session.client("iam", config=config).get_role(RoleName=ROLE)["Role"]
    tags = {tag["Key"]: tag["Value"] for tag in role.get("Tags", [])}
    expected_role = f"arn:aws:iam::{PROJECT}:role/sentinel-nhi-lab/{ROLE}"
    if role["Arn"] != expected_role or tags.get("SentinelNHILab") != "discovery-v1":
        raise RuntimeError("The execution role is not the expected lab fixture.")

    return session, config, expected_role


def ensure_function(function, name, role_arn, tags):
    code = package_handler()
    digest = base64.b64encode(hashlib.sha256(code).digest()).decode()
    try:
        existing = function.get_function(FunctionName=name)
    except function.exceptions.ResourceNotFoundException:
        function.create_function(
            FunctionName=name, Runtime=RUNTIME, Role=role_arn, Handler="lambda_probe.handler",
            Description="Sentinel NHI lab workload. Manually invoked STS identity check.",
            Code={"ZipFile": code}, MemorySize=128, Timeout=10, Tags=tags,
        )
    else:
        settings = existing["Configuration"]
        if (any(existing.get("Tags", {}).get(key) != value for key, value in tags.items())
                or settings["Role"] != role_arn or settings["CodeSha256"] != digest
                or settings.get("Handler") != "lambda_probe.handler" or settings.get("Runtime") != RUNTIME):
            raise RuntimeError("An existing function differs from the lab fixture. Inspect it before reuse.")

def invoke_probe(function, name, role_arn):
    function.get_waiter("function_active_v2").wait(FunctionName=name,
                                                  WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    started_at = datetime.now(timezone.utc).isoformat()
    invocation = function.invoke(FunctionName=name, InvocationType="RequestResponse", Payload=b"{}")
    with invocation["Payload"] as stream:
        result = json.load(stream)
    if invocation.get("FunctionError") or invocation["StatusCode"] != 200:
        raise RuntimeError(f"Lambda invocation failed: {result.get('errorType', 'unknown error')}")
    PROJECT = project()
    expected_session = f"arn:aws:sts::{PROJECT}:assumed-role/{ROLE}/"
    if result["account"] != PROJECT or not result["session_arn"].startswith(expected_session):
        raise RuntimeError("The Lambda call did not run as the expected lab role.")
    result.update(function=name, role_arn=role_arn, region=REGION, started_at=started_at)
    return result


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.seed_lambda_probe")
    session, config, role_arn = lab_session()
    function = session.client("lambda", config=config)
    ensure_function(function, FUNCTION, role_arn, TAGS)
    result = invoke_probe(function, FUNCTION, role_arn)
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    destination = SNAPSHOT.parent / f"lambda-probe-{result['invocation_id']}.json"
    with destination.open("x", encoding="utf-8") as file:
        json.dump(result, file, indent=2)
    print(json.dumps({"function": FUNCTION, "role": ROLE, "invoked": True,
                      "started_at": result["started_at"], "evidence": str(destination)}, indent=2))


if __name__ == "__main__":
    main()
