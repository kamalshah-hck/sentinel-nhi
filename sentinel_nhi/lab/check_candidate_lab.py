"""Validate a seeded draft and replay it on disposable AWS shadow workloads."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO
import json
from pathlib import Path
from time import sleep
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.candidate_validation import LAB_REPORT_NAME, REQUIRED_REPLAYS, policy_hash, syntax_valid, validation_status
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.engine import ENGINE_VERSION
from sentinel_nhi.recommendation import ObservationCoverage, draft_candidate
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import RUNTIME, lab_session
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

REPORT = SNAPSHOT.with_name(LAB_REPORT_NAME)
KEY = "reports/probe.txt"
WORKLOAD = "read-one-private-s3-object"
BODY = b"Sentinel NHI isolated workload replay fixture."
TAGS = {"Project": "Sentinel-NHI", "SentinelNHILab": "candidate-replay-v1"}
POLICY_NAME = "SentinelNHI-Lab-ReplayPolicy"


DEFAULT_ACTIONS = ("s3:GetObject", "s3:DeleteObject")


def seed_draft(bucket, resource, actions=DEFAULT_ACTIONS):
    end = datetime.now(timezone.utc)
    coverage = ObservationCoverage(end - timedelta(days=90), end, True, True, True, True, frozenset({bucket}))
    baseline = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": action, "Resource": resource} for action in actions
    ]}
    seeded = {"origin": "s3_trail", "service": "s3.amazonaws.com", "event_category": "Data",
              "outcome": "no_error_reported", "event_time": end.isoformat(), "api": "GetObject",
              "resources": [resource]}
    draft = draft_candidate(baseline, [seeded], coverage, 90, set())
    if draft["status"] != "Unverified":
        raise RuntimeError("The seeded input did not produce a draft.")
    return baseline, draft


def aws_checks(session, config, baseline, candidate, resource, actions=DEFAULT_ACTIONS):
    digest = policy_hash(candidate)
    syntax = {"status": "passed" if syntax_valid(candidate) else "failed", "policy_sha256": digest}
    analyzer = session.client("accessanalyzer", config=config)
    try:
        findings = [
            {key: row[key] for key in ("findingType", "issueCode", "findingDetails")}
            for page in analyzer.get_paginator("validate_policy").paginate(
                policyType="IDENTITY_POLICY", policyDocument=json.dumps(candidate),
            ) for row in page["findings"]
        ]
    except (BotoCoreError, ClientError) as exc:
        aws = {"status": "unavailable", "policy_sha256": digest, "error": type(exc).__name__}
    else:
        blocked = any(row["findingType"] in {"ERROR", "SECURITY_WARNING"} for row in findings)
        aws = {"status": "failed" if blocked else "passed", "policy_sha256": digest, "findings": findings}

    iam = session.client("iam", config=config)
    cases = []
    simulation = {"status": "passed", "policy_sha256": digest, "cases": cases}
    try:
        for label, policy in (("baseline", baseline), ("candidate", candidate)):
            for action in actions:
                expected = "implicitDeny" if label == "candidate" and action != "s3:GetObject" else "allowed"
                result = iam.simulate_custom_policy(PolicyInputList=[json.dumps(policy)],
                                                    ActionNames=[action], ResourceArns=[resource])
                rows = result["EvaluationResults"]
                if result.get("IsTruncated") or len(rows) != 1 or rows[0].get("MissingContextValues"):
                    simulation["status"] = "unavailable"
                    continue
                cases.append({"policy": label, "action": action, "resource": resource,
                              "expected": expected, "actual": rows[0]["EvalDecision"]})
    except (BotoCoreError, ClientError) as exc:
        simulation.update(status="unavailable", error=type(exc).__name__)
    if any(row["actual"] != row["expected"] for row in cases):
        simulation["status"] = "failed"
    return {"syntax": syntax, "aws_validation": aws, "simulation": simulation}


def create_shadow(iam, functions, cleanup, name, bucket, policy, code):
    role = iam.create_role(RoleName=name, Path="/sentinel-nhi-lab/", Tags=[
        {"Key": key, "Value": value} for key, value in TAGS.items()
    ], AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"},
        ],
    }))["Role"]
    cleanup.callback(iam.delete_role, RoleName=name)
    iam.put_role_policy(RoleName=name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(policy))
    cleanup.callback(iam.delete_role_policy, RoleName=name, PolicyName=POLICY_NAME)
    actual = iam.get_role_policy(RoleName=name, PolicyName=POLICY_NAME)["PolicyDocument"]
    if policy_hash(actual) != policy_hash(policy):
        raise RuntimeError("The attached shadow policy did not match the validated policy.")
    environment = {"Environment": {"Variables": {"REPLAY_BUCKET": bucket}}} if bucket else {}
    for attempt in range(8):
        try:
            functions.create_function(FunctionName=name, Runtime=RUNTIME, Role=role["Arn"],
                                      Handler="lambda_candidate_replay.handler", Code={"ZipFile": code},
                                      MemorySize=128, Timeout=10, Tags=TAGS,
                                      **environment)
            break
        except functions.exceptions.InvalidParameterValueException as exc:
            if attempt == 7 or "cannot be assumed" not in exc.response["Error"]["Message"]:
                raise
            sleep(3)
    cleanup.callback(functions.delete_function, FunctionName=name)
    functions.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return role["Arn"]


def invoke(functions, name, checksum):
    response = functions.invoke(FunctionName=name, InvocationType="RequestResponse", Payload=b"{}")
    with response["Payload"] as stream:
        result = json.load(stream)
    error = result.get("error")
    if response.get("FunctionError"):
        error = result.get("errorType", "FunctionError")
    ok = response["StatusCode"] == 200 and not error and result.get("sha256") == checksum
    return result.get("invocation_id"), ok, error or (None if ok else "UnexpectedResponse")


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.check_candidate_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    s3, iam = session.client("s3", config=config), session.client("iam", config=config)
    functions = session.client("lambda", config=config)
    run = uuid4().hex[:10]
    bucket = f"sentinelnhi-replay-{PROJECT}-{run}"
    resource = f"arn:aws:s3:::{bucket}/{KEY}"
    baseline, draft = seed_draft(bucket, resource)
    candidate = draft["policy"]
    digest = policy_hash(candidate)
    baseline_name, candidate_name = f"sentinelnhi-base-{run}", f"sentinelnhi-candidate-{run}"
    report = {
        "evidence_kind": "seeded_observation_live_shadow_replay",
        "scope": "One private S3 read in an isolated lab. Observation history is seeded.",
        "identity_arn": f"arn:aws:iam::{PROJECT}:role/sentinel-nhi-lab/{candidate_name}",
        "baseline_policy_sha256": policy_hash(baseline), "policy_sha256": digest,
        "engine_version": ENGINE_VERSION, "draft": draft, "eligible_workloads": [WORKLOAD],
        "checks": aws_checks(session, config, baseline, candidate, resource), "cleanup_completed": False,
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    save_json(REPORT, report)
    print("Validation and simulation recorded; preparing the two isolated replay roles.", flush=True)
    data = BytesIO()
    source = Path(__file__).with_name("lambda_candidate_replay.py")
    with ZipFile(data, "w", ZIP_DEFLATED) as archive:
        archive.writestr(source.name, source.read_text(encoding="utf-8-sig"))
    code = data.getvalue()
    checksum = hashlib.sha256(BODY).hexdigest()

    try:
        with ExitStack() as cleanup:
            s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": REGION})
            target = {"Bucket": bucket, "ExpectedBucketOwner": PROJECT}
            cleanup.callback(s3.delete_bucket, **target)
            s3.put_public_access_block(**target, PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            })
            s3.put_object(**target, Key=KEY, Body=BODY, ServerSideEncryption="AES256")
            cleanup.callback(s3.delete_object, **target, Key=KEY)
            report["baseline_identity_arn"] = create_shadow(iam, functions, cleanup, baseline_name, bucket, baseline, code)
            report["identity_arn"] = create_shadow(iam, functions, cleanup, candidate_name, bucket, candidate, code)

            def pair(sequence):
                baseline_id, baseline_ok, baseline_error = invoke(functions, baseline_name, checksum)
                candidate_id, candidate_ok, candidate_error = invoke(functions, candidate_name, checksum)
                return {"workload": WORKLOAD, "sequence": sequence, "baseline_invocation_id": baseline_id,
                        "candidate_invocation_id": candidate_id, "baseline_ok": baseline_ok,
                        "candidate_ok": candidate_ok, "baseline_error": baseline_error, "candidate_error": candidate_error}

            with ThreadPoolExecutor(max_workers=4) as pool:
                pairs = list(pool.map(pair, range(1, REQUIRED_REPLAYS + 1)))
            passed = all(row["baseline_ok"] and row["candidate_ok"] for row in pairs)
            report["checks"]["replay"] = {"status": "passed" if passed else "failed", "policy_sha256": digest, "pairs": pairs}
            save_json(REPORT, report)
        report["cleanup_completed"] = True
    except Exception as exc:
        report["run_error"] = str(exc)
        save_json(REPORT, report)
        raise
    report["status"] = validation_status(report)
    save_json(REPORT, report)
    print(json.dumps({"status": report["status"], "pairs": len(pairs),
                      "baseline_successes": sum(row["baseline_ok"] for row in pairs),
                      "candidate_successes": sum(row["candidate_ok"] for row in pairs),
                      "cleanup_completed": report["cleanup_completed"]}, indent=2))
    return 0 if report["status"] == "Tested" else 1


if __name__ == "__main__":
    raise SystemExit(main())

