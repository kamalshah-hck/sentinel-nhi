"""Live candidate replay for the widened families.

Families: SQS, SNS, KMS, SecretsManager, Lambda, DynamoDB and S3 object
tagging. Mirrors ``check_candidate_lab`` (S3, 20 pairs): for each family
a seeded observation produces a real ``draft_candidate`` draft, then
disposable baseline/candidate shadow Lambdas replay kept and removed
operations. A pair passes only when baseline succeeds at both,
candidate succeeds at the kept operation and is denied the removed one.

Families whose catalog has one action (SNS Publish, SecretsManager
GetSecretValue, Lambda InvokeFunction) replay kept-vs-removed *resources*;
SQS, KMS, DynamoDB and S3 tagging replay kept-vs-removed *actions* on
one resource. DynamoDB/S3 seed through the data-event coverage gate
(``data_tables`` / ``data_buckets``), the others through exact-ARN
``data_resources`` coverage.

Cleanup is registered before each resource is used and always runs.
KMS keys cannot be deleted immediately: cleanup deletes the alias,
disables the key and schedules deletion at the 7-day minimum; the report
records that pending deletion instead of claiming the key is gone.
Per-family status is passed / failed / blocked (SCP or service denial at
setup) — a blocked family is never reported as passed.
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
from pathlib import Path
import re
from time import sleep
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.candidate_validation import policy_hash
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.engine import ENGINE_VERSION
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import RUNTIME, lab_session, package_handler
from sentinel_nhi.recommendation import ObservationCoverage, draft_candidate, exact_object

REPORT = SNAPSHOT.with_name("candidate-families-validation.json")
TAGS = {"Project": "Sentinel-NHI", "SentinelNHILab": "candidate-families-v1"}
POLICY_NAME = "SentinelNHI-Lab-ReplayPolicy"
DEFAULT_PAIRS = 5
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                "OptInRequired", "SubscriptionRequiredException", "NotAuthorizedException",
                "AuthorizationError"}

# family -> (service, kept api, removed api, kept action, removed action)
FAMILIES = {
    "sqs": ("sqs", "SendMessage", "ReceiveMessage", "sqs:sendmessage", "sqs:receivemessage"),
    "sns": ("sns", "Publish", "Publish", "sns:publish", "sns:publish"),
    "kms": ("kms", "Encrypt", "Decrypt", "kms:encrypt", "kms:decrypt"),
    "secretsmanager": ("secretsmanager", "GetSecretValue", "GetSecretValue",
                       "secretsmanager:getsecretvalue", "secretsmanager:getsecretvalue"),
    "lambda": ("lambda", "InvokeFunction", "InvokeFunction",
               "lambda:invokefunction", "lambda:invokefunction"),
    "dynamodb": ("dynamodb", "GetItem", "PutItem",
                 "dynamodb:getitem", "dynamodb:putitem"),
    "s3": ("s3", "GetObjectTagging", "PutObjectTagging",
           "s3:getobjecttagging", "s3:putobjecttagging"),
}


class Cleanup:
    """Reverse-order cleanup with per-step error capture (never raises)."""

    def __init__(self):
        self.steps = []
        self.errors = []
        self.notes = []

    def callback(self, label, fn, *args, **kwargs):
        self.steps.append((label, fn, args, kwargs))

    def run(self):
        for label, fn, args, kwargs in reversed(self.steps):
            try:
                fn(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001 - cleanup must continue
                self.errors.append({"step": label, "error": _error_code(exc),
                                    "message": _error_message(exc)})
        return {"completed": not self.errors, "errors": self.errors, "notes": self.notes}


def _error_code(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return type(exc).__name__


def _error_message(exc):
    """Scrubbed, bounded exception message for diagnosis (no account IDs)."""
    if isinstance(exc, ClientError):
        message = exc.response["Error"].get("Message", "")
    else:
        message = str(exc)
    message = re.sub(r"\b\d{12}\b", lambda m: "****" + m.group()[-4:], message)
    return message[:500]


def classify_setup_error(exc):
    """SCP/service denials at setup are 'blocked', anything else 'failed'."""
    return "blocked" if _error_code(exc) in DENIED_CODES else "failed"


def seed_family_draft(family, kept_arn, removed_arn):
    """Real draft_candidate path: observed kept grant, unobserved removed."""
    service, kept_api, _removed_api, kept_action, removed_action = FAMILIES[family]
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=90)
    if family == "dynamodb":
        # Data-event family: coverage is the exact table ARN.
        coverage = ObservationCoverage(
            start, end, True, True, True, True,
            data_tables=frozenset({kept_arn, removed_arn}))
        origin, category = "event_history", "Data"
    elif family == "s3":
        # Data-event family: coverage is the bucket of the exact object.
        bucket = exact_object(kept_arn)
        if bucket is None or exact_object(removed_arn) != bucket:
            raise RuntimeError(f"s3: kept/removed must be exact objects in one bucket, "
                               f"got {kept_arn!r} / {removed_arn!r}")
        coverage = ObservationCoverage(
            start, end, True, True, True, True, data_buckets=frozenset({bucket}))
        origin, category = "s3_trail", "Data"
    else:
        coverage = ObservationCoverage(
            start, end, True, True, True, True,
            data_resources=frozenset({kept_arn, removed_arn}))
        origin, category = "event_history", "Management"
    grants = [(kept_action, kept_arn), (removed_action, removed_arn)]
    baseline = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": action, "Resource": resource}
        for action, resource in dict.fromkeys(grants)]}
    seeded = {"origin": origin, "service": f"{service}.amazonaws.com",
              "event_category": category, "outcome": "no_error_reported",
              "event_time": end.isoformat(), "api": kept_api, "resources": [kept_arn]}
    draft = draft_candidate(baseline, [seeded], coverage, 90, set())
    if draft["status"] != "Unverified":
        raise RuntimeError(f"{family}: seeded input did not produce a draft: {draft}")
    removed = {(row["action"].lower(), row["resource"]) for row in draft["removed"]}
    if removed != {(removed_action, removed_arn)}:
        raise RuntimeError(f"{family}: draft removed {sorted(removed)}, expected "
                           f"{[(removed_action, removed_arn)]}")
    return baseline, draft


def aggregate(family_results):
    counts = {"passed": 0, "failed": 0, "blocked": 0}
    for row in family_results:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {"families": len(family_results), **counts,
            "pairs_passed": sum(r.get("pairs_passed", 0) for r in family_results),
            "pairs_total": sum(r.get("pairs_total", 0) for r in family_results)}


def _tag_list():
    return [{"Key": key, "Value": value} for key, value in TAGS.items()]


def _kms_tag_list():
    # KMS Tag shape is TagKey/TagValue, unlike IAM/SNS/SecretsManager Key/Value.
    return [{"TagKey": key, "TagValue": value} for key, value in TAGS.items()]


def _setup_sqs(session, config, cleanup, run):
    sqs = session.client("sqs", config=config)
    url = sqs.create_queue(QueueName=f"sentinelnhi-replay-sqs-{run}", tags=TAGS)["QueueUrl"]
    cleanup.callback("sqs:delete_queue", sqs.delete_queue, QueueUrl=url)
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return arn, arn, url, url, ""


def _setup_sns(session, config, cleanup, run):
    sns = session.client("sns", config=config)
    arns = []
    for suffix in ("kept", "removed"):
        arn = sns.create_topic(Name=f"sentinelnhi-replay-sns-{suffix}-{run}",
                               Tags=_tag_list())["TopicArn"]
        cleanup.callback(f"sns:delete_topic:{suffix}", sns.delete_topic, TopicArn=arn)
        arns.append(arn)
    return arns[0], arns[1], arns[0], arns[1], ""


def _setup_kms(session, config, cleanup, run):
    kms = session.client("kms", config=config)
    key = kms.create_key(Description="Sentinel-NHI candidate replay fixture (disposable)",
                         KeyUsage="ENCRYPT_DECRYPT", Tags=_kms_tag_list())["KeyMetadata"]
    key_id, arn = key["KeyId"], key["Arn"]

    def schedule_deletion():
        kms.disable_key(KeyId=key_id)
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        cleanup.notes.append(
            "kms: key disabled and deletion scheduled at the 7-day minimum; "
            "KMS keys cannot be deleted immediately, so the key still exists "
            "in PendingDeletion until the window ends (small prorated key cost).")

    cleanup.callback("kms:disable+schedule_deletion", schedule_deletion)
    alias = f"alias/sentinelnhi-replay-{run}"
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    cleanup.callback("kms:delete_alias", kms.delete_alias, AliasName=alias)
    ciphertext = kms.encrypt(KeyId=key_id, Plaintext=b"sentinel-nhi replay probe")["CiphertextBlob"]
    return arn, arn, arn, arn, base64.b64encode(ciphertext).decode()


def _setup_secretsmanager(session, config, cleanup, run):
    secrets = session.client("secretsmanager", config=config)
    arns = []
    for suffix in ("kept", "removed"):
        arn = secrets.create_secret(
            Name=f"sentinelnhi-replay-secret-{suffix}-{run}",
            Description="Sentinel-NHI candidate replay fixture (disposable, dummy value)",
            SecretString="sentinel-nhi-replay-dummy", Tags=_tag_list())["ARN"]
        cleanup.callback(f"secretsmanager:delete_secret:{suffix}", secrets.delete_secret,
                         SecretId=arn, ForceDeleteWithoutRecovery=True)
        arns.append(arn)
    return arns[0], arns[1], arns[0], arns[1], ""


def _setup_lambda(session, config, cleanup, run, lab_role_arn):
    functions = session.client("lambda", config=config)
    code = package_handler()
    arns = []
    for suffix in ("kept", "removed"):
        name = f"sentinelnhi-replay-target-{suffix}-{run}"
        created = functions.create_function(
            FunctionName=name, Runtime=RUNTIME, Role=lab_role_arn,
            Handler="lambda_probe.handler", Code={"ZipFile": code},
            MemorySize=128, Timeout=10, Tags=TAGS)
        cleanup.callback(f"lambda:delete_target:{suffix}",
                         functions.delete_function, FunctionName=name)
        functions.get_waiter("function_active_v2").wait(
            FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
        arns.append(created["FunctionArn"])
    return arns[0], arns[1], arns[0], arns[1], ""


def _setup_dynamodb(session, config, cleanup, run):
    dynamodb = session.client("dynamodb", config=config)
    name = f"sentinelnhi-replay-ddb-{run}"
    table = dynamodb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=_tag_list())["TableDescription"]
    cleanup.callback("dynamodb:delete_table", dynamodb.delete_table, TableName=name)
    dynamodb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    dynamodb.put_item(TableName=name, Item={"pk": {"S": "probe"}})
    arn = table["TableArn"]
    return arn, arn, name, name, ""


def _setup_s3(session, config, cleanup, run):
    s3 = session.client("s3", config=config)
    region = getattr(session, "region_name", None) or REGION
    bucket = f"sentinelnhi-replay-s3-{run}"
    key = "replay-probe.txt"
    create = {"Bucket": bucket}
    if region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    cleanup.callback("s3:delete_bucket", s3.delete_bucket, Bucket=bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _tag_list()})
    s3.put_object(Bucket=bucket, Key=key, Body=b"sentinel-nhi replay probe")
    cleanup.callback("s3:delete_object", s3.delete_object, Bucket=bucket, Key=key)
    arn = f"arn:aws:s3:::{bucket}/{key}"
    target = f"{bucket}/{key}"
    return arn, arn, target, target, ""


SETUP = {"sqs": _setup_sqs, "sns": _setup_sns, "kms": _setup_kms,
         "secretsmanager": _setup_secretsmanager,
         "dynamodb": _setup_dynamodb, "s3": _setup_s3}


def _shadow_code():
    data = BytesIO()
    source = Path(__file__).with_name("lambda_candidate_families.py")
    with ZipFile(data, "w", ZIP_DEFLATED) as archive:
        archive.writestr(source.name, source.read_text(encoding="utf-8-sig"))
    return data.getvalue()


def _create_shadow(iam, functions, cleanup, name, policy, code, environment):
    role = iam.create_role(RoleName=name, Path="/sentinel-nhi-lab/", Tags=_tag_list(),
                           AssumeRolePolicyDocument=json.dumps({
                               "Version": "2012-10-17", "Statement": [{
                                   "Effect": "Allow",
                                   "Principal": {"Service": "lambda.amazonaws.com"},
                                   "Action": "sts:AssumeRole"}]}))["Role"]
    cleanup.callback(f"iam:delete_role:{name}", iam.delete_role, RoleName=name)
    iam.put_role_policy(RoleName=name, PolicyName=POLICY_NAME,
                        PolicyDocument=json.dumps(policy))
    cleanup.callback(f"iam:delete_role_policy:{name}", iam.delete_role_policy,
                     RoleName=name, PolicyName=POLICY_NAME)
    actual = iam.get_role_policy(RoleName=name, PolicyName=POLICY_NAME)["PolicyDocument"]
    if policy_hash(actual) != policy_hash(policy):
        raise RuntimeError("Attached shadow policy did not match the drafted policy.")
    for attempt in range(8):
        try:
            functions.create_function(
                FunctionName=name, Runtime=RUNTIME, Role=role["Arn"],
                Handler="lambda_candidate_families.handler", Code={"ZipFile": code},
                MemorySize=128, Timeout=15, Tags=TAGS,
                Environment={"Variables": environment})
            break
        except functions.exceptions.InvalidParameterValueException as exc:
            if attempt == 7 or "cannot be assumed" not in exc.response["Error"]["Message"]:
                raise
            sleep(3)
    cleanup.callback(f"lambda:delete_shadow:{name}",
                     functions.delete_function, FunctionName=name)
    functions.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return role["Arn"]


def _invoke_case(functions, name, case):
    response = functions.invoke(FunctionName=name, InvocationType="RequestResponse",
                                Payload=json.dumps({"case": case}).encode())
    with response["Payload"] as stream:
        result = json.load(stream)
    if response.get("FunctionError"):
        return {"ok": False, "error_code": result.get("errorType", "FunctionError"),
                "invocation_id": None}
    return {"ok": bool(result.get("ok")), "error_code": result.get("error_code"),
            "invocation_id": result.get("invocation_id")}


def _pair_ok(row):
    return (row["baseline_kept"]["ok"] and row["baseline_removed"]["ok"]
            and row["candidate_kept"]["ok"] and not row["candidate_removed"]["ok"]
            and row["candidate_removed"]["error_code"] in DENIED_CODES)


def run_family(session, config, run, family, pairs, lab_role_arn):
    cleanup = Cleanup()
    result = {"family": family, "status": "failed", "pairs_total": pairs,
              "pairs_passed": 0, "pairs": []}
    try:
        if family == "lambda":
            kept_arn, removed_arn, kept_target, removed_target, ciphertext = \
                _setup_lambda(session, config, cleanup, run, lab_role_arn)
        else:
            kept_arn, removed_arn, kept_target, removed_target, ciphertext = \
                SETUP[family](session, config, cleanup, run)
    except (BotoCoreError, ClientError) as exc:
        result.update(status=classify_setup_error(exc), setup_error=_error_code(exc),
                      setup_error_message=_error_message(exc),
                      cleanup=cleanup.run())
        return result
    try:
        baseline, draft = seed_family_draft(family, kept_arn, removed_arn)
        candidate = draft["policy"]
        result.update(kept_resource=kept_arn, removed_resource=removed_arn,
                      draft_removed=draft["removed"],
                      baseline_policy_sha256=policy_hash(baseline),
                      policy_sha256=policy_hash(candidate))
        iam = session.client("iam", config=config)
        functions = session.client("lambda", config=config)
        code = _shadow_code()
        environment = {"FAMILY": family, "TARGET_KEPT": kept_target,
                       "TARGET_REMOVED": removed_target, "CIPHERTEXT_B64": ciphertext}
        short = family.replace("secretsmanager", "secrets")
        baseline_name = f"sentinelnhi-{short}-base-{run}"
        candidate_name = f"sentinelnhi-{short}-cand-{run}"
        _create_shadow(iam, functions, cleanup, baseline_name, baseline, code, environment)
        _create_shadow(iam, functions, cleanup, candidate_name, candidate, code, environment)
        for sequence in range(1, pairs + 1):
            row = {"sequence": sequence}
            for label, name in (("baseline", baseline_name), ("candidate", candidate_name)):
                for case in ("kept", "removed"):
                    outcome = _invoke_case(functions, name, case)
                    # IAM policy propagation can deny the first kept call.
                    attempts = 0
                    while (sequence == 1 and case == "kept" and not outcome["ok"]
                           and outcome["error_code"] in DENIED_CODES and attempts < 6):
                        sleep(5)
                        outcome = _invoke_case(functions, name, case)
                        attempts += 1
                    row[f"{label}_{case}"] = outcome
            row["passed"] = _pair_ok(row)
            result["pairs"].append(row)
        result["pairs_passed"] = sum(row["passed"] for row in result["pairs"])
        result["status"] = "passed" if result["pairs_passed"] == pairs else "failed"
    except Exception as exc:  # noqa: BLE001 - per-family isolation, recorded
        result.update(status=classify_setup_error(exc) if isinstance(
            exc, (BotoCoreError, ClientError)) else "failed",
            run_error=_error_code(exc), run_error_message=_error_message(exc))
    result["cleanup"] = cleanup.run()
    if result["status"] == "passed" and not result["cleanup"]["completed"]:
        result["status"] = "failed"
    return result


def main(argv=None):
    require_live_confirmation(mutating=True,
                              module="sentinel_nhi.lab.check_candidate_families_lab")
    parser = argparse.ArgumentParser(description=__doc__)
    add_confirmation_argument(parser)
    parser.add_argument("--pairs", type=int, default=DEFAULT_PAIRS,
                        help=f"replay pairs per family (1-20, default {DEFAULT_PAIRS})")
    parser.add_argument("--families", default=",".join(FAMILIES),
                        help="comma-separated subset of: " + ",".join(FAMILIES))
    args = parser.parse_args(argv)
    if not 1 <= args.pairs <= 20:
        parser.error("--pairs must be between 1 and 20")
    families = [name.strip() for name in args.families.split(",") if name.strip()]
    unknown = [name for name in families if name not in FAMILIES]
    if unknown or not families:
        parser.error(f"unknown families: {unknown or 'none selected'}")

    project()
    session, config, lab_role_arn = lab_session()
    run = uuid4().hex[:10]
    report = {
        "evidence_kind": "seeded_observation_live_shadow_replay_families",
        "scope": ("Seeded observation history; disposable shadow workloads per family. "
                  "SNS/Secrets/Lambda replay kept-vs-removed resources (single-action "
                  "catalog); SQS/KMS/DynamoDB/S3-tagging replay kept-vs-removed actions "
                  "on one exact resource. KMS key cleanup is disable + 7-day scheduled "
                  "deletion, not immediate deletion."),
        "engine_version": ENGINE_VERSION, "pairs_per_family": args.pairs,
        "families": [], "started_at": datetime.now(timezone.utc).isoformat(),
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    save_json(REPORT, report)
    for family in families:
        print(f"Replaying {family} ({args.pairs} pairs)...", flush=True)
        outcome = run_family(session, config, run, family, args.pairs, lab_role_arn)
        report["families"].append(outcome)
        save_json(REPORT, report)
        print(json.dumps({"family": family, "status": outcome["status"],
                          "pairs_passed": outcome["pairs_passed"],
                          "pairs_total": outcome["pairs_total"],
                          "cleanup_completed": outcome["cleanup"]["completed"]}), flush=True)
    report["summary"] = aggregate(report["families"])
    report["completed_at"] = datetime.now(timezone.utc).isoformat()
    save_json(REPORT, report)
    print(json.dumps(report["summary"], indent=2))
    return 0 if report["summary"]["passed"] == len(families) else 1


if __name__ == "__main__":
    raise SystemExit(main())
