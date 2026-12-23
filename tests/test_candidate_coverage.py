"""Candidate-policy coverage widening: SQS/SNS/Lambda/KMS/SecretsManager,
DynamoDB tables and S3 object tagging.

Subtractive guarantee: a grant is removed only for an exact resource with
verified coverage and no observed use; observed grants are kept; nothing
is ever widened beyond the baseline policy.
"""

from datetime import datetime, timedelta, timezone

import pytest

from sentinel_nhi.recommendation import ObservationCoverage, draft_candidate

END = datetime(2026, 12, 22, tzinfo=timezone.utc)
START = END - timedelta(days=90)
ACCT = "111111111111"

FAMILIES = [
    # service, kept action/api, removed action, exact resource
    ("sqs", "sqs:SendMessage", "SendMessage", "sqs:DeleteMessage",
     f"arn:aws:sqs:ap-southeast-2:{ACCT}:demo-queue"),
    ("sns", "sns:Publish", "Publish", "sns:Publish",
     f"arn:aws:sns:ap-southeast-2:{ACCT}:demo-topic"),
    ("lambda", "lambda:InvokeFunction", "InvokeFunction", "lambda:InvokeFunction",
     f"arn:aws:lambda:ap-southeast-2:{ACCT}:function:demo-fn"),
    ("kms", "kms:Decrypt", "Decrypt", "kms:Encrypt",
     f"arn:aws:kms:ap-southeast-2:{ACCT}:key/1234abcd-12ab-34cd-56ef-1234567890ab"),
    ("secretsmanager", "secretsmanager:GetSecretValue", "GetSecretValue",
     "secretsmanager:GetSecretValue",
     f"arn:aws:secretsmanager:ap-southeast-2:{ACCT}:secret:demo-secret-AbCdEf"),
]


def coverage(resource):
    return ObservationCoverage(START, END, True, True, True, True,
                               data_resources=frozenset({resource}))


def policy(actions, resource):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}]}


def event(service, api, resource):
    return {"origin": "event_history", "service": f"{service}.amazonaws.com",
            "event_category": "Management", "api": api,
            "outcome": "no_error_reported",
            "event_time": (END - timedelta(days=1)).isoformat(),
            "resources": [resource]}


@pytest.mark.parametrize("service,kept,api,removed,resource", FAMILIES)
def test_unobserved_grant_removed_observed_kept(service, kept, api, removed, resource):
    actions = [kept] if kept == removed else [kept, removed]
    # second exact resource, covered but never used -> its grant is removed
    other = resource + "-other" if service != "kms" else resource[:-1] + "c"
    baseline = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource},
        {"Effect": "Allow", "Action": kept, "Resource": other}]}
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_resources=frozenset({resource, other}))
    result = draft_candidate(baseline, [event(service, api, resource)], cov, 90, set())
    assert result["status"] == "Unverified"
    removed_pairs = {(row["action"], row["resource"]) for row in result["removed"]}
    assert (kept, other) in removed_pairs  # covered, unobserved -> removed
    assert (kept, resource) not in removed_pairs  # observed -> kept
    if kept != removed:
        assert (removed, resource) in removed_pairs
    # subtractive: candidate grants subset of baseline grants
    candidate = {(a, r) for st in result["policy"]["Statement"]
                 for a in ([st["Action"]] if isinstance(st["Action"], str) else st["Action"])
                 for r in ([st["Resource"]] if isinstance(st["Resource"], str) else st["Resource"])}
    baseline_pairs = {(a, r) for a in actions for r in (resource,)} | {(kept, other)}
    assert candidate <= baseline_pairs


@pytest.mark.parametrize("service,kept,api,removed,resource", FAMILIES)
def test_no_coverage_no_removal(service, kept, api, removed, resource):
    baseline = policy([kept, removed] if kept != removed else [kept], resource)
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_resources=frozenset({"arn:aws:sqs:ap-southeast-2:"
                                                        f"{ACCT}:unrelated"}))
    result = draft_candidate(baseline, [], cov, 90, set())
    assert result["status"] == "Ineligible"  # nothing removable without coverage


TABLE = f"arn:aws:dynamodb:ap-southeast-2:{ACCT}:table/demo-orders"
OBJECT = "arn:aws:s3:::demo-bucket/probe.txt"
DYNAMODB_APIS = ["GetItem", "PutItem", "UpdateItem", "DeleteItem", "Query", "Scan"]
S3_APIS = ["GetObject", "PutObject", "DeleteObject",
           "GetObjectTagging", "PutObjectTagging", "DeleteObjectTagging"]


def data_event(service, api, resource):
    return {"origin": "s3_trail" if service == "s3" else "event_history",
            "service": f"{service}.amazonaws.com", "event_category": "Data",
            "api": api, "outcome": "no_error_reported",
            "event_time": (END - timedelta(days=1)).isoformat(),
            "resources": [resource]}


def grants_of(policy_doc):
    return {(a, r) for st in policy_doc["Statement"]
            for a in ([st["Action"]] if isinstance(st["Action"], str) else st["Action"])
            for r in ([st["Resource"]] if isinstance(st["Resource"], str)
                      else st["Resource"])}


@pytest.mark.parametrize("api", DYNAMODB_APIS)
def test_dynamodb_unobserved_removed_observed_kept(api):
    kept = f"dynamodb:{api}"
    removed = "dynamodb:GetItem" if api != "GetItem" else "dynamodb:PutItem"
    baseline = policy([kept, removed], TABLE)
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_tables=frozenset({TABLE}))
    result = draft_candidate(baseline, [data_event("dynamodb", api, TABLE)],
                             cov, 90, set())
    assert result["status"] == "Unverified"
    assert {(r["action"], r["resource"]) for r in result["removed"]} == {(removed, TABLE)}
    assert grants_of(result["policy"]) == {(kept, TABLE)} <= grants_of(baseline)


@pytest.mark.parametrize("api", DYNAMODB_APIS)
def test_dynamodb_no_table_coverage_no_removal(api):
    baseline = policy([f"dynamodb:{api}", "dynamodb:Scan"], TABLE)
    cov = ObservationCoverage(
        START, END, True, True, True, True,
        data_tables=frozenset({f"arn:aws:dynamodb:ap-southeast-2:{ACCT}:table/other"}))
    assert draft_candidate(baseline, [], cov, 90, set())["status"] == "Ineligible"


def test_dynamodb_index_and_wildcard_resources_never_removed():
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_tables=frozenset({TABLE}))
    for resource in (TABLE + "/index/by-date",
                     f"arn:aws:dynamodb:ap-southeast-2:{ACCT}:table/*"):
        baseline = policy(["dynamodb:GetItem", "dynamodb:PutItem"], resource)
        assert draft_candidate(baseline, [], cov, 90, set())["status"] == "Ineligible"


@pytest.mark.parametrize("api", S3_APIS)
def test_s3_unobserved_removed_observed_kept(api):
    kept = f"s3:{api}"
    removed = "s3:GetObject" if api != "GetObject" else "s3:DeleteObjectTagging"
    baseline = policy([kept, removed], OBJECT)
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_buckets=frozenset({"demo-bucket"}))
    result = draft_candidate(baseline, [data_event("s3", api, OBJECT)], cov, 90, set())
    assert result["status"] == "Unverified"
    assert {(r["action"], r["resource"]) for r in result["removed"]} == {(removed, OBJECT)}
    assert grants_of(result["policy"]) == {(kept, OBJECT)} <= grants_of(baseline)


@pytest.mark.parametrize("api", S3_APIS)
def test_s3_no_bucket_coverage_no_removal(api):
    baseline = policy([f"s3:{api}", "s3:GetObject"], OBJECT)
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_buckets=frozenset({"other-bucket"}))
    assert draft_candidate(baseline, [], cov, 90, set())["status"] == "Ineligible"


def test_s3_bucket_level_and_wildcard_never_removed():
    """ListBucket (bucket ARN) stays unsupported; wildcard objects too."""
    cov = ObservationCoverage(START, END, True, True, True, True,
                              data_buckets=frozenset({"demo-bucket"}))
    for action, resource in (("s3:ListBucket", "arn:aws:s3:::demo-bucket"),
                             ("s3:GetObjectTagging", "arn:aws:s3:::demo-bucket/*")):
        baseline = policy([action, "s3:GetObject"], resource)
        assert draft_candidate(baseline, [], cov, 90, set())["status"] == "Ineligible"


def test_wildcard_resource_never_removed():
    baseline = policy(["sqs:SendMessage", "sqs:DeleteMessage"],
                      f"arn:aws:sqs:ap-southeast-2:{ACCT}:*")
    result = draft_candidate(baseline, [], coverage(
        f"arn:aws:sqs:ap-southeast-2:{ACCT}:demo-queue"), 90, set())
    assert result["status"] == "Ineligible"
