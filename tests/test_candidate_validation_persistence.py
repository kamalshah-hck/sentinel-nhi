"""Candidate validation persistence (sprint 5 stage 6).

Saved live-validation results surface in the report executive
summary instead of Unverified only for the exact identity AND the
exact draft policy (hash match), in the snapshot's project/region.
"""

import json

from sentinel_nhi import candidate_validation as cv
from sentinel_nhi import report_bundle

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ARN = f"arn:aws:iam::{ACCOUNT}:role/Demo-Lambda-Role"
POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject"],
     "Resource": [f"arn:aws:s3:::example-bucket/*"]}]}


def validation_report(policy=POLICY, *, gates_passed=True):
    digest = cv.policy_hash(policy)
    status = "passed" if gates_passed else "failed"
    return {
        "policy_sha256": digest,
        "draft": {"policy": policy, "status": "Unverified",
                  "removed": [{"action": "s3:PutObject", "resource": "*"}]},
        "checks": {
            "syntax": {"status": "passed", "policy_sha256": digest},
            "aws_validation": {"status": status, "policy_sha256": digest,
                               "findings": []},
            "simulation": {"status": status, "policy_sha256": digest,
                           "cases": [{"action": "s3:GetObject", "resource": "*",
                                      "expected": "allowed",
                                      "actual": "allowed"}]},
        },
        # No replay evidence: honest ceiling is Unverified unless the
        # gates failed, which must surface as Failed.
    }


def snapshot_and_rows():
    snapshot = {
        "project_id": ACCOUNT, "region": REGION,
        "collected_at": "2026-12-23T00:00:00+00:00",
        "identities": [{"arn": ARN, "name": "Demo-Lambda-Role",
                        "types": ["Lambda"]}],
    }
    rows = [{"arn": ARN, "name": "Demo-Lambda-Role",
             "lifecycle": {"state": "Active"}}]
    return snapshot, rows


def stub_readiness(monkeypatch, policy=POLICY):
    monkeypatch.setattr(
        report_bundle, "live_readiness",
        lambda *a, **kw: {
            "status": "Unverified", "reasons": [],
            "draft": {"policy": policy,
                      "removed": [{"action": "s3:PutObject",
                                   "resource": "*"}]}})


def summary(tmp_path, monkeypatch):
    snapshot, rows = snapshot_and_rows()
    return report_bundle._candidate_summary(
        snapshot, rows, tmp_path, tmp_path / "activity.sqlite3")


def test_store_round_trip_and_atomic_replace(tmp_path):
    path = tmp_path / cv.VALIDATION_STORE_NAME
    record = cv.save_validation_result(
        path, identity_arn=ARN, project_id=ACCOUNT, region=REGION,
        report=validation_report(), now="2026-12-23T01:00:00+00:00")
    assert record["status"] == "Unverified"  # gates pass, no replay yet
    loaded = cv.load_validation_store(path)
    assert loaded[ARN]["validated_at"] == "2026-12-23T01:00:00+00:00"
    assert loaded[ARN]["policy_sha256"] == cv.policy_hash(POLICY)
    assert not list(tmp_path.glob("*.tmp"))
    # A later failed validation replaces the earlier record.
    cv.save_validation_result(
        path, identity_arn=ARN, project_id=ACCOUNT, region=REGION,
        report=validation_report(gates_passed=False),
        now="2026-12-23T02:00:00+00:00")
    assert cv.load_validation_store(path)[ARN]["status"] == "Failed"
    assert cv.load_validation_store(tmp_path / "missing.json") == {}


def test_saved_failed_validation_surfaces_instead_of_unverified(tmp_path, monkeypatch):
    stub_readiness(monkeypatch)
    cv.save_validation_result(
        tmp_path / cv.VALIDATION_STORE_NAME, identity_arn=ARN,
        project_id=ACCOUNT, region=REGION,
        report=validation_report(gates_passed=False),
        now="2026-12-23T01:00:00+00:00")
    result = summary(tmp_path, monkeypatch)
    item = result["items"][0]
    assert item["validation_status"] == "Failed"
    assert item["validation_source"] == f"saved {cv.VALIDATION_STORE_NAME}"
    assert item["validated_at"] == "2026-12-23T01:00:00+00:00"
    assert item["policy_sha256"] == cv.policy_hash(POLICY)
    assert result["validation_statuses"] == {"Failed": 1}


def test_saved_validation_for_other_policy_does_not_upgrade(tmp_path, monkeypatch):
    stub_readiness(monkeypatch)
    other = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": ["*"]}]}
    cv.save_validation_result(
        tmp_path / cv.VALIDATION_STORE_NAME, identity_arn=ARN,
        project_id=ACCOUNT, region=REGION,
        report=validation_report(other, gates_passed=False))
    item = summary(tmp_path, monkeypatch)["items"][0]
    assert item["validation_status"] == "Unverified"
    assert "validation_source" not in item


def test_saved_validation_other_identity_or_scope_ignored(tmp_path, monkeypatch):
    stub_readiness(monkeypatch)
    cv.save_validation_result(
        tmp_path / cv.VALIDATION_STORE_NAME,
        identity_arn=f"arn:aws:iam::{ACCOUNT}:role/Other",
        project_id=ACCOUNT, region=REGION,
        report=validation_report(gates_passed=False))
    assert summary(tmp_path, monkeypatch)["items"][0]["validation_status"] == \
        "Unverified"
    cv.save_validation_result(
        tmp_path / cv.VALIDATION_STORE_NAME, identity_arn=ARN,
        project_id="222222222222", region=REGION,
        report=validation_report(gates_passed=False))
    assert summary(tmp_path, monkeypatch)["items"][0]["validation_status"] == \
        "Unverified"


def test_legacy_seeded_report_also_requires_policy_match(tmp_path, monkeypatch):
    stub_readiness(monkeypatch)
    seeded = {**validation_report(gates_passed=False),
              "identity_arn": ARN, "project_id": ACCOUNT, "region": REGION}
    (tmp_path / cv.LAB_REPORT_NAME).write_text(json.dumps(seeded))
    item = summary(tmp_path, monkeypatch)["items"][0]
    assert item["validation_status"] == "Failed"
    assert "seeded-candidate-validation" in item["validation_source"]
    # Same identity, different policy: no upgrade.
    other = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": ["*"]}]}
    seeded = {**validation_report(other, gates_passed=False),
              "identity_arn": ARN, "project_id": ACCOUNT, "region": REGION}
    (tmp_path / cv.LAB_REPORT_NAME).write_text(json.dumps(seeded))
    assert summary(tmp_path, monkeypatch)["items"][0]["validation_status"] == \
        "Unverified"
