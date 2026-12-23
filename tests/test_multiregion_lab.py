"""Multi-Region live-check harness: logic tests with fakes, no AWS."""

import json

import pytest

from sentinel_nhi.discovery import COVERAGE_KEYS
from sentinel_nhi.lab import check_multiregion_lab as harness

ACCOUNT = "111111111111"
PRIMARY, SECONDARY = harness.REGIONS


def coverage(status="collected", **overrides):
    rows = {key: {"status": status, "sources": {}, "errors": [],
                  "bindings_seen": 0} for key in COVERAGE_KEYS}
    rows.update(overrides)
    return rows


def snapshot(*, primary="collected", secondary="collected", identities=None,
             collection_status="complete"):
    if identities is None:
        identities = [
            {"arn": f"arn:aws:iam::{ACCOUNT}:role/one",
             "lambda_workloads": [{"name": "fn", "region": PRIMARY}]},
            {"arn": f"arn:aws:iam::{ACCOUNT}:role/two",
             "ecs_workloads": [{"name": "svc", "region": SECONDARY}]},
        ]
    return {
        "project_id": ACCOUNT, "region": PRIMARY,
        "regions": [PRIMARY, SECONDARY],
        "collection_status": collection_status,
        "identities": identities,
        "regional_coverage": {PRIMARY: coverage(primary),
                              SECONDARY: coverage(secondary)},
        "pagination_by_region": {PRIMARY: {}, SECONDARY: {}},
        "errors": [],
    }


def run(fake, tmp_path=None):
    calls = []

    def scan_fn(**kwargs):
        calls.append(kwargs)
        if isinstance(fake, Exception):
            raise fake
        return fake

    report = harness.run_multiregion_lab(
        scan_fn=scan_fn, project_id=ACCOUNT,
        report_path=(tmp_path / "report.json") if tmp_path else None)
    return report, calls


def test_both_regions_complete_is_verified(tmp_path):
    report, calls = run(snapshot(), tmp_path)
    assert calls == [{"region": PRIMARY, "regions": [PRIMARY, SECONDARY],
                      "expected_project": ACCOUNT}]
    assert report["status"] == "verified"
    assert report["identity_count"] == 2
    assert report["duplicate_identity_arns"] == []
    assert report["per_region"][PRIMARY]["status"] == "complete"
    assert report["per_region"][SECONDARY]["status"] == "complete"
    saved = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert saved["status"] == "verified"
    assert ACCOUNT not in json.dumps(saved)  # account masked everywhere
    assert saved["project"] == "****1111"


def test_partial_secondary_is_honest_not_failure():
    """SCP-denied us-east-1: partial recorded, primary complete -> verified."""
    denied = {key: {"status": "unavailable", "sources": {},
                    "errors": [{"operation": "regional_collection",
                                "subject": SECONDARY, "code": "AccessDenied",
                                "region": SECONDARY}],
                    "bindings_seen": 0} for key in COVERAGE_KEYS}
    fake = snapshot(collection_status="partial")
    fake["regional_coverage"][SECONDARY] = denied
    fake["errors"] = denied[COVERAGE_KEYS[0]]["errors"]
    report, _ = run(fake)
    assert report["status"] == "verified"
    assert report["collection_status"] == "partial"  # never smoothed over
    assert report["per_region"][SECONDARY]["status"] == "unavailable"
    assert report["per_region"][PRIMARY]["status"] == "complete"
    assert report["problems"] == []


def test_mixed_secondary_coverage_is_partial():
    fake = snapshot(collection_status="partial")
    fake["regional_coverage"][SECONDARY] = coverage(
        "collected",
        ecs_binding_coverage={"status": "partial", "sources": {},
                              "errors": [], "bindings_seen": 1})
    report, _ = run(fake)
    assert report["status"] == "verified"
    assert report["per_region"][SECONDARY]["status"] == "partial"


def test_partial_primary_is_partial_not_verified():
    fake = snapshot(primary="partial", collection_status="partial")
    report, _ = run(fake)
    assert report["status"] == "partial"
    assert harness.EXIT_CODES[report["status"]] == 2


def test_duplicate_identity_arns_fail_the_merge():
    arn = f"arn:aws:iam::{ACCOUNT}:role/dup"
    fake = snapshot(identities=[{"arn": arn}, {"arn": arn},
                                {"arn": f"arn:aws:iam::{ACCOUNT}:role/other"}])
    assert harness.duplicate_arns(fake["identities"]) == [arn]
    report, _ = run(fake)
    assert report["status"] == "failed"
    assert report["duplicate_identity_arns"] == [f"arn:aws:iam::****1111:role/dup"]
    assert any("duplicate identity ARNs" in p for p in report["problems"])
    assert ACCOUNT not in json.dumps(report)


def test_missing_regional_coverage_fails():
    fake = snapshot()
    del fake["regional_coverage"][SECONDARY]
    report, _ = run(fake)
    assert report["status"] == "failed"
    assert any("regional_coverage" in p for p in report["problems"])
    assert report["per_region"][SECONDARY]["status"] == "partial"


def test_unscanned_binding_region_stamp_fails():
    fake = snapshot(identities=[
        {"arn": f"arn:aws:iam::{ACCOUNT}:role/one",
         "lambda_workloads": [{"name": "fn", "region": "eu-west-1"}]}])
    report, _ = run(fake)
    assert report["status"] == "failed"
    assert any("eu-west-1" in p for p in report["problems"])


def test_scan_raising_is_failed_never_verified():
    report, _ = run(RuntimeError(f"denied for account {ACCOUNT}"))
    assert report["status"] == "failed"
    assert ACCOUNT not in json.dumps(report)


def test_region_status_never_overclaims():
    assert harness.region_status(coverage()) == "complete"
    assert harness.region_status(coverage("unavailable")) == "unavailable"
    assert harness.region_status(coverage("not_collected")) == "partial"
    assert harness.region_status({}) == "partial"
    assert harness.region_status(None) == "partial"


def test_main_refuses_without_confirmation(monkeypatch):
    monkeypatch.delenv("SENTINEL_NHI_LIVE_AWS", raising=False)
    with pytest.raises(SystemExit, match="Refusing to run"):
        harness.main([])
