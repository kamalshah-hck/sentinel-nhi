"""Regression: initial baseline approval probe-cap handling.

Before the fix, initial approval without curated requests failed with
"Initial approval accepts up to 100 permission requests." Auto-generated
probes are now capped deterministically with truncation recorded; explicit
operator requests over the cap are still rejected.
"""

import pytest

from sentinel_nhi import baseline

ARN = "arn:aws:iam::111111111111:role/sentinel-nhi-lab/Demo"


def snapshot(actions=150, resources=3):
    statements = [{
        "Effect": "Allow",
        "Action": [f"s3:Action{i:03d}" for i in range(actions)],
        "Resource": [f"arn:aws:s3:::demo-bucket/prefix{j}/*" for j in range(resources)],
    }, {
        "Effect": "Deny", "Action": "s3:Action000",
        "Resource": "arn:aws:s3:::demo-bucket/prefix0/private/*",
    }]
    return {
        "schema_version": 1, "project_id": "111111111111", "region": "ap-southeast-2",
        "collected_at": "2026-12-22T00:00:00+00:00", "collection_status": "complete",
        "errors": [], "data_origin": "synthetic_test",
        "identities": [{
            "arn": ARN, "kind": "role", "name": "Demo", "types": ["T1"],
            "created_at": "2026-01-01T00:00:00+00:00", "role_id": "AROATEST",
            "trust_policy": {"Version": "2012-10-17", "Statement": []},
            "permission_policies": {
                "status": "collected", "boundary": None,
                "documents": [{"kind": "inline", "source": "DemoPolicy",
                               "is_default": True,
                               "document": {"Version": "2012-10-17",
                                            "Statement": statements}}]},
        }],
    }


def test_auto_probes_capped_with_truncation_recorded():
    probes, scope = baseline.auto_probes(snapshot(), ARN)
    assert len(probes) == 100
    assert scope["generated"] == 451  # 150 actions x 3 resources + 1 deny
    assert scope["kept"] == 100 and scope["truncated"] is True
    assert scope["distinct_actions"] == 100  # coverage-first selection
    # deterministic
    again, _ = baseline.auto_probes(snapshot(), ARN)
    assert [p["action"] for p in again] == [p["action"] for p in probes]


def test_initial_approval_without_requests_uses_capped_auto_probes(tmp_path):
    db = tmp_path / "baseline.sqlite3"
    recorded = baseline.record_scan(db, snapshot())
    result = baseline.approve(db, ARN, recorded["scan_version"], 0,
                              "initial baseline", "tester")  # requests=None
    assert result["probe_count"] == 100
    assert result["probe_scope"]["truncated"] is True
    assert result["probe_scope"]["generated"] == 451


def test_explicit_requests_over_cap_still_rejected(tmp_path):
    db = tmp_path / "baseline.sqlite3"
    recorded = baseline.record_scan(db, snapshot(actions=2, resources=1))
    too_many = [{"action": "s3:GetObject", "resource": "arn:aws:s3:::demo-bucket/k"}
                for _ in range(101)]
    with pytest.raises(ValueError, match="up to 100"):
        baseline.approve(db, ARN, recorded["scan_version"], 0,
                         "initial baseline", "tester", too_many)


def test_small_policy_auto_probes_not_truncated(tmp_path):
    db = tmp_path / "baseline.sqlite3"
    recorded = baseline.record_scan(db, snapshot(actions=2, resources=1))
    result = baseline.approve(db, ARN, recorded["scan_version"], 0,
                              "initial baseline", "tester")
    assert result["probe_scope"]["truncated"] is False
    assert result["probe_count"] == 3  # 2 allow + 1 deny
