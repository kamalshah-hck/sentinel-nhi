"""Activity-coverage writer + definitive Orphan (FR-15): fakes only."""

import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from sentinel_nhi import activity, demo, scheduler
from sentinel_nhi.activity import (
    coverage_for, coverage_summary, history_coverage_declaration, ingest,
    record_coverage,
)
from sentinel_nhi.lifecycle import lifecycle_for

PROJECT = "111111111111"  # obviously fake; never a real account
REGION = "ap-southeast-2"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
ROLE_ARN = f"arn:aws:iam::{PROJECT}:role/unbound-role"
OTHER_ARN = f"arn:aws:iam::{PROJECT}:role/other-role"


def identity(arn=ROLE_ARN, role_id="AROAUNBOUNDROLE00001"):
    return {"arn": arn, "name": arn.rsplit("/", 1)[-1], "kind": "role",
            "types": ["T1"], "role_id": role_id,
            "created_at": (NOW - timedelta(days=200)).isoformat(),
            "lambda_workloads": [], "ecs_workloads": [], "ec2_workloads": [],
            "iam_last_used": {}}


def snapshot(identities=None):
    return {"schema_version": 1, "project_id": PROJECT, "region": REGION,
            "collected_at": NOW.isoformat(), "collection_status": "complete",
            "identities": identities if identities is not None else [identity()],
            "errors": [],
            "lambda_binding_coverage": {"status": "collected"},
            "schedule_coverage": {"status": "collected"}}


def event(event_id, when, arn=ROLE_ARN, role_id="AROAUNBOUNDROLE00001"):
    name = arn.rsplit("/", 1)[-1]
    return {"eventID": event_id, "eventTime": when.isoformat(),
            "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity",
            "awsRegion": REGION, "recipientAccountId": PROJECT,
            "userIdentity": {
                "type": "AssumedRole", "accountId": PROJECT,
                "principalId": f"{role_id}:session",
                "arn": f"arn:aws:sts::{PROJECT}:assumed-role/{name}/session",
                "sessionContext": {"sessionIssuer": {
                    "type": "Role", "accountId": PROJECT,
                    "principalId": role_id, "arn": arn}}}}


def lifecycle(tmp_path, db, ident=None, snap=None):
    ident = ident or identity()
    return lifecycle_for(ident, snap or snapshot([ident]), tmp_path, db, now=NOW)


def test_ingest_writes_coverage_per_identity(tmp_path):
    db = tmp_path / "activity.sqlite3"
    snap = snapshot([identity(), identity(OTHER_ARN, "AROAOTHERROLE0000001")])
    result = ingest(db, [event("e1", NOW - timedelta(days=1))], snap,
                    origin="file_replay", source="log.json#abc")
    assert result["accepted"] == 1
    assert result["coverage"]["status"] == "incomplete"  # replay proves nothing
    assert result["coverage"]["rows"] == 2
    with closing(sqlite3.connect(db)) as conn:
        rows = conn.execute(
            "SELECT identity_arn, identity_id, origin, source, window_start, "
            "window_end, status, events_seen, recorded_at FROM activity_coverage "
            "ORDER BY identity_arn").fetchall()
    assert len(rows) == 2
    by_arn = {row[0]: row for row in rows}
    assert by_arn[ROLE_ARN][7] == 1       # events seen for this identity
    assert by_arn[OTHER_ARN][7] == 0
    assert by_arn[ROLE_ARN][1] == "AROAUNBOUNDROLE00001"
    assert by_arn[ROLE_ARN][4] == by_arn[ROLE_ARN][5]  # observed window
    assert all(row[8] for row in rows)    # recorded_at persisted
    summary = coverage_summary(db)
    assert summary["identities"] == 2
    assert summary["incomplete_windows"] == 2
    assert summary["complete_windows"] == 0


def test_history_declaration_bounds():
    complete = history_coverage_declaration(24, 200, 50, None, NOW)
    assert complete["status"] == "complete"
    assert complete["window_start"] == NOW - timedelta(hours=24)
    assert "management" in complete["scope"]
    truncated = history_coverage_declaration(24, 200, 200, None, NOW)
    assert truncated["status"] == "incomplete"
    assert "truncated" in truncated["reason"]
    filtered = history_coverage_declaration(24, 200, 3, "GetCallerIdentity", NOW)
    assert filtered["status"] == "incomplete"
    assert "filtered" in filtered["reason"]


def test_definitive_orphan_with_complete_long_coverage(tmp_path):
    db = tmp_path / "activity.sqlite3"
    record_coverage(db, snapshot(), origin="declared", source="trail-verified",
                    window_start=NOW - timedelta(days=100), window_end=NOW,
                    status="complete", reason="Trail logging verified continuously.",
                    scope="operator_declared")
    result = lifecycle(tmp_path, db)
    assert result["state"] == "Orphan"
    assert result["provisional"] is False
    assert result["orphan_assessment"]["definitive"] is True
    assert result["orphan_assessment"]["provisional_candidate"] is False
    coverage = result["coverage"]["activity_coverage"]
    assert coverage["complete"] is True
    assert coverage["covered_days"] == 90
    assert coverage["legacy_snapshot_declaration"] is False


def test_definitive_orphan_from_unioned_windows(tmp_path):
    db = tmp_path / "activity.sqlite3"
    # Two adjacent complete windows (e.g. accumulated scheduler cycles
    # plus a declared backfill) union-cover the required 90 days.
    for start, end in ((NOW - timedelta(days=120), NOW - timedelta(days=45)),
                       (NOW - timedelta(days=45), NOW)):
        record_coverage(db, snapshot(), origin="event_history", source="history",
                        window_start=start, window_end=end, status="complete",
                        reason="Unfiltered query under limit.",
                        scope="cloudtrail_event_history_management_events")
    result = lifecycle(tmp_path, db)
    assert result["state"] == "Orphan"
    assert result["orphan_assessment"]["definitive"] is True


def test_provisional_with_short_coverage(tmp_path):
    db = tmp_path / "activity.sqlite3"
    record_coverage(db, snapshot(), origin="event_history", source="history",
                    window_start=NOW - timedelta(days=30), window_end=NOW,
                    status="complete", reason="Unfiltered query under limit.",
                    scope="cloudtrail_event_history_management_events")
    result = lifecycle(tmp_path, db)
    assert result["state"] == "Insufficient evidence"
    assert result["provisional"] is True
    assert result["orphan_assessment"]["definitive"] is False
    assert result["orphan_assessment"]["provisional_candidate"] is True
    assert "30 of 90" in result["coverage"]["activity_coverage"]["reason"]
    assert "Provisional orphan candidate" in result["orphan_assessment"]["reason"]


def test_provisional_with_gap_incomplete_and_missing(tmp_path):
    db = tmp_path / "activity.sqlite3"
    # Long but gapped complete coverage.
    for start, end in ((NOW - timedelta(days=100), NOW - timedelta(days=50)),
                       (NOW - timedelta(days=40), NOW)):
        record_coverage(db, snapshot(), origin="declared", source="trail",
                        window_start=start, window_end=end, status="complete",
                        reason="verified")
    result = lifecycle(tmp_path, db)
    assert result["provisional"] is True
    assert result["orphan_assessment"]["provisional_candidate"] is True
    assert result["coverage"]["activity_coverage"]["gaps"]

    # Long but incomplete coverage never counts.
    db2 = tmp_path / "incomplete.sqlite3"
    record_coverage(db2, snapshot(), origin="s3_trail", source="s3://bucket/key",
                    window_start=NOW - timedelta(days=120), window_end=NOW,
                    status="incomplete", reason="Single trail log object.")
    result = lifecycle(tmp_path, db2)
    assert result["state"] == "Insufficient evidence"
    assert "incomplete" in result["coverage"]["activity_coverage"]["reason"]

    # No store at all (fresh scan).
    result = lifecycle(tmp_path, tmp_path / "missing.sqlite3")
    assert result["state"] == "Insufficient evidence"
    assert result["orphan_assessment"]["provisional_candidate"] is True
    assert "No activity evidence store" in \
        result["coverage"]["activity_coverage"]["reason"]


def test_coverage_for_recreated_role_does_not_transfer(tmp_path):
    db = tmp_path / "activity.sqlite3"
    old = identity(role_id="AROAOLDROLE000000001")
    record_coverage(db, snapshot([old]), origin="declared", source="trail",
                    window_start=NOW - timedelta(days=100), window_end=NOW,
                    status="complete", reason="verified")
    recreated = identity(role_id="AROANEWROLE000000001")
    result = lifecycle(tmp_path, db, ident=recreated)
    assert result["state"] == "Insufficient evidence"
    assert result["coverage"]["activity_coverage"]["complete"] is False


def test_quarantine_downgrades_complete_declaration(tmp_path):
    db = tmp_path / "activity.sqlite3"
    result = ingest(
        db, [event("e1", NOW - timedelta(days=1)), {"not": "an event"}],
        snapshot(), origin="event_history", source="history",
        coverage=history_coverage_declaration(24, 200, 2, None, NOW))
    assert result["quarantined"] == 1
    assert result["coverage"]["status"] == "incomplete"
    assert "quarantined" in result["coverage"]["reason"]


def test_migration_from_old_schema(tmp_path):
    db = tmp_path / "activity.sqlite3"
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.executescript("""
            CREATE TABLE events (
                origin TEXT NOT NULL, project TEXT NOT NULL, region TEXT NOT NULL,
                event_id TEXT NOT NULL, event_time TEXT NOT NULL, role_arn TEXT,
                evidence TEXT NOT NULL,
                PRIMARY KEY (origin, project, region, event_id));
            CREATE TABLE quarantine (
                origin TEXT NOT NULL, source TEXT NOT NULL,
                record_number INTEGER NOT NULL, reason TEXT NOT NULL,
                PRIMARY KEY (origin, source, record_number));
            CREATE TABLE imports (
                id INTEGER PRIMARY KEY, origin TEXT NOT NULL, source TEXT NOT NULL,
                completed_at TEXT NOT NULL, summary TEXT NOT NULL);
        """)
        conn.execute(
            "INSERT INTO events VALUES ('event_history', ?, ?, 'old-1', ?, NULL, '{}')",
            (PROJECT, REGION, NOW.isoformat()))
    # Read paths report the pre-coverage store honestly, without crashing.
    assert "predates coverage" in coverage_summary(db)["note"]
    assessed = coverage_for(db, PROJECT, REGION, ROLE_ARN, "AROAUNBOUNDROLE00001",
                            NOW - timedelta(days=90), NOW)
    assert assessed["complete"] is False
    assert "predates coverage" in assessed["reason"]
    # Next import migrates additively and preserves old events.
    ingest(db, [event("e2", NOW)], snapshot(),
           origin="event_history", source="history",
           coverage=history_coverage_declaration(1, 200, 1, None, NOW))
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2
        assert conn.execute(
            "SELECT COUNT(*) FROM activity_coverage").fetchone()[0] == 1
    assert coverage_summary(db)["complete_windows"] == 1


def test_scheduler_cycle_records_coverage(tmp_path):
    snap = snapshot()
    calls = []

    def fake_import_history(profile, hours, limit, inventory, db_path):
        calls.append((hours, limit))
        declaration = history_coverage_declaration(hours, limit, 0, None, NOW)
        return ingest(db_path, [], inventory, origin="event_history",
                      source="fake-history", coverage=declaration)

    deps = scheduler.Dependencies(
        scan=lambda **kw: dict(snap),
        save_inventory=lambda path, snap_: None,
        import_history=fake_import_history,
        record_scan=lambda db, snap_, **kw: {
            "state": "checked", "scan_version": "v1", "checks": []},
        now=lambda: NOW,
        monotonic=iter([100.0, 101.0]).__next__,
    )
    record = scheduler.run_once(
        scheduler.SchedulerConfig(profile="none", data_dir=tmp_path), deps)
    assert record["status"] == "complete"
    assert calls == [(1, 200)]
    coverage = record["steps"]["activity"]["coverage"]
    assert coverage["status"] == "complete"
    assert coverage["rows"] == 1
    on_disk = json.loads((tmp_path / "scheduler-status.json").read_text())
    assert on_disk["steps"]["activity"]["coverage"]["status"] == "complete"
    summary = coverage_summary(tmp_path / "activity.sqlite3")
    assert summary["complete_windows"] == 1
    assert summary["by_origin"]["event_history"]["complete"] == 1


def test_demo_coverage_rows_are_labelled_synthetic(tmp_path):
    manifest = demo.seed(tmp_path, now=NOW)
    assert manifest["activity"]["coverage"]["status"] == "complete"
    assert manifest["activity"]["coverage"]["scope"] == "synthetic_demo_declared"
    db = tmp_path / "activity.sqlite3"
    summary = coverage_summary(db)
    assert summary["identities"] == 5
    assert summary["complete_windows"] == 5
    with closing(sqlite3.connect(db)) as conn:
        reasons = {row[0] for row in conn.execute(
            "SELECT reason FROM activity_coverage")}
    assert all("SYNTHETIC" in reason for reason in reasons)
    snap = json.loads((tmp_path / "inventory.json").read_text())
    orphan = next(row for row in snap["identities"]
                  if row["name"] == "Demo-Orphan-Role")
    result = lifecycle_for(orphan, snap, tmp_path, db, now=NOW)
    assert result["state"] == "Orphan"
    assert result["orphan_assessment"]["definitive"] is True
    assert result["coverage"]["activity_coverage"]["complete"] is True


def test_coverage_cli_declare_and_status(tmp_path, monkeypatch, capsys):
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(json.dumps(snapshot()), encoding="utf-8")
    db = tmp_path / "activity.sqlite3"
    monkeypatch.setattr(sys, "argv", [
        "activity", "--db", str(db), "--inventory", str(inventory_path),
        "declare-coverage",
        "--start", (NOW - timedelta(days=100)).isoformat(),
        "--end", NOW.isoformat(),
        "--source", "trail-verified", "--reason", "Logging verified."])
    assert activity.main() == 0
    declared = json.loads(capsys.readouterr().out)
    assert declared["status"] == "complete"
    assert declared["rows"] == 1

    monkeypatch.setattr(sys, "argv", ["activity", "--db", str(db), "coverage"])
    assert activity.main() == 0
    status = json.loads(capsys.readouterr().out)
    assert status["complete_windows"] == 1
    assert status["by_origin"]["declared"]["complete"] == 1

    with pytest.raises(ValueError):
        record_coverage(db, snapshot(), origin="declared", source="x",
                        window_start=None, window_end=NOW,
                        status="complete", reason="no bounds")
