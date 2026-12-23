"""Scheduler runner tests: fakes only, no AWS calls."""

import json
from datetime import datetime, timezone

import pytest

from sentinel_nhi import scheduler
from sentinel_nhi.scheduler import (
    AlreadyRunning, Dependencies, InstanceLock, SchedulerConfig,
    exit_code, run_cycle, run_loop, run_once, validate_interval,
)

SNAPSHOT = {
    "schema_version": 1,
    "project_id": "111111111111",
    "region": "ap-southeast-2",
    "collected_at": "2026-12-22T00:00:00+00:00",
    "collection_status": "complete",
    "identities": [{"name": "a"}, {"name": "b"}],
    "errors": [],
}


def _counter():
    ticks = iter([100.0, 102.5])
    state = {"value": 102.5}
    def monotonic():
        try:
            state["value"] = next(ticks)
        except StopIteration:
            state["value"] += 1.0
        return state["value"]
    return monotonic


def fake_deps(**overrides):
    calls = []
    deps = Dependencies(
        scan=lambda **kw: calls.append(("scan", kw)) or dict(SNAPSHOT),
        save_inventory=lambda path, snap: calls.append(("save", path)),
        import_history=lambda *a: calls.append(("activity", a)) or {
            "accepted": 3, "duplicates": 1, "quarantined": 0,
            "outside_scope": 0, "matched_roles": 1},
        record_scan=lambda db, snap, **kw: calls.append(("baseline", kw)) or {
            "state": "checked", "scan_version": "v1",
            "checks": [{"check_status": "drift_detected"},
                       {"check_status": "no_change_detected"}]},
        now=lambda: datetime(2026, 12, 22, tzinfo=timezone.utc),
        monotonic=_counter(),
    )
    for key, value in overrides.items():
        setattr(deps, key, value)
    return deps, calls


def test_once_success_records_status(tmp_path):
    deps, calls = fake_deps()
    config = SchedulerConfig(profile="none", data_dir=tmp_path)
    record = run_once(config, deps)
    assert record["status"] == "complete"
    assert exit_code(record) == 0
    assert [name for name, _ in calls] == ["scan", "save", "activity", "baseline"]
    assert calls[0][1]["profile"] == "none"
    assert calls[3][1]["trigger"] == "scheduler"
    assert record["steps"]["discovery"] == {"status": "complete", "identities": 2, "errors": 0}
    assert record["steps"]["baseline"]["drift_detected"] == 1
    assert record["duration_seconds"] == 2.5
    assert record["next_due_at"] == "2026-12-22T00:15:00+00:00"
    on_disk = json.loads((tmp_path / "scheduler-status.json").read_text())
    assert on_disk == record


def test_once_failure_recording(tmp_path):
    def boom(**kw):
        raise ValueError("AWS profile points to a different project")
    deps, _ = fake_deps(scan=boom)
    record = run_once(SchedulerConfig(data_dir=tmp_path), deps)
    assert record["status"] == "failed"
    assert exit_code(record) == 1
    assert record["errors"][0]["step"] == "cycle"
    assert "different project" in record["errors"][0]["message"]
    assert json.loads((tmp_path / "scheduler-status.json").read_text())["status"] == "failed"


def test_failed_collection_skips_downstream(tmp_path):
    deps, calls = fake_deps(
        scan=lambda **kw: {**SNAPSHOT, "collection_status": "failed"})
    record = run_once(SchedulerConfig(data_dir=tmp_path), deps)
    assert record["status"] == "failed"
    assert [name for name, _ in calls] == []  # no save/activity/baseline


def test_partial_collection_and_activity_failure(tmp_path):
    deps, _ = fake_deps(
        scan=lambda **kw: {**SNAPSHOT, "collection_status": "partial",
                           "errors": [{"operation": "x"}]})
    record = run_once(SchedulerConfig(data_dir=tmp_path), deps)
    assert record["status"] == "partial"
    assert exit_code(record) == 2

    def activity_boom(*a):
        raise RuntimeError("cloudtrail unavailable")
    deps, calls = fake_deps(import_history=activity_boom)
    record = run_once(SchedulerConfig(data_dir=tmp_path), deps)
    assert record["status"] == "partial"          # baseline still ran
    assert record["steps"]["activity"] == {"status": "failed"}
    assert [name for name, _ in calls][-1] == "baseline"


def test_lock_contention(tmp_path):
    config = SchedulerConfig(data_dir=tmp_path)
    deps, calls = fake_deps()
    with InstanceLock(config.lock_path):
        with pytest.raises(AlreadyRunning):
            run_once(config, deps)
    assert calls == []
    assert not (tmp_path / "scheduler-status.json").exists()  # owner's file untouched
    record = run_once(config, deps)  # lock free again after release
    assert record["status"] == "complete"


def test_interval_validation():
    assert validate_interval(1) == 1
    assert validate_interval(15) == 15
    for bad in (0, -5, 16, 60, 1.5, "15", True, None):
        with pytest.raises(ValueError):
            validate_interval(bad)
    with pytest.raises(ValueError):
        SchedulerConfig(interval_minutes=30)
    with pytest.raises(ValueError):
        SchedulerConfig(activity_limit=201)
    with pytest.raises(SystemExit) as exc:
        scheduler.main(["--once", "--interval-minutes", "99"])
    assert exc.value.code == 2


def test_loop_cycles_and_stop(tmp_path):
    deps, calls = fake_deps()
    emitted, waits = [], []

    class FakeStop:
        def is_set(self):
            return False
        def wait(self, timeout):
            waits.append(timeout)
            return False

    record = run_loop(SchedulerConfig(data_dir=tmp_path, interval_minutes=1),
                      deps, stop_event=FakeStop(), max_cycles=2, emit=emitted.append)
    assert waits and 0 < waits[0] <= 60
    assert record["mode"] == "loop"
    assert len(emitted) == 2
    assert [name for name, _ in calls].count("scan") == 2

    import threading
    stop = threading.Event()
    stop.set()
    assert run_loop(SchedulerConfig(data_dir=tmp_path), deps,
                    stop_event=stop, emit=emitted.append) is None


def test_cycle_status_file_atomic_shape(tmp_path):
    deps, _ = fake_deps()
    run_cycle(SchedulerConfig(data_dir=tmp_path), deps)
    record = json.loads((tmp_path / "scheduler-status.json").read_text())
    for key in ("status", "started_at", "completed_at", "duration_seconds",
                "interval_minutes", "next_due_at", "steps", "errors"):
        assert key in record
    assert not list(tmp_path.glob("*.tmp"))


def test_main_fails_fast_without_project_id(monkeypatch, capsys):
    """No expected account named -> exit 2 before any cycle (compose-safe)."""
    monkeypatch.delenv("SENTINEL_NHI_PROJECT_ID", raising=False)
    with pytest.raises(SystemExit) as exc:
        scheduler.main(["--once", "--profile", "none"])
    assert exc.value.code == 2
    assert "SENTINEL_NHI_PROJECT_ID" in capsys.readouterr().err
