"""Scheduled refresh runner: discovery, activity import, baseline drift check.

One cycle is the read-only product path on a timer (FR-03/04/06, refresh
at most every 15 minutes):

1. ``discovery.scan`` collects a fresh IAM inventory (STS account gate
   unchanged) and ``discovery.save_inventory`` persists it.
2. ``activity.import_history`` imports a bounded slice of CloudTrail
   Event History (default: last hour, at most 200 events; ingest
   deduplicates, so overlapping windows are safe). Each cycle also
   persists a per-identity activity-coverage window for the queried
   hour (complete only when unfiltered and under the limit), so
   accumulated cycles can eventually establish a definitive Orphan
   under FR-15; the coverage claim is recorded in the status file.
3. ``baseline.record_scan`` records the snapshot and runs drift checks
   against approved baselines, with the fresh activity evidence linked.

The runner itself is host software: it needs a machine (or container)
that stays up — a systemd service/timer, cron, or an EventBridge
Scheduler target that starts a task running ``--once``. It is not a
serverless deployment by itself, and it never mutates AWS resources.

A non-blocking ``flock`` on ``<data>/scheduler.lock`` guarantees a
single instance per data directory; a second invocation exits 3
without touching the status file owned by the running instance.
Every cycle writes ``<data>/scheduler-status.json`` atomically.

Exit codes: 0 complete, 2 partial collection, 1 failed cycle,
3 another instance holds the lock. (argparse usage errors exit 2 by
argparse convention, before any cycle runs.)
"""

import argparse
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import fcntl
import json
from pathlib import Path
import signal
import threading
import time

from sentinel_nhi import paths

DEFAULT_INTERVAL_MINUTES = 15
MIN_INTERVAL_MINUTES = 1
MAX_INTERVAL_MINUTES = 15  # FR-03/04/06: refresh at most every 15 minutes
DEFAULT_ACTIVITY_HOURS = 1
DEFAULT_ACTIVITY_LIMIT = 200
STATUS_NAME = "scheduler-status.json"
LOCK_NAME = "scheduler.lock"

EXIT_COMPLETE = 0
EXIT_FAILED = 1
EXIT_PARTIAL = 2
EXIT_LOCKED = 3


def validate_interval(minutes):
    """Interval guard: an integer cadence within the FR-03/04/06 bound."""
    if isinstance(minutes, bool) or not isinstance(minutes, int):
        raise ValueError("Interval must be a whole number of minutes.")
    if not MIN_INTERVAL_MINUTES <= minutes <= MAX_INTERVAL_MINUTES:
        raise ValueError(
            f"Interval must be between {MIN_INTERVAL_MINUTES} and "
            f"{MAX_INTERVAL_MINUTES} minutes (FR-03/04/06 refresh bound); "
            f"got {minutes}.")
    return minutes


REGION_NAME = re.compile(r"[a-z]{2,}(?:-[a-z]+)+-[0-9]+")  # mirrors discovery


def parse_regions(regions, region=None):
    """Normalize --regions (comma string or iterable) to a list or None.

    Mirrors discovery._resolve_regions validation so a bad cadence
    config fails at startup, not mid-cycle.
    """
    if regions is None:
        return None
    raw = regions.split(",") if isinstance(regions, str) else list(regions)
    names = []
    for entry in raw:
        for name in str(entry).split(","):
            name = name.strip()
            if name and name not in names:
                names.append(name)
    if not names:
        raise ValueError("--regions must name at least one AWS Region")
    invalid = [name for name in names if not REGION_NAME.fullmatch(name)]
    if invalid:
        raise ValueError(f"Invalid AWS Region name(s): {', '.join(invalid)}")
    if region and region not in names:
        raise ValueError("--region must be included in --regions when both are given")
    return names


@dataclass
class SchedulerConfig:
    profile: str | None = None          # None/"none" handling in paths.profile
    region: str | None = None
    regions: object = None              # comma string / iterable; normalized in post-init
    assume_role_arn: str | None = None  # External ID: SENTINEL_NHI_EXTERNAL_ID env only
    project_id: str | None = None       # expected account; env fallback in scan
    data_dir: Path | None = None        # default: paths.data_dir() at run time
    interval_minutes: int = DEFAULT_INTERVAL_MINUTES
    activity_hours: int = DEFAULT_ACTIVITY_HOURS
    activity_limit: int = DEFAULT_ACTIVITY_LIMIT

    def __post_init__(self):
        validate_interval(self.interval_minutes)
        if not 1 <= self.activity_hours <= 168:
            raise ValueError("Activity import window must be 1-168 hours.")
        if not 1 <= self.activity_limit <= 200:
            raise ValueError("Activity import limit must be 1-200 events.")
        if self.data_dir is not None:
            self.data_dir = Path(self.data_dir)
        self.regions = parse_regions(self.regions, self.region)
        if self.assume_role_arn is not None:
            from sentinel_nhi.aws_session import validate_role_arn
            self.assume_role_arn = validate_role_arn(self.assume_role_arn)

    @property
    def directory(self):
        return self.data_dir if self.data_dir is not None else paths.data_dir()

    @property
    def status_path(self):
        return self.directory / STATUS_NAME

    @property
    def lock_path(self):
        return self.directory / LOCK_NAME


@dataclass
class Dependencies:
    """Injectable step functions; defaults are the real product path."""

    scan: object = None
    save_inventory: object = None
    import_history: object = None
    record_scan: object = None
    flush_webhooks: object = None
    now: object = field(default=lambda: datetime.now(timezone.utc))
    monotonic: object = field(default=time.monotonic)

    def resolved(self):
        if self.scan is None or self.save_inventory is None:
            from sentinel_nhi.discovery import save_inventory, scan
            self.scan = self.scan or scan
            self.save_inventory = self.save_inventory or save_inventory
        if self.import_history is None:
            from sentinel_nhi.activity import import_history
            self.import_history = import_history
        if self.record_scan is None:
            from sentinel_nhi.baseline import record_scan
            self.record_scan = record_scan
        if self.flush_webhooks is None:
            self.flush_webhooks = _default_flush_webhooks
        return self


class AlreadyRunning(Exception):
    """Another scheduler instance holds the lock for this data directory."""


class InstanceLock:
    """Single-instance flock; held for the whole run, released on exit."""

    def __init__(self, path):
        self.path = Path(path)
        self._handle = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise AlreadyRunning(
                f"Another scheduler instance holds {self.path}; not starting.") from exc
        self._handle = handle
        return self

    def __exit__(self, *exc):
        if self._handle is not None:
            fcntl.flock(self._handle, fcntl.LOCK_UN)
            self._handle.close()
            self._handle = None
        return False


def _write_status(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
    temporary.replace(path)


def _default_flush_webhooks(directory):
    """Flush due webhook deliveries (FR-25) using saved dashboard settings.

    Returns a step record; ``unconfigured`` (no dashboard settings or no
    webhook URL) is a normal state, not a cycle error. Delivery
    failures are reported in the summary, never raised.
    """
    from contextlib import closing
    import sqlite3

    from sentinel_nhi import access, baseline, webhooks

    dashboard = directory / access.DATABASE.name
    store = directory / baseline.DATABASE.name
    if not dashboard.is_file() or not store.is_file():
        return {"status": "unconfigured"}
    with closing(sqlite3.connect(dashboard.resolve().as_uri() + "?mode=ro",
                                 uri=True)) as db:
        db.row_factory = sqlite3.Row
        _, settings = access.configuration(db)
    if not settings.webhook:
        return {"status": "unconfigured"}
    summary = webhooks.flush_due(store, settings)
    degraded = summary["failed"] or summary["dead"]
    return {"status": "partial" if degraded else "complete", **summary}


def _flush_webhooks_step(config, deps, record):
    """Webhook flush degrades the cycle to partial; it never crashes it."""
    try:
        step = deps.flush_webhooks(config.directory)
    except Exception as exc:
        step = {"status": "failed"}
        record["errors"].append(_error("webhooks", exc))
    record["steps"]["webhooks"] = step
    if step.get("status") in ("partial", "failed") and not any(
            error["step"] == "webhooks" for error in record["errors"]):
        record["errors"].append({
            "step": "webhooks", "error": "WebhookDeliveryDegraded",
            "message": "Some webhook deliveries failed or died; "
                       "see steps.webhooks and the delivery log."})


def _error(step, exc):
    from sentinel_nhi.aws_session import redact_external_id
    return {"step": step, "error": type(exc).__name__,
            "message": redact_external_id(str(exc))[:500]}


def run_cycle(config, deps=None, *, mode="once"):
    """Run one refresh cycle and persist its status record. Returns the record."""
    deps = (deps or Dependencies()).resolved()
    directory = config.directory
    started = deps.now()
    started_mono = deps.monotonic()
    record = {
        "schema_version": 1,
        "mode": mode,
        "status": "failed",
        "started_at": started.isoformat(),
        "completed_at": None,
        "duration_seconds": None,
        "interval_minutes": config.interval_minutes,
        "next_due_at": (started + timedelta(minutes=config.interval_minutes)).isoformat(),
        "steps": {},
        "errors": [],
    }
    if config.regions:
        record["regions"] = list(config.regions)
    if config.assume_role_arn:
        from sentinel_nhi.aws_session import mask_role_arn
        record["assume_role_arn"] = mask_role_arn(config.assume_role_arn)
    inventory_path = directory / "inventory.json"
    activity_db = directory / "activity.sqlite3"
    baseline_db = directory / "baseline-monitor.sqlite3"
    try:
        snapshot = deps.scan(profile=config.profile, region=config.region,
                             regions=config.regions,
                             assume_role_arn=config.assume_role_arn,
                             expected_project=config.project_id,
                             activity_path=activity_db)
        collection = snapshot.get("collection_status", "failed")
        record["steps"]["discovery"] = {
            "status": collection,
            "identities": len(snapshot.get("identities", [])),
            "errors": len(snapshot.get("errors", [])),
        }
        if collection == "failed":
            record["errors"].append({"step": "discovery", "error": "CollectionFailed",
                                     "message": "IAM inventory collection failed; "
                                                "existing evidence preserved."})
            _flush_webhooks_step(config, deps, record)
            return _finish(config, deps, record, started_mono)
        deps.save_inventory(inventory_path, snapshot)

        try:
            activity_kwargs = ({"assume_role_arn": config.assume_role_arn}
                               if config.assume_role_arn else {})
            activity = deps.import_history(config.profile, config.activity_hours,
                                           config.activity_limit, snapshot, activity_db,
                                           **activity_kwargs)
            record["steps"]["activity"] = {
                **{key: activity.get(key) for key in
                   ("accepted", "duplicates", "quarantined", "outside_scope", "matched_roles")},
                "coverage": activity.get("coverage"),
            }
        except Exception as exc:  # activity is evidence, not a cycle blocker
            record["steps"]["activity"] = {"status": "failed"}
            record["errors"].append(_error("activity", exc))

        report = deps.record_scan(baseline_db, snapshot,
                                  activity_path=activity_db, trigger="scheduler")
        checks = report.get("checks", [])
        record["steps"]["baseline"] = {
            "state": report.get("state"),
            "scan_version": report.get("scan_version"),
            "checks": len(checks),
            "drift_detected": sum(1 for check in checks
                                  if check.get("check_status") == "drift_detected"),
        }
        _flush_webhooks_step(config, deps, record)
        if collection == "partial" or record["errors"]:
            record["status"] = "partial"
        else:
            record["status"] = "complete"
    except Exception as exc:
        record["errors"].append(_error("cycle", exc))
        record["status"] = "failed"
    return _finish(config, deps, record, started_mono)


def _finish(config, deps, record, started_mono):
    record["completed_at"] = deps.now().isoformat()
    record["duration_seconds"] = round(deps.monotonic() - started_mono, 3)
    _write_status(config.status_path, record)
    return record


def exit_code(record):
    return {"complete": EXIT_COMPLETE, "partial": EXIT_PARTIAL}.get(
        record["status"], EXIT_FAILED)


def run_once(config, deps=None):
    """One cycle under the instance lock. Raises AlreadyRunning if locked."""
    with InstanceLock(config.lock_path):
        return run_cycle(config, deps, mode="once")


def run_loop(config, deps=None, *, stop_event=None, max_cycles=None, emit=print):
    """Cycle every interval_minutes until SIGTERM/SIGINT (or max_cycles).

    The wait is measured from each cycle's start, so a slow cycle does
    not drift the cadence; an overrun starts the next cycle immediately.
    A stop signal during the wait exits promptly; during a cycle it
    takes effect after that cycle finishes and its status is written.
    Returns the last cycle record (or None if stopped before cycle one).
    """
    stop = stop_event if stop_event is not None else threading.Event()
    deps = (deps or Dependencies()).resolved()
    last = None
    cycles = 0
    with InstanceLock(config.lock_path):
        while not stop.is_set():
            cycle_started = deps.monotonic()
            last = run_cycle(config, deps, mode="loop")
            emit(json.dumps(last, default=str))
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            wait = config.interval_minutes * 60 - (deps.monotonic() - cycle_started)
            if wait > 0:
                stop.wait(wait)
    return last


def _install_signal_handlers(stop):
    def handler(signum, frame):  # noqa: ARG001 - signal signature
        stop.set()
    for name in ("SIGTERM", "SIGINT"):
        signal.signal(getattr(signal, name), handler)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Sentinel-NHI scheduled refresh: discovery + activity "
                    "import + baseline drift check (FR-03/04/06)")
    parser.add_argument("--once", action="store_true",
                        help="run a single cycle and exit (cron / EventBridge target)")
    parser.add_argument("--interval-minutes", type=int,
                        default=DEFAULT_INTERVAL_MINUTES,
                        help=f"loop cadence, {MIN_INTERVAL_MINUTES}-{MAX_INTERVAL_MINUTES} "
                             f"minutes (default {DEFAULT_INTERVAL_MINUTES})")
    parser.add_argument("--profile", default=None,
                        help="AWS profile, or none for ambient credentials "
                             "(default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    parser.add_argument("--region", default=None,
                        help="AWS region (default: SENTINEL_NHI_REGION or ap-southeast-2)")
    parser.add_argument("--regions", default=None,
                        help="Comma-separated AWS regions for a multi-region cycle; "
                             "IAM collected once globally, regional bindings merged "
                             "(--region, if given, is the primary and must be included)")
    parser.add_argument("--assume-role-arn", default=None,
                        help="Cross-account read-only audit role to assume first; "
                             "External ID comes only from SENTINEL_NHI_EXTERNAL_ID "
                             "(env, never printed, logged or stored)")
    parser.add_argument("--project-id", default=None,
                        help="Expected 12-digit account ID (default: SENTINEL_NHI_PROJECT_ID)")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="data directory (default: SENTINEL_NHI_DATA or ./data)")
    parser.add_argument("--activity-hours", type=int, default=DEFAULT_ACTIVITY_HOURS,
                        help="CloudTrail history window per cycle, 1-168 (default 1)")
    parser.add_argument("--activity-limit", type=int, default=DEFAULT_ACTIVITY_LIMIT,
                        help="max CloudTrail events per cycle, 1-200 (default 200)")
    args = parser.parse_args(argv)
    try:
        config = SchedulerConfig(
            profile=args.profile, region=args.region, regions=args.regions,
            assume_role_arn=args.assume_role_arn, project_id=args.project_id,
            data_dir=args.data_dir, interval_minutes=args.interval_minutes,
            activity_hours=args.activity_hours, activity_limit=args.activity_limit)
    except ValueError as exc:
        parser.exit(2, f"Scheduler configuration invalid: {exc}\n")
    try:
        # Fail fast at startup (not mid-cycle) when no expected account
        # is named: the scheduler must never scan an unnamed account.
        # This check lives here, not in compose interpolation, so an
        # app-only `compose up` stays zero-config on every compose
        # implementation (podman-compose interpolates profiled-out
        # services and would otherwise block the dashboard too).
        paths.project_id(config.project_id)
    except ValueError as exc:
        parser.exit(2, f"Scheduler configuration invalid: {exc}\n")
    try:
        if args.once:
            record = run_once(config)
            print(json.dumps(record, indent=2, default=str))
            return exit_code(record)
        stop = threading.Event()
        _install_signal_handlers(stop)
        record = run_loop(config, stop_event=stop)
        return exit_code(record) if record else EXIT_COMPLETE
    except AlreadyRunning as exc:
        print(f"Scheduler not started: {exc}")
        return EXIT_LOCKED


if __name__ == "__main__":
    raise SystemExit(main())
