"""Poll the configured CloudTrail delivery source and record collection health."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from tempfile import NamedTemporaryFile

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.activity import DATABASE, aws_session, import_s3
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.scoped_data_events import coverage_from_selectors

CONFIG = SNAPSHOT.with_name("trail-monitor-config.json")
STATUS = SNAPSHOT.with_name("trail-monitor-status.json")
MAX_OBJECTS = 50


def read_json(path, default=None):
    return json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else default


def save_status(path, status):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".tmp", dir=path.parent, delete=False) as handle:
        temporary = handle.name
        json.dump(status, handle, indent=2)
    file = Path(temporary)
    try:
        file.replace(path)
    finally:
        file.unlink(missing_ok=True)


def current_status(config_path=CONFIG, status_path=STATUS, now=None):
    config = read_json(config_path)
    status = read_json(status_path, {"state": "awaiting_first_poll"})
    if config is None:
        return {"state": "unconfigured"}
    now = now or datetime.now(timezone.utc)
    completed = status.get("completed_at")
    overdue = bool(completed and now - datetime.fromisoformat(completed) > timedelta(minutes=2 * config["interval_minutes"]))
    return {**status, "interval_minutes": config["interval_minutes"], "coverage": config["coverage"], "overdue": overdue}


def import_recent_and_backlog(s3, bucket, prefix, inventory, db_path, now):
    root = prefix.rstrip("/") + "/"
    # An explicitly configured day or narrower prefix already targets a bounded range.
    if not root.endswith(f"/CloudTrail/{inventory['region']}/"):
        return import_s3(s3, bucket, root, MAX_OBJECTS, inventory, db_path)
    today = now.astimezone(timezone.utc).strftime("%Y/%m/%d/")
    recent = import_s3(s3, bucket, root + today, MAX_OBJECTS // 2, inventory, db_path)
    # Leave a portion of the budget for older logs, preserving the shared database checkpoints.
    remaining = MAX_OBJECTS - recent["imported_objects"] - len(recent["failures"])
    backlog = import_s3(s3, bucket, root, remaining, inventory, db_path)
    count_fields = ("imported_objects", "accepted", "duplicates", "quarantined", "outside_scope", "matched_roles")
    failures = {row["source"]: row for row in backlog["failures"]}
    failures.update({row["source"]: row for row in recent["failures"] if row["source"] in failures or backlog["limit_reached"]})
    return {**backlog, **{field: recent[field] + backlog[field] for field in count_fields},
            "recent_imported_objects": recent["imported_objects"], "failures": list(failures.values())}


def poll(config, inventory, db_path):
    if (config["project_id"], config["region"]) != (inventory["project_id"], inventory["region"]):
        raise ValueError("Trail and inventory refer to different AWS projects or Regions.")
    session, settings = aws_session(config["profile"], inventory)
    client = session.client("cloudtrail", config=settings)
    trail = client.get_trail_status(Name=config["trail_arn"])
    try:
        data_scope = coverage_from_selectors(client.get_event_selectors(TrailName=config["trail_arn"]))
    except (BotoCoreError, ClientError):
        data_scope = {"status": "unavailable", "s3_object_prefixes": [], "dynamodb_tables": []}
    latest = trail.get("LatestDeliveryTime")
    delivered = latest.isoformat() if latest else None
    result = import_recent_and_backlog(session.client("s3", config=settings), config["bucket"], config["prefix"],
                                       inventory, db_path, datetime.now(timezone.utc))
    if not trail["IsLogging"]:
        state = "trail_stopped"
    elif trail.get("LatestDeliveryError"):
        state = "delivery_error"
    elif result["failures"] or result["quarantined"] or result["limit_reached"]:
        state = "partial"
    elif not result["imported_objects"] and not result["skipped_objects"]:
        state = "awaiting_delivery"
    else:
        state = "ok"
    return {"state": state, "trail_logging": trail["IsLogging"], "last_delivery_at": delivered,
            "delivery_error": trail.get("LatestDeliveryError"), "import": result, "data_event_scope": data_scope}


def run_once(config_path=CONFIG, inventory_path=SNAPSHOT, db_path=DATABASE, status_path=STATUS):
    previous = read_json(status_path, {})
    started = datetime.now(timezone.utc).isoformat()
    config = None
    try:
        config = read_json(config_path)
        inventory = read_json(inventory_path)
        if config is None or inventory is None:
            raise ValueError("Trail configuration and a saved IAM inventory are required.")
        result = poll(config, inventory, db_path)
        if result["state"] in {"ok", "partial"} and db_path.is_file():
            from sentinel_nhi.inventory_monitor import refresh_for_policy_events

            try:
                result["drift_status"] = refresh_for_policy_events(config_path, inventory_path, inventory, db_path)
            except (OSError, ValueError, sqlite3.Error) as exc:
                # Collection succeeded even if the separate local comparison has to retry.
                result.update(drift_status="failed", drift_error=type(exc).__name__)
    except (OSError, ValueError, KeyError, BotoCoreError, ClientError, sqlite3.Error) as exc:
        code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
        result = {"state": "poll_failed", "error": code, "last_delivery_at": previous.get("last_delivery_at")}
    if config and config.get("iam_change_queue_url"):
        from sentinel_nhi.policy_event_worker import run_once as poll_policy_queue

        try:
            result["event_queue"] = poll_policy_queue(config_path, inventory_path, db_path, inventory_path.with_name("inventory-monitor-status.json"))
        except (OSError, ValueError, KeyError, BotoCoreError, ClientError, sqlite3.Error) as exc:
            result["event_queue"] = {"status": "failed", "error": type(exc).__name__}
    completed = datetime.now(timezone.utc).isoformat()
    result.update(started_at=started, completed_at=completed,
                  last_successful_poll_at=previous.get("last_successful_poll_at"),
                  last_ingested_at=previous.get("last_ingested_at"))
    if result["state"] in {"ok", "awaiting_delivery"}:
        result["last_successful_poll_at"] = completed
    if result.get("import", {}).get("imported_objects"):
        result["last_ingested_at"] = completed
    save_status(status_path, result)
    return result


def main():
    status = run_once()
    print(json.dumps(status, indent=2))
    return 0 if status["state"] in {"ok", "awaiting_delivery"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
