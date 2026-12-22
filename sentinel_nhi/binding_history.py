"""Store positive workload-binding observations across inventory scans."""

from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3

from sentinel_nhi.schedules import summarize_schedules

BINDING_FIELDS = {"lambda": ("lambda_workloads", "arn"), "ecs": ("ecs_workloads", "arn"),
                  "ec2": ("ec2_workloads", "instance_id"), "ecs_revision": ("ecs_definitions", "arn"),
                  "ecs_service": ("ecs_services", "arn"),
                  "ec2_template": ("ec2_launch_templates", "id"),
                  "ec2_instance_profile": ("ec2_instance_profiles", "arn"),
                  "schedule": ("schedule_workloads", "arn"), "oidc": ("oidc_workloads", "arn")}
HISTORY_NAME = "binding-history.sqlite3"


def read_bindings(identity, observed_at, *, live):
    for service, (field, key) in BINDING_FIELDS.items():
        for item in identity.get(field, []):
            resource = item[key]
            name = item.get("name", resource.rsplit("/", 1)[-1])
            schedules = item.get("schedules", [])
            state, period = summarize_schedules(schedules, item.get("schedule_reads_complete", False))
            yield {
                "id": resource, "service": service, "label": name, "source": item["source"],
                "region": item.get("region"), "target_arn": item.get("target_arn"),
                "observed_at": observed_at, "live": live and item.get("live", True), "role_field": item.get("role_field"),
                "session_name": name if service in {"lambda", "ecs", "ec2"} else None,
                "service_arns": item.get("service_arns", []), "auto_scaling_groups": item.get("auto_scaling_groups", []), "schedule": state, "period_days": period, "schedules": schedules,
                "schedule_reads_complete": item.get("schedule_reads_complete", False),
            }


def binding_key(binding):
    # ``region``/``target_arn`` only distinguish multi-region and
    # schedule bindings (e.g. the same EC2 instance ID in two
    # Regions, or one rule targeting two resources under one role).
    # Legacy single-region bindings keep their original 3-tuple key.
    key = (binding["service"], binding["id"], binding["role_field"])
    if binding.get("region") or binding.get("target_arn"):
        key += (binding.get("region"), binding.get("target_arn"))
    return key


def identity_key(snapshot, identity):
    stable = identity.get("role_id") or datetime.fromisoformat(str(identity["created_at"])).astimezone(timezone.utc).isoformat()
    return snapshot["project_id"], snapshot["region"], identity["arn"], stable


def record_snapshot(path, snapshot):
    observed = datetime.fromisoformat(snapshot["collected_at"]).astimezone(timezone.utc).isoformat(timespec="microseconds")
    rows = [(*identity_key(snapshot, identity), json.dumps(binding_key(binding)), observed, json.dumps(binding))
            for identity in snapshot["identities"] if identity["kind"] == "role"
            for binding in read_bindings(identity, observed, live=True)]
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS binding_observations (
                project TEXT, region TEXT, identity_arn TEXT, identity_id TEXT, binding_key TEXT,
                observed_at TEXT NOT NULL, binding TEXT NOT NULL,
                PRIMARY KEY (project, region, identity_arn, identity_id, binding_key)
            )
        """)
        db.executemany("""
            INSERT INTO binding_observations VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(project, region, identity_arn, identity_id, binding_key) DO UPDATE SET
                observed_at = excluded.observed_at, binding = excluded.binding
            WHERE excluded.observed_at >= binding_observations.observed_at
        """, rows)


def read_history(path, snapshot, identity):
    if not path.is_file() or identity["kind"] != "role":
        return []
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        rows = db.execute("""
            SELECT binding FROM binding_observations
            WHERE project = ? AND region = ? AND identity_arn = ? AND identity_id = ?
            ORDER BY observed_at DESC, binding_key
        """, identity_key(snapshot, identity))
        return [{**json.loads(binding), "live": False} for (binding,) in rows]
