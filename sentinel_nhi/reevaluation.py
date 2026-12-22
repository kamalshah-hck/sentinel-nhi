"""Track local reevaluation of scoped CloudTrail policy change events."""

import json
import sqlite3

from sentinel_nhi.activity import utc_time
from sentinel_nhi.drift_evidence import BUCKET_APIS, VERSION_APIS, read_policy_events
from sentinel_nhi.s3_policy_evidence import bucket_name


SCHEMA = (
    """CREATE TABLE IF NOT EXISTS reevaluations (
        event_id TEXT NOT NULL, identity_arn TEXT NOT NULL, identity_version TEXT NOT NULL,
        source_time TEXT NOT NULL, api TEXT NOT NULL, origin TEXT NOT NULL,
        analysis_scan_version TEXT, analysis_status TEXT,
        PRIMARY KEY (event_id,identity_arn)
    )""",
    """CREATE INDEX IF NOT EXISTS pending_reevaluation_time ON reevaluations (source_time)
        WHERE analysis_scan_version IS NULL""",
)


def identity_version(identity):
    return identity.get("role_id") or identity.get("user_id") or utc_time(identity["created_at"])


def target_index(snapshots):
    by_name, by_policy = {}, {}
    for snapshot in snapshots:
        for role in snapshot["identities"]:
            if role["kind"] not in {"role", "iam_user"}:
                continue
            key = role["arn"], identity_version(role)
            name = role["arn"].rsplit("/", 1)[-1]
            by_name.setdefault((role["kind"], name), {})[key] = role
            policies = role.get("permission_policies")
            if not isinstance(policies, dict):
                continue
            for record in policies.get("documents", []):
                if record["kind"] in {"managed", "group_managed", "boundary"}:
                    by_policy.setdefault(record["source"], {})[key] = role
    return by_name, by_policy


def queue_and_analyze(db, snapshot, activity_path, scan_version, comparisons):
    if activity_path is None or not activity_path.is_file():
        return "source_unavailable"
    previous = db.execute("""
        SELECT snapshot FROM observations WHERE version<>? ORDER BY observed_at DESC LIMIT 1
    """, (scan_version,)).fetchone()
    sources = [snapshot, json.loads(previous["snapshot"])] if previous else [snapshot]
    by_name, by_policy = target_index(sources)
    by_bucket = {}
    current_roles = {role["arn"]: role for role in snapshot["identities"] if role["kind"] in {"role", "iam_user"}}
    approvals = db.execute("""SELECT role_arn, probes FROM approvals a
                              WHERE version=(SELECT MAX(version) FROM approvals WHERE role_arn=a.role_arn)""")
    for approval in approvals:
        role = current_roles.get(approval["role_arn"])
        if role is None:
            continue
        for probe in json.loads(approval["probes"]):
            if probe.get("include_bucket_policy"):
                name = bucket_name(probe["resource"])
                by_bucket.setdefault(name, {})[(role["arn"], identity_version(role))] = role
    try:
        events = read_policy_events(activity_path, snapshot)
    except sqlite3.Error:
        return "source_unavailable"
    for event in events:
        if event["outcome"] != "no_error_reported":
            continue
        target = event["policy_change"]
        if event["api"] in VERSION_APIS:
            affected = by_policy.get(target["policyArn"], {})
        elif event["api"] in BUCKET_APIS:
            affected = by_bucket.get(target.get("bucketName"), {})
        elif "userName" in target:
            affected = by_name.get(("iam_user", target["userName"]), {})
        else:
            affected = by_name.get(("role", target.get("roleName")), {})
        for identity in affected.values():
            if utc_time(identity["created_at"]) > event["event_time"]:
                continue
            db.execute("""
                INSERT OR IGNORE INTO reevaluations
                    (event_id,identity_arn,identity_version,source_time,api,origin)
                VALUES (?,?,?,?,?,?)
            """, (event["event_id"], identity["arn"], identity_version(identity), event["event_time"],
                  event["api"], event["origin"]))
    checks = {check["role_arn"]: check["status"] for check in comparisons}
    jobs = db.execute("""
        SELECT event_id,identity_arn,identity_version FROM reevaluations
        WHERE analysis_scan_version IS NULL AND source_time < ?
    """, (utc_time(snapshot["collected_at"]),)).fetchall()
    for job in jobs:
        arn = job["identity_arn"]
        identity = current_roles.get(arn)
        if identity is None:
            status = "identity_unavailable"
        elif identity_version(identity) != job["identity_version"]:
            status = "identity_replaced"
        else:
            status = checks.get(arn, "unreviewed")
        db.execute("""
            UPDATE reevaluations SET analysis_scan_version=?, analysis_status=?
            WHERE event_id=? AND identity_arn=?
        """, (scan_version, status, job["event_id"], arn))
    return "checked"


def history(db, arn):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='reevaluations'").fetchone():
        return []
    rows = db.execute("""
        SELECT event_id,source_time,api,origin,analysis_scan_version,analysis_status FROM reevaluations
        WHERE identity_arn=? ORDER BY source_time DESC,event_id LIMIT 20
    """, (arn,)).fetchall()
    return [{"trigger": "CloudTrail policy change", **dict(row)} for row in rows]
