"""Local baseline review and read-only drift monitoring for collected IAM roles."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from getpass import getuser
import hashlib
import json
from pathlib import Path
import sqlite3

from botocore.exceptions import BotoCoreError, ClientError
from pydantic import ValidationError

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.drift import compare_snapshots, snapshot_identity
from sentinel_nhi.drift_evidence import link_cloudtrail

DATABASE = SNAPSHOT.with_name("baseline-monitor.sqlite3")
SCHEMA = """
CREATE TABLE IF NOT EXISTS observations (
    version TEXT PRIMARY KEY,
    observed_at TEXT NOT NULL,
    snapshot TEXT NOT NULL,
    report TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS observations_by_time ON observations (observed_at DESC);
CREATE TABLE IF NOT EXISTS approvals (
    version INTEGER PRIMARY KEY,
    role_arn TEXT NOT NULL,
    observation TEXT NOT NULL REFERENCES observations(version),
    probes TEXT NOT NULL,
    probe_scope TEXT,
    operator TEXT NOT NULL,
    reason TEXT NOT NULL,
    approved_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_by_role ON approvals (role_arn, version DESC);
CREATE TABLE IF NOT EXISTS automatic_approvals (
    approval INTEGER PRIMARY KEY REFERENCES approvals(version),
    previous INTEGER NOT NULL REFERENCES approvals(version),
    source_event_ids TEXT NOT NULL,
    evidence TEXT NOT NULL
);
"""


@contextmanager
def transaction(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        columns = {row[1] for row in connection.execute("PRAGMA table_info(approvals)")}
        if "probe_scope" not in columns:  # databases created before probe-scope recording
            connection.execute("ALTER TABLE approvals ADD COLUMN probe_scope TEXT")
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
    finally:
        connection.close()


def latest_observation(db):
    return db.execute("SELECT * FROM observations ORDER BY observed_at DESC LIMIT 1").fetchone()


def approved_baselines(db):
    return db.execute("""
        SELECT a.*, o.snapshot
        FROM approvals a JOIN observations o ON a.observation = o.version
        WHERE a.version IN (SELECT MAX(version) FROM approvals GROUP BY role_arn)
        ORDER BY a.role_arn
    """).fetchall()


def check_baselines(db, snapshot, activity_path=None):
    results = []
    for approval in approved_baselines(db):
        row = {"role_arn": approval["role_arn"], "baseline_version": approval["version"]}
        try:
            comparison = compare_snapshots(json.loads(approval["snapshot"]), snapshot,
                                           approval["role_arn"], json.loads(approval["probes"]))
        except ValueError as exc:
            row.update(status="insufficient_evidence", reason=str(exc))
        else:
            try:
                link_cloudtrail(activity_path, snapshot, comparison)
            except sqlite3.Error:
                for change in comparison["configuration_changes"]:
                    change["cloudtrail"] = {"status": "source_unavailable"}
            status = "no_change_detected"
            if comparison["needs_review"] or comparison["trust_requires_review"]:
                status = "needs_review"
            if comparison["added"] or comparison["removed"]:
                status = "drift_detected"
            comparison["scope"] = "Approved baseline comparison for configured probes and comparable versioned permission sets."
            row.update(status=status, comparison=comparison)
        results.append(row)
    return results


def record_scan(path, snapshot, *, activity_path=None, trigger="saved_scan"):
    observed_at = datetime.fromisoformat(snapshot["collected_at"])
    if observed_at.tzinfo is None:
        raise ValueError("Snapshot collection time must include a time zone.")
    observed_at = observed_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
    serialized = json.dumps(snapshot, sort_keys=True, default=str, separators=(",", ":"))
    version = hashlib.sha256(serialized.encode()).hexdigest()
    with transaction(path) as db:
        previous = latest_observation(db)
        if previous:
            last_snapshot = json.loads(previous["snapshot"])
            if any(snapshot[field] != last_snapshot[field] for field in ("project_id", "region")):
                raise ValueError("This monitor is already tracking another AWS project or Region.")
            if previous["version"] == version:
                return json.loads(previous["report"])
            if observed_at <= previous["observed_at"]:
                raise ValueError("This scan is older than or concurrent with the latest recorded scan.")
        checks = check_baselines(db, snapshot, activity_path)
        report = {"scan_version": version, "collected_at": snapshot["collected_at"],
                  "collection_status": snapshot["collection_status"], "collection_errors": snapshot["errors"],
                  "trigger": trigger, "source_time": observed_at,
                  "state": "checked" if checks else "unreviewed", "checks": checks}
        db.execute("INSERT INTO observations VALUES (?, ?, ?, ?)",
                   (version, observed_at, serialized, json.dumps(report)))
        return report


MAX_PROBES = 100


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def auto_probes(snapshot, role_arn, limit=MAX_PROBES):
    """Generate drift probes from a role's collected policies.

    Expands every statement's actions x resources (NotAction/NotResource
    statements are skipped: they cannot be probed as a positive request),
    then greedily keeps up to ``limit`` probes maximising distinct
    action/resource/effect coverage, deterministically. Returns
    (probes, scope) where scope records generated/kept counts and whether
    the set was truncated, so a capped baseline never claims full coverage.
    """
    from sentinel_nhi.drift import active_inputs

    role, collection = snapshot_identity(snapshot, role_arn)
    policies, _boundary = active_inputs(collection)
    candidates, seen = [], set()
    for document in policies:
        statements = document.get("Statement", []) if isinstance(document, dict) else []
        for statement in _as_list(statements):
            if not isinstance(statement, dict) or "NotAction" in statement or "NotResource" in statement:
                continue
            effect = statement.get("Effect", "Allow")
            context = {}
            condition = statement.get("Condition", {})
            if isinstance(condition, dict):
                for operator in ("StringEquals", "StringLike"):
                    pairs = condition.get(operator, {})
                    if isinstance(pairs, dict):
                        for key, value in pairs.items():
                            values = _as_list(value)
                            if values and isinstance(values[0], str):
                                context[key] = values[0]
            for action in _as_list(statement.get("Action")):
                for resource in _as_list(statement.get("Resource")):
                    if not isinstance(action, str) or not isinstance(resource, str):
                        continue
                    key = (effect, action.lower(), resource,
                           json.dumps(context, sort_keys=True))
                    if key in seen:
                        continue
                    seen.add(key)
                    candidates.append({
                        "label": f"auto {effect} {action}"[:120],
                        "action": action, "resource": resource, "context": context,
                        "include_bucket_policy": False, "trust_caller_arn": None,
                        "_effect": effect})
    candidates.sort(key=lambda p: (p["action"].lower(), p["resource"], p["_effect"]))
    kept, actions, resources, effects = [], set(), set(), set()
    remaining = list(candidates)
    while remaining and len(kept) < limit:
        def gain(probe):
            return ((probe["action"].lower() not in actions) * 4
                    + (probe["resource"] not in resources) * 2
                    + (probe["_effect"] not in effects))
        best = max(remaining, key=lambda p: (gain(p),))
        # deterministic tie-break: first candidate in sorted order with max gain
        best = next(p for p in remaining if gain(p) == gain(best))
        remaining.remove(best)
        kept.append(best)
        actions.add(best["action"].lower())
        resources.add(best["resource"])
        effects.add(best["_effect"])
    probes = [{k: v for k, v in probe.items() if not k.startswith("_")} for probe in kept]
    scope = {"source": "auto_generated_from_collected_policies",
             "generated": len(candidates), "kept": len(probes),
             "limit": limit, "truncated": len(candidates) > len(probes),
             "distinct_actions": len(actions), "distinct_resources": len(resources)}
    return probes, scope


def approve(path, role_arn, scan_version, previous_version, reason, operator, requests=None):
    with transaction(path) as db:
        return approve_locked(db, role_arn, scan_version, previous_version, reason, operator, requests)


def approve_locked(db, role_arn, scan_version, previous_version, reason, operator, requests=None):
    from sentinel_nhi.main import ComparisonProbe

    reason, operator = reason.strip(), operator.strip()
    if not reason or not operator:
        raise ValueError("An operator and a nonblank approval reason are required.")
    current = latest_observation(db)
    if current is None or current["version"] != scan_version:
        raise ValueError("The inventory changed. Review the current scan before approving.")
    previous = next((row for row in approved_baselines(db) if row["role_arn"] == role_arn), None)
    if previous_version != (previous["version"] if previous else 0):
        raise ValueError("The baseline changed. Review the current version before approving.")
    if previous and previous["observation"] == scan_version:
        raise ValueError("This snapshot is already the approved baseline.")
    snapshot = json.loads(current["snapshot"])
    probe_scope = None
    if previous:
        if requests is not None:
            raise ValueError("Approval must retain the existing permission requests.")
        probes = json.loads(previous["probes"])
        probe_scope = json.loads(previous["probe_scope"]) if previous["probe_scope"] else None
    elif requests is None:
        # No curated requests supplied: generate probes from the collected
        # policies, capped at MAX_PROBES with truncation recorded.
        generated, probe_scope = auto_probes(snapshot, role_arn)
        probes = [ComparisonProbe.model_validate(probe).model_dump() for probe in generated]
    else:
        if not isinstance(requests, list) or len(requests) > MAX_PROBES:
            raise ValueError("Initial approval accepts up to 100 permission requests.")
        probes = [ComparisonProbe.model_validate(probe).model_dump() for probe in requests]
        probe_scope = {"source": "operator_supplied", "generated": len(probes),
                       "kept": len(probes), "limit": MAX_PROBES, "truncated": False}

    comparison = compare_snapshots(json.loads(previous["snapshot"]) if previous else snapshot,
                                   snapshot, role_arn, probes)
    if comparison["needs_review"]:
        raise ValueError("Resolve uncertain permission decisions before approving this baseline.")
    approved_at = datetime.now(timezone.utc).isoformat()
    cursor = db.execute("""
        INSERT INTO approvals (role_arn, observation, probes, probe_scope, operator, reason, approved_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (role_arn, scan_version, json.dumps(probes),
          json.dumps(probe_scope) if probe_scope else None, operator, reason, approved_at))
    return {"baseline_version": cursor.lastrowid, "scan_version": scan_version,
            "role_arn": role_arn, "operator": operator, "reason": reason, "approved_at": approved_at,
            "probe_count": len(probes), "probe_scope": probe_scope}


def status(path):
    with transaction(path) as db:
        current = latest_observation(db)
        if current is None:
            return {"state": "no_scans"}
        snapshot = json.loads(current["snapshot"])
        roles = [role["arn"] for role in snapshot["identities"]
                 if role["kind"] == "role" and isinstance(role["permission_policies"], dict)]
        history = db.execute("""
            SELECT a.version AS baseline_version, a.role_arn, a.observation AS scan_version,
                   a.operator, a.reason, a.approved_at,
                   CASE WHEN auto.approval IS NOT NULL THEN 'Auto-accepted' END AS decision
            FROM approvals a LEFT JOIN automatic_approvals auto ON auto.approval=a.version ORDER BY a.version
        """)
        checks = check_baselines(db, snapshot)
        monitored = {check["role_arn"] for check in checks}
        return {"state": "checked" if checks else "unreviewed",
                "scan_version": current["version"], "collected_at": snapshot["collected_at"],
                "collection_status": snapshot["collection_status"], "collection_errors": snapshot["errors"],
                "unreviewed_roles": [role for role in roles if role not in monitored],
                "checks": checks, "approval_history": [{key: value for key, value in dict(row).items() if value is not None}
                                                     for row in history]}


def review(path, role_arn):
    with transaction(path) as db:
        current = latest_observation(db)
        if current is None:
            raise ValueError("Run a monitored refresh before reviewing a role.")
        snapshot = json.loads(current["snapshot"])
        role, _ = snapshot_identity(snapshot, role_arn)
        check = next((row for row in check_baselines(db, snapshot) if row["role_arn"] == role_arn), None)
        return {
            "scan_version": current["version"],
            "baseline_version": check["baseline_version"] if check else 0,
            "collected_at": snapshot["collected_at"],
            "project_id": snapshot["project_id"],
            "region": snapshot["region"],
            "role": role,
            "check": check,
        }


def main():
    parser = argparse.ArgumentParser(description="Approve and monitor local Sentinel NHI baselines")
    parser.add_argument("--db", type=Path, default=DATABASE)
    commands = parser.add_subparsers(dest="command", required=True)
    refresh = commands.add_parser("refresh", help="Read a fresh AWS inventory and run drift checks")
    refresh.add_argument("--profile", default=None, help="AWS profile, or none for ambient credentials (default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    commands.add_parser("status", help="Show the current review and approval versions")
    inspect = commands.add_parser("review", help="Review the exact collected policy documents for one role")
    inspect.add_argument("--role-arn", required=True)
    approval = commands.add_parser("approve", help="Approve the current snapshot for one role")
    approval.add_argument("--role-arn", required=True)
    approval.add_argument("--scan-version", required=True)
    approval.add_argument("--expect-baseline", type=int, required=True, help="0 for an initial approval")
    approval.add_argument("--reason", required=True)
    approval.add_argument("--requests", type=Path, help="Permission request JSON for the initial approval")
    args = parser.parse_args()

    try:
        if args.command == "refresh":
            result = record_scan(args.db, scan(profile=args.profile), trigger="reconciliation_refresh")
        elif args.command == "status":
            result = status(args.db)
        elif args.command == "review":
            result = review(args.db, args.role_arn)
        else:
            probes = json.loads(args.requests.read_text(encoding="utf-8-sig")) if args.requests else None
            result = approve(args.db, args.role_arn, args.scan_version,
                             args.expect_baseline, args.reason, getuser(), probes)
    except (OSError, sqlite3.Error, BotoCoreError, ClientError, ValueError, KeyError, TypeError) as exc:
        message = "Invalid permission request JSON." if isinstance(exc, ValidationError) else str(exc)
        parser.exit(1, f"Baseline monitor failed: {message}\n")
    print(json.dumps(result, indent=2, default=str))
    return 2 if args.command == "refresh" and result["collection_status"] == "partial" else 0


if __name__ == "__main__":
    raise SystemExit(main())
