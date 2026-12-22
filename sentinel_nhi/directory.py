"""Build evidence views for the authorized inventory and existing baseline store."""

from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3

from sentinel_nhi import baseline, findings, reevaluation
from sentinel_nhi.lifecycle import lifecycle_for
from sentinel_nhi.recommendation import analyze_usage
from sentinel_nhi.risk import live_risk
from sentinel_nhi.risk_lab import json_ready


def scan_age(snapshot, settings):
    collected = datetime.fromisoformat(snapshot["collected_at"])
    age = max(0, int((datetime.now(timezone.utc) - collected).total_seconds()))
    return {"collected_at": snapshot["collected_at"], "age_seconds": age, "stale": age > settings.stale_minutes * 60,
            "collection_status": snapshot["collection_status"], "errors": snapshot.get("errors", []),
            "synthetic": bool(snapshot.get("synthetic")),
            "data_origin": snapshot.get("data_origin", "live_scan"),
            "config_inventory": snapshot.get("config_inventory", {}).get("status", "not_collected")}


def risk_baseline_checks(directory, snapshot):
    path = directory / baseline.DATABASE.name
    if not path.is_file():
        return {}
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        current = baseline.latest_observation(db)
        if current is None or current["version"] != findings.digest(snapshot):
            return {}
        return {row["role_arn"]: row for row in baseline.check_baselines(db, snapshot)}


def identity_evidence(identity, snapshot, directory, activity_path, settings, *, risk_checks=None, include_sensitivity=False,
                      include_governance=False):
    details = {key: identity[key] for key in ("name", "arn", "kind", "types", "classification") if key in identity}
    collection = identity.get("permission_policies")
    details["policy_status"] = collection.get("status") if isinstance(collection, dict) else collection
    details.update(lifecycle=None, risk=None)
    if identity["types"]:
        if not settings.activity_enabled:
            activity_path = activity_path.with_name("activity-disabled")
        result = lifecycle_for(identity, snapshot, directory, activity_path)
        if risk_checks is None:
            risk_checks = risk_baseline_checks(directory, snapshot)
        usage, _, _ = analyze_usage(identity, snapshot, result, activity_path)
        if include_governance:
            keys = identity.get("access_keys", [])
            collected = datetime.fromisoformat(snapshot["collected_at"])
            overdue = sum(key["status"] == "Active" and
                          (collected - datetime.fromisoformat(str(key["created_at"]))).days >= 90 for key in keys)
            details.update(usage_gap=usage, overdue_keys=overdue)
        details.update(lifecycle=result, risk=json_ready(live_risk(
            identity, snapshot, result, comparison=risk_checks.get(identity["arn"]), include_sensitivity=include_sensitivity,
            usage=usage, trusted_accounts=getattr(settings, "trusted_accounts", ()))))
    return details


def baseline_evidence(path, snapshot, arn, activity_path=None):
    version = findings.digest(snapshot)
    result = {"state": "Unreviewed", "current_scan": version, "previous_version": 0,
              "history": [], "comparison": None, "reevaluation_history": [],
              "versioned_set_available": arn in snapshot.get("effective_permissions", {}).get("identities", {})}
    if not path.is_file():
        return result
    with baseline.transaction(path) as db:
        if not findings.scope_matches(db, snapshot["project_id"], snapshot["region"]):
            return {**result, "state": "Outside scope"}
        current = baseline.latest_observation(db)
        if current is None:
            return result
        result["reevaluation_history"] = reevaluation.history(db, arn)
        approvals = db.execute("""
            SELECT a.version, a.observation, a.approved_at, a.operator, a.reason,
                   CASE WHEN auto.approval IS NULL THEN 'Approve' ELSE 'Auto-accept' END AS decision,
                   auto.source_event_ids
            FROM approvals a LEFT JOIN automatic_approvals auto ON auto.approval=a.version
            WHERE a.role_arn=? ORDER BY a.version DESC LIMIT 25
        """, (arn,)).fetchall()
        result["history"] = [{**dict(row), "source_event_ids": json.loads(row["source_event_ids"] or "[]")}
                             for row in approvals]
        if not approvals:
            return result
        result.update(previous_version=approvals[0]["version"], state="Approved")
        if current["version"] != version:
            return {**result, "state": "Awaiting latest comparison"}
        checks = baseline.check_baselines(db, snapshot, activity_path)
        result["comparison"] = next((row for row in checks if row["role_arn"] == arn), None)
    return result



def directory_rows(snapshot, settings, directory, activity_path, *, q="", kind="", state="", band="",
                   offset=0, limit=None):
    query = q.strip().casefold()
    identities = [row for row in snapshot["identities"]
                  if (not query or query in row["name"].casefold() or query in row["arn"].casefold())
                  and (not kind or kind in row["types"] or (kind == "Unclassified" and not row["types"]))]
    identities.sort(key=lambda row: (row["name"].casefold(), row["arn"]))
    stop = None if limit is None else offset + limit

    checks = risk_baseline_checks(directory, snapshot)

    def build(row):
        return identity_evidence(row, snapshot, directory, activity_path, settings, risk_checks=checks)

    if not (state or band):
        return len(identities), [build(row) for row in identities[offset:stop]]
    matches = [row for row in map(build, identities)
               if (not state or (row["lifecycle"] or {}).get("state") == state)
               and (not band or (row["risk"] and (row["risk"].get("display_band")
                                                 or row["risk"]["band"] or "Uncertain") == band))]
    return len(matches), matches[offset:stop]

