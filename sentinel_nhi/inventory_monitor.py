"""Refresh the saved read-only inventory and report the latest attempt."""

from contextlib import closing
import json
import sqlite3
from datetime import datetime, timedelta, timezone

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi import access, baseline, findings, webhooks
from sentinel_nhi.activity import DATABASE as ACTIVITY_DB, utc_time
from sentinel_nhi.anomaly_eval import LIVE_REPORT_NAME, read_scoped_live_report, refresh_live_report
from sentinel_nhi.discovery import SNAPSHOT, save_inventory, scan
from sentinel_nhi.drift_evidence import BUCKET_APIS, VERSION_APIS, read_policy_events
from sentinel_nhi.reevaluation import target_index
from sentinel_nhi.s3_policy_evidence import bucket_name
from sentinel_nhi.trail_monitor import CONFIG, read_json, save_status


STATUS = SNAPSHOT.with_name("inventory-monitor-status.json")


def sync_workspace_findings(store, snapshot_path, snapshot, settings, activity_path, *, run_experiment=False,
                            anomaly_status=None):
    from sentinel_nhi.directory import identity_evidence

    activity = activity_path if settings.activity_enabled else activity_path.with_name("activity-disabled")
    experiment = None
    if settings.experimental_enabled and settings.activity_enabled:
        destination = snapshot_path.with_name(LIVE_REPORT_NAME)
        try:
            experiment = (refresh_live_report(destination, snapshot, activity) if run_experiment
                          else read_scoped_live_report(destination, snapshot))
        except (OSError, ValueError, sqlite3.Error) as exc:
            if anomaly_status is not None:
                anomaly_status.update(anomaly_status="unavailable", anomaly_error=type(exc).__name__)
        else:
            if experiment and anomaly_status is not None:
                anomaly_status["anomaly_status"] = experiment["state"]

    def details(checks):
        return (identity_evidence(identity, snapshot, snapshot_path.parent, activity, settings,
                                  risk_checks=checks, include_governance=True)
                for identity in snapshot["identities"] if identity.get("types"))

    return findings.reconcile(store, snapshot, details, experiment, settings.webhook,
                              activity_path=activity if settings.activity_enabled else None,
                              trusted_deployers=settings.trusted_deployers)


def workspace_settings(snapshot_path, snapshot):
    dashboard = snapshot_path.with_name(access.DATABASE.name)
    if not dashboard.is_file():
        return None, "unconfigured"
    with closing(sqlite3.connect(dashboard.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        _, settings = access.configuration(db)
    if (settings.project_id, settings.region) != (snapshot["project_id"], snapshot["region"]):
        return None, "scope_mismatch"
    return settings, "configured"


def reconcile_approved_baselines(snapshot_path, snapshot, *, activity_path=None, state=None):
    store = snapshot_path.with_name(baseline.DATABASE.name)
    settings, status = workspace_settings(snapshot_path, snapshot)
    if settings is None:
        return status
    activity = activity_path or snapshot_path.with_name(ACTIVITY_DB.name)
    return sync_workspace_findings(store, snapshot_path, snapshot, settings, activity,
                                   run_experiment=state is not None, anomaly_status=state)


def deliver_workspace_alerts(snapshot_path, snapshot):
    settings, status = workspace_settings(snapshot_path, snapshot)
    if settings is None:
        return {"alert_status": status}
    if not settings.webhook:
        return {"alert_status": "unconfigured", "alerts_delivered": 0}
    store = snapshot_path.with_name(baseline.DATABASE.name)
    if not store.is_file():
        return {"alert_status": "awaiting_findings", "alerts_delivered": 0}
    summary = webhooks.flush_due(store, settings)
    degraded = summary["failed"] or summary["dead"]
    return {"alert_status": "partial" if degraded else "checked",
            "alerts_delivered": summary["delivered"],
            "alerts_failed": summary["failed"], "alerts_dead": summary["dead"]}


def refresh_for_policy_events(config_path, snapshot_path, snapshot, activity_path):
    """Refresh early when a CloudTrail edit targets an approved probe."""
    store = snapshot_path.with_name(baseline.DATABASE.name)
    dashboard = snapshot_path.with_name(access.DATABASE.name)
    if not store.is_file() or not dashboard.is_file():
        return "unconfigured"
    with closing(sqlite3.connect(dashboard.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        _, settings = access.configuration(db)
    if not settings.activity_enabled:
        return "activity_disabled"
    if (settings.project_id, settings.region) != (snapshot["project_id"], snapshot["region"]):
        return "scope_mismatch"
    with closing(sqlite3.connect(store.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        approvals = baseline.approved_baselines(db)
    approved = {approval["role_arn"] for approval in approvals}
    sources = [snapshot, *(json.loads(approval["snapshot"]) for approval in approvals)]
    by_name, by_policy = target_index(sources)
    buckets = {bucket_name(probe["resource"]) for approval in approvals
               for probe in json.loads(approval["probes"]) if probe.get("include_bucket_policy")}
    for source in sources:
        sets = source.get("effective_permissions", {}).get("identities", {})
        for arn in approved & sets.keys():
            decisions = sets[arn]
            buckets.update(bucket_name(row["resource"]) for row in [*decisions["allow"], *decisions["conditional"]])
    if not approved:
        return "no_approvals"
    # Newly received events can carry an AWS timestamp slightly earlier than the local scan.
    collected_at = datetime.fromisoformat(snapshot["collected_at"])
    lookback = (collected_at - timedelta(minutes=1)).isoformat()
    scan_start = utc_time(snapshot.get("started_at") or snapshot["collected_at"])
    scan_end = utc_time(snapshot["collected_at"])
    events = read_policy_events(activity_path, snapshot, after=lookback)
    def targets_baseline(event):
        api, change = event["api"], event["policy_change"]
        if api in BUCKET_APIS:
            return change["bucketName"] in buckets
        if api in VERSION_APIS:
            matches = by_policy.get(change["policyArn"], {})
        elif "userName" in change:
            matches = by_name.get(("iam_user", change["userName"]), {})
        else:
            matches = by_name.get(("role", change.get("roleName")), {})
        return any(arn in approved for arn, _ in matches)

    relevant = any(event["outcome"] == "no_error_reported"
                   and (event["event_time"] > scan_end or event.get("ingested_at", "") > scan_start)
                   and targets_baseline(event) for event in events)
    if not relevant:
        # The event can arrive after the scheduled scan that already observed its effect.
        return reconcile_approved_baselines(snapshot_path, snapshot, activity_path=activity_path)
    status = run_once(config_path, snapshot_path, snapshot_path.with_name(STATUS.name), activity_path=activity_path)
    return status.get("drift_status", status["status"])


def run_once(config_path=CONFIG, snapshot_path=SNAPSHOT, status_path=STATUS, *, activity_path=None):
    started = datetime.now(timezone.utc).isoformat()
    state = {"status": "failed", "started_at": started}
    try:
        config = read_json(config_path)
        if config is None:
            raise ValueError("The Sentinel workspace configuration is missing.")
        state.update(project_id=config["project_id"], region=config["region"])
        result = scan(profile=config["profile"], region=config["region"], expected_project=config["project_id"], activity_path=activity_path)
        if result["collection_status"] != "failed":
            save_inventory(snapshot_path, result)
        state.update(status=result["collection_status"], errors=result["errors"], pagination=result["pagination"])
        if result["collection_status"] != "failed":
            try:
                saved = read_json(snapshot_path)
                if saved["collected_at"] != result["collected_at"]:
                    raise ValueError("A more recent inventory was saved before reconciliation.")
                state["drift_status"] = reconcile_approved_baselines(snapshot_path, saved, activity_path=activity_path,
                                                                      state=state)
            except (OSError, ValueError, sqlite3.Error) as exc:
                state.update(drift_status="failed", drift_error=type(exc).__name__)
    except (OSError, KeyError, ValueError, BotoCoreError, sqlite3.Error) as exc:
        code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
        state["error"] = code
    try:
        previous = read_json(snapshot_path, {})
        state["last_saved_scan_at"] = previous.get("collected_at")
        if previous:
            try:
                state.update(deliver_workspace_alerts(snapshot_path, previous))
            except (OSError, ValueError, sqlite3.Error) as exc:
                state.update(alert_status="failed", alert_error=type(exc).__name__)
    except (OSError, ValueError):
        state["last_saved_scan_at"] = None
    state["completed_at"] = datetime.now(timezone.utc).isoformat()
    save_status(status_path, state)
    return state


def monitor_status(path, snapshot):
    try:
        status = read_json(path, {})
        if (status.get("project_id"), status.get("region")) != (snapshot["project_id"], snapshot["region"]):
            return None
        completed = datetime.fromisoformat(status["completed_at"])
        status["overdue"] = datetime.now(timezone.utc) - completed > timedelta(minutes=30)
        return status
    except (OSError, KeyError, TypeError, ValueError):
        return None


def main():
    result = run_once()
    print(json.dumps(result, indent=2))
    return {"complete": 0, "partial": 2, "failed": 1}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
