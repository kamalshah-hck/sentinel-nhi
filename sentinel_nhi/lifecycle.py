"""Evaluate BR-06 lifecycle states and assemble the available AWS evidence.

FR-15: an Orphan is definitive only when binding and schedule
inventories are complete *and* persisted activity-coverage windows
(see ``sentinel_nhi.activity``) union-cover the whole required
observation window for that identity. Short, gapped, incomplete or
missing coverage keeps the identity provisional
(``Insufficient evidence``) with the coverage reason attached, and
``orphan_assessment`` says whether it is a provisional orphan
candidate. A legacy snapshot ``activity_coverage`` declaration is
still honoured for backward compatibility and labelled as such.
"""

from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from math import ceil
import sqlite3

from sentinel_nhi.activity import coverage_for
from sentinel_nhi.binding_history import HISTORY_NAME, binding_key, read_bindings, read_history

RULE_VERSION = "br-06-v4"
MINIMUM_DAYS = 90
LAB_SNAPSHOTS = ("lambda-shared-role-before.json", "lambda-trace-inventory.json",
                 "ecs-lab-inventory.json", "ec2-lab-inventory.json")


def window_days(bindings):
    periods = [binding["period_days"] for binding in bindings
               if binding.get("period_days")]
    return ceil(max([MINIMUM_DAYS, *(2 * period for period in periods)]))


def classify(bindings, last_use, now, *, binding_complete, schedule_complete, observation_complete):
    days = window_days(bindings)
    live = [binding for binding in bindings if binding["live"]]
    recent = last_use is not None and now - timedelta(days=days) <= last_use <= now
    complete_inventory = binding_complete and schedule_complete
    if live and all(binding.get("schedule") in {"rare", "expected_inactive"} for binding in live):
        status, reason = "Dormant", "Every observed live workload has a confirmed rare or inactive schedule."
    elif live and recent:
        status, reason = "Active", "A workload binding and recent successful identity use were observed."
    elif not live and recent:
        status, reason = "Unbound-active", "Recent successful use was observed without a current binding in the scan."
    elif not live and complete_inventory and observation_complete:
        status, reason = "Orphan", "All bindings are absent and the complete observation window contains no successful use."
    else:
        status, reason = "Insufficient evidence", "Available bindings, schedules and activity do not establish a lifecycle state."
    return {"state": status, "reason": reason, "window_days": days, "rule_version": RULE_VERSION,
            "provisional": status == "Insufficient evidence" or not complete_inventory or not observation_complete}


def history_for(identity, snapshot, directory, live):
    historical = {binding_key(binding): binding for binding in read_history(directory / HISTORY_NAME, snapshot, identity)}
    current_keys = {binding_key(binding) for binding in live}
    for name in LAB_SNAPSHOTS:
        path = directory / name
        if not path.is_file():
            continue
        archive = json.loads(path.read_text(encoding="utf-8"))
        if (archive["project_id"], archive["region"]) != (snapshot["project_id"], snapshot["region"]):
            continue
        old = next((row for row in archive["identities"] if row["arn"] == identity["arn"]
                    and row.get("role_id") == identity.get("role_id")
                    and datetime.fromisoformat(row["created_at"]) == datetime.fromisoformat(identity["created_at"])), None)
        if old is None:
            continue
        for binding in read_bindings(old, archive["collected_at"], live=False):
            key = binding_key(binding)
            if key not in current_keys and (key not in historical or
                    datetime.fromisoformat(binding["observed_at"]) > datetime.fromisoformat(historical[key]["observed_at"])):
                historical[key] = binding
    return [binding for key, binding in historical.items() if key not in current_keys]


def successful_use(identity, snapshot, path, since, now):
    if not path.is_file():
        return []
    role = identity["kind"] == "role"
    stable_id = identity.get("role_id" if role else "user_id")
    if not stable_id:
        return []
    selector = "role_arn" if role else "json_extract(evidence, '$.identity_arn')"
    dates = [value.astimezone(timezone.utc).isoformat(timespec="microseconds") for value in (since, now)]
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone():
            return []
        rows = db.execute(f"""
            SELECT evidence FROM events
            WHERE origin IN ('s3_trail', 'event_history') AND project = ? AND region = ?
              AND event_time BETWEEN ? AND ? AND {selector} = ?
              AND json_extract(evidence, '$.outcome') = 'no_error_reported'
            ORDER BY event_time DESC, CASE origin WHEN 's3_trail' THEN 0 ELSE 1 END
        """, (snapshot["project_id"], snapshot["region"], *dates, identity["arn"]))
        events = [json.loads(row[0]) for row in rows]
    matched = {}
    for event in events:
        if str(event.get("principal_id") or "").split(":", 1)[0] == stable_id:
            matched.setdefault(event["event_id"], event)
    return list(matched.values())


def use_summary(event):
    if event is None:
        return None
    return {key: event.get(key) for key in ("event_id", "event_time", "api", "origin", "source")}


def lifecycle_for(identity, snapshot, directory, activity_path, now=None):
    now = now or datetime.now(timezone.utc)
    observed_at = snapshot["collected_at"]
    live = list(read_bindings(identity, observed_at, live=True))
    bindings = live + history_for(identity, snapshot, directory, live)
    events = successful_use(identity, snapshot, activity_path, now - timedelta(days=window_days(bindings)), now)
    start = now - timedelta(days=window_days(bindings))
    observed = now - datetime.fromisoformat(observed_at) <= timedelta(minutes=30)
    types = set(identity.get("types", []))
    by_type = {"T1": "lambda_binding_coverage", "T2": "ecs_binding_coverage", "T3": "ec2_binding_coverage"}
    binding_complete = observed and bool(types) and all(snapshot.get(by_type[kind], {}).get("status") == "collected"
                                                        for kind in types & by_type.keys())
    if "T2" in types:
        binding_complete &= snapshot.get("ecs_binding_coverage", {}).get("revisions_collected", False)
    if "T3" in types:
        binding_complete &= snapshot.get("ec2_binding_coverage", {}).get("templates_collected", False)
    if "T5" in types:
        provider_arns = set(identity.get("oidc_provider_arns", []))
        binding_complete &= (snapshot.get("oidc_coverage", {}).get("listing_status") == "collected"
                             and not any(row["Arn"] in provider_arns and row["metadata_status"] != "collected"
                                         for row in snapshot.get("oidc_providers", [])))
    schedule_complete = observed and (
        not types.intersection({"T1", "T2", "T3", "T5"})
        or (not types.intersection({"T3", "T5"}) and snapshot.get("schedule_coverage", {}).get("status")
            in {"collected", "not_applicable"}))
    stable_id = identity.get("role_id" if identity["kind"] == "role" else "user_id")
    stored_coverage = coverage_for(activity_path, snapshot["project_id"],
                                   snapshot["region"], identity["arn"], stable_id, start, now)
    legacy_declaration = verified_activity_window(snapshot, start, now) and activity_path.is_file()
    observation_complete = stored_coverage["complete"] or legacy_declaration
    last = latest_use(identity, events, now)
    last_at = datetime.fromisoformat(last["event_time"]) if last else None
    result = classify(bindings, last_at, now, binding_complete=binding_complete,
                      schedule_complete=schedule_complete, observation_complete=observation_complete)
    if identity["kind"] == "iam_user":
        if last_at is not None and last_at >= start:
            result.update(state="Active", reason="An IAM access key or CloudTrail event confirms recent use.")
        elif observation_complete:
            result.update(state="Dormant", reason="No use was observed in the complete key activity window.")

    names = Counter(binding["session_name"] for binding in bindings)
    role_name = identity.get("name") or identity["arn"].rsplit("/", 1)[-1]
    prefix = f"arn:aws:sts::{snapshot['project_id']}:assumed-role/{role_name}/"
    latest_sessions = {}
    for event in events:
        latest_sessions.setdefault(event.get("principal_arn"), event)
    for binding in bindings:
        name = binding.pop("session_name")
        event = latest_sessions.get(prefix + name) if name and names[name] == 1 else None
        if binding["service"] == "oidc":
            matches = [row for row in events if row.get("federation_provider") == binding["id"]]
            event = matches[0] if matches else None
        binding["last_use"] = use_summary(event)

    reasons = []
    if not binding_complete:
        reasons.append("One or more applicable workload inventories are incomplete.")
    if not schedule_complete:
        reasons.append("Schedule evidence is incomplete for one or more workload types or targets.")
    if not observation_complete:
        reasons.append("Available CloudTrail data does not establish complete coverage of the observation window. "
                       + stored_coverage["reason"])
    if not observed:
        reasons.append("The saved binding scan is older than 30 minutes.")
    live_bindings = [binding for binding in bindings if binding["live"]]
    recent_use = last_at is not None and start <= last_at <= now
    definitive_orphan = result["state"] == "Orphan" and not result["provisional"]
    orphan_candidate = (identity["kind"] == "role" and not live_bindings
                        and not recent_use and not definitive_orphan)
    if definitive_orphan:
        orphan_reason = ("No live binding, no successful use, and complete activity "
                         "coverage of the required window: definitive Orphan.")
    elif orphan_candidate:
        orphan_reason = ("Provisional orphan candidate: no live binding and no recent "
                         "successful use, but " + ("; ".join(reasons) or
                         "coverage is incomplete."))
    else:
        orphan_reason = "Not an orphan candidate on current evidence."
    return {**result, "identity_arn": identity["arn"], "observed_at": observed_at,
            "last_use": use_summary(last), "bindings": bindings, "coverage_notes": reasons,
            "orphan_assessment": {"definitive": definitive_orphan,
                                  "provisional_candidate": orphan_candidate,
                                  "reason": orphan_reason},
            "coverage": {"bindings_complete": binding_complete, "schedules_complete": schedule_complete,
                         "activity_window_complete": observation_complete,
                         "activity_coverage": {**stored_coverage,
                                               "legacy_snapshot_declaration": legacy_declaration}}}


def verified_activity_window(snapshot, start, end):
    evidence = snapshot.get("activity_coverage", {})
    if evidence.get("status") != "verified":
        return False
    try:
        return datetime.fromisoformat(evidence["start"]) <= start <= end <= datetime.fromisoformat(evidence["end"])
    except (KeyError, TypeError, ValueError):
        return False


def latest_use(identity, events, now):
    last = events[0] if events else None
    if identity["kind"] == "role":
        sources = [(identity.get("iam_last_used"), "LastUsedDate", "iam:GetRole")]
    else:
        sources = [(key.get("iam_last_used"), "LastUsedDate", "iam:GetAccessKeyLastUsed")
                   for key in identity.get("access_keys", [])]
    for details, field, operation in sources:
        if not details or not details.get(field):
            continue
        try:
            moment = datetime.fromisoformat(details[field])
            if moment <= now and (last is None or moment > datetime.fromisoformat(last["event_time"])):
                last = {"event_time": moment.isoformat(), "api": operation, "origin": "iam_last_used",
                        "source": details.get("Region") or operation}
        except (TypeError, ValueError):
            continue
    return last
