"""Versioned CloudTrail features and M8 eligibility checks."""

from collections import Counter, defaultdict, deque
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import sqlite3


FEATURE_VERSION = "m8-hourly-v1"
FEATURES = ("distinct_actions", "new_actions", "new_resources", "error_rate", "call_volume")
MIN_DAYS = 14
MIN_EVENTS = 500
MIN_WINDOWS = 2000
LOOKBACK = timedelta(days=30)
SESSION_GAP = timedelta(minutes=30)


@dataclass(frozen=True)
class Event:
    time: datetime
    event_id: str
    principal: str
    action: str
    resources: tuple[str, ...]
    failed: bool


def hour_of(time):
    return time.replace(minute=0, second=0, microsecond=0)


def event_history(events, before):
    """Eligibility from unique, time-ordered events before the cutoff.

    Duplicate event IDs count once and input order does not matter. The
    14-day minimum is observed history, not just elapsed span: events must
    fall on at least MIN_DAYS distinct UTC days as well as spanning
    MIN_DAYS, so a burst plus a late straggler is sparse, not eligible.
    """
    unique = {}
    for event in sorted((event for event in events if event.time < before),
                        key=lambda event: event.time):
        unique.setdefault(event.event_id, event)
    history = list(unique.values())
    span = (history[-1].time - history[0].time).total_seconds() / 86400 if history else 0
    active_days = len({event.time.date() for event in history})
    reasons = []
    if span < MIN_DAYS:
        reasons.append(f"Less than {MIN_DAYS} days between first and last attributable events.")
    if len(history) < MIN_EVENTS:
        reasons.append(f"Fewer than {MIN_EVENTS} valid attributable events.")
    if active_days < MIN_DAYS:
        reasons.append(f"Attributable events on fewer than {MIN_DAYS} distinct UTC days.")
    return {"events": len(history), "observed_span_days": round(span, 3),
            "active_days": active_days, "eligible": not reasons, "reasons": reasons}


def hourly_features(events):
    """Yield active UTC hours using only earlier hours as the novelty reference."""
    groups = defaultdict(list)
    for event in events:
        groups[hour_of(event.time)].append(event)
    past = deque()
    known_actions, known_resources = Counter(), Counter()
    for hour, rows in sorted(groups.items()):
        while past and past[0][0] < hour - LOOKBACK:
            _, expired_actions, expired_resources = past.popleft()
            known_actions.subtract(expired_actions)
            known_resources.subtract(expired_resources)
            for counter, keys in ((known_actions, expired_actions), (known_resources, expired_resources)):
                for key in keys:
                    if counter[key] == 0:
                        del counter[key]
        actions = {event.action for event in rows}
        resources = {resource for event in rows for resource in event.resources}
        yield hour, (len(actions), len(actions - known_actions.keys()), len(resources - known_resources.keys()),
                     sum(event.failed for event in rows) / len(rows), len(rows))
        known_actions.update(actions)
        known_resources.update(resources)
        past.append((hour, actions, resources))


def sessions(events):
    """Group events by recorded principal, breaking at a 30-minute idle gap."""
    active = {}
    for event in events:
        if not event.principal:
            continue
        group = active.setdefault(event.principal, [])
        if group and event.time - group[-1].time >= SESSION_GAP:
            yield group
            group = []
            active[event.principal] = group
        group.append(event)
    yield from active.values()


def live_events(path, inventory, before):
    """Read only genuine, attributable events for the currently discovered principal IDs."""
    identities = {row["arn"]: row for row in inventory["identities"] if row.get("types")}
    streams = {arn: [] for arn in identities}
    if not path.is_file():
        return streams
    seen = set()
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone()
        if table is None:
            return streams
        rows = db.execute("""
            SELECT evidence FROM events
            WHERE project=? AND region=? AND origin IN ('s3_trail','event_history')
              AND (role_arn IS NOT NULL OR json_extract(evidence,'$.attribution')='matched_legacy_user')
            ORDER BY event_time,event_id,origin DESC
        """, (inventory["project_id"], inventory["region"]))
        for (raw,) in rows:
            row = json.loads(raw)
            arn = row.get("identity_arn") or row.get("role_arn")
            identity = identities.get(arn)
            principal = row.get("principal_id")
            event_id = row.get("event_id")
            if not identity or not principal or not event_id or event_id in seen:
                continue
            if identity["kind"] == "role":
                role_id = identity.get("role_id")
                matches = (role_id and principal.startswith(role_id + ":")
                           and row.get("attribution") == "matched_role_issuer")
            else:
                matches = principal == identity.get("user_id") and row.get("attribution") == "matched_legacy_user"
            if not matches or row.get("outcome") not in {"no_error_reported", "failed"}:
                continue
            time = datetime.fromisoformat(row["event_time"])
            if time >= before or time < datetime.fromisoformat(str(identity["created_at"])):
                continue
            action = row["service"] + ":" + row["api"]
            streams[arn].append(Event(time, event_id, principal, action, tuple(row["resources"]),
                                      row["outcome"] == "failed"))
            seen.add(event_id)
    return streams


def live_eligibility(path, inventory):
    before = hour_of(datetime.now(timezone.utc))
    streams = live_events(path, inventory, before)
    identities = []
    for row in inventory["identities"]:
        if row["arn"] not in streams:
            continue
        events = streams[row["arn"]]
        identities.append({"identity": row["name"], "types": row["types"],
                           **event_history(events, before),
                           "active_windows": len({hour_of(event.time) for event in events})})
    cohorts = []
    for kind in ("T1", "T2", "T3", "T4", "T5"):
        members = [row for row in identities if row["types"] == [kind]]
        windows = sum(row["active_windows"] for row in members if row["eligible"])
        cohorts.append({"type": kind, "identities": len(members), "eligible_identities": sum(
            row["eligible"] for row in members), "eligible_history_windows": windows,
            "tabular_minimum_possible": windows >= MIN_WINDOWS})
    return {"as_of": before.isoformat(), "identities": identities, "cohorts": cohorts,
            "minimum_days": MIN_DAYS, "minimum_active_days": MIN_DAYS,
            "minimum_events": MIN_EVENTS, "minimum_training_windows": MIN_WINDOWS,
            "multi_type": "Multiple workload types are excluded from type-level training to avoid ambiguous labels."}
