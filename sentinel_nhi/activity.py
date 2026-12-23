"""Import CloudTrail activity into the local development evidence store.

Every import also persists per-identity activity-coverage windows
(``activity_coverage`` table): which source was observed, for what
window, whether that observation is complete for its declared scope,
how many events were seen for the identity, and when it was recorded.
Lifecycle classification (FR-15) treats an Orphan as definitive only
when complete coverage windows union-cover the whole required
observation window; anything else stays provisional with the reason
recorded here. Coverage is never upgraded beyond what the source
query semantics support: a replayed file or a single trail log object
is incomplete, a filtered or limit-truncated Event History query is
incomplete, and an unfiltered, untruncated Event History query is
complete only for its management-event scope (disclosed in ``scope``).
"""

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi import paths
from sentinel_nhi.aws_session import SessionFactory, redact_external_id
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.drift_evidence import event_target

DATABASE = SNAPSHOT.with_name("activity.sqlite3")
MAX_LOG_BYTES = 64 * 1024 * 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    origin TEXT NOT NULL, project TEXT NOT NULL, region TEXT NOT NULL, event_id TEXT NOT NULL,
    event_time TEXT NOT NULL, role_arn TEXT, evidence TEXT NOT NULL,
    PRIMARY KEY (origin, project, region, event_id)
);
CREATE INDEX IF NOT EXISTS recent_activity ON events (event_time DESC);
CREATE TABLE IF NOT EXISTS quarantine (
    origin TEXT NOT NULL, source TEXT NOT NULL, record_number INTEGER NOT NULL, reason TEXT NOT NULL,
    PRIMARY KEY (origin, source, record_number)
);
CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY, origin TEXT NOT NULL, source TEXT NOT NULL,
    completed_at TEXT NOT NULL, summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity_coverage (
    id INTEGER PRIMARY KEY, project TEXT NOT NULL, region TEXT NOT NULL,
    identity_arn TEXT NOT NULL, identity_id TEXT, origin TEXT NOT NULL,
    source TEXT NOT NULL, window_start TEXT, window_end TEXT,
    status TEXT NOT NULL, reason TEXT NOT NULL, scope TEXT NOT NULL,
    events_seen INTEGER NOT NULL, recorded_at TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS coverage_by_identity
    ON activity_coverage (project, region, identity_arn, window_start);
"""
COVERAGE_STATUSES = ("complete", "incomplete")
# Why a bare ingest (no caller-declared window) cannot claim completeness.
DEFAULT_COVERAGE_REASONS = {
    "file_replay": "A replayed log file does not establish continuous coverage of any window.",
    "s3_trail": "A single trail log object does not establish continuous coverage; "
                "missing objects cannot be detected from the listing alone.",
    "event_queue": "Queued policy-change messages do not establish continuous activity coverage.",
    "event_history": "Event History import without a declared query window.",
}
ACTION_CANDIDATES = {
    "s3.amazonaws.com": {"GetObject": "s3:GetObject", "PutObject": "s3:PutObject", "DeleteObject": "s3:DeleteObject"},
    "dynamodb.amazonaws.com": {"GetItem": "dynamodb:GetItem", "PutItem": "dynamodb:PutItem"},
    "sts.amazonaws.com": {"GetCallerIdentity": "sts:GetCallerIdentity", "AssumeRole": "sts:AssumeRole", "AssumeRoleWithWebIdentity": "sts:AssumeRoleWithWebIdentity"},
    "iam.amazonaws.com": {"PutRolePolicy": "iam:PutRolePolicy", "DeleteRolePolicy": "iam:DeleteRolePolicy"},
}


def utc_time(value):
    if not isinstance(value, str):
        raise ValueError("Event time must be an ISO timestamp.")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Event time requires a time zone.")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _coverage_time(value):
    """Normalize a datetime/ISO string to UTC ISO, or None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Coverage window times require a time zone.")
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds")
    return utc_time(value)


def _validate_coverage(window_start, window_end, status):
    if status not in COVERAGE_STATUSES:
        raise ValueError(f"Coverage status must be one of {COVERAGE_STATUSES}.")
    if status == "complete" and (window_start is None or window_end is None):
        raise ValueError("Complete coverage requires both window bounds.")
    if window_start is not None and window_end is not None and window_start > window_end:
        raise ValueError("Coverage window start must not be after its end.")


def _write_coverage(db, inventory, *, origin, source, window_start, window_end,
                    status, reason, scope, events_by_identity, detail, recorded_at):
    """Insert one coverage row per inventory identity. Caller owns the txn."""
    project, region = inventory["project_id"], inventory["region"]
    rows = 0
    for identity in inventory.get("identities", []):
        arn = identity.get("arn")
        if not isinstance(arn, str) or not arn:
            continue
        stable_id = identity.get("role_id") or identity.get("user_id")
        db.execute("""
            INSERT INTO activity_coverage
                (project, region, identity_arn, identity_id, origin, source,
                 window_start, window_end, status, reason, scope,
                 events_seen, recorded_at, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (project, region, arn, stable_id, origin, source,
              window_start, window_end, status, reason, scope,
              int(events_by_identity.get(arn, 0)), recorded_at,
              json.dumps(detail)))
        rows += 1
    return {"status": status, "reason": reason, "scope": scope,
            "window_start": window_start, "window_end": window_end,
            "origin": origin, "source": source, "rows": rows,
            "recorded_at": recorded_at}


def record_coverage(path, inventory, *, origin, source, window_start, window_end,
                    status, reason="", scope="declared", events_by_identity=None,
                    detail=None, recorded_at=None):
    """Persist a coverage window for every identity in ``inventory``.

    This is the writer behind operator-declared coverage (for example a
    trail whose continuous logging was verified out of band) and the
    synthetic demo fixture. ``status="complete"`` requires both window
    bounds; the declaration, its source and its reason are stored
    verbatim so a definitive Orphan can always be traced to who/what
    claimed completeness. Creates the coverage table on old databases
    (migration is additive; existing events are untouched).
    """
    window_start, window_end = _coverage_time(window_start), _coverage_time(window_end)
    _validate_coverage(window_start, window_end, status)
    recorded = _coverage_time(recorded_at) or \
        datetime.now(timezone.utc).isoformat(timespec="microseconds")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(SCHEMA)
        return _write_coverage(
            db, inventory, origin=origin, source=source,
            window_start=window_start, window_end=window_end, status=status,
            reason=reason, scope=scope,
            events_by_identity=events_by_identity or {},
            detail=detail or {}, recorded_at=recorded)


def coverage_for(path, project, region, identity_arn, identity_id, start, end):
    """Merged complete-coverage assessment for one identity and window.

    Complete-status rows for this identity (matching stable ID when
    known) are unioned; the window is complete only when the union
    covers ``[start, end]`` with no gap. Missing file/table (old
    database), short coverage, gaps and incomplete-only rows all
    return ``complete=False`` with a specific reason — never a guess.
    """
    start, end = _coverage_time(start), _coverage_time(end)
    required_days = round(
        (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() / 86400, 3)
    result = {"complete": False, "required_window_days": required_days,
              "covered_days": 0.0, "gaps": [], "sources": [], "scopes": [],
              "complete_windows": 0, "incomplete_windows": 0,
              "reason": "No activity-coverage records exist for this identity."}
    path = Path(path)
    if not path.is_file():
        result["reason"] = "No activity evidence store exists yet."
        return result
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                          "AND name='activity_coverage'").fetchone():
            result["reason"] = ("The activity store predates coverage recording; "
                                "run an activity import to start recording coverage.")
            return result
        rows = db.execute("""
            SELECT origin, source, window_start, window_end, status, reason, scope
            FROM activity_coverage
            WHERE project = ? AND region = ? AND identity_arn = ?
              AND (? IS NULL OR identity_id IS NULL OR identity_id = ?)
            ORDER BY window_start, id
        """, (project, region, identity_arn, identity_id, identity_id)).fetchall()
    if not rows:
        return result
    intervals, incomplete_reasons = [], []
    for origin, source, win_start, win_end, status, reason, scope in rows:
        if status == "complete" and win_start and win_end:
            intervals.append((max(win_start, start), min(win_end, end), origin, scope))
            result["complete_windows"] += 1
        else:
            result["incomplete_windows"] += 1
            if reason and reason not in incomplete_reasons:
                incomplete_reasons.append(reason)
    intervals = sorted(item for item in intervals if item[0] <= item[1])
    merged = []
    for win_start, win_end, origin, scope in intervals:
        if merged and win_start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], win_end),
                          merged[-1][2] | {origin}, merged[-1][3] | {scope})
        else:
            merged.append((win_start, win_end, {origin}, {scope}))
    covered_seconds, cursor = 0.0, start
    for win_start, win_end, origins, scopes in merged:
        if win_start > cursor:
            result["gaps"].append({"start": cursor, "end": win_start})
        covered_seconds += (datetime.fromisoformat(win_end)
                            - datetime.fromisoformat(win_start)).total_seconds()
        cursor = max(cursor, win_end)
        result["sources"] = sorted(set(result["sources"]) | origins)
        result["scopes"] = sorted(set(result["scopes"]) | scopes)
    if cursor < end:
        result["gaps"].append({"start": cursor, "end": end})
    result["covered_days"] = round(covered_seconds / 86400, 3)
    result["gaps"] = result["gaps"][:5]
    if merged and not result["gaps"]:
        result["complete"] = True
        result["reason"] = ("Complete activity coverage "
                            f"({', '.join(result['scopes']) or 'declared scope'}) "
                            f"covers the full {required_days:g}-day observation window.")
    elif not intervals:
        result["reason"] = ("Only incomplete activity coverage is recorded for this "
                            "identity: " + " ".join(incomplete_reasons[:2]))
    else:
        result["reason"] = (
            f"Complete activity coverage covers {result['covered_days']:g} of "
            f"{required_days:g} required days; "
            f"{len(result['gaps'])} gap(s) remain in the observation window.")
    return result


def coverage_summary(path, *, scope=None):
    """Aggregate coverage status for the CLI/status surface (read-only)."""
    path = Path(path)
    empty = {"identities": 0, "windows": 0, "complete_windows": 0,
             "incomplete_windows": 0, "earliest_window_start": None,
             "latest_window_end": None, "last_recorded_at": None, "by_origin": {}}
    if not path.is_file():
        return {**empty, "note": "No activity evidence store exists yet."}
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                          "AND name='activity_coverage'").fetchone():
            return {**empty, "note": "The activity store predates coverage recording; "
                                     "the next import migrates it."}
        where = " WHERE project=? AND region=?" if scope else ""
        parameters = scope or ()
        row = db.execute(f"""
            SELECT COUNT(DISTINCT identity_arn), COUNT(*),
                   SUM(status='complete'), SUM(status='incomplete'),
                   MIN(window_start), MAX(window_end), MAX(recorded_at)
            FROM activity_coverage{where}
        """, parameters).fetchone()
        by_origin = {origin: {"windows": count, "complete": complete}
                     for origin, count, complete in db.execute(f"""
                         SELECT origin, COUNT(*), SUM(status='complete')
                         FROM activity_coverage{where} GROUP BY origin
                     """, parameters)}
    return {"identities": row[0] or 0, "windows": row[1] or 0,
            "complete_windows": row[2] or 0, "incomplete_windows": row[3] or 0,
            "earliest_window_start": row[4], "latest_window_end": row[5],
            "last_recorded_at": row[6], "by_origin": by_origin}


def decode_record(record):
    if not isinstance(record, dict):
        raise ValueError("Event must be a JSON object.")
    if "CloudTrailEvent" not in record:
        return record
    if not isinstance(record["CloudTrailEvent"], str):
        raise ValueError("Event History payload must be JSON text.")
    payload = json.loads(record["CloudTrailEvent"])
    if not isinstance(payload, dict) or payload.get("eventID") != record.get("EventId"):
        raise ValueError("Event History identifiers do not match.")
    return payload


def optional_object(mapping, key, label):
    value = mapping.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object.")
    return value


def normalize(record, project, region, roles, users=None):
    event = decode_record(record)
    required = ("eventID", "eventTime", "eventSource", "eventName", "awsRegion", "recipientAccountId")
    if any(not isinstance(event.get(key), str) or not event[key] for key in required):
        raise ValueError("Required CloudTrail event fields are missing.")
    if event["recipientAccountId"] != project or event["awsRegion"] != region:
        return None

    event_time = utc_time(event["eventTime"])
    identity = optional_object(event, "userIdentity", "CloudTrail identity")
    context = optional_object(identity, "sessionContext", "CloudTrail session context")
    issuer = optional_object(context, "sessionIssuer", "CloudTrail session issuer")
    federation = optional_object(context, "webIdFederationData", "CloudTrail federation evidence")
    role_arn = issuer.get("arn")
    role = roles.get(role_arn) if isinstance(role_arn, str) else None
    attributed = (
        identity.get("type") in {"AssumedRole", "WebIdentityUser"}
        and identity.get("accountId") == project and issuer.get("accountId") == project
        and issuer.get("type") == "Role" and role is not None
        and event_time >= utc_time(role["created_at"])
        and (not role.get("role_id") or issuer.get("principalId") == role["role_id"])
    )
    principal_arn = identity.get("arn")
    user = (users or {}).get(principal_arn) if isinstance(principal_arn, str) else None
    user_matched = (
        identity.get("type") == "IAMUser" and identity.get("accountId") == project and user is not None
        and user.get("user_id") and identity.get("principalId") == user["user_id"]
        and event_time >= utc_time(user["created_at"])
    )
    resources = event.get("resources")
    if resources is None:
        resources = []
    if not isinstance(resources, list):
        raise ValueError("CloudTrail resources must be an array.")
    action = ACTION_CANDIDATES.get(event["eventSource"], {}).get(event["eventName"])
    if action:
        action_candidates, mapping = [action], "sentinel-exact-v1"
    else:
        from sentinel_nhi.effective_permissions import catalogue

        service = event["eventSource"].removesuffix(".amazonaws.com")
        index = catalogue()
        action_candidates = index["services"].get(service, {}).get("operations", {}).get(event["eventName"], [])
        mapping = index["version"] if action_candidates else None
    target = event_target(event)
    return {
        **({"policy_change": target} if target else {}),
        "event_id": event["eventID"], "event_time": event_time, "request_id": event.get("requestID"),
        "project": project, "region": region, "service": event["eventSource"], "api": event["eventName"],
        **({"source_event_region": event["sourceEventRegion"]} if event.get("sourceEventRegion") else {}),
        "event_category": event.get("eventCategory"), "action_candidates": action_candidates,
        "action_mapping": mapping,
        "identity_type": identity.get("type"), "principal_id": identity.get("principalId"),
        "principal_arn": principal_arn, "session_issuer_arn": role_arn,
        "federation_provider": federation.get("federatedProvider"),
        "role_arn": role_arn if attributed else None,
        "identity_arn": role_arn if attributed else principal_arn if user_matched else None,
        "attribution": ("matched_role_issuer" if attributed else
                        "matched_legacy_user" if user_matched else "unresolved"),
        "resources": [r["ARN"] for r in resources if isinstance(r, dict) and isinstance(r.get("ARN"), str)],
        "outcome": "failed" if event.get("errorCode") else "no_error_reported",
        "error_code": event.get("errorCode"),
    }


def ingest(path, records, inventory, *, origin, source, coverage=None):
    """Ingest records and persist the per-identity coverage window.

    ``coverage`` declares what this import observed:
    ``{window_start, window_end, status, reason, scope}``. Callers that
    cannot establish completeness (file replay, single trail object,
    event queue) omit it and get an incomplete row spanning the
    observed event times. A complete declaration is downgraded to
    incomplete if any record was quarantined, because a quarantined
    record might have been this identity's use.
    """
    project, region = inventory["project_id"], inventory["region"]
    roles = {role["arn"]: role for role in inventory["identities"]
             if role["kind"] == "role" and role.get("types")}
    users = {user["arn"]: user for user in inventory["identities"]
             if user["kind"] == "iam_user" and user.get("types") == ["T4"]}
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    totals = dict(accepted=0, duplicates=0, quarantined=0, outside_scope=0, matched_roles=0)
    events_by_identity, observed_times = {}, []
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(SCHEMA)
        for index, record in enumerate(records):
            try:
                event = normalize(record, project, region, roles, users)
            except (ValueError, TypeError) as exc:
                reason = "Invalid event JSON." if isinstance(exc, json.JSONDecodeError) else str(exc)
                db.execute("INSERT OR IGNORE INTO quarantine VALUES (?, ?, ?, ?)", (origin, source, index, reason))
                totals["quarantined"] += 1
                continue
            if event is None:
                totals["outside_scope"] += 1
                continue
            observed_times.append(event["event_time"])
            if event.get("identity_arn"):
                events_by_identity[event["identity_arn"]] = \
                    events_by_identity.get(event["identity_arn"], 0) + 1
            event.update(origin=origin, source=source, ingested_at=now)
            cursor = db.execute("""
                INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(origin, project, region, event_id) DO NOTHING
            """, (origin, project, region, event["event_id"], event["event_time"], event["role_arn"], json.dumps(event)))
            totals["accepted" if cursor.rowcount else "duplicates"] += 1
            totals["matched_roles"] += bool(cursor.rowcount and event["role_arn"])
        db.execute("INSERT INTO imports (origin, source, completed_at, summary) VALUES (?, ?, ?, ?)",
                   (origin, source, now, json.dumps(totals)))
        declared = coverage or {}
        window_start = _coverage_time(declared.get("window_start")) or \
            (min(observed_times) if observed_times else None)
        window_end = _coverage_time(declared.get("window_end")) or \
            (max(observed_times) if observed_times else None)
        status = declared.get("status", "incomplete")
        reason = declared.get("reason") or DEFAULT_COVERAGE_REASONS.get(
            origin, "This import does not establish continuous activity coverage.")
        if status == "complete" and totals["quarantined"]:
            status = "incomplete"
            reason = (f"{totals['quarantined']} record(s) were quarantined during "
                      "import, so coverage of the window is not complete.")
        _validate_coverage(window_start, window_end, status)
        coverage_row = _write_coverage(
            db, inventory, origin=origin, source=source,
            window_start=window_start, window_end=window_end, status=status,
            reason=reason, scope=declared.get("scope", origin),
            events_by_identity=events_by_identity,
            detail={"records": len(records), **totals}, recorded_at=now)
    return {"origin": origin, "source": source, "records": len(records),
            **totals, "coverage": coverage_row}


def read_log(stream):
    payload = stream.read(MAX_LOG_BYTES + 1)
    if len(payload) > MAX_LOG_BYTES:
        raise ValueError("The log exceeds the local import size limit.")
    document = json.loads(payload.decode("utf-8-sig"))
    if not isinstance(document, dict) or not isinstance(document.get("Records"), list):
        raise ValueError("Expected a CloudTrail log containing a Records array.")
    return document["Records"], hashlib.sha256(payload).hexdigest()[:16]


def import_log(path, inventory, db):
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rb") as stream:
        records, digest = read_log(stream)
    return ingest(db, records, inventory, origin="file_replay", source=f"{path.name}#{digest}")


def aws_session(profile, inventory, assume_role_arn=None, session_factory=None):
    region, project = inventory["region"], inventory["project_id"]
    factory = session_factory or SessionFactory(profile, assume_role_arn)
    session = factory(region)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=15)
    if session.client("sts", config=config).get_caller_identity()["Account"] != project:
        raise ValueError("AWS sign-in and saved inventory belong to different projects.")
    return session, config


def import_s3(s3, bucket, prefix, limit, inventory, db_path):
    project, region = inventory["project_id"], inventory["region"]
    prefix = prefix.rstrip("/") + "/"
    segments = prefix.split("/")
    if not any(segments[i:i + 3] == [project, "CloudTrail", region] for i in range(len(segments))):
        raise ValueError("Use a CloudTrail prefix for the saved project and selected Region.")
    target = {"Bucket": bucket, "ExpectedBucketOwner": project}
    metadata = s3.head_bucket(**target)
    headers = metadata.get("ResponseMetadata", {}).get("HTTPHeaders", {})
    if (metadata.get("BucketRegion") or headers.get("x-amz-bucket-region")) != region:
        raise ValueError("The log bucket must be in the selected Region.")

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as db:
        db.executescript(SCHEMA)
        checkpoints = {source for (source,) in db.execute("SELECT source FROM imports WHERE origin = 's3_trail'")}

    results = {"origin": "s3_trail", "imported_objects": 0, "skipped_objects": 0,
               "accepted": 0, "duplicates": 0, "quarantined": 0, "outside_scope": 0,
               "matched_roles": 0, "failures": [], "limit_reached": False}
    attempted = 0
    pages = s3.get_paginator("list_objects_v2").paginate(Prefix=prefix, **target)
    for page in pages:
        for item in page.get("Contents", []):
            key = item["Key"]
            if not key.endswith(".json.gz"):
                continue
            source = f"s3://{bucket}/{key}#{item['ETag']}"
            if source in checkpoints:
                results["skipped_objects"] += 1
                continue
            if attempted == limit:
                results["limit_reached"] = True
                results["coverage"] = _s3_coverage(results)
                return results
            attempted += 1
            try:
                obj = s3.get_object(Key=key, IfMatch=item["ETag"], **target)
                with closing(obj["Body"]) as body, gzip.GzipFile(fileobj=body) as stream:
                    records, _ = read_log(stream)
            except (OSError, EOFError, ValueError, BotoCoreError, ClientError) as exc:
                code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
                results["failures"].append({"source": source, "code": code})
                continue
            imported = ingest(db_path, records, inventory, origin="s3_trail", source=source)
            for field in ("accepted", "duplicates", "quarantined", "outside_scope", "matched_roles"):
                results[field] += imported[field]
            results["imported_objects"] += 1
            checkpoints.add(source)
    results["coverage"] = _s3_coverage(results)
    return results


def _s3_coverage(results):
    # Per-object coverage rows were written by ingest; a trail listing
    # alone never proves continuous coverage (missing objects are
    # undetectable without digest validation), so the aggregate stays
    # incomplete until an operator declares a verified window.
    return {
        "status": "incomplete", "origin": "s3_trail",
        "reason": DEFAULT_COVERAGE_REASONS["s3_trail"],
        "objects_imported": results["imported_objects"],
        "objects_skipped": results["skipped_objects"],
        "failures": len(results["failures"]),
        "limit_reached": results["limit_reached"],
    }


def history_coverage_declaration(hours, limit, records_seen, event_name, end):
    """Coverage claim for one Event History query, honestly bounded.

    Complete only for an unfiltered query that returned fewer records
    than the limit (at the limit, truncation is indistinguishable from
    an exact fit). Even then the scope is management events only:
    Event History does not contain data-plane events, and that limit
    travels with the record instead of being silently dropped.
    """
    start = end - timedelta(hours=hours)
    if event_name:
        status = "incomplete"
        reason = (f"Event History query was filtered to {event_name}; "
                  "other activity in the window was not observed.")
    elif records_seen >= limit:
        status = "incomplete"
        reason = (f"Event History query returned {records_seen} records at the "
                  f"limit of {limit}; the window may be truncated.")
    else:
        status = "complete"
        reason = ("Unfiltered CloudTrail Event History query returned "
                  f"{records_seen} of at most {limit} records for the window.")
    return {"window_start": start, "window_end": end, "status": status,
            "reason": reason, "scope": "cloudtrail_event_history_management_events"}


def import_history(profile, hours, limit, inventory, db, event_name=None, assume_role_arn=None):
    region = inventory["region"]
    session, config = aws_session(profile, inventory, assume_role_arn=assume_role_arn)

    end = datetime.now(timezone.utc)
    trail = session.client("cloudtrail", config=config)
    filters = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}]} if event_name else {}
    pages = trail.get_paginator("lookup_events").paginate(
        StartTime=end - timedelta(hours=hours), EndTime=end,
        PaginationConfig={"PageSize": min(50, limit), "MaxItems": limit}, **filters,
    )
    records = [event for page in pages for event in page.get("Events", [])]
    source = f"CloudTrail Event History/{region}/{end.isoformat()}"
    declaration = history_coverage_declaration(hours, limit, len(records), event_name, end)
    return ingest(db, records, inventory, origin="event_history", source=source,
                  coverage=declaration)


def summary(path, limit=12, *, scope=None):
    if not path.is_file():
        return {"counts": {}, "last_imports": {}, "events": [],
                "coverage": coverage_summary(path, scope=scope)}
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        where = " WHERE project=? AND region=?" if scope else ""
        parameters = scope or ()
        counts = {origin: {"events": count, "matched_roles": matched} for origin, count, matched in db.execute(
            f"SELECT origin, COUNT(*), COUNT(role_arn) FROM events{where} GROUP BY origin", parameters)}
        imports = {} if scope else {
            origin: {"source": source, "completed_at": at, **json.loads(data)}
            for origin, source, at, data in db.execute("""
                SELECT origin, source, completed_at, summary FROM imports
                WHERE id IN (SELECT MAX(id) FROM imports GROUP BY origin)
            """)
        }
        events = [json.loads(evidence) for (evidence,) in db.execute(
            f"SELECT evidence FROM events{where} ORDER BY event_time DESC, origin, event_id LIMIT ?", (*parameters, limit))]
    return {"counts": counts, "last_imports": imports, "events": events,
            "coverage": coverage_summary(path, scope=scope)}


def main():
    parser = argparse.ArgumentParser(description="Import and inspect CloudTrail evidence")
    parser.add_argument("--db", type=Path, default=DATABASE)
    parser.add_argument("--inventory", type=Path, default=SNAPSHOT)
    commands = parser.add_subparsers(dest="command", required=True)
    file_import = commands.add_parser("import-file")
    file_import.add_argument("file", type=Path)
    history = commands.add_parser("import-history")
    history.add_argument("--profile", default=None, help="AWS profile, or none for ambient credentials (default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    history.add_argument("--assume-role-arn", default=None, help="Cross-account read-only audit role to assume first; External ID only from SENTINEL_NHI_EXTERNAL_ID env")
    history.add_argument("--event-name")
    history.add_argument("--hours", type=int, default=24, choices=range(1, 169), metavar="1-168")
    history.add_argument("--limit", type=int, default=50, choices=range(1, 201), metavar="1-200")
    s3_import = commands.add_parser("import-s3")
    s3_import.add_argument("--profile", default=None, help="AWS profile, or none for ambient credentials (default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    s3_import.add_argument("--assume-role-arn", default=None, help="Cross-account read-only audit role to assume first; External ID only from SENTINEL_NHI_EXTERNAL_ID env")
    s3_import.add_argument("--bucket", required=True)
    s3_import.add_argument("--prefix", required=True)
    s3_import.add_argument("--limit", type=int, default=20, choices=range(1, 201), metavar="1-200")
    commands.add_parser("status")
    commands.add_parser("coverage", help="activity-coverage windows recorded per identity")
    declare = commands.add_parser(
        "declare-coverage",
        help="record an operator-verified complete coverage window for every "
             "identity in the saved inventory (e.g. a trail verified to have "
             "logged continuously); the declaration and reason are stored")
    declare.add_argument("--start", required=True, help="window start, ISO timestamp with time zone")
    declare.add_argument("--end", required=True, help="window end, ISO timestamp with time zone")
    declare.add_argument("--source", required=True, help="what was verified, e.g. trail ARN/name")
    declare.add_argument("--reason", required=True, help="how completeness was verified")
    declare.add_argument("--scope", default="operator_declared")
    args = parser.parse_args()
    try:
        if args.command == "status":
            result = summary(args.db.resolve())
        elif args.command == "coverage":
            result = coverage_summary(args.db.resolve())
        else:
            inventory = json.loads(args.inventory.read_text(encoding="utf-8-sig"))
            if args.command == "import-file":
                result = import_log(args.file, inventory, args.db)
            elif args.command == "import-s3":
                session, config = aws_session(args.profile, inventory, assume_role_arn=args.assume_role_arn)
                result = import_s3(session.client("s3", config=config), args.bucket, args.prefix,
                                   args.limit, inventory, args.db)
            elif args.command == "declare-coverage":
                if not args.reason.strip() or not args.source.strip():
                    raise ValueError("Declared coverage requires a source and a reason.")
                result = record_coverage(
                    args.db, inventory, origin="declared", source=args.source.strip(),
                    window_start=args.start, window_end=args.end, status="complete",
                    reason=args.reason.strip(), scope=args.scope)
            else:
                result = import_history(args.profile, args.hours, args.limit, inventory, args.db, args.event_name, assume_role_arn=args.assume_role_arn)
    except (OSError, BotoCoreError, ClientError, sqlite3.Error, ValueError, KeyError) as exc:
        parser.exit(1, f"Activity collection failed: {redact_external_id(str(exc))}\n")
    print(json.dumps(result, indent=2))
    return 2 if result.get("failures") else 0


if __name__ == "__main__":
    raise SystemExit(main())
