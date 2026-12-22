"""Import CloudTrail activity into the local development evidence store."""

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
"""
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


def ingest(path, records, inventory, *, origin, source):
    project, region = inventory["project_id"], inventory["region"]
    roles = {role["arn"]: role for role in inventory["identities"]
             if role["kind"] == "role" and role.get("types")}
    users = {user["arn"]: user for user in inventory["identities"]
             if user["kind"] == "iam_user" and user.get("types") == ["T4"]}
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    totals = dict(accepted=0, duplicates=0, quarantined=0, outside_scope=0, matched_roles=0)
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
            event.update(origin=origin, source=source, ingested_at=now)
            cursor = db.execute("""
                INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(origin, project, region, event_id) DO NOTHING
            """, (origin, project, region, event["event_id"], event["event_time"], event["role_arn"], json.dumps(event)))
            totals["accepted" if cursor.rowcount else "duplicates"] += 1
            totals["matched_roles"] += bool(cursor.rowcount and event["role_arn"])
        db.execute("INSERT INTO imports (origin, source, completed_at, summary) VALUES (?, ?, ?, ?)",
                   (origin, source, now, json.dumps(totals)))
    return {"origin": origin, "source": source, "records": len(records), **totals}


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


def aws_session(profile, inventory):
    region, project = inventory["region"], inventory["project_id"]
    session = boto3.Session(profile_name=profile, region_name=region)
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
    return results


def import_history(profile, hours, limit, inventory, db, event_name=None):
    region = inventory["region"]
    session, config = aws_session(profile, inventory)

    end = datetime.now(timezone.utc)
    trail = session.client("cloudtrail", config=config)
    filters = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": event_name}]} if event_name else {}
    pages = trail.get_paginator("lookup_events").paginate(
        StartTime=end - timedelta(hours=hours), EndTime=end,
        PaginationConfig={"PageSize": min(50, limit), "MaxItems": limit}, **filters,
    )
    records = [event for page in pages for event in page.get("Events", [])]
    source = f"CloudTrail Event History/{region}/{end.isoformat()}"
    return ingest(db, records, inventory, origin="event_history", source=source)


def summary(path, limit=12, *, scope=None):
    if not path.is_file():
        return {"counts": {}, "last_imports": {}, "events": []}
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
    return {"counts": counts, "last_imports": imports, "events": events}


def main():
    parser = argparse.ArgumentParser(description="Import and inspect CloudTrail evidence")
    parser.add_argument("--db", type=Path, default=DATABASE)
    parser.add_argument("--inventory", type=Path, default=SNAPSHOT)
    commands = parser.add_subparsers(dest="command", required=True)
    file_import = commands.add_parser("import-file")
    file_import.add_argument("file", type=Path)
    history = commands.add_parser("import-history")
    history.add_argument("--profile", default="sentinel-nhi")
    history.add_argument("--event-name")
    history.add_argument("--hours", type=int, default=24, choices=range(1, 169), metavar="1-168")
    history.add_argument("--limit", type=int, default=50, choices=range(1, 201), metavar="1-200")
    s3_import = commands.add_parser("import-s3")
    s3_import.add_argument("--profile", default="sentinel-nhi")
    s3_import.add_argument("--bucket", required=True)
    s3_import.add_argument("--prefix", required=True)
    s3_import.add_argument("--limit", type=int, default=20, choices=range(1, 201), metavar="1-200")
    commands.add_parser("status")
    args = parser.parse_args()
    try:
        if args.command == "status":
            result = summary(args.db.resolve())
        else:
            inventory = json.loads(args.inventory.read_text(encoding="utf-8-sig"))
            if args.command == "import-file":
                result = import_log(args.file, inventory, args.db)
            elif args.command == "import-s3":
                session, config = aws_session(args.profile, inventory)
                result = import_s3(session.client("s3", config=config), args.bucket, args.prefix,
                                   args.limit, inventory, args.db)
            else:
                result = import_history(args.profile, args.hours, args.limit, inventory, args.db, args.event_name)
    except (OSError, BotoCoreError, ClientError, sqlite3.Error, ValueError, KeyError) as exc:
        parser.exit(1, f"Activity collection failed: {exc}\n")
    print(json.dumps(result, indent=2))
    return 2 if result.get("failures") else 0


if __name__ == "__main__":
    raise SystemExit(main())
