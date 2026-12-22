"""Persist immutable, project-scoped inventory snapshots in PostgreSQL."""
import argparse
from contextlib import closing
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3


DSN_KEY = "SENTINEL_POSTGRES_DSN"
TABLE = """
CREATE TABLE IF NOT EXISTS sentinel_inventory_snapshots (
    project_id text NOT NULL,
    region text NOT NULL,
    version text NOT NULL,
    collected_at timestamptz NOT NULL,
    collection_status text NOT NULL,
    snapshot jsonb NOT NULL,
    PRIMARY KEY (project_id, region, version)
)
"""
INDEX = """
CREATE INDEX IF NOT EXISTS sentinel_inventory_snapshot_time
ON sentinel_inventory_snapshots (project_id, region, collected_at DESC, version)
"""
INSERT = """
INSERT INTO sentinel_inventory_snapshots
    (project_id, region, version, collected_at, collection_status, snapshot)
VALUES (%s, %s, %s, %s, %s, %s::jsonb)
ON CONFLICT (project_id, region, version) DO NOTHING
"""

POLICY_TABLE = """
CREATE TABLE IF NOT EXISTS sentinel_policy_documents (
    fingerprint text PRIMARY KEY,
    document jsonb NOT NULL
)
"""
POLICY_LINK_TABLE = """
CREATE TABLE IF NOT EXISTS sentinel_snapshot_policy_links (
    project_id text NOT NULL,
    region text NOT NULL,
    version text NOT NULL,
    owner text NOT NULL,
    kind text NOT NULL,
    source text NOT NULL,
    policy_version text NOT NULL,
    fingerprint text NOT NULL REFERENCES sentinel_policy_documents(fingerprint),
    PRIMARY KEY (project_id, region, version, owner, kind, source, policy_version, fingerprint),
    FOREIGN KEY (project_id, region, version) REFERENCES sentinel_inventory_snapshots(project_id, region, version)
)
"""


def policy_documents(snapshot):
    for identity in snapshot["identities"]:
        collection = identity.get("permission_policies")
        if not isinstance(collection, dict):
            continue
        for record in collection.get("documents", []):
            yield identity["arn"], record["kind"], record["source"], record.get("version_id") or "", record["document"]
    for bucket, record in snapshot.get("bucket_policies", {}).items():
        if record["status"] == "collected":
            yield bucket, "bucket_policy", bucket, "", record["document"]
    for resource, record in snapshot.get("resource_policies", {}).items():
        if record["status"] == "collected":
            yield resource, "resource_policy", resource, "", record["document"]


def save_policy_documents(cursor, scope, snapshot):
    for owner, kind, source, version, document in policy_documents(snapshot):
        payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        fingerprint = sha256(payload.encode()).hexdigest()
        cursor.execute(
            "INSERT INTO sentinel_policy_documents VALUES (%s, %s::jsonb) ON CONFLICT DO NOTHING",
            (fingerprint, payload), prepare=False)
        cursor.execute(
            "INSERT INTO sentinel_snapshot_policy_links VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
            (*scope, owner, kind, source, version, fingerprint), prepare=False)


def latest_inventory(dsn, project_id, region):
    try:
        import psycopg
    except ImportError as exc:
        raise ValueError("Install the backend postgres extra to read PostgreSQL inventory.") from exc
    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            row = connection.execute("""
                SELECT snapshot FROM sentinel_inventory_snapshots
                WHERE project_id=%s AND region=%s
                ORDER BY collected_at DESC, version DESC LIMIT 1
            """, (project_id, region)).fetchone()
            return row[0] if row else None
    except psycopg.Error as exc:
        raise ValueError(f"PostgreSQL inventory read failed ({type(exc).__name__}).") from exc


def snapshot_record(snapshot):
    collected = datetime.fromisoformat(snapshot["collected_at"])
    if collected.tzinfo is None:
        raise ValueError("The snapshot collection timestamp needs a time zone.")
    payload = json.dumps(snapshot, sort_keys=True, default=str, separators=(",", ":"), allow_nan=False)
    return (snapshot["project_id"], snapshot["region"], sha256(payload.encode()).hexdigest(), collected,
            snapshot["collection_status"], payload)


def archive(dsn, snapshots):
    try:
        import psycopg
    except ImportError as exc:
        raise ValueError("Install the backend postgres extra to use SENTINEL_POSTGRES_DSN.") from exc
    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection, connection.cursor() as cursor:
            # Serialize first-time schema initialization across worker processes.
            cursor.execute("SELECT pg_advisory_xact_lock(487625091142101)")
            cursor.execute(TABLE)
            cursor.execute(INDEX)
            cursor.execute(POLICY_TABLE)
            cursor.execute(POLICY_LINK_TABLE)
            inserted = 0
            for snapshot in snapshots:
                record = snapshot_record(snapshot)
                cursor.execute(INSERT, record, prepare=False)
                inserted += cursor.rowcount
                save_policy_documents(cursor, record[:3], snapshot)
            return inserted
    except psycopg.Error as exc:
        raise ValueError(f"PostgreSQL snapshot archive failed ({type(exc).__name__}).") from exc


def saved_snapshots(inventory_path, history_path):
    latest = json.loads(inventory_path.read_text(encoding="utf-8-sig"))
    scope = latest["project_id"], latest["region"]
    if history_path.is_file():
        uri = history_path.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as database:
            for (payload,) in database.execute("SELECT snapshot FROM observations ORDER BY observed_at"):
                snapshot = json.loads(payload)
                if (snapshot["project_id"], snapshot["region"]) != scope:
                    raise ValueError("The inventory history contains a snapshot outside the selected project or Region.")
                yield snapshot
    yield latest


def main():
    from sentinel_nhi.baseline import DATABASE
    from sentinel_nhi.discovery import SNAPSHOT

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=SNAPSHOT)
    parser.add_argument("--history", type=Path, default=DATABASE)
    args = parser.parse_args()
    dsn = os.environ.get(DSN_KEY)
    if not dsn:
        parser.exit(1, f"Set {DSN_KEY} before running the archive import.\n")
    try:
        inserted = archive(dsn, saved_snapshots(args.inventory, args.history))
    except (ValueError, OSError, TypeError, KeyError, sqlite3.Error) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"Archived {inserted} new inventory versions.")


if __name__ == "__main__":
    main()
