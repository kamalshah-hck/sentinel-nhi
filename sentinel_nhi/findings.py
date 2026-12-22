"""Version-bound dashboard findings, review audit, and durable alert delivery."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import time

from sentinel_nhi import access, auto_baseline, baseline, reevaluation


SCHEMA = (
    """CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY, signature TEXT NOT NULL, kind TEXT NOT NULL, identity TEXT NOT NULL, severity TEXT NOT NULL,
        state TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, evidence TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS reviews (
        finding TEXT NOT NULL REFERENCES findings(id), scan_version TEXT NOT NULL, decision TEXT NOT NULL,
        actor TEXT NOT NULL, reason TEXT NOT NULL, reviewed_at TEXT NOT NULL, baseline_version INTEGER,
        PRIMARY KEY(finding,scan_version,decision)
    )""",
    """CREATE TABLE IF NOT EXISTS suppressions (
        id INTEGER PRIMARY KEY, finding TEXT NOT NULL REFERENCES findings(id),
        created INTEGER NOT NULL, expires INTEGER NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL,
        scan_version TEXT NOT NULL, baseline_version INTEGER, revision TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS suppressions_by_finding ON suppressions (finding,expires)",
    """CREATE TABLE IF NOT EXISTS alerts (
        finding TEXT PRIMARY KEY REFERENCES findings(id), destination TEXT NOT NULL, state TEXT NOT NULL,
        attempts INTEGER NOT NULL, due INTEGER NOT NULL, result TEXT
    )""",
)
FINDING_TYPES = ("Grant drift", "External trust", "Orphan", "Dormant", "Unbound-active",
                 "Usage gap", "Unrotated key", "Experimental anomaly", "Risk assessment")
FINDING_TYPE_SQL = """COALESCE(json_extract(f.evidence,'$.finding_type'),
    CASE f.kind WHEN 'Drift' THEN 'Grant drift'
                WHEN 'Lifecycle' THEN json_extract(f.evidence,'$.summary')
                WHEN 'Experimental' THEN 'Experimental anomaly'
                WHEN 'Risk' THEN 'Risk assessment' END)"""
MAX_ATTEMPTS = 3
LEASE_SECONDS = 120


@contextmanager
def transaction(path):
    with baseline.transaction(path) as db:
        for statement in (*SCHEMA, *reevaluation.SCHEMA):
            db.execute(statement)
        if not any(row["name"] == "baseline_version" for row in db.execute("PRAGMA table_info(reviews)")):
            db.execute("ALTER TABLE reviews ADD COLUMN baseline_version INTEGER")
        for table in ("reviews", "suppressions"):
            if not any(row["name"] == "source_event_ids" for row in db.execute(f"PRAGMA table_info({table})")):
                db.execute(f"ALTER TABLE {table} ADD COLUMN source_event_ids TEXT")
        yield db


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_event_ids(evidence):
    changes = evidence.get("comparison", {}).get("configuration_changes", [])
    links = (change.get("cloudtrail", {}) for change in changes)
    return json.dumps(sorted({link["event_id"] for link in links if link.get("status") == "unique_target_match"}))


def finding(kind, identity, severity, observed, evidence, signature):
    observed = datetime.fromisoformat(observed).astimezone(timezone.utc).isoformat(timespec="microseconds")
    return {"signature": digest([kind, identity, signature]), "kind": kind, "identity": identity,
            "severity": severity, "observed": observed, "evidence": evidence}


def upsert(db, row, webhook):
    current = db.execute("SELECT id FROM findings WHERE signature=? AND state='Open'", (row["signature"],)).fetchone()
    evidence = json.dumps(row["evidence"])
    if current:
        db.execute("UPDATE findings SET last_seen=?,evidence=? WHERE id=? AND last_seen<=?",
                   (row["observed"], evidence, current["id"], row["observed"]))
        return current["id"]
    finding_id = digest([row["signature"], row["observed"]])
    created = db.execute("""
        INSERT OR IGNORE INTO findings VALUES (?,?,?,?,?,'Open',?,?,?)
    """, (finding_id, row["signature"], row["kind"], row["identity"], row["severity"],
          row["observed"], row["observed"], evidence))
    if created.rowcount and webhook and row["severity"] in {"High", "Critical"}:
        db.execute("INSERT INTO alerts VALUES (?,?,'Queued',0,?,NULL)", (finding_id, digest(webhook), int(time.time())))
    return finding_id


def drift_findings(db, snapshot, scan_version, webhook, checks):
    for check in checks:
        comparison = check.get("comparison")
        if comparison is None:
            continue
        identity = check["role_arn"]
        changes = [row for row in comparison["rows"] if row["change"] != "unchanged"]
        uncertain = bool(comparison["needs_review"] or comparison["trust_requires_review"])
        current_id = None
        if changes or comparison["trust_requires_review"]:
            evidence = {
                "data_origin": snapshot.get("data_origin", "live_scan"),
                "finding_type": "Grant drift",
                "summary": "Approved baseline compared using recorded probes and available versioned permission sets.",
                "scan_version": scan_version, "baseline_version": check["baseline_version"],
                "uncertainty": ("Unresolved permission decisions or a changed trust document." if uncertain else
                                "Limited to recorded requests and supported policy sources."),
                "comparison": comparison, "reviewable": not comparison["needs_review"],
            }
            signature = [check["baseline_version"], comparison["trust_requires_review"],
                         [[row["action"], row["resource"], row["context"], row["change"]] +
                          ([row["evaluation_scope"], row.get("trust_caller_arn")]
                           if row.get("evaluation_scope") not in {None, "identity"} else [])
                          for row in changes]]
            row = finding("Drift", identity, "High" if comparison["added"] else "Medium",
                          snapshot["collected_at"], evidence, signature)
            current_id = upsert(db, row, webhook)
        if not uncertain:
            db.execute("""
                UPDATE findings SET state=?
                WHERE kind='Drift' AND identity=? AND state='Open' AND id<>?
            """, ("Superseded" if current_id else "Resolved", identity, current_id or ""))


def reconcile(path, snapshot, detail_rows, experimental, webhook, *, activity_path=None, trusted_deployers=()):
    observation = baseline.record_scan(path, snapshot, activity_path=activity_path, trigger="saved_evidence_sync")
    with transaction(path) as db:
        if baseline.latest_observation(db)["version"] != observation["scan_version"]:
            raise ValueError("The monitored scan changed. Reload the evidence.")
        checks = baseline.check_baselines(db, snapshot, activity_path)
        accepted = [check for check in checks
                    if auto_baseline.accept(db, snapshot, observation["scan_version"], check, trusted_deployers)]
        queue_status = reevaluation.queue_and_analyze(db, snapshot, activity_path, observation["scan_version"], checks)
        if accepted:
            checks = baseline.check_baselines(db, snapshot, activity_path)
        drift_findings(db, snapshot, observation["scan_version"], webhook, checks)
        if callable(detail_rows):
            detail_rows = detail_rows({check["role_arn"]: check for check in checks})
        for row in detail_rows:
            row.setdefault("data_origin", snapshot.get("data_origin", "live_scan"))
            reconcile_identity_findings(db, row, snapshot["collected_at"], webhook)
        if experimental:
            for row in experimental["findings"]:
                upsert(db, finding("Experimental", row["identity"], "Experimental", row["hour"], {
                    "finding_type": "Experimental anomaly",
                    "summary": row["model"], "uncertainty": "Experimental model output without live attack labels.",
                    "score": row["score"], "threshold": row["threshold"],
                    "model_version": experimental["manifest"]["model_version"],
                }, [row["model"], row["hour"]]), "")
    return queue_status


def reconcile_identity_findings(db, row, observed, webhook):
    lifecycle, risk = row["lifecycle"], row["risk"]
    identity = row["arn"]

    def record(kind, name, severity, evidence, *, known=True, signature=None):
        current = None
        if severity:
            current = upsert(db, finding(kind, identity, severity, observed, {
                "data_origin": row.get("data_origin", "live_scan"),
                "finding_type": name, "uncertainty": "", **evidence,
            }, signature if signature is not None else [name, severity]), webhook)
        if current or known:
            db.execute(f"""
                UPDATE findings AS f SET state=?
                WHERE kind=? AND identity=? AND state='Open' AND id<>? AND last_seen<=?
                  AND ({FINDING_TYPE_SQL}=?)""",
                ("Superseded" if current else "Resolved", kind, identity, current or "",
                 datetime.fromisoformat(observed).astimezone(timezone.utc).isoformat(timespec="microseconds"), name))

    state = lifecycle["state"]
    provisional = lifecycle["provisional"]
    for name in ("Orphan", "Dormant", "Unbound-active"):
        severity = "Uncertain" if provisional else "High" if name in {"Orphan", "Unbound-active"} else "Medium"
        record("Lifecycle", name, severity if state == name else None, {
            "summary": name, "uncertainty": lifecycle["reason"] if provisional else "",
            "rule_version": lifecycle["rule_version"], "last_use": lifecycle["last_use"],
            "coverage": lifecycle["coverage_notes"],
            "orphan_assessment": lifecycle.get("orphan_assessment"),
            "activity_coverage": lifecycle.get("coverage", {}).get("activity_coverage"),
        }, known=not provisional or name == "Orphan" and any(
            binding["live"] for binding in lifecycle.get("bindings", [])))

    # Alert on the bounds-first presentation: a confident High/Critical,
    # or an Uncertain label whose sensitivity range reaches High/Critical.
    presentation = risk.get("presentation") or {}
    display_band = presentation.get("display_band") or risk["band"] or "Uncertain"
    possible = presentation.get("possible_bands") or risk["possible_bands"]
    alerted = display_band in {"High", "Critical"} or (
        display_band == "Uncertain" and {"High", "Critical"} & set(possible))
    record("Risk", "Risk assessment", display_band if alerted else None, {
        "summary": f"Risk score bounds {risk['lower']} to {risk['upper']} out of 100.",
        "uncertainty": "Missing factors: " + ", ".join(risk["missing"]) if risk["missing"] else "",
        "model_version": risk["model_version"], "bounds": [risk["lower"], risk["upper"]],
        "display_band": display_band, "point_band": risk["band"], "possible_bands": possible,
    }, known=bool(presentation.get("confident")) or risk["band"] is not None,
        signature=display_band)

    factors = risk.get("factors", {})
    trust = factors.get("E", {})
    exposure = trust.get("value")
    record("Risk", "External trust", ("High" if exposure == 1 else "Medium") if exposure else None, {
        "summary": trust.get("evidence"), "model_version": risk["model_version"], "exposure": exposure,
    }, known=exposure is not None)
    usage = row.get("usage_gap", {})
    fraction = usage.get("unused_fraction")
    record("Risk", "Usage gap", "Medium" if fraction else None, {
        "summary": f"{len(usage.get('unused_actions', []))} recorded grant actions were unused in verified coverage.",
        "window_days": usage.get("required_window_days"), "unused_fraction": fraction,
        "unused_actions": usage.get("unused_actions", []),
    }, known=fraction is not None)
    overdue = row.get("overdue_keys")
    record("Risk", "Unrotated key", "Medium" if overdue and factors.get("C", {}).get("value") is not None else None, {
        "summary": f"{overdue} active access keys were at least 90 days old.",
        "overdue_keys": overdue, "model_version": risk["model_version"],
    }, known=overdue is not None and factors.get("C", {}).get("value") is not None)


def scope_matches(db, project_id, region):
    observation = baseline.latest_observation(db)
    if observation is None:
        return True
    saved = json.loads(observation["snapshot"])
    return (saved["project_id"], saved["region"]) == (project_id, region)


def list_findings(path, project_id, region, *, kind=None, state=None, finding_type=None, experimental=False, limit=250):
    if not path.is_file():
        return []
    with transaction(path) as db:
        if not scope_matches(db, project_id, region):
            return []
        rows = db.execute(f"""
            WITH visible AS (
                SELECT f.*, {FINDING_TYPE_SQL} AS finding_type, COALESCE(a.state, 'Not queued') AS delivery_state, a.attempts, a.result AS delivery_result,
                       CASE WHEN f.state='Open' THEN
                           (SELECT MAX(s.expires) FROM suppressions s WHERE s.finding=f.id AND s.expires>?)
                       END AS suppression_expires
                FROM findings f LEFT JOIN alerts a ON a.finding=f.id
                WHERE (? IS NULL OR f.kind=?) AND (? OR f.kind<>'Experimental')
            )
            SELECT * FROM visible
            WHERE (? IS NULL OR CASE WHEN suppression_expires IS NOT NULL THEN 'Suppressed' ELSE state END=?)
              AND (? IS NULL OR finding_type=?)
            ORDER BY last_seen DESC, id LIMIT ?
        """, (int(time.time()), kind, kind, experimental, state, state, finding_type, finding_type, limit)).fetchall()
        result = []
        for row in rows:
            item = {**dict(row), "evidence": json.loads(row["evidence"]), "revision": revision(row)}
            expires = item.pop("suppression_expires")
            if expires is not None:
                item.update(state="Suppressed", suppressed_until=utc_timestamp(expires))
            if row["kind"] == "Drift":
                reviews = db.execute("SELECT * FROM reviews WHERE finding=? ORDER BY reviewed_at DESC LIMIT 20",
                                     (row["id"],))
                item["reviews"] = [dict(review) for review in reviews]
            result.append(item)
        return result


def review_drift(path, snapshot, finding_id, scan_version, previous, decision, reason, actor):
    reason = reason.strip()
    if not reason or decision not in {"Approve", "Keep open"}:
        raise ValueError("A valid review decision and nonblank reason are required.")
    with transaction(path) as db:
        if not scope_matches(db, snapshot["project_id"], snapshot["region"]):
            raise ValueError("The review store belongs to another workspace.")
        current = baseline.latest_observation(db)
        if (current is None or current["version"] != scan_version
                or digest(snapshot) != scan_version):
            raise ValueError("The inventory changed. Synchronize the latest scan before reviewing.")
        row = db.execute("SELECT * FROM findings WHERE id=? AND kind='Drift'", (finding_id,)).fetchone()
        if row is None:
            raise ValueError("The drift finding does not exist.")
        evidence = json.loads(row["evidence"])
        if (evidence["scan_version"], evidence["baseline_version"]) != (scan_version, previous):
            raise ValueError("The finding version changed. Reload before reviewing.")
        prior = db.execute("SELECT 1 FROM reviews WHERE finding=? AND scan_version=? AND decision=?",
                           (finding_id, scan_version, decision)).fetchone()
        if prior:
            return {"state": row["state"], "duplicate": True}
        if row["state"] != "Open" or active_suppression(db, finding_id, int(time.time())):
            raise ValueError("This finding is no longer open for review.")
        latest = next((item for item in baseline.approved_baselines(db) if item["role_arn"] == row["identity"]), None)
        if latest is None or latest["version"] != previous:
            raise ValueError("The baseline changed. Synchronize before reviewing.")
        approval = None
        if decision == "Approve":
            approval = baseline.approve_locked(db, row["identity"], scan_version, previous, reason, actor)
            db.execute("UPDATE findings SET state='Approved' WHERE id=?", (finding_id,))
        reviewed = datetime.now(timezone.utc).isoformat()
        db.execute("""
            INSERT INTO reviews (finding,scan_version,decision,actor,reason,reviewed_at,baseline_version,source_event_ids)
            VALUES (?,?,?,?,?,?,?,?)
        """, (finding_id, scan_version, decision, actor, reason, reviewed, previous, source_event_ids(evidence)))
        return {"state": "Approved" if approval else "Open", "approval": approval}


def send_webhook(url, payload):
    parts = access.webhook_parts(url)
    addresses = {entry[4][0] for entry in socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(address).is_global or ipaddress.ip_address(address).is_multicast
                            for address in addresses):
        raise ValueError("The webhook hostname must resolve only to public addresses.")
    connection = http.client.HTTPSConnection(parts.hostname, timeout=10, context=ssl.create_default_context())
    # Pin the validated address while preserving hostname-based certificate verification and SNI.
    address = sorted(addresses)[0]
    connection._create_connection = lambda endpoint, timeout, source: socket.create_connection((address, 443), timeout)
    try:
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request("POST", path, json.dumps(payload), {
            "Content-Type": "application/json", "Idempotency-Key": payload["id"],
        })
        status = connection.getresponse().status
        if not 200 <= status < 300:
            raise ValueError(f"Webhook returned HTTP {status}.")
    finally:
        connection.close()


def deliver_due(path, settings, sender=send_webhook):
    now = int(time.time())
    with transaction(path) as db:
        if not scope_matches(db, settings.project_id, settings.region):
            raise ValueError("The alert store belongs to another workspace.")
        db.execute("""
            UPDATE alerts SET state='Failed',result='Retry limit reached'
            WHERE state='Sending' AND due<=? AND attempts>=?
        """, (now, MAX_ATTEMPTS))
        db.execute("""
            UPDATE alerts SET state='Cancelled',result='Finding was resolved or superseded'
            WHERE state IN ('Queued','Retry','Sending') AND
              EXISTS (SELECT 1 FROM findings f WHERE f.id=alerts.finding AND f.state IN ('Resolved','Superseded'))
        """)
        rows = db.execute("""
            SELECT a.*, f.kind, f.severity, f.first_seen
            FROM alerts a JOIN findings f ON a.finding=f.id
            WHERE a.state IN ('Queued','Retry','Sending') AND a.due<=? AND a.attempts<?
              AND NOT EXISTS (SELECT 1 FROM suppressions s WHERE s.finding=a.finding AND s.expires>?)
            ORDER BY a.due,a.finding LIMIT 20
        """, (now, MAX_ATTEMPTS, now)).fetchall()
    delivered = 0
    for row in rows:
        with transaction(path) as db:
            current = db.execute("SELECT state FROM findings WHERE id=?", (row["finding"],)).fetchone()
            if current is None or current["state"] not in {"Open", "Approved"} or active_suppression(db, row["finding"], int(time.time())):
                continue
            if not settings.webhook or row["destination"] != digest(settings.webhook):
                db.execute("""UPDATE alerts SET state='Cancelled',result='Destination changed'
                              WHERE finding=? AND attempts=? AND state=? AND due<=?""",
                           (row["finding"], row["attempts"], row["state"], now))
                continue
            claim = db.execute("""
                UPDATE alerts SET state='Sending',attempts=attempts+1,due=?
                WHERE finding=? AND attempts=? AND state=? AND due<=?
            """, (int(time.time()) + LEASE_SECONDS, row["finding"], row["attempts"], row["state"], now))
            if not claim.rowcount:
                continue
        attempts = row["attempts"] + 1
        payload = {"id": row["finding"], "kind": row["kind"], "severity": row["severity"],
                   "first_observed": row["first_seen"]}
        try:
            sender(settings.webhook, payload)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            state = "Failed" if attempts >= MAX_ATTEMPTS else "Retry"
            result = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        else:
            state, result = "Delivered", "HTTPS endpoint acknowledged the alert."
            delivered += 1
        due = int(time.time()) + settings.retry_seconds * 2 ** (attempts - 1)
        with transaction(path) as db:
            db.execute("""UPDATE alerts SET state=?,due=?,result=?
                          WHERE finding=? AND state='Sending' AND attempts=?""",
                       (state, due, result, row["finding"], attempts))
    return delivered




def revision(row):
    evidence = row["evidence"]
    if isinstance(evidence, str):
        evidence = json.loads(evidence)
    return digest([row["id"], row["state"], row["last_seen"], evidence])


def suppress(path, snapshot, finding_id, expected_revision, days, reason, actor, *, experimental=False):
    reason = reason.strip()
    if not reason or not 1 <= days <= 30:
        raise ValueError("Provide a reason and a duration of 1 to 30 days.")
    now = int(time.time())
    expires = now + days * 86400
    with transaction(path) as db:
        if not scope_matches(db, snapshot["project_id"], snapshot["region"]):
            raise ValueError("The finding store belongs to another workspace.")
        row = db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None or (row["kind"] == "Experimental" and not experimental):
            raise ValueError("The finding is unavailable.")
        if row["state"] != "Open" or revision(row) != expected_revision:
            raise ValueError("The finding changed. Reload before suppressing.")
        if active_suppression(db, finding_id, now):
            raise ValueError("This finding already has an active suppression.")
        evidence = json.loads(row["evidence"])
        scan_version = evidence.get("scan_version") or digest(snapshot)
        db.execute("""
            INSERT INTO suppressions (finding,created,expires,actor,reason,scan_version,baseline_version,revision,source_event_ids)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (finding_id, now, expires, actor, reason, scan_version, evidence.get("baseline_version"),
              expected_revision, source_event_ids(evidence)))
    return {"state": "Suppressed", "suppressed_until": utc_timestamp(expires)}


def utc_timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value is not None else None


def active_suppression(db, finding_id, now):
    return db.execute("SELECT 1 FROM suppressions WHERE finding=? AND expires>? LIMIT 1",
                      (finding_id, now)).fetchone() is not None


def audit_rows(path, project_id, region):
    if not path.is_file():
        return []
    with transaction(path) as db:
        if not scope_matches(db, project_id, region):
            return []
        rows = db.execute("""
            SELECT CASE WHEN auto.approval IS NULL THEN 'Approve' ELSE 'Auto-accept' END AS operation,
                   a.role_arn AS identity_arn, a.operator AS actor,
                   a.approved_at AS utc_time, a.reason, a.observation AS scan_version,
                   a.version AS baseline_version,
                   (SELECT MAX(previous.version) FROM approvals previous
                    WHERE previous.role_arn=a.role_arn AND previous.version<a.version) AS prior_baseline_version,
                   review.finding AS finding_id, NULL AS expires_utc,
                   COALESCE(auto.source_event_ids, review.source_event_ids) AS source_event_ids
            FROM approvals a LEFT JOIN automatic_approvals auto ON auto.approval=a.version
            LEFT JOIN reviews review ON review.scan_version=a.observation AND review.decision='Approve'
                AND review.baseline_version=prior_baseline_version
                AND review.finding IN (SELECT id FROM findings WHERE identity=a.role_arn)
            UNION ALL
            SELECT r.decision, f.identity, r.actor, r.reviewed_at, r.reason, r.scan_version,
                   COALESCE(r.baseline_version,
                       (SELECT version FROM approvals a WHERE a.role_arn=f.identity AND a.approved_at<=r.reviewed_at
                        ORDER BY version DESC LIMIT 1)),
                   NULL, r.finding, NULL, r.source_event_ids
            FROM reviews r JOIN findings f ON r.finding=f.id
            WHERE r.decision<>'Approve'
            UNION ALL
            SELECT 'Suppress', f.identity, s.actor, strftime('%Y-%m-%dT%H:%M:%S+00:00',s.created,'unixepoch'),
                   s.reason, s.scan_version, s.baseline_version, NULL, s.finding,
                   strftime('%Y-%m-%dT%H:%M:%S+00:00',s.expires,'unixepoch'), s.source_event_ids
            FROM suppressions s JOIN findings f ON s.finding=f.id
            ORDER BY utc_time, operation
        """).fetchall()
        observations = {}
        for row in db.execute("SELECT version, observed_at, report FROM observations"):
            report = json.loads(row["report"])
            observations[row["version"]] = {
                "observed_scan_utc": row["observed_at"],
                "observed_coverage": report.get("collection_status"),
                "observed_errors": report.get("collection_errors", []),
            }
        return [{**dict(row), **observations.get(row["scan_version"], {}),
                 "source_event_ids": json.loads(row["source_event_ids"] or "[]")} for row in rows]


def weekly_audit_rows(path, project_id, region, *, now=None):
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=7)
    return [row for row in audit_rows(path, project_id, region) if row["operation"] in {"Auto-accept", "Suppress"}
            and cutoff <= datetime.fromisoformat(row["utc_time"]) <= now]


def main():
    parser = argparse.ArgumentParser(description="Deliver due Sentinel HTTPS alerts using the saved local settings.")
    parser.parse_args()
    with access.transaction(access.DATABASE) as db:
        _, settings = access.configuration(db)
    print(f"Delivered {deliver_due(baseline.DATABASE, settings)} due alert(s).")


if __name__ == "__main__":
    main()
