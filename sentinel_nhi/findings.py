"""Version-bound dashboard findings, review audit, and durable alert delivery."""

import argparse
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import re
import time

from sentinel_nhi import access, auto_baseline, baseline, reevaluation, webhooks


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
    # Triage workflow (sprint 6): additive tables, created on first use
    # by transaction() like every other store table, so databases from
    # earlier versions migrate in place with no data rewrite. A finding
    # with no triage row is untriaged: status "open" while the finding
    # itself is Open, SLA due date derived from severity (below).
    """CREATE TABLE IF NOT EXISTS finding_triage (
        finding TEXT PRIMARY KEY REFERENCES findings(id), status TEXT NOT NULL,
        owner TEXT, due_date TEXT, sla_days INTEGER, note TEXT,
        updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS triage_events (
        id INTEGER PRIMARY KEY, finding TEXT NOT NULL REFERENCES findings(id),
        status TEXT NOT NULL, owner TEXT, due_date TEXT, sla_days INTEGER,
        note TEXT, actor TEXT NOT NULL, changed_at TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS triage_events_by_finding ON triage_events (finding,changed_at)",
)
# Human triage status, distinct from the finding lifecycle state
# (Open/Approved/Resolved/Superseded/Suppressed) which the scanner owns:
# triage records what people are doing about a finding, never whether
# the underlying condition still exists.
TRIAGE_STATUSES = ("open", "acknowledged", "in-progress", "resolved", "accepted-risk")
TRIAGE_ACTIVE = ("open", "acknowledged", "in-progress")
# Default SLA window from first_seen, by severity; an explicit due_date
# or sla_days override on the triage row wins over the default.
SLA_DAYS_BY_SEVERITY = {"Critical": 7, "High": 14, "Medium": 30, "Low": 90,
                        "Uncertain": 30, "Experimental": 30}
SLA_DEFAULT_DAYS = 30
_OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._'@-]{0,79}")
FINDING_TYPES = ("Grant drift", "External trust", "Orphan", "Dormant", "Unbound-active",
                 "Usage gap", "Unrotated key", "Experimental anomaly", "Risk assessment")
FINDING_TYPE_SQL = """COALESCE(json_extract(f.evidence,'$.finding_type'),
    CASE f.kind WHEN 'Drift' THEN 'Grant drift'
                WHEN 'Lifecycle' THEN json_extract(f.evidence,'$.summary')
                WHEN 'Experimental' THEN 'Experimental anomaly'
                WHEN 'Risk' THEN 'Risk assessment' END)"""
MAX_ATTEMPTS = webhooks.MAX_ATTEMPTS  # 5 bounded delivery attempts (FR-25)
LEASE_SECONDS = 120


@contextmanager
def transaction(path):
    with baseline.transaction(path) as db:
        for statement in (*SCHEMA, *reevaluation.SCHEMA, *webhooks.SCHEMA):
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
        # Durable delivery queue (FR-25), same transaction as the finding:
        # masked payload, idempotency key, retry/backoff, delivery log.
        webhooks.enqueue(db, finding_id=finding_id, kind=row["kind"],
                         severity=row["severity"], identity=row["identity"],
                         first_seen=row["observed"], webhook=webhook)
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


def _sla_days(severity, override):
    return override if override else SLA_DAYS_BY_SEVERITY.get(severity, SLA_DEFAULT_DAYS)


def triage_view(row, today=None):
    """Effective triage for one finding row (stored row or defaults).

    ``row`` carries the finding fields plus any ``triage_*`` columns
    from the LEFT JOIN in list_findings. The effective due date is the
    explicit due_date when set, else first_seen + SLA days. Overdue
    means an active triage status on a still-Open finding whose due
    date has passed; resolved/accepted-risk and scanner-resolved
    findings are never overdue.
    """
    today = today or datetime.now(timezone.utc).date()
    status = row.get("triage_status") or ("open" if row["state"] == "Open" else "resolved")
    sla_days = _sla_days(row["severity"], row.get("triage_sla_days"))
    due = row.get("triage_due_date")
    if not due:
        first = datetime.fromisoformat(row["first_seen"]).date()
        due = (first + timedelta(days=sla_days)).isoformat()
    overdue = (row["state"] == "Open" and status in TRIAGE_ACTIVE
               and date.fromisoformat(due) < today)
    return {"status": status, "owner": row.get("triage_owner"),
            "due_date": due, "due_date_explicit": bool(row.get("triage_due_date")),
            "sla_days": sla_days, "overdue": overdue,
            "note": row.get("triage_note"),
            "updated_by": row.get("triage_updated_by"),
            "updated_at": row.get("triage_updated_at")}


def triage_summary(rows, today=None):
    """Triage/SLA rollup over list_findings rows (report bundle + API)."""
    today = today or datetime.now(timezone.utc).date()
    by_status = {status: 0 for status in TRIAGE_STATUSES}
    overdue, unassigned, due_soon = [], 0, 0
    for row in rows:
        triage = row.get("triage") or triage_view(
            {**row, "state": "Open" if row["state"] in {"Open", "Suppressed"} else row["state"]},
            today)
        if row["state"] not in {"Open", "Suppressed"}:
            continue  # scanner-closed findings need no human triage
        by_status[triage["status"]] = by_status.get(triage["status"], 0) + 1
        if triage["status"] in TRIAGE_ACTIVE:
            if not triage["owner"]:
                unassigned += 1
            due = date.fromisoformat(triage["due_date"])
            if triage["overdue"]:
                overdue.append({"id": row["id"], "finding_type": row.get("finding_type") or row["kind"],
                                "severity": row["severity"], "identity": row["identity"],
                                "status": triage["status"], "owner": triage["owner"],
                                "due_date": triage["due_date"],
                                "days_overdue": (today - due).days})
            elif due <= today + timedelta(days=7):
                due_soon += 1
    overdue.sort(key=lambda item: (-item["days_overdue"], item["id"]))
    return {"by_status": by_status, "active": sum(by_status[s] for s in TRIAGE_ACTIVE),
            "overdue": len(overdue), "overdue_findings": overdue,
            "unassigned_active": unassigned, "due_within_7_days": due_soon,
            "sla_days_by_severity": dict(SLA_DAYS_BY_SEVERITY)}


def set_triage(path, snapshot, finding_id, updates, actor, *, experimental=False):
    """Apply a partial triage update; returns the effective triage view.

    Only fields present in ``updates`` change (an explicit None clears
    owner/due_date/sla_days/note). Every accepted update appends a
    triage_events audit row in the same transaction.
    """
    unknown = set(updates) - {"status", "owner", "due_date", "sla_days", "note"}
    if unknown or not updates:
        raise ValueError("Provide at least one triage field to update.")
    if "status" in updates and updates["status"] not in TRIAGE_STATUSES:
        raise ValueError("Triage status must be one of: " + ", ".join(TRIAGE_STATUSES) + ".")
    if updates.get("owner") is not None:
        updates["owner"] = updates["owner"].strip() or None
        if updates["owner"] and not _OWNER.fullmatch(updates["owner"]):
            raise ValueError("Owner must be a plain name or username (max 80 characters).")
    if updates.get("due_date") is not None:
        try:
            updates["due_date"] = date.fromisoformat(str(updates["due_date"])).isoformat()
        except ValueError:
            raise ValueError("Due date must be an ISO date (YYYY-MM-DD).") from None
    if updates.get("sla_days") is not None and not 1 <= updates["sla_days"] <= 365:
        raise ValueError("SLA days must be between 1 and 365.")
    if updates.get("note") is not None:
        updates["note"] = updates["note"].strip()[:500] or None
    with transaction(path) as db:
        if not scope_matches(db, snapshot["project_id"], snapshot["region"]):
            raise ValueError("The finding store belongs to another workspace.")
        row = db.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None or (row["kind"] == "Experimental" and not experimental):
            raise ValueError("The finding is unavailable.")
        if row["state"] != "Open":
            raise ValueError("Only an open finding can be triaged; this one is "
                             f"{row['state'].lower()} in the saved evidence.")
        current = db.execute("SELECT * FROM finding_triage WHERE finding=?",
                             (finding_id,)).fetchone()
        merged = {"status": "open", "owner": None, "due_date": None,
                  "sla_days": None, "note": None}
        if current:
            merged.update({key: current[key] for key in merged})
        merged.update(updates)
        if merged["status"] == "accepted-risk" and not merged["note"]:
            raise ValueError("Accepting a risk requires a note recording who accepted it and why.")
        changed_at = datetime.now(timezone.utc).isoformat()
        db.execute("""
            INSERT INTO finding_triage VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(finding) DO UPDATE SET status=excluded.status, owner=excluded.owner,
                due_date=excluded.due_date, sla_days=excluded.sla_days, note=excluded.note,
                updated_by=excluded.updated_by, updated_at=excluded.updated_at
        """, (finding_id, merged["status"], merged["owner"], merged["due_date"],
              merged["sla_days"], merged["note"], actor, changed_at))
        db.execute("""
            INSERT INTO triage_events (finding,status,owner,due_date,sla_days,note,actor,changed_at)
            VALUES (?,?,?,?,?,?,?,?)
        """, (finding_id, merged["status"], merged["owner"], merged["due_date"],
              merged["sla_days"], merged["note"], actor, changed_at))
        joined = {**dict(row), "triage_status": merged["status"],
                  "triage_owner": merged["owner"], "triage_due_date": merged["due_date"],
                  "triage_sla_days": merged["sla_days"], "triage_note": merged["note"],
                  "triage_updated_by": actor, "triage_updated_at": changed_at}
        return {"id": finding_id, "triage": triage_view(joined)}


def list_findings(path, project_id, region, *, kind=None, state=None, finding_type=None, experimental=False, limit=250,
                  triage_status=None, owner=None, overdue=None, today=None):
    if not path.is_file():
        return []
    today = today or datetime.now(timezone.utc).date()
    # SQL mirrors of triage_view's effective status/due date, built from
    # the same constants so filtering happens before LIMIT.
    sla_case = "CASE f.severity " + " ".join(
        f"WHEN '{name}' THEN {days}" for name, days in SLA_DAYS_BY_SEVERITY.items()
    ) + f" ELSE {SLA_DEFAULT_DAYS} END"
    effective_status = ("COALESCE(t.status, CASE WHEN f.state='Open' "
                        "THEN 'open' ELSE 'resolved' END)")
    effective_due = (f"COALESCE(t.due_date, date(f.first_seen, '+' || "
                     f"COALESCE(t.sla_days, {sla_case}) || ' days'))")
    is_overdue = (f"(f.state='Open' AND {effective_status} IN "
                  f"('open','acknowledged','in-progress') AND {effective_due} < ?)")
    with transaction(path) as db:
        if not scope_matches(db, project_id, region):
            return []
        rows = db.execute(f"""
            WITH visible AS (
                SELECT f.*, {FINDING_TYPE_SQL} AS finding_type, COALESCE(a.state, 'Not queued') AS delivery_state, a.attempts, a.result AS delivery_result,
                       t.status AS triage_status, t.owner AS triage_owner, t.due_date AS triage_due_date,
                       t.sla_days AS triage_sla_days, t.note AS triage_note,
                       t.updated_by AS triage_updated_by, t.updated_at AS triage_updated_at,
                       {effective_status} AS effective_triage_status,
                       {is_overdue} AS triage_overdue,
                       CASE WHEN f.state='Open' THEN
                           (SELECT MAX(s.expires) FROM suppressions s WHERE s.finding=f.id AND s.expires>?)
                       END AS suppression_expires
                FROM findings f LEFT JOIN alerts a ON a.finding=f.id
                LEFT JOIN finding_triage t ON t.finding=f.id
                WHERE (? IS NULL OR f.kind=?) AND (? OR f.kind<>'Experimental')
            )
            SELECT * FROM visible
            WHERE (? IS NULL OR CASE WHEN suppression_expires IS NOT NULL THEN 'Suppressed' ELSE state END=?)
              AND (? IS NULL OR finding_type=?)
              AND (? IS NULL OR effective_triage_status=?)
              AND (? IS NULL OR LOWER(COALESCE(triage_owner,''))=LOWER(?))
              AND (? IS NULL OR triage_overdue=?)
            ORDER BY last_seen DESC, id LIMIT ?
        """, (today.isoformat(), int(time.time()), kind, kind, experimental, state, state,
              finding_type, finding_type, triage_status, triage_status,
              owner, owner, overdue, None if overdue is None else int(overdue),
              limit)).fetchall()
        result = []
        for row in rows:
            item = {**dict(row), "evidence": json.loads(row["evidence"]), "revision": revision(row)}
            item["triage"] = triage_view(item, today)
            for column in ("triage_status", "triage_owner", "triage_due_date", "triage_sla_days",
                           "triage_note", "triage_updated_by", "triage_updated_at",
                           "effective_triage_status", "triage_overdue"):
                item.pop(column)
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


def send_webhook(url, payload, secret=None):
    """Compatibility wrapper; transport/SSRF/signing live in webhooks."""
    body = webhooks.canonical_body(payload)
    webhooks.send_https(url, body, webhooks.request_headers(payload, body, secret))


def deliver_due(path, settings, transport=None, **kwargs):
    """Flush due webhook deliveries; returns the delivered count.

    Kept for existing callers (inventory monitor, dashboard sync). The
    queue, retry/backoff, signing, and delivery log are in
    ``sentinel_nhi.webhooks``; use ``webhooks.flush_due`` for the full
    delivered/failed/dead summary.
    """
    return webhooks.flush_due(path, settings, transport=transport, **kwargs)["delivered"]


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
            UNION ALL
            SELECT 'Triage: ' || e.status, f.identity, e.actor, e.changed_at,
                   TRIM(COALESCE(e.note,'') || ' [owner=' || COALESCE(e.owner,'unassigned')
                        || ' due=' || COALESCE(e.due_date,'severity SLA') || ']'),
                   NULL, NULL, NULL, e.finding, NULL, NULL
            FROM triage_events e JOIN findings f ON e.finding=f.id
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
