"""Durable webhook alert delivery (FR-25): queue, retry, signing, CLI.

High/Critical findings enqueue one delivery per (finding, event type,
destination) in the findings store (``baseline-monitor.sqlite3``), in the
same transaction that creates the finding, so an alert can never be lost
between "finding recorded" and "alert queued". The legacy ``alerts`` row
is still written alongside and mirrored on terminal delivery states, so
the dashboard delivery column keeps working; pre-existing queued
``alerts`` rows are imported into the queue on the first flush.

Delivery semantics:

- At-least-once with a stable ``Idempotency-Key`` header (also in the
  payload), so a receiver can deduplicate retries and crash replays.
- Bounded retries: at most ``MAX_ATTEMPTS`` (5) attempts, exponential
  backoff from the configured ``retry_seconds`` base plus deterministic
  jitter (hash of idempotency key + attempt; injectable in tests).
- Statuses: ``pending`` (never attempted), ``failed`` (attempt failed,
  retry scheduled), ``delivered``, ``dead`` (attempts exhausted, or the
  configured destination changed/disappeared). A claim pushes
  ``next_attempt_at`` out by a lease, so a crash mid-send is retried
  after the lease instead of being lost or double-claimed.
- Payloads are masked before storage: any standalone 12-digit account
  ID (including inside identity ARNs) becomes ``****last4``. The webhook
  URL itself is never stored, only its SHA-256 digest; ``last_error``
  is scrubbed of account IDs and of the configured URL.
- SSRF rules are the existing ones, unchanged: HTTPS only, hostname
  (no IP literals, so no metadata/private literals), port 443, no
  embedded credentials or fragment (``access.webhook_parts``), and at
  send time the hostname must resolve *only* to public addresses; the
  validated address is pinned while SNI/certificate verification keep
  the hostname, which defeats DNS-rebinding between check and connect.
- Optional signing: if ``SENTINEL_NHI_WEBHOOK_SECRET`` is set in the
  environment, each request carries
  ``X-Sentinel-Signature: sha256=<HMAC-SHA256(secret, body)>`` plus
  ``X-Sentinel-Event``. The secret is read from the environment only
  and is never stored in the database or settings.

CLI: ``python -m sentinel_nhi.webhooks status|flush|test``.
``test`` is a dry run by default (validates the URL, prints the exact
masked payload/headers, sends nothing); a real test send requires both
``--url`` and the explicit ``--send`` flag.
"""

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from pathlib import Path

from sentinel_nhi import access

MAX_ATTEMPTS = 5
LEASE_SECONDS = 120
SECRET_ENV = "SENTINEL_NHI_WEBHOOK_SECRET"
ACCOUNT_ID = re.compile(r"(?<!\d)(\d{12})(?!\d)")

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS webhook_deliveries (
        id TEXT PRIMARY KEY,
        finding TEXT NOT NULL REFERENCES findings(id),
        event_type TEXT NOT NULL,
        destination TEXT NOT NULL,
        payload TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        next_attempt_at INTEGER NOT NULL,
        last_error TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        delivered_at INTEGER
    )""",
    "CREATE INDEX IF NOT EXISTS webhook_deliveries_due "
    "ON webhook_deliveries (status,next_attempt_at)",
)


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def mask(value):
    """Mask standalone 12-digit account IDs anywhere in a string."""
    return ACCOUNT_ID.sub(lambda m: "****" + m.group(1)[-4:], str(value))


def scrub_error(exc, webhook=""):
    """A last_error safe to store/show: no URL, no account ID, bounded."""
    text = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
    if webhook:
        text = text.replace(webhook, "<webhook-url>")
    return mask(text)[:300]


def ensure_schema(db):
    for statement in SCHEMA:
        db.execute(statement)


def build_payload(finding_id, kind, severity, identity, first_seen, event_type):
    payload = {
        "event_type": event_type,
        "finding_id": finding_id,
        "kind": kind,
        "severity": severity,
        "identity": mask(identity),
        "first_observed": first_seen,
    }
    payload["idempotency_key"] = digest(
        [finding_id, event_type, payload["identity"], severity])
    return payload


def enqueue(db, *, finding_id, kind, severity, identity, first_seen,
            webhook, event_type="finding.created", now=None):
    """Queue one delivery; idempotent per (finding, event, destination).

    Returns the delivery id, or None when no webhook is configured.
    Runs inside the caller's transaction (finding creation).
    """
    if not webhook:
        return None
    ensure_schema(db)
    now = int(time.time()) if now is None else int(now)
    destination = digest(webhook)
    payload = build_payload(finding_id, kind, severity, identity,
                            first_seen, event_type)
    # The destination is part of the dedup scope: re-pointing the webhook
    # is a new delivery, re-enqueueing to the same one is not.
    idempotency_key = digest([payload["idempotency_key"], destination])
    payload["idempotency_key"] = idempotency_key
    body = canonical_body(payload)
    delivery_id = digest(["webhook-delivery", idempotency_key])
    db.execute(
        """INSERT OR IGNORE INTO webhook_deliveries VALUES
           (?,?,?,?,?,?,?,'pending',0,?,NULL,?,?,NULL)""",
        (delivery_id, finding_id, event_type, destination, body.decode(),
         hashlib.sha256(body).hexdigest(), idempotency_key, now, now, now))
    return delivery_id


def canonical_body(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign(secret, body):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def request_headers(payload, body, secret=None):
    headers = {
        "Content-Type": "application/json",
        "Idempotency-Key": payload["idempotency_key"],
        "X-Sentinel-Event": payload["event_type"],
    }
    if secret:
        headers["X-Sentinel-Signature"] = sign(secret, body)
    return headers


def send_https(url, body, headers):
    """Default transport: SSRF-validated, address-pinned HTTPS POST."""
    parts = access.webhook_parts(url)
    addresses = {entry[4][0] for entry in
                 socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)}
    if not addresses or any(
            not ipaddress.ip_address(address).is_global
            or ipaddress.ip_address(address).is_multicast
            for address in addresses):
        raise ValueError("The webhook hostname must resolve only to public addresses.")
    connection = http.client.HTTPSConnection(
        parts.hostname, timeout=10, context=ssl.create_default_context())
    # Pin the validated address while preserving hostname-based
    # certificate verification and SNI.
    address = sorted(addresses)[0]
    connection._create_connection = (
        lambda endpoint, timeout, source: socket.create_connection((address, 443), timeout))
    try:
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request("POST", path, body, headers)
        status = connection.getresponse().status
        if not 200 <= status < 300:
            raise ValueError(f"Webhook returned HTTP {status}.")
    finally:
        connection.close()


def default_jitter(idempotency_key, attempt, base_seconds):
    """Deterministic jitter in [0, base/2]: spreads retries without RNG."""
    seed = int(hashlib.sha256(
        f"{idempotency_key}:{attempt}".encode()).hexdigest()[:8], 16)
    return seed % (base_seconds // 2 + 1)


def backoff_seconds(attempt, base_seconds, idempotency_key, jitter=default_jitter):
    return base_seconds * 2 ** (attempt - 1) + jitter(
        idempotency_key, attempt, base_seconds)


def _import_legacy_alerts(db, webhook, now):
    """Adopt queued legacy ``alerts`` rows that predate the queue."""
    rows = db.execute(
        """SELECT a.finding, f.kind, f.severity, f.identity, f.first_seen
           FROM alerts a JOIN findings f ON f.id = a.finding
           WHERE a.state IN ('Queued','Retry') AND a.destination = ?""",
        (digest(webhook),)).fetchall()
    for row in rows:
        enqueue(db, finding_id=row["finding"], kind=row["kind"],
                severity=row["severity"], identity=row["identity"],
                first_seen=row["first_seen"], webhook=webhook, now=now)


def _mirror_alert(db, finding_id, state, attempts, due, result):
    db.execute(
        "UPDATE alerts SET state=?,attempts=?,due=?,result=? WHERE finding=?",
        (state, attempts, due, result, finding_id))


def flush_due(path, settings, *, transport=None, now=None, secret=None,
              jitter=default_jitter, limit=20):
    """Attempt every due delivery once. Never raises for a bad endpoint.

    ``transport(url, body_bytes, headers)`` is injectable for tests;
    ``now`` is an injectable epoch clock. Returns a summary dict with
    delivered/failed/dead/skipped counts. A failure degrades the
    summary (callers mark their cycle partial), it does not crash it.
    """
    from sentinel_nhi import findings  # deferred: findings imports webhooks

    transport = transport or send_https
    secret = os.environ.get(SECRET_ENV, "") if secret is None else secret
    now = int(time.time()) if now is None else int(now)
    summary = {"delivered": 0, "failed": 0, "dead": 0, "skipped": 0, "due": 0}
    if not settings.webhook:
        return summary
    with findings.transaction(path) as db:
        if not findings.scope_matches(db, settings.project_id, settings.region):
            raise ValueError("The alert store belongs to another workspace.")
        ensure_schema(db)
        _import_legacy_alerts(db, settings.webhook, now)
        # Deliveries for resolved/superseded findings or a destination
        # that is no longer configured die without a send attempt.
        stale = db.execute(
            """SELECT d.id, d.finding, d.attempts FROM webhook_deliveries d
               JOIN findings f ON f.id = d.finding
               WHERE d.status IN ('pending','failed')
                 AND (f.state IN ('Resolved','Superseded') OR d.destination <> ?)""",
            (digest(settings.webhook),)).fetchall()
        for row in stale:
            db.execute(
                """UPDATE webhook_deliveries SET status='dead',updated_at=?,
                   last_error='Finding resolved/superseded or destination changed'
                   WHERE id=?""", (now, row["id"]))
            _mirror_alert(db, row["finding"], "Cancelled", row["attempts"], now,
                          "Finding was resolved or superseded, or destination changed")
            summary["dead"] += 1
        rows = db.execute(
            """SELECT d.* FROM webhook_deliveries d
               JOIN findings f ON f.id = d.finding
               WHERE d.status IN ('pending','failed') AND d.next_attempt_at <= ?
                 AND d.attempts < ? AND f.state IN ('Open','Approved')
                 AND NOT EXISTS (SELECT 1 FROM suppressions s
                                 WHERE s.finding = d.finding AND s.expires > ?)
               ORDER BY d.next_attempt_at, d.id LIMIT ?""",
            (now, MAX_ATTEMPTS, now, limit)).fetchall()
    summary["due"] = len(rows)
    for row in rows:
        with findings.transaction(path) as db:
            claim = db.execute(
                """UPDATE webhook_deliveries
                   SET attempts = attempts + 1, next_attempt_at = ?, updated_at = ?
                   WHERE id = ? AND attempts = ? AND status = ?
                     AND next_attempt_at <= ?""",
                (now + LEASE_SECONDS, now, row["id"], row["attempts"],
                 row["status"], now))
            if not claim.rowcount:
                summary["skipped"] += 1
                continue
        attempts = row["attempts"] + 1
        payload = json.loads(row["payload"])
        body = canonical_body(payload)
        try:
            transport(settings.webhook, body, request_headers(payload, body, secret))
        except Exception as exc:  # endpoint/DNS/HTTP failure: retry or die
            error = scrub_error(exc, settings.webhook)
            if attempts >= MAX_ATTEMPTS:
                status, next_at = "dead", now
                summary["dead"] += 1
            else:
                status = "failed"
                next_at = now + backoff_seconds(
                    attempts, settings.retry_seconds,
                    row["idempotency_key"], jitter)
                summary["failed"] += 1
            with findings.transaction(path) as db:
                db.execute(
                    """UPDATE webhook_deliveries SET status=?,next_attempt_at=?,
                       last_error=?,updated_at=? WHERE id=? AND attempts=?""",
                    (status, next_at, error, now, row["id"], attempts))
                _mirror_alert(db, row["finding"],
                              "Failed" if status == "dead" else "Retry",
                              attempts, next_at, error)
        else:
            summary["delivered"] += 1
            with findings.transaction(path) as db:
                db.execute(
                    """UPDATE webhook_deliveries SET status='delivered',
                       delivered_at=?,last_error=NULL,updated_at=?
                       WHERE id=? AND attempts=?""",
                    (now, now, row["id"], attempts))
                _mirror_alert(db, row["finding"], "Delivered", attempts, now,
                              "HTTPS endpoint acknowledged the alert.")
    return summary


def status(path):
    """Queue summary for the CLI/dashboard: counts, next due, dead rows."""
    from sentinel_nhi import findings

    if not Path(path).is_file():
        return {"counts": {}, "next_due_at": None, "dead": []}
    with findings.transaction(path) as db:
        ensure_schema(db)
        counts = {row["status"]: row["n"] for row in db.execute(
            "SELECT status, count(*) AS n FROM webhook_deliveries GROUP BY status")}
        next_due = db.execute(
            """SELECT min(next_attempt_at) AS due FROM webhook_deliveries
               WHERE status IN ('pending','failed')""").fetchone()["due"]
        dead = [dict(row) for row in db.execute(
            """SELECT finding,event_type,attempts,last_error,updated_at
               FROM webhook_deliveries WHERE status='dead'
               ORDER BY updated_at DESC LIMIT 20""")]
    return {"counts": counts, "next_due_at": next_due, "dead": dead}


def _settings_for(data_dir):
    dashboard = Path(data_dir) / access.DATABASE.name
    if not dashboard.is_file():
        raise ValueError("No dashboard settings found; run local setup first.")
    with access.transaction(dashboard) as db:
        return access.configuration(db)[1]


def main(argv=None):
    from sentinel_nhi import baseline, paths

    parser = argparse.ArgumentParser(
        description="Sentinel-NHI webhook alert queue (FR-25): status, "
                    "flush due deliveries, or test an endpoint.")
    parser.add_argument("command", choices=("status", "flush", "test"))
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="data directory (default: SENTINEL_NHI_DATA or ./data)")
    parser.add_argument("--url", default="",
                        help="test endpoint URL (test command only)")
    parser.add_argument("--dry-run", action="store_true",
                        help="test: validate and print the payload, send nothing (default)")
    parser.add_argument("--send", action="store_true",
                        help="test: actually POST once; requires --url as well")
    args = parser.parse_args(argv)
    data_dir = args.data_dir or paths.data_dir()
    store = data_dir / baseline.DATABASE.name
    try:
        if args.command == "status":
            print(json.dumps(status(store), indent=2))
            return 0
        if args.command == "flush":
            settings = _settings_for(data_dir)
            if not settings.webhook:
                print(json.dumps({"alert_status": "unconfigured"}))
                return 0
            summary = flush_due(store, settings)
            print(json.dumps(summary, indent=2))
            return 2 if summary["failed"] or summary["dead"] else 0
        # test
        url = args.url
        if not url:
            try:
                url = _settings_for(data_dir).webhook
            except ValueError:
                url = ""
        if not url:
            parser.exit(2, "No webhook configured and no --url given.\n")
        access.webhook_parts(url)  # SSRF shape rules; DNS checked at send
        payload = build_payload("test", "Drift", "High",
                                "arn:aws:iam::000000000000:role/sentinel-test",
                                "1970-01-01T00:00:00+00:00", "webhook.test")
        body = canonical_body(payload)
        secret = os.environ.get(SECRET_ENV, "")
        headers = request_headers(payload, body, secret)
        if not args.send:
            shown = {key: ("sha256=<redacted>" if key == "X-Sentinel-Signature"
                           else value) for key, value in headers.items()}
            print(json.dumps({"dry_run": True, "url_host": access.webhook_parts(url).hostname,
                              "headers": shown, "payload": payload}, indent=2))
            return 0
        if not args.url:
            parser.exit(2, "A real test send requires an explicit --url and --send.\n")
        send_https(url, body, headers)
        print(json.dumps({"sent": True, "event_type": "webhook.test"}))
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Webhook command failed: {scrub_error(exc)}\n")


if __name__ == "__main__":
    raise SystemExit(main())
