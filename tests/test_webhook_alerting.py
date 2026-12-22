"""Webhook alerting tests (FR-25): fake transport, injected clock, no sends."""

import hashlib
import hmac
import json
import re
import time
from datetime import datetime, timezone

import pytest

from sentinel_nhi import access, findings, scheduler, webhooks

WEBHOOK = "https://hooks.example.com/sentinel?token=do-not-store-me"
IDENTITY = "arn:aws:iam::111111111111:role/Lab-ECS"
OBSERVED = "2026-12-22T00:00:00+00:00"


def settings(webhook=WEBHOOK):
    return access.Settings(project_id="111111111111", region="ap-southeast-2",
                           webhook=webhook, retry_seconds=60)


class FakeTransport:
    """Scripted transport: outcomes are None (ack) or an exception."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def __call__(self, url, body, headers):
        self.calls.append((url, body, headers))
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if outcome is not None:
            raise outcome


def seed(store, *, severity="High", webhook=WEBHOOK, now=1000, state="Open"):
    """Insert one finding + queued delivery directly (deterministic clock)."""
    with findings.transaction(store) as db:
        db.execute("INSERT INTO findings VALUES ('f1','sig','Drift',?,? ,?, ?, ?, '{}')"
                   .replace("? ,", "?,"),
                   (IDENTITY, severity, state, OBSERVED, OBSERVED))
        db.execute("INSERT INTO alerts VALUES ('f1',?,'Queued',0,?,NULL)",
                   (findings.digest(webhook), now))
        return webhooks.enqueue(
            db, finding_id="f1", kind="Drift", severity=severity,
            identity=IDENTITY, first_seen=OBSERVED, webhook=webhook, now=now)


def delivery(store):
    with findings.transaction(store) as db:
        webhooks.ensure_schema(db)
        row = db.execute("SELECT * FROM webhook_deliveries").fetchone()
        alert = db.execute("SELECT * FROM alerts WHERE finding='f1'").fetchone()
    return dict(row) if row else None, dict(alert) if alert else None


def test_success_first_try_signed_masked_and_mirrored(tmp_path):
    store = tmp_path / "baseline-monitor.sqlite3"
    seed(store)
    transport = FakeTransport()
    summary = webhooks.flush_due(store, settings(), transport=transport,
                                 now=1000, secret="test-secret")
    assert summary == {"delivered": 1, "failed": 0, "dead": 0,
                       "skipped": 0, "due": 1}
    url, body, headers = transport.calls[0]
    assert url == WEBHOOK
    payload = json.loads(body)
    assert payload["identity"] == "arn:aws:iam::****1111:role/Lab-ECS"
    assert not re.search(r"(?<!\d)\d{12}(?!\d)", body.decode())  # no full account ID
    assert headers["Idempotency-Key"] == payload["idempotency_key"]
    assert headers["X-Sentinel-Event"] == "finding.created"
    expected = "sha256=" + hmac.new(b"test-secret", body, hashlib.sha256).hexdigest()
    assert headers["X-Sentinel-Signature"] == expected
    row, alert = delivery(store)
    assert (row["status"], row["attempts"], row["delivered_at"]) == ("delivered", 1, 1000)
    assert row["payload_hash"] == hashlib.sha256(body).hexdigest()
    assert WEBHOOK not in row["payload"] and "do-not-store-me" not in str(row)
    assert alert["state"] == "Delivered"


def test_no_secret_no_signature_header(tmp_path):
    store = tmp_path / "s.sqlite3"
    seed(store)
    transport = FakeTransport()
    webhooks.flush_due(store, settings(), transport=transport, now=1000, secret="")
    assert "X-Sentinel-Signature" not in transport.calls[0][2]


def test_retry_backoff_then_success_same_idempotency_key(tmp_path):
    store = tmp_path / "s.sqlite3"
    seed(store)
    transport = FakeTransport(ValueError("Webhook returned HTTP 500."), None)
    summary = webhooks.flush_due(store, settings(), transport=transport,
                                 now=1000, secret="")
    assert summary["failed"] == 1
    row, alert = delivery(store)
    assert row["status"] == "failed" and row["attempts"] == 1
    assert 1060 <= row["next_attempt_at"] <= 1090  # 60s base + deterministic jitter
    assert alert["state"] == "Retry"
    # Not due yet: no send.
    early = webhooks.flush_due(store, settings(), transport=transport,
                               now=row["next_attempt_at"] - 1, secret="")
    assert early["due"] == 0 and len(transport.calls) == 1
    summary = webhooks.flush_due(store, settings(), transport=transport,
                                 now=row["next_attempt_at"], secret="")
    assert summary["delivered"] == 1
    keys = [call[2]["Idempotency-Key"] for call in transport.calls]
    assert keys[0] == keys[1]  # receiver can deduplicate the retry
    row, _ = delivery(store)
    assert (row["status"], row["attempts"]) == ("delivered", 2)


def test_dead_after_max_attempts_and_error_scrubbed(tmp_path):
    store = tmp_path / "s.sqlite3"
    seed(store)
    boom = ValueError(f"POST {WEBHOOK} failed for account 111111111111")
    transport = FakeTransport(*[boom] * webhooks.MAX_ATTEMPTS)
    now = 1000
    for attempt in range(1, webhooks.MAX_ATTEMPTS + 1):
        summary = webhooks.flush_due(store, settings(), transport=transport,
                                     now=now, secret="")
        row, alert = delivery(store)
        now = row["next_attempt_at"]
        if attempt < webhooks.MAX_ATTEMPTS:
            assert summary["failed"] == 1 and row["status"] == "failed"
    assert summary["dead"] == 1
    assert (row["status"], row["attempts"]) == ("dead", webhooks.MAX_ATTEMPTS)
    assert WEBHOOK not in row["last_error"] and "111111111111" not in row["last_error"]
    assert "****1111" in row["last_error"]
    assert alert["state"] == "Failed"
    # Dead stays dead: no further sends however far the clock advances.
    summary = webhooks.flush_due(store, settings(), transport=transport,
                                 now=now + 10**7, secret="")
    assert summary["due"] == 0 and len(transport.calls) == webhooks.MAX_ATTEMPTS
    status = webhooks.status(store)
    assert status["counts"] == {"dead": 1} and status["dead"][0]["finding"] == "f1"


def test_ssrf_url_shapes_rejected():
    for bad in ("http://hooks.example.com/x",               # not HTTPS
                "https://169.254.169.254/latest/meta-data",  # metadata IP literal
                "https://10.0.0.5/hook",                     # private IP literal
                "https://localhost/hook",                    # no dot / loopback name
                "https://user:pass@hooks.example.com/x",     # embedded credentials
                "https://hooks.example.com:8443/x",          # non-443 port
                "https://hooks.example.com/x#frag"):
        with pytest.raises(ValueError):
            access.webhook_parts(bad)
    assert access.webhook_parts(WEBHOOK).hostname == "hooks.example.com"


@pytest.mark.parametrize("addresses", [["169.254.169.254"], ["10.0.0.5"],
                                       ["93.184.216.34", "127.0.0.1"], []])
def test_ssrf_dns_must_resolve_only_to_public_addresses(monkeypatch, addresses):
    monkeypatch.setattr(webhooks.socket, "getaddrinfo",
                        lambda *a, **k: [(None, None, None, None, (addr, 443))
                                         for addr in addresses])

    def forbidden(*a, **k):
        raise AssertionError("connection attempted to a non-public address")

    monkeypatch.setattr(webhooks.http.client, "HTTPSConnection", forbidden)
    with pytest.raises(ValueError, match="public addresses"):
        webhooks.send_https(WEBHOOK, b"{}", {})


def test_enqueue_idempotent_per_destination(tmp_path):
    store = tmp_path / "s.sqlite3"
    first = seed(store)
    with findings.transaction(store) as db:
        again = webhooks.enqueue(
            db, finding_id="f1", kind="Drift", severity="High", identity=IDENTITY,
            first_seen=OBSERVED, webhook=WEBHOOK, now=2000)
        other = webhooks.enqueue(
            db, finding_id="f1", kind="Drift", severity="High", identity=IDENTITY,
            first_seen=OBSERVED, webhook="https://other.example.com/hook", now=2000)
        count = db.execute("SELECT count(*) FROM webhook_deliveries").fetchone()[0]
    assert again == first and other != first and count == 2


def test_finding_creation_enqueues_delivery(tmp_path):
    """Drift/identity finding creation (upsert) queues in the same transaction."""
    store = tmp_path / "s.sqlite3"
    row = findings.finding("Drift", IDENTITY, "High", OBSERVED,
                           {"finding_type": "Grant drift"}, ["sig"])
    with findings.transaction(store) as db:
        findings.upsert(db, row, WEBHOOK)
        findings.upsert(db, row, WEBHOOK)  # still Open: no duplicate alert
        deliveries = db.execute("SELECT * FROM webhook_deliveries").fetchall()
        alerts = db.execute("SELECT * FROM alerts").fetchall()
    assert len(deliveries) == 1 and len(alerts) == 1
    assert deliveries[0]["status"] == "pending"
    transport = FakeTransport()
    summary = webhooks.flush_due(store, settings(), transport=transport,
                                 now=int(time.time()) + 5, secret="")
    assert summary["delivered"] == 1


def test_medium_severity_does_not_enqueue(tmp_path):
    store = tmp_path / "s.sqlite3"
    row = findings.finding("Drift", IDENTITY, "Medium", OBSERVED, {}, ["sig"])
    with findings.transaction(store) as db:
        findings.upsert(db, row, WEBHOOK)
        assert db.execute("SELECT count(*) FROM webhook_deliveries").fetchone()[0] == 0


def test_legacy_queued_alert_imported_on_flush(tmp_path):
    store = tmp_path / "s.sqlite3"
    with findings.transaction(store) as db:
        db.execute("INSERT INTO findings VALUES ('f1','sig','Drift',?,'High','Open',?,?,'{}')",
                   (IDENTITY, OBSERVED, OBSERVED))
        db.execute("INSERT INTO alerts VALUES ('f1',?,'Queued',0,1000,NULL)",
                   (findings.digest(WEBHOOK),))
    transport = FakeTransport()
    summary = webhooks.flush_due(store, settings(), transport=transport,
                                 now=1000, secret="")
    assert summary["delivered"] == 1
    row, alert = delivery(store)
    assert row["status"] == "delivered" and alert["state"] == "Delivered"


def test_destination_change_and_resolved_finding_die_without_send(tmp_path):
    store = tmp_path / "s.sqlite3"
    seed(store)
    transport = FakeTransport()
    summary = webhooks.flush_due(
        store, settings("https://other.example.com/hook"),
        transport=transport, now=1000, secret="")
    assert summary["dead"] == 1 and transport.calls == []

    store2 = tmp_path / "s2.sqlite3"
    seed(store2, state="Resolved")
    summary = webhooks.flush_due(store2, settings(), transport=transport,
                                 now=1000, secret="")
    assert summary["dead"] == 1 and transport.calls == []


def _scheduler_deps(flush):
    snapshot = {"collection_status": "complete", "identities": [], "errors": []}
    return scheduler.Dependencies(
        scan=lambda **kw: dict(snapshot),
        save_inventory=lambda path, snap: None,
        import_history=lambda *a: {"accepted": 0, "duplicates": 0,
                                   "quarantined": 0, "outside_scope": 0,
                                   "matched_roles": 0, "coverage": None},
        record_scan=lambda db, snap, **kw: {"state": "checked",
                                            "scan_version": "v1", "checks": []},
        flush_webhooks=flush,
        now=lambda: datetime(2026, 12, 22, tzinfo=timezone.utc),
        monotonic=lambda: 0.0)


def test_scheduler_flush_failure_degrades_to_partial_not_crash(tmp_path):
    deps = _scheduler_deps(lambda directory: {
        "status": "partial", "delivered": 0, "failed": 1, "dead": 0,
        "skipped": 0, "due": 1})
    record = scheduler.run_once(
        scheduler.SchedulerConfig(profile="none", data_dir=tmp_path), deps)
    assert record["status"] == "partial"
    assert record["steps"]["webhooks"]["failed"] == 1
    assert scheduler.exit_code(record) == scheduler.EXIT_PARTIAL


def test_scheduler_flush_exception_degrades_to_partial(tmp_path):
    def explode(directory):
        raise RuntimeError("queue unreadable")

    record = scheduler.run_once(
        scheduler.SchedulerConfig(profile="none", data_dir=tmp_path),
        _scheduler_deps(explode))
    assert record["status"] == "partial"
    assert record["steps"]["webhooks"] == {"status": "failed"}


def test_scheduler_default_flush_unconfigured_is_not_an_error(tmp_path):
    assert scheduler._default_flush_webhooks(tmp_path) == {"status": "unconfigured"}


def test_cli_status_flush_and_test_dry_run(tmp_path, monkeypatch, capsys):
    inventory = {"project_id": "111111111111", "region": "ap-southeast-2"}
    access.bootstrap(tmp_path / access.DATABASE.name, inventory,
                     "admin", "correct horse battery staple", analyst=True)
    assert webhooks.main(["status", "--data-dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["counts"] == {}
    # No webhook configured: flush is a clean no-op.
    assert webhooks.main(["flush", "--data-dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == {"alert_status": "unconfigured"}

    def forbidden(*a, **k):
        raise AssertionError("dry run must not send")

    monkeypatch.setattr(webhooks, "send_https", forbidden)
    monkeypatch.setenv(webhooks.SECRET_ENV, "cli-secret")
    assert webhooks.main(["test", "--data-dir", str(tmp_path),
                          "--url", WEBHOOK, "--dry-run"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["dry_run"] is True
    assert shown["headers"]["X-Sentinel-Signature"] == "sha256=<redacted>"
    assert "111111111111" not in json.dumps(shown["payload"])
    # A real send needs BOTH --url and --send.
    with pytest.raises(SystemExit) as exc:
        webhooks.main(["test", "--data-dir", str(tmp_path), "--send"])
    assert exc.value.code == 2
