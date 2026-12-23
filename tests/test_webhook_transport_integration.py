"""Webhook transport-level integration test (FR-25, sprint 5 stage 3).

What this proves: the real queue/flush path (``webhooks.flush_due``)
delivers a signed, masked JSON payload over a real TLS socket to a
real HTTP receiver, treats HTTP 500 as a retryable failure, and
redelivers the identical body/idempotency key/signature after
backoff until the receiver acknowledges with 200.

What this deliberately does NOT prove, and why: the production
transport (``webhooks.send_https``) cannot be pointed at this local
receiver, by design. Its SSRF guard requires an HTTPS hostname on
port 443 resolving only to public addresses (127.0.0.1/localhost are
rejected), and it verifies certificates with the default CA bundle,
so this fixture's self-signed certificate would be rejected too.
Weakening either rule for tests would weaken it in production, so
the receiver test injects a *test-only* transport that performs the
same wire steps (HTTPS POST, non-2xx = failure) against 127.0.0.1
with verification disabled. Separate tests below pin the production
guard's behaviour so the gap stays explicit: live delivery to a real
external endpoint remains unverified until Kamal approves a receiver.
"""

import hashlib
import hmac
import http.client
import http.server
import json
import shutil
import ssl
import subprocess
import threading
from urllib.parse import urlsplit

import pytest

from sentinel_nhi import access, findings, webhooks

WEBHOOK = "https://hooks.example.com/sentinel"
IDENTITY = "arn:aws:iam::111111111111:role/Lab-ECS"
SECRET = "integration-test-secret"


def settings():
    return access.Settings(project_id="111111111111", region="ap-southeast-2",
                           webhook=WEBHOOK, retry_seconds=60)


def seed(store, now=1000):
    with findings.transaction(store) as db:
        db.execute(
            "INSERT INTO findings VALUES ('f1','sig','Drift',?,'High','Open',?,?, '{}')",
            (IDENTITY, "2026-12-22T00:00:00+00:00", "2026-12-22T00:00:00+00:00"))
        db.execute("INSERT INTO alerts VALUES ('f1',?,'Queued',0,?,NULL)",
                   (findings.digest(WEBHOOK), now))
        webhooks.enqueue(db, finding_id="f1", kind="Drift", severity="High",
                         identity=IDENTITY,
                         first_seen="2026-12-22T00:00:00+00:00",
                         webhook=WEBHOOK, now=now)


class Receiver(http.server.BaseHTTPRequestHandler):
    """Records requests; first response 500, then 200 (retry proof)."""

    requests = []

    def do_POST(self):  # noqa: N802 - http.server API
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).requests.append({
            "path": self.path, "body": body,
            "headers": {key.lower(): value for key, value in self.headers.items()},
        })
        status = 500 if len(type(self).requests) == 1 else 200
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture()
def receiver(tmp_path):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl not available for the self-signed fixture cert")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=localhost"],
        check=True, capture_output=True)
    Receiver.requests = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], Receiver.requests
    server.shutdown()
    server.server_close()


def local_transport(port):
    """TEST-ONLY transport: same wire steps as send_https, local target.

    Verification is disabled because the fixture cert is self-signed;
    the production transport never does this (see module docstring).
    """
    def transport(url, body, headers):
        parts = urlsplit(url)
        connection = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=10,
            context=ssl._create_unverified_context())
        try:
            connection.request("POST", parts.path or "/", body, headers)
            status = connection.getresponse().status
            if not 200 <= status < 300:
                raise ValueError(f"Webhook returned HTTP {status}.")
        finally:
            connection.close()
    return transport


def test_signed_delivery_and_retry_over_real_tls(tmp_path, receiver):
    port, requests = receiver
    store = tmp_path / "baseline-monitor.sqlite3"
    seed(store)
    transport = local_transport(port)
    zero_jitter = lambda key, attempt, base: 0  # noqa: E731

    first = webhooks.flush_due(store, settings(), transport=transport,
                               now=1000, secret=SECRET, jitter=zero_jitter)
    assert first["failed"] == 1 and first["delivered"] == 0
    assert len(requests) == 1

    # Not due again until backoff (60s base, zero jitter) elapses.
    early = webhooks.flush_due(store, settings(), transport=transport,
                               now=1059, secret=SECRET, jitter=zero_jitter)
    assert early["due"] == 0 and len(requests) == 1

    second = webhooks.flush_due(store, settings(), transport=transport,
                                now=1060, secret=SECRET, jitter=zero_jitter)
    assert second["delivered"] == 1
    assert len(requests) == 2

    for request in requests:
        assert request["path"] == "/sentinel"
        assert request["headers"]["content-type"] == "application/json"
        assert request["headers"]["x-sentinel-event"] == "finding.created"
        expected = "sha256=" + hmac.new(
            SECRET.encode(), request["body"], hashlib.sha256).hexdigest()
        assert hmac.compare_digest(
            request["headers"]["x-sentinel-signature"], expected)
        payload = json.loads(request["body"])
        assert payload["identity"] == "arn:aws:iam::****1111:role/Lab-ECS"
        assert b"111111111111" not in request["body"]
    # Retry is byte-identical: same body, key and signature (dedup-safe).
    assert requests[0]["body"] == requests[1]["body"]
    assert (requests[0]["headers"]["idempotency-key"]
            == requests[1]["headers"]["idempotency-key"])

    with findings.transaction(store) as db:
        row = db.execute("SELECT * FROM webhook_deliveries").fetchone()
        alert = db.execute("SELECT * FROM alerts WHERE finding='f1'").fetchone()
    assert row["status"] == "delivered" and row["attempts"] == 2
    assert alert["state"] == "Delivered"


def test_production_transport_rejects_local_receiver():
    """The SSRF guard stays shut: local targets never reach a socket."""
    with pytest.raises(ValueError):
        webhooks.send_https("https://127.0.0.1/sentinel", b"{}", {})
    with pytest.raises(ValueError):
        access.webhook_parts("https://localhost:8443/sentinel")


def test_production_transport_private_dns_and_cert_verification(monkeypatch):
    """Private DNS is rejected; public DNS pins IP + verifies hostname.

    Certificate verification uses ssl.create_default_context()
    (CERT_REQUIRED + hostname check), so a self-signed receiver cert
    is rejected by the production path — the local fixture above can
    only be reached through the injected test transport.
    """
    monkeypatch.setattr(
        webhooks.socket, "getaddrinfo",
        lambda *a, **kw: [(2, 1, 6, "", ("10.0.0.5", 443))])
    with pytest.raises(ValueError, match="public addresses"):
        webhooks.send_https(WEBHOOK, b"{}", {})

    captured = {}

    class FakeConnection:
        def __init__(self, host, timeout=None, context=None):
            captured["host"] = host
            captured["context"] = context

        def request(self, method, path, body, headers):
            captured["request"] = (method, path)
            # Exercise the pinned connection factory the code installs.
            captured["pinned"] = self._create_connection

        def getresponse(self):
            return type("R", (), {"status": 200})()

        def close(self):
            pass

    monkeypatch.setattr(
        webhooks.socket, "getaddrinfo",
        lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))])
    monkeypatch.setattr(webhooks.http.client, "HTTPSConnection", FakeConnection)
    connected = {}
    monkeypatch.setattr(
        webhooks.socket, "create_connection",
        lambda endpoint, timeout: connected.update(endpoint=endpoint))
    webhooks.send_https(WEBHOOK, b"{}", {})
    assert captured["host"] == "hooks.example.com"  # SNI/cert hostname kept
    assert captured["context"].verify_mode == ssl.CERT_REQUIRED
    assert captured["context"].check_hostname is True
    captured["pinned"](("hooks.example.com", 443), 10, None)
    assert connected["endpoint"] == ("93.184.216.34", 443)  # validated IP pinned
