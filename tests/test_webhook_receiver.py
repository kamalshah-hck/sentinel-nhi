"""Webhook receiver test kit: HMAC verify, dedup, masked log, live socket.

The payload/signature are built with the production sender helpers
(``sentinel_nhi.webhooks``) so the kit is pinned to the real contract.
Localhost only; no external endpoint is contacted.
"""

import hashlib
import hmac
import http.client
import importlib.util
import json
import threading
from pathlib import Path

import pytest

from sentinel_nhi import webhooks

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "webhook_receiver", ROOT / "scripts" / "webhook_receiver.py")
receiver_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receiver_mod)

SECRET = "test-only-secret-value"


def _delivery(secret=SECRET, identity="arn:aws:iam::123456789012:role/demo"):
    payload = webhooks.build_payload(
        "finding-1", "Drift", "High", identity,
        "2026-12-23T00:00:00+00:00", "finding.created")
    body = webhooks.canonical_body(payload)
    return payload, body, webhooks.request_headers(payload, body, secret)


def test_verify_signature_matches_sender_contract():
    _, body, headers = _delivery()
    assert receiver_mod.verify_signature(
        SECRET, body, headers["X-Sentinel-Signature"]) is True
    assert receiver_mod.verify_signature(SECRET, body + b" ", headers[
        "X-Sentinel-Signature"]) is False
    assert receiver_mod.verify_signature("wrong", body, headers[
        "X-Sentinel-Signature"]) is False
    for bad in ("", None, "sha256=xyz", headers["X-Sentinel-Signature"][7:]):
        assert receiver_mod.verify_signature(SECRET, body, bad) is False
    assert receiver_mod.verify_signature("", body, headers[
        "X-Sentinel-Signature"]) is False


def test_receiver_accepts_dedupes_and_logs_masked():
    lines = []
    receiver = receiver_mod.Receiver(secret=SECRET, emit=lines.append)
    payload, body, headers = _delivery()
    status, response = receiver.handle_delivery(headers, body)
    assert (status, response["ok"], response["duplicate"]) == (200, True, False)
    status, response = receiver.handle_delivery(headers, body)
    assert (status, response["duplicate"]) == (200, True)
    assert receiver.accepted == 1

    assert len(lines) == 2
    record = json.loads(lines[0])
    assert record["status"] == "accepted"
    assert record["signed"] is True
    assert record["identity"] == "arn:aws:iam::****9012:role/demo"
    assert record["idempotency_key_prefix"] == payload["idempotency_key"][:12]
    joined = "\n".join(lines)
    assert "123456789012" not in joined
    assert SECRET not in joined
    assert headers["X-Sentinel-Signature"] not in joined
    assert payload["idempotency_key"] not in joined


def test_receiver_rejects_bad_signature_malformed_and_oversize():
    lines = []
    receiver = receiver_mod.Receiver(secret=SECRET, emit=lines.append)
    _, body, headers = _delivery()
    forged = dict(headers, **{"X-Sentinel-Signature": "sha256=" + "0" * 64})
    assert receiver.handle_delivery(forged, body)[0] == 401
    unsigned = {k: v for k, v in headers.items()
                if k != "X-Sentinel-Signature"}
    assert receiver.handle_delivery(unsigned, body)[0] == 401

    bad_body = b"{not json"
    bad_headers = {"X-Sentinel-Signature": "sha256=" + hmac.new(
        SECRET.encode(), bad_body, hashlib.sha256).hexdigest()}
    assert receiver.handle_delivery(bad_headers, bad_body)[0] == 400
    assert receiver.handle_delivery(
        headers, b"x" * (receiver_mod.MAX_BODY_BYTES + 1))[0] == 413
    assert receiver.accepted == 0
    statuses = [json.loads(line)["status"] for line in lines]
    assert statuses == ["rejected_signature", "rejected_signature",
                        "rejected_malformed", "rejected_oversize"]


def test_receiver_unsigned_mode_and_secret_requirement():
    lines = []
    receiver = receiver_mod.Receiver(secret="", emit=lines.append)
    assert receiver.require_signature is False
    _, body, headers = _delivery(secret="")
    assert receiver.handle_delivery(headers, body)[0] == 200
    assert json.loads(lines[0])["signed"] is False
    with pytest.raises(ValueError):
        receiver_mod.Receiver(secret="", require_signature=True)


def test_receiver_over_real_localhost_socket_once(tmp_path):
    log_file = tmp_path / "receiver.jsonl"
    lines = []
    # Bind via make_handler on an ephemeral port for the socket check.
    receiver = receiver_mod.Receiver(secret=SECRET, log_file=log_file,
                                     emit=lines.append)
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), receiver_mod.make_handler(receiver))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        _, body, headers = _delivery()
        for path, expected in ((receiver_mod.DEFAULT_PATH, 200),
                               ("/wrong-path", 404)):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("POST", path, body, headers)
            response = connection.getresponse()
            assert response.status == expected
            response.read()
            connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/healthz")
        assert connection.getresponse().status == 200
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
    assert receiver.accepted == 1
    logged = log_file.read_text(encoding="utf-8")
    assert "123456789012" not in logged and SECRET not in logged
    assert json.loads(logged.splitlines()[0])["status"] == "accepted"
