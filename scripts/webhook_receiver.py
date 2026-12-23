#!/usr/bin/env python3
"""Local webhook receiver test kit: verify Sentinel-NHI alert deliveries.

Standard library only. Listens on loopback by default, verifies the
``X-Sentinel-Signature: sha256=<HMAC-SHA256(secret, body)>`` header
(secret read from the environment, never a command-line argument),
deduplicates on ``Idempotency-Key``, and logs a masked one-line JSON
record per delivery -- event, severity, masked identity, truncated
idempotency key; never the secret, signature, full account ID or
request URL/query.

    SENTINEL_NHI_WEBHOOK_SECRET=... \
        python scripts/webhook_receiver.py [--port 8787] [--once]

Then point a *test* send at an HTTPS endpoint you control that
forwards to this receiver, or POST to it directly from localhost with
curl. Note the production sender (``sentinel_nhi.webhooks``) refuses
non-HTTPS, IP-literal and private destinations by design, so it will
not POST to ``http://127.0.0.1`` directly; this kit verifies the
payload/signature contract locally, it does not bypass that guard.
Delivery to a real external endpoint stays unverified until a test
send to an approved HTTPS URL is received and checked here or by the
endpoint owner.

Exit codes: 0 clean stop (``--once`` after one accepted delivery, or
``--timeout`` elapsed), 2 usage/configuration error. Rejected
deliveries (bad signature, oversize, malformed) get 4xx responses and
masked log lines; they never stop the receiver.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SECRET_ENV = "SENTINEL_NHI_WEBHOOK_SECRET"
ACCOUNT_ID = re.compile(r"(?<!\d)(\d{12})(?!\d)")
MAX_BODY_BYTES = 64 * 1024
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_PATH = "/sentinel-webhook"


def mask(value):
    """Mask standalone 12-digit account IDs anywhere in a string."""
    return ACCOUNT_ID.sub(lambda m: "****" + m.group(1)[-4:], str(value))


def verify_signature(secret, body, header):
    """True iff header is ``sha256=<HMAC-SHA256(secret, body)>``.

    Constant-time comparison; a missing/malformed header, empty secret
    or non-bytes body never verifies.
    """
    if not secret or not isinstance(body, (bytes, bytearray)) or not header:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), bytes(body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(header).strip())


def masked_log_record(payload, *, status, duplicate=False, signed=False):
    """A log-safe record: masked identity, no secret/signature/URL."""
    payload = payload if isinstance(payload, dict) else {}
    key = str(payload.get("idempotency_key", ""))
    return {
        "status": status,
        "event_type": mask(payload.get("event_type", ""))[:80],
        "severity": mask(payload.get("severity", ""))[:40],
        "identity": mask(payload.get("identity", ""))[:200],
        "finding_id": mask(payload.get("finding_id", ""))[:120],
        "idempotency_key_prefix": key[:12],
        "duplicate": bool(duplicate),
        "signed": bool(signed),
    }


class Receiver:
    """Delivery state: signature policy, dedup set, masked log sink."""

    def __init__(self, secret="", require_signature=None, log_file=None,
                 emit=None):
        self.secret = secret or ""
        # A configured secret means signatures are required unless the
        # operator explicitly opts out; with no secret there is nothing
        # to verify against, so unsigned is the only mode (loopback
        # test kit only -- the CLI warns).
        self.require_signature = bool(self.secret) \
            if require_signature is None else bool(require_signature)
        if self.require_signature and not self.secret:
            raise ValueError(
                f"signature verification requires {SECRET_ENV} to be set")
        self.log_file = Path(log_file) if log_file else None
        self.emit = emit or (lambda line: print(line, flush=True))
        self.seen_keys = set()
        self.accepted = 0
        self._lock = threading.Lock()

    def _log(self, record):
        line = json.dumps(record, sort_keys=True)
        self.emit(line)
        if self.log_file is not None:
            with open(self.log_file, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    def handle_delivery(self, headers, body):
        """Process one POST; return ``(http_status, response_dict)``.

        ``headers`` is a case-insensitive mapping (``email.message``
        or dict). Every outcome is logged masked; duplicates (same
        Idempotency-Key as an accepted delivery) return 200 with
        ``duplicate: true`` so the sender stops retrying, matching
        the at-least-once contract.
        """
        def header(name):
            value = headers.get(name) if headers is not None else None
            return value.strip() if isinstance(value, str) else value

        if len(body) > MAX_BODY_BYTES:
            self._log(masked_log_record({}, status="rejected_oversize"))
            return 413, {"ok": False, "error": "body too large"}
        signature = header("X-Sentinel-Signature")
        signed = verify_signature(self.secret, body, signature)
        if self.require_signature and not signed:
            self._log(masked_log_record({}, status="rejected_signature"))
            return 401, {"ok": False, "error": "signature verification failed"}
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._log(masked_log_record({}, status="rejected_malformed",
                                        signed=signed))
            return 400, {"ok": False, "error": "body is not valid JSON"}
        if not isinstance(payload, dict) or not payload.get("event_type"):
            self._log(masked_log_record(payload, status="rejected_malformed",
                                        signed=signed))
            return 400, {"ok": False, "error": "payload needs an event_type"}
        key = header("Idempotency-Key") or str(payload.get("idempotency_key", ""))
        with self._lock:
            duplicate = bool(key) and key in self.seen_keys
            if key:
                self.seen_keys.add(key)
            if not duplicate:
                self.accepted += 1
        self._log(masked_log_record(
            payload, status="duplicate" if duplicate else "accepted",
            duplicate=duplicate, signed=signed))
        return 200, {"ok": True, "duplicate": duplicate,
                     "event_type": mask(payload["event_type"])[:80]}


def make_handler(receiver, path=DEFAULT_PATH, on_accepted=None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # masked JSON log only
            pass

        def _reply(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.split("?", 1)[0] == "/healthz":
                self._reply(200, {"ok": True, "receiver": "sentinel-nhi-test-kit"})
            else:
                self._reply(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            if self.path.split("?", 1)[0] != path:
                self._reply(404, {"ok": False, "error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0:
                self._reply(400, {"ok": False, "error": "bad Content-Length"})
                return
            # Read at most cap+1 so an oversize body is rejected by
            # handle_delivery without buffering unbounded input.
            body = self.rfile.read(min(length, MAX_BODY_BYTES + 1))
            status, payload = receiver.handle_delivery(self.headers, body)
            self._reply(status, payload)
            if status == 200 and not payload.get("duplicate") \
                    and on_accepted is not None:
                on_accepted()

    return Handler


def serve(host=DEFAULT_HOST, port=DEFAULT_PORT, path=DEFAULT_PATH,
          secret="", require_signature=None, log_file=None, once=False,
          timeout=None, emit=None):
    """Run the receiver; return the number of accepted deliveries."""
    receiver = Receiver(secret=secret, require_signature=require_signature,
                        log_file=log_file, emit=emit)
    server = ThreadingHTTPServer((host, port), make_handler(
        receiver, path=path,
        on_accepted=(lambda: threading.Thread(
            target=server.shutdown, daemon=True).start()) if once else None))
    server.daemon_threads = True
    if timeout:
        threading.Timer(timeout, server.shutdown).start()
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return receiver.accepted


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Local Sentinel-NHI webhook receiver test kit "
                    "(stdlib only; verifies HMAC, logs masked).")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help="bind host (default loopback; non-loopback "
                             "exposes an unauthenticated test endpoint)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--path", default=DEFAULT_PATH,
                        help="POST path to accept deliveries on")
    parser.add_argument("--log-file", type=Path, default=None,
                        help="also append masked JSON log lines here")
    parser.add_argument("--once", action="store_true",
                        help="exit after the first accepted delivery")
    parser.add_argument("--timeout", type=float, default=None,
                        help="exit after this many seconds")
    parser.add_argument("--allow-unsigned", action="store_true",
                        help="accept unsigned deliveries even when "
                             f"{SECRET_ENV} is set (local debugging only)")
    args = parser.parse_args(argv)
    if not args.path.startswith("/"):
        parser.exit(2, "--path must start with /\n")
    secret = os.environ.get(SECRET_ENV, "")
    if not secret:
        print(f"WARNING: {SECRET_ENV} is not set; deliveries are accepted "
              "unsigned. Loopback test use only.", file=sys.stderr)
    print(f"Listening on http://{args.host}:{args.port}{args.path} "
          f"(signature {'required' if secret and not args.allow_unsigned else 'not required'})",
          file=sys.stderr)
    try:
        accepted = serve(host=args.host, port=args.port, path=args.path,
                         secret=secret,
                         require_signature=False if args.allow_unsigned else None,
                         log_file=args.log_file, once=args.once,
                         timeout=args.timeout)
    except (OSError, ValueError) as exc:
        print(f"Webhook receiver failed: {mask(exc)}", file=sys.stderr)
        return 2
    print(f"Stopped: {accepted} accepted deliver"
          f"{'y' if accepted == 1 else 'ies'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
