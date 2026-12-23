# Webhook receiver test kit

`scripts/webhook_receiver.py` is a standard-library-only local
receiver for checking Sentinel-NHI webhook alert deliveries
(FR-25). It verifies the `X-Sentinel-Signature` header —
`sha256=<HMAC-SHA256(secret, body)>` — deduplicates retries on
`Idempotency-Key`, and logs one masked JSON line per delivery:
event type, severity, masked identity (`****last4`), truncated
idempotency key, duplicate/signed flags. The secret, the signature,
the full account ID, and the request URL/query are never logged.

## Run it

The secret is read from the environment only — never pass it as a
command-line argument, where it would show in process listings and
shell history:

```bash
SENTINEL_NHI_WEBHOOK_SECRET=<same secret the sender uses> \
  python scripts/webhook_receiver.py --once
# Listening on http://127.0.0.1:8787/sentinel-webhook (signature required)
# {"duplicate": false, "event_type": "finding.created", "identity":
#  "arn:aws:iam::****1234:role/example", "signed": true,
#  "status": "accepted", ...}
```

Options: `--port`, `--path` (default `/sentinel-webhook`),
`--log-file FILE` (also append the masked JSON lines),
`--once` (exit after the first accepted delivery),
`--timeout SECONDS`, `--allow-unsigned` (local debugging only).
Without `SENTINEL_NHI_WEBHOOK_SECRET` set, deliveries are accepted
unsigned and the kit prints a warning — loopback test use only.
`GET /healthz` returns `{"ok": true, ...}`.

Responses: `200 {"ok": true, "duplicate": false}` for a new
delivery, `200` with `"duplicate": true` for a retry of an accepted
`Idempotency-Key` (so the sender stops retrying — delivery is
at-least-once), `401` for a missing/bad signature when one is
required, `400` for malformed JSON or a payload without
`event_type`, `413` over the 64 KiB body cap, `404` off-path.

## What it proves, and what it does not

The production sender refuses non-HTTPS, IP-literal, and
private/metadata destinations by design (SSRF guard), so it will not
POST to `http://127.0.0.1:8787` directly. This kit therefore
verifies the payload/signature contract in two honest ways:

1. **Receiver development:** POST signed sample payloads to it from
   localhost (or point your own receiver code at the same checks)
   while building the real endpoint.
2. **Forwarded deliveries:** have an HTTPS endpoint you control
   forward the raw body and headers to the kit, then check the
   masked log line shows `"signed": true` and the expected event.

It does **not** prove delivery to a real external endpoint. That
stays unverified until a test send to an approved HTTPS URL is
actually received and checked:

```bash
python -m sentinel_nhi.webhooks test --dry-run   # sends nothing
python -m sentinel_nhi.webhooks test \
  --url https://hooks.example.com/sentinel --send   # one real POST
```

Only send to a URL the endpoint owner has approved for testing, with
the signing secret agreed through a secure channel and set in the
environment on both sides. Confirm receipt from the receiver's log
(masked identity, `webhook.test` event, signed), not just from the
sender's exit code.
