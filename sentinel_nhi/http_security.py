"""HTTP hardening for the local dashboard: rate limits, headers, masking.

Rate limiting is an in-process sliding window (the dashboard is a
single local process; a shared store would be needed before running
multiple workers). It complements, and never replaces, the SRS 5.4
login restriction in ``access.login`` (5 failures in 15 minutes ->
15-minute restriction per username+IP): the per-IP login bucket here
also slows credential stuffing that rotates usernames, and the
per-user API bucket bounds a stolen session's request rate.

Security headers are set on every response, including auth/CSRF
failures. The CSP allows inline script/style because the dashboard
shell (static/index.html) ships inline <script>/<style> blocks and
style attributes; everything else is same-origin only, with framing,
objects, plugins and form posts to other origins denied.
"""

from collections import deque
import json
import re
import threading
import time

# Login attempts (any outcome) per source IP. Generous next to the
# 5-failure lockout so a shared NAT / office address is not punished,
# tight enough to slow username-rotating credential stuffing.
LOGIN_LIMIT = 30
LOGIN_WINDOW_SECONDS = 60
# Authenticated API requests per user (per IP before sign-in).
API_LIMIT = 600
API_WINDOW_SECONDS = 60
# Mutations are the expensive/sensitive subset; bound them tighter.
MUTATION_LIMIT = 120
MUTATION_WINDOW_SECONDS = 60


class RateLimiter:
    """Thread-safe sliding-window limiter keyed by an arbitrary string."""

    def __init__(self, limit, window_seconds):
        self.limit = limit
        self.window = window_seconds
        self._hits = {}
        self._lock = threading.Lock()

    def check(self, key, now=None):
        """Record one hit; return (allowed, retry_after_seconds)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            cutoff = now - self.window
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= self.limit:
                return False, max(1, int(hits[0] + self.window - now) + 1)
            hits.append(now)
            # Opportunistic cleanup so idle keys do not accumulate.
            if len(self._hits) > 4096:
                for stale in [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]:
                    del self._hits[stale]
            return True, 0

    def reset(self):
        with self._lock:
            self._hits.clear()


login_limiter = RateLimiter(LOGIN_LIMIT, LOGIN_WINDOW_SECONDS)
api_limiter = RateLimiter(API_LIMIT, API_WINDOW_SECONDS)
mutation_limiter = RateLimiter(MUTATION_LIMIT, MUTATION_WINDOW_SECONDS)


def reset_limiters():
    """Clear all buckets (tests; also safe to call on config reload)."""
    for limiter in (login_limiter, api_limiter, mutation_limiter):
        limiter.reset()


CONTENT_SECURITY_POLICY = "; ".join((
    "default-src 'self'",
    # Inline script/style are required by the shipped dashboard shell;
    # no external origins, no eval, no framing.
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
))


SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("Content-Security-Policy", CONTENT_SECURITY_POLICY),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)
# Only meaningful (and only honoured) over TLS; sending it on the
# plain-HTTP localhost dashboard would be ignored noise.
HSTS_HEADER = ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

# Largest legitimate dashboard payloads (20 supplied policies, 100
# comparison probes) are far below this; the cap stops an
# unauthenticated caller making the login endpoint buffer an
# unbounded JSON body before validation can reject it.
MAX_BODY_BYTES = 1024 * 1024


def apply_security_headers(response, *, https=False):
    """Set the dashboard security headers on any response."""
    for name, value in SECURITY_HEADERS:
        response.headers[name] = value
    if https:
        response.headers[HSTS_HEADER[0]] = HSTS_HEADER[1]
    return response


class HttpHardeningMiddleware:
    """Outermost ASGI layer: headers on *every* response, body cap.

    The auth guard decorates the responses it sees, but responses
    produced outside it (TrustedHost's 400 for a foreign Host header)
    bypassed the security headers entirely. This wrapper injects any
    missing header at response start, so no error path ships without
    them. It also buffers mutation bodies up to ``MAX_BODY_BYTES``
    (chunked bodies included) and refuses larger ones with 413
    before routing, auth or JSON parsing allocate for them.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        https = scope.get("scheme") == "https"
        if scope.get("method") in {"POST", "PUT", "PATCH", "DELETE"}:
            body = b""
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                if message["type"] != "http.request":
                    continue
                body += message.get("body", b"")
                if len(body) > MAX_BODY_BYTES:
                    await self._too_large(send, https)
                    return
                if not message.get("more_body"):
                    break
            replayed = False

            async def replay():
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            receive = replay

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                present = {name.lower() for name, _ in message.get("headers", [])}
                extra = [(name.encode("latin-1"), value.encode("latin-1"))
                         for name, value in SECURITY_HEADERS
                         if name.lower().encode("latin-1") not in present]
                if https and HSTS_HEADER[0].lower().encode("latin-1") not in present:
                    extra.append((HSTS_HEADER[0].encode("latin-1"),
                                  HSTS_HEADER[1].encode("latin-1")))
                message = {**message, "headers": [*message.get("headers", []), *extra]}
            await send(message)

        await self.app(scope, receive, send_with_headers)

    @staticmethod
    async def _too_large(send, https):
        body = b'{"detail": "Request body too large."}'
        headers = [(b"content-type", b"application/json"),
                   (b"content-length", str(len(body)).encode("latin-1"))]
        headers += [(name.encode("latin-1"), value.encode("latin-1"))
                    for name, value in SECURITY_HEADERS]
        if https:
            headers.append((HSTS_HEADER[0].encode("latin-1"),
                            HSTS_HEADER[1].encode("latin-1")))
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})


# --- Audit export masking -------------------------------------------------
# The admin audit log can contain account IDs (settings/workspace
# events), webhook URLs and operator-supplied free text. The CSV
# export masks account IDs to ****last4 and redacts secret-shaped
# values, so the file can leave the dashboard for review.

_ACCOUNT_ID = re.compile(r"\b[0-9]{12}\b")
_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_URL = re.compile(r"https?://[^\s\"'<>]+")
_BEARER = re.compile(r"(?i)\b(bearer|token|secret|password|api[_-]?key)\b\s*[:=]\s*\S+")
_SECRET_KEYS = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|credential|webhook|authorization|cookie)")


def mask_text(value):
    """Mask account IDs, access keys, URLs and secret assignments."""
    text = _ACCOUNT_ID.sub(lambda match: "****" + match.group()[-4:], str(value))
    text = _ACCESS_KEY.sub("****access-key", text)
    text = _URL.sub("[url redacted]", text)
    return _BEARER.sub(lambda match: match.group(1) + "=[redacted]", text)


def mask_value(value, key=""):
    """Recursively mask an audit detail value; secret-named keys redact."""
    if _SECRET_KEYS.search(str(key)):
        return "[redacted]"
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {mask_text(k): mask_value(item, k) for k, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_value(item, key) for item in value]
    return value


def masked_audit_rows(rows):
    """Dashboard audit rows -> CSV-ready dicts with masked detail.

    ``rows`` are sqlite rows/dicts with id/at/actor/event/detail, where
    detail is a JSON string. Unparseable detail is masked as text
    rather than dropped, so the export stays a faithful record.
    """
    from datetime import datetime, timezone

    result = []
    for row in rows:
        row = dict(row)
        detail = row.get("detail")
        if isinstance(detail, str):
            try:
                detail = json.loads(detail)
            except ValueError:
                detail = mask_text(detail)
        result.append({
            "id": row.get("id"),
            "at_utc": datetime.fromtimestamp(row["at"], timezone.utc).isoformat()
                      if isinstance(row.get("at"), (int, float)) else row.get("at"),
            "actor": mask_text(row.get("actor") or ""),
            "event": mask_text(row.get("event") or ""),
            "detail": json.dumps(mask_value(detail), sort_keys=True)
                      if not isinstance(detail, str) else detail,
        })
    return result


AUDIT_EXPORT_FIELDS = ("id", "at_utc", "actor", "event", "detail")
