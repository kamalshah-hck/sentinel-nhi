"""Own-app security probes: automated attacks against the local dashboard.

Everything runs against the FastAPI app via TestClient on loopback
with the synthetic conftest workspace; no AWS, no network (webhook
DNS/transport are faked). Probes are grouped by outcome:

- PASSING probes: the guard already held (auth on every non-public
  route, cookie flags, CSRF/Origin, SSRF shape + DNS layers, rate
  limits, lockout, scrypt storage, traversal, SQLi, XSS handling).
- FIXED findings (regression tests below, all Low severity):
  1. TrustedHost 400 responses shipped without security headers
     (they bypassed the auth guard that decorates responses).
  2. Unhandled-exception 500s likewise shipped bare.
  3. The SRS 5.4 lockout 429 carried no Retry-After.
  4. No request-body size cap: an unauthenticated caller could make
     the login endpoint buffer an unbounded JSON body.
  Fixes: http_security.HttpHardeningMiddleware (outermost: headers
  on every response + 1 MiB mutation-body cap), a generic-500 catch
  in dashboard_api.guard, Retry-After on the lockout 429.
- ACCEPTED / documented behaviour (asserted so it cannot drift
  silently): the session cookie is Secure only over HTTPS (plain
  HTTP is the loopback-only local mode; HSTS is likewise TLS-only),
  HEAD on public pages still requires auth, shape-valid webhook
  hostnames such as ``foo.localhost`` are rejected at the DNS layer
  rather than the URL-shape layer, and a mutation with the intent
  header but no Origin is accepted (non-browser clients; browsers
  always send Origin on POST, and a cross-site form cannot set the
  custom header at all).
"""

import json
import re
import socket
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import ADMIN_PASSWORD
from sentinel_nhi import access, baseline, findings, http_security, webhooks
from sentinel_nhi.dashboard_api import PUBLIC
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.main import app
from sentinel_nhi.workspace_pages import PAGES

HEADERS = {"X-Sentinel-Request": "dashboard"}
PROBE_PASSWORD = "probe-password-12345"
WRONG_PASSWORD = "wrong-password-12345"
XSS = "<script>alert('sentinel-xss')</script>"


@pytest.fixture(autouse=True)
def clean_limiters():
    http_security.reset_limiters()
    yield
    http_security.reset_limiters()


@pytest.fixture()
def probe_users():
    """Factory for throwaway dashboard users, removed afterwards."""
    created = []

    def make(username, roles=("Viewer",), password=PROBE_PASSWORD, enabled=True):
        with access.transaction(access.DATABASE) as db:
            access.save_user(db, "admin", username, roles, enabled, password)
        created.append(username)
        return username

    yield make
    with access.transaction(access.DATABASE) as db:
        for username in created:
            db.execute("DELETE FROM sessions WHERE username=?", (username,))
            db.execute("DELETE FROM login_attempts WHERE username=?", (username,))
            db.execute("DELETE FROM users WHERE username=?", (username,))


def new_client(base_url="http://127.0.0.1"):
    return TestClient(app, base_url=base_url, raise_server_exceptions=False)


def login(client, username="admin", password=ADMIN_PASSWORD, **kwargs):
    return client.post("/auth/login",
                       json={"username": username, "password": password},
                       headers=HEADERS, **kwargs)


def signed_in(username="admin", password=ADMIN_PASSWORD, base_url="http://127.0.0.1"):
    client = new_client(base_url)
    assert login(client, username, password).status_code == 200
    return client


def assert_security_headers(response, *, https=False):
    headers = response.headers
    csp = headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["Cache-Control"] == "no-store"
    if https:
        assert headers["Strict-Transport-Security"].startswith("max-age=")
    else:
        assert "Strict-Transport-Security" not in headers


# --- Authentication required -------------------------------------------

def test_every_non_public_route_requires_auth(client):
    """Enumerate the route table so a future route cannot ship open."""
    checked = 0
    for route in app.routes:
        methods = getattr(route, "methods", None) or set()
        for method in sorted(methods - {"HEAD", "OPTIONS"}):
            if (method, route.path) in PUBLIC:
                continue
            path = re.sub(r"\{[^}]+\}", "0" * 64, route.path)
            response = client.request(method, path, json={}, headers=HEADERS)
            assert response.status_code == 401, (method, path, response.status_code)
            checked += 1
    assert checked >= 25  # enumeration really covered the surface


def test_public_surface_is_exactly_the_shell_and_health(client):
    assert client.get("/health").status_code == 200
    for path in PAGES:
        assert client.get(path).status_code == 200, path
    assert client.get("/assets/governance.js").status_code == 200
    # Interactive docs / schema are disabled, not merely hidden.
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 401
    admin = signed_in()
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert admin.get(path).status_code == 404
    # Accepted: HEAD is not in the public set, so it needs a session.
    assert client.head("/health").status_code == 401
    assert client.head("/").status_code == 401


def test_forged_and_oversized_session_cookies_rejected(client):
    for token in ("forged-token-value", "x" * 129, ""):
        response = client.get("/auth/me", cookies={access.COOKIE: token})
        assert response.status_code == 401


def test_role_boundaries_viewer_and_admin_only(probe_users):
    probe_users("probe-viewer", ("Viewer",))
    viewer = signed_in("probe-viewer", PROBE_PASSWORD)
    assert viewer.get("/inventory").status_code == 200
    for path in ("/admin/settings", "/admin/users", "/admin/audit", "/admin/audit.csv"):
        assert viewer.get(path).status_code == 403, path
    assert viewer.post("/findings/refresh", headers=HEADERS).status_code == 403
    assert viewer.post("/recommendation-lab/export", json={},
                       headers=HEADERS).status_code == 403
    assert viewer.post("/recommendations/validate",
                       json={"identity_arn": "arn:aws:iam::111111111111:role/x"},
                       headers=HEADERS).status_code == 403
    assert viewer.put("/admin/users", headers=HEADERS, json={
        "username": "probe-viewer", "roles": ["Administrator"]}).status_code == 403

    probe_users("probe-adminonly", ("Administrator",))
    admin_only = signed_in("probe-adminonly", PROBE_PASSWORD)
    assert admin_only.get("/admin/settings").status_code == 200
    # Administrator alone does not imply Analyst mutation rights.
    assert admin_only.post("/findings/refresh", headers=HEADERS).status_code == 403


# --- Session cookie, fixation, expiry -----------------------------------

def test_session_cookie_flags_http_and_https():
    http_client = new_client()
    response = login(http_client)
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert f"Max-Age={access.SESSION_SECONDS}" in cookie
    assert "Path=/" in cookie
    # Accepted/documented: Secure + HSTS only over TLS; plain HTTP is
    # the loopback-only local mode (TrustedHost enforces loopback).
    assert "Secure" not in cookie
    assert_security_headers(response)

    https_client = new_client("https://127.0.0.1")
    response = login(https_client)
    assert response.status_code == 200
    assert "Secure" in response.headers["set-cookie"]
    assert "HttpOnly" in response.headers["set-cookie"]
    assert_security_headers(response, https=True)
    assert_security_headers(https_client.get("/health"), https=True)


def test_session_tokens_are_random_and_fixation_is_revoked(probe_users):
    probe_users("probe-fixation", ("Viewer",))
    attacker = signed_in("probe-fixation", PROBE_PASSWORD)
    attacker_token = attacker.cookies.get(access.COOKIE)
    assert len(attacker_token) >= 40

    victim = new_client()
    victim.cookies.set(access.COOKIE, attacker_token, domain="127.0.0.1")
    assert login(victim).status_code == 200  # admin signs in over it
    victim_token = victim.cookies.get(access.COOKIE)
    assert victim_token != attacker_token
    # The fixated (pre-login) session was revoked server-side.
    assert new_client().get(
        "/auth/me", cookies={access.COOKIE: attacker_token}).status_code == 401
    assert victim.get("/auth/me").status_code == 200

    second = signed_in()
    assert second.cookies.get(access.COOKIE) not in (attacker_token, victim_token)


def _backdate_session(token, **columns):
    assignments = ", ".join(f"{name}=?" for name in columns)
    with access.transaction(access.DATABASE) as db:
        db.execute(f"UPDATE sessions SET {assignments} WHERE digest=?",
                   (*columns.values(), access.session_digest(token)))


def test_session_idle_and_absolute_expiry_over_http(probe_users):
    probe_users("probe-expiry", ("Viewer",))
    now = int(time.time())

    idle = signed_in("probe-expiry", PROBE_PASSWORD)
    _backdate_session(idle.cookies.get(access.COOKIE),
                      last_seen=now - access.IDLE_SECONDS - 1)
    assert idle.get("/auth/me").status_code == 401

    absolute = signed_in("probe-expiry", PROBE_PASSWORD)
    _backdate_session(absolute.cookies.get(access.COOKIE), expires=now - 1)
    assert absolute.get("/auth/me").status_code == 401

    fresh = signed_in("probe-expiry", PROBE_PASSWORD)
    assert fresh.get("/auth/me").status_code == 200
    token = fresh.cookies.get(access.COOKIE)
    assert fresh.post("/auth/logout", headers=HEADERS).status_code == 200
    # Logout revokes server-side; replaying the cookie fails.
    assert new_client().get(
        "/auth/me", cookies={access.COOKIE: token}).status_code == 401


def test_password_change_and_disable_revoke_sessions(probe_users):
    probe_users("probe-revoke", ("Viewer",))
    client = signed_in("probe-revoke", PROBE_PASSWORD)
    assert client.get("/auth/me").status_code == 200
    with access.transaction(access.DATABASE) as db:
        access.save_user(db, "admin", "probe-revoke", ("Viewer",), True,
                         "rotated-password-12345")
    assert client.get("/auth/me").status_code == 401
    assert login(new_client(), "probe-revoke", PROBE_PASSWORD).status_code == 401
    assert login(new_client(), "probe-revoke",
                 "rotated-password-12345").status_code == 200
    with access.transaction(access.DATABASE) as db:
        access.save_user(db, "admin", "probe-revoke", ("Viewer",), False, None)
    assert login(new_client(), "probe-revoke",
                 "rotated-password-12345").status_code == 401


# --- CSRF / Origin --------------------------------------------------------

@pytest.mark.parametrize("headers", [
    {},                                                     # no intent header
    {"X-Sentinel-Request": "yes"},                          # wrong value
    {**HEADERS, "Origin": "http://evil.example.com"},       # cross-site
    {**HEADERS, "Origin": "null"},                          # sandboxed frame
    {**HEADERS, "Origin": "https://127.0.0.1"},             # scheme mismatch
    {**HEADERS, "Origin": "http://127.0.0.1@evil.example.com"},
    {**HEADERS, "Origin": "http://127.0.0.1.evil.example.com"},
    {**HEADERS, "Origin": "http://127.0.0.1:9999"},         # port mismatch
])
def test_csrf_and_origin_rejection_on_mutation(headers):
    client = signed_in()
    response = client.post("/auth/logout", headers=headers)
    assert response.status_code == 403
    assert_security_headers(response)
    assert client.get("/auth/me").status_code == 200  # nothing happened


def test_same_origin_mutation_and_login_csrf():
    client = signed_in()
    response = client.post("/auth/logout",
                           headers={**HEADERS, "Origin": "http://127.0.0.1"})
    assert response.status_code == 200
    # Login itself is CSRF-protected (login CSRF / session swapping).
    assert new_client().post("/auth/login", json={
        "username": "admin", "password": ADMIN_PASSWORD}).status_code == 403
    assert new_client().post("/auth/login", headers={
        **HEADERS, "Origin": "http://evil.example.com"}, json={
        "username": "admin", "password": ADMIN_PASSWORD}).status_code == 403
    # Mutations are not reachable via GET.
    admin = signed_in()
    assert admin.get("/auth/logout").status_code == 405
    assert admin.get("/findings/refresh").status_code == 405
    # No CORS grant for cross-site callers.
    preflight = new_client().options("/inventory", headers={
        "Origin": "http://evil.example.com",
        "Access-Control-Request-Method": "GET"})
    assert preflight.status_code == 401
    assert "access-control-allow-origin" not in preflight.headers


# --- SSRF: webhook URL validation -----------------------------------------

@pytest.mark.parametrize("url", [
    "https://169.254.169.254/latest/meta-data/",   # cloud metadata IP
    "https://10.0.0.5/hook",                        # private IP literals
    "https://192.168.1.1/hook",
    "https://172.16.0.9/hook",
    "https://127.0.0.1/hook",
    "https://[::1]/hook",                           # IPv6 literals
    "https://[2606:4700:4700::1111]/hook",
    "http://hooks.example.com/hook",                # downgrade
    "https://hooks.example.com:8443/hook",          # non-443 port
    "https://user:pass@hooks.example.com/hook",     # embedded credentials
    "https://hooks.example.com@evil.example/hook",
    "https://hooks.example.com/hook#fragment",
    "https://localhost/hook",                       # no dot / loopback name
    "https://2130706433/hook",                      # integer IP form
    "https://0177.0.0.1/hook",                      # octal IP form
    "https://hooks.example.com./hook",              # trailing dot
    "https://hooks_example.com/hook",               # underscore host
    "//hooks.example.com/hook",                     # scheme-relative
    "https://hooks.example.com\\@evil.example/",    # backslash confusion
])
def test_webhook_url_shape_rejects_ssrf_targets(url):
    with pytest.raises(ValueError):
        access.webhook_parts(url)
    with pytest.raises(ValueError):
        access.Settings(project_id="111111111111",
                        region="ap-southeast-2", webhook=url)


def test_webhook_settings_endpoint_rejects_ssrf_and_keeps_old_value():
    admin = signed_in()
    current = admin.get("/admin/settings").json()
    payload = {"version": current["version"], "reason": "probe",
               "settings": {**current["settings"],
                            "webhook": "https://169.254.169.254/latest/meta-data/"}}
    response = admin.put("/admin/settings", json=payload, headers=HEADERS)
    assert response.status_code == 422
    assert admin.get("/admin/settings").json()["version"] == current["version"]


class _FakeResponse:
    def __init__(self, status):
        self.status = status


class _FakeConnection:
    status = 200
    instances = []

    def __init__(self, host, timeout=None, context=None):
        self.host = host
        self.requests = []
        _FakeConnection.instances.append(self)

    def request(self, method, path, body, headers):
        self.requests.append((method, path))

    def getresponse(self):
        return _FakeResponse(_FakeConnection.status)

    def close(self):
        pass


def _fake_dns(monkeypatch, addresses):
    monkeypatch.setattr(
        webhooks.socket, "getaddrinfo",
        lambda host, port, type=None: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            for address in addresses])


@pytest.mark.parametrize("hostname,addresses", [
    ("hooks.example.com", ["169.254.169.254"]),          # metadata via DNS
    ("hooks.example.com", ["10.1.2.3"]),                 # private via DNS
    ("hooks.example.com", ["93.184.216.34", "127.0.0.1"]),  # mixed answers
    ("foo.localhost", ["127.0.0.1"]),                    # shape-ok, DNS loopback
    ("metadata.google.internal", ["169.254.169.254"]),
    ("0x7f.0.0.1", ["127.0.0.1"]),                       # hex IP form via DNS
    ("hooks.example.com", ["100.64.1.1"]),               # CGNAT shared space
    ("hooks.example.com", ["::1"]),
    ("hooks.example.com", []),                           # no answers
])
def test_webhook_send_rejects_non_public_dns(monkeypatch, hostname, addresses):
    _FakeConnection.instances = []
    _fake_dns(monkeypatch, addresses)
    monkeypatch.setattr(webhooks.http.client, "HTTPSConnection", _FakeConnection)
    with pytest.raises(ValueError, match="public addresses"):
        webhooks.send_https(f"https://{hostname}/hook", b"{}", {})
    assert _FakeConnection.instances == []  # never connected


def test_webhook_redirect_is_not_followed_and_address_is_pinned(monkeypatch):
    _fake_dns(monkeypatch, ["93.184.216.34"])
    monkeypatch.setattr(webhooks.http.client, "HTTPSConnection", _FakeConnection)

    _FakeConnection.instances = []
    _FakeConnection.status = 302  # redirect toward anywhere: refused
    with pytest.raises(ValueError, match="HTTP 302"):
        webhooks.send_https("https://hooks.example.com/hook", b"{}", {})
    assert len(_FakeConnection.instances) == 1
    assert _FakeConnection.instances[0].requests == [("POST", "/hook")]

    _FakeConnection.instances = []
    _FakeConnection.status = 200
    webhooks.send_https("https://hooks.example.com/hook", b"{}", {})
    connection = _FakeConnection.instances[0]
    assert connection.host == "hooks.example.com"  # SNI/cert name kept
    connected = {}
    monkeypatch.setattr(webhooks.socket, "create_connection",
                        lambda endpoint, timeout: connected.update(endpoint=endpoint))
    connection._create_connection(("hooks.example.com", 443), 10, None)
    # The validated address is pinned: no second DNS lookup to rebind.
    assert connected["endpoint"] == ("93.184.216.34", 443)


# --- Rate limiting and lockout ---------------------------------------------

def test_login_rate_limit_429_with_retry_after(monkeypatch):
    monkeypatch.setattr(http_security.login_limiter, "limit", 3)
    client = new_client()
    for _ in range(3):
        assert login(client, "nobody-probe", WRONG_PASSWORD).status_code == 401
    response = login(client, "admin", ADMIN_PASSWORD)
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1
    assert_security_headers(response)


def test_api_and_mutation_rate_limits_429_with_retry_after(monkeypatch):
    client = signed_in()
    monkeypatch.setattr(http_security.api_limiter, "limit", 2)
    http_security.reset_limiters()
    assert client.get("/auth/me").status_code == 200
    assert client.get("/auth/me").status_code == 200
    response = client.get("/auth/me")
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1

    monkeypatch.setattr(http_security.api_limiter, "limit",
                        http_security.API_LIMIT)
    monkeypatch.setattr(http_security.mutation_limiter, "limit", 1)
    http_security.reset_limiters()
    assert client.post("/auth/logout", headers=HEADERS).status_code == 200
    assert login(client).status_code == 200
    response = client.post("/auth/logout", headers=HEADERS)
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1


def test_lockout_five_in_fifteen_over_http(probe_users):
    """SRS 5.4 through the endpoint, incl. the fixed Retry-After."""
    probe_users("probe-lockout", ("Viewer",))
    client = new_client()
    for _ in range(5):
        response = login(client, "probe-lockout", WRONG_PASSWORD)
        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid username or password."
    response = login(client, "probe-lockout", PROBE_PASSWORD)
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) == access.LOGIN_RESTRICTION_SECONDS
    assert_security_headers(response)
    # Another user from the same address is not locked out.
    assert login(new_client()).status_code == 200


def test_login_does_not_enumerate_users(probe_users):
    probe_users("probe-enum", ("Viewer",), enabled=False)
    unknown = login(new_client(), "no-such-user", WRONG_PASSWORD)
    wrong = login(new_client(), "admin", WRONG_PASSWORD)
    disabled = login(new_client(), "probe-enum", PROBE_PASSWORD)
    for response in (unknown, wrong, disabled):
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid username or password."}
        assert "set-cookie" not in response.headers


# --- Security headers on success and every error path ----------------------

def test_security_headers_on_all_response_classes():
    anon = new_client()
    admin = signed_in()
    responses = [
        anon.get("/health"),                                   # 200 public
        anon.get("/"),                                         # 200 shell
        anon.get("/inventory"),                                # 401
        anon.post("/auth/logout"),                             # 403 CSRF
        admin.get("/no-such-route"),                           # 404
        admin.get("/auth/logout"),                             # 405
        anon.post("/auth/login", headers=HEADERS,
                  json={"username": "admin"}),                 # 422 validation
        anon.get("/health", headers={"Host": "evil.example.com"}),  # 400 host
        anon.post("/auth/login", headers={**HEADERS,
                  "Content-Type": "application/json"},
                  content=b"x" * (http_security.MAX_BODY_BYTES + 1)),  # 413
    ]
    assert [r.status_code for r in responses] == [
        200, 200, 401, 403, 404, 405, 422, 400, 413]
    for response in responses:
        assert_security_headers(response)


def test_unhandled_error_is_generic_500_with_headers():
    """FIXED: bare 500s used to ship without headers (or detail)."""
    async def boom():
        raise RuntimeError("probe-internal-detail")

    app.add_api_route("/__security_probe_boom", boom,
                      methods=["GET"], include_in_schema=False)
    try:
        response = signed_in().get("/__security_probe_boom")
    finally:
        app.router.routes.pop()
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error."}
    assert "probe-internal-detail" not in response.text
    assert_security_headers(response)


def test_request_body_cap_boundary_and_chunked():
    """FIXED: unbounded bodies were buffered before validation."""
    client = new_client()
    at_cap = client.post("/auth/login", headers={
        **HEADERS, "Content-Type": "application/json"},
        content=b"x" * http_security.MAX_BODY_BYTES)
    assert at_cap.status_code == 422  # parsed, then rejected as JSON
    over_cap = client.post("/auth/login", headers={
        **HEADERS, "Content-Type": "application/json"},
        content=b"x" * (http_security.MAX_BODY_BYTES + 1))
    assert over_cap.status_code == 413
    assert_security_headers(over_cap)
    # Chunked encoding (no Content-Length) is capped too.
    def chunks():
        yield b"x" * (http_security.MAX_BODY_BYTES // 2)
        yield b"x" * (http_security.MAX_BODY_BYTES // 2 + 1)

    chunked = client.post("/auth/login", headers={
        **HEADERS, "Content-Type": "application/json"}, content=chunks())
    assert chunked.status_code == 413


def test_foreign_host_header_rejected():
    client = new_client()
    for host in ("evil.example.com", "127.0.0.1.evil.example.com",
                 "localhost.evil.example.com"):
        response = client.get("/health", headers={"Host": host})
        assert response.status_code == 400, host
        assert_security_headers(response)  # FIXED: was headerless


# --- Password and session storage -------------------------------------------

def test_passwords_and_session_tokens_not_stored_in_plaintext(probe_users):
    probe_users("probe-store-a", ("Viewer",))
    probe_users("probe-store-b", ("Viewer",))  # same password as A
    client = signed_in("probe-store-a", PROBE_PASSWORD)
    token = client.cookies.get(access.COOKIE)
    with access.transaction(access.DATABASE) as db:
        rows = {row["username"]: row["password"] for row in db.execute(
            "SELECT username, password FROM users "
            "WHERE username IN ('probe-store-a', 'probe-store-b')")}
        digests = [row[0] for row in db.execute("SELECT digest FROM sessions")]
    for stored in rows.values():
        assert re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{128}", stored)  # scrypt
        assert PROBE_PASSWORD not in stored
    assert rows["probe-store-a"] != rows["probe-store-b"]  # per-user salt
    assert token not in digests
    assert access.session_digest(token) in digests
    assert PROBE_PASSWORD.encode() not in access.DATABASE.read_bytes()
    assert token.encode() not in access.DATABASE.read_bytes()


# --- Path traversal ----------------------------------------------------------

@pytest.mark.parametrize("path", [
    "/reports/%2e%2e%2f%2e%2e%2fdashboard.sqlite3",
    "/reports/..%2f..%2fdashboard.sqlite3",
    "/reports/inventory.csv%00.png",
    "/assets/%2e%2e/static/index.html",
    "/assets/..%2fgovernance.js",
    "/workspace/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "/%2e%2e/%2e%2e/etc/passwd",
])
def test_path_traversal_on_report_and_asset_routes(path):
    assert new_client().get(path).status_code == 401
    response = signed_in().get(path)
    assert response.status_code == 404, path
    assert b"SQLite" not in response.content
    assert b"root:" not in response.content
    assert_security_headers(response)


def test_traversal_in_parameters_and_fixed_report_filenames():
    admin = signed_in()
    response = admin.get("/identity-detail",
                         params={"arn": "../../etc/passwd"})
    assert response.status_code == 404
    assert "root:" not in response.text
    response = admin.post("/findings/..%2f..%2fdashboard/triage",
                          json={"status": "open"}, headers=HEADERS)
    assert response.status_code in (404, 409)
    # A caller-supplied filename is not even accepted (extra=forbid),
    # and the download name is fixed server-side.
    response = admin.get("/reports/inventory.csv",
                         params={"filename": "../../evil.csv"})
    assert response.status_code == 422
    response = admin.get("/reports/inventory.csv")
    assert response.status_code == 200
    assert response.headers["content-disposition"] == \
        'attachment; filename="sentinel-inventory.csv"'


# --- SQL injection-ish inputs -------------------------------------------------

@contextmanager
def seeded_findings(tmp_path, monkeypatch):
    """Two findings in a throwaway store wired into the app."""
    store = tmp_path / "baseline-monitor.sqlite3"
    snapshot = {"project_id": "111111111111", "region": "ap-southeast-2"}
    with findings.transaction(store) as db:
        owned = findings.upsert(db, findings.finding(
            "Risk", "arn:aws:iam::111111111111:role/owned", "High",
            "2026-12-01T00:00:00+00:00",
            {"finding_type": "Risk assessment", "summary": "s",
             "uncertainty": ""}, ["Risk assessment", "High"]), "")
        xss = findings.upsert(db, findings.finding(
            "Risk", XSS, "High", "2026-12-01T00:00:00+00:00",
            {"finding_type": "Risk assessment", "summary": XSS,
             "uncertainty": ""}, ["Risk assessment", "xss"]), "")
    findings.set_triage(store, snapshot, owned, {"owner": "kamal"}, "admin")
    monkeypatch.setattr(baseline, "DATABASE", store)
    yield store, owned, xss


def test_sql_injection_in_search_and_filter_params(tmp_path, monkeypatch):
    with seeded_findings(tmp_path, monkeypatch):
        admin = signed_in()
        assert len(admin.get("/findings", params={"owner": "kamal"}).json()) == 1
        for payload in ("' OR '1'='1", "kamal' OR '1'='1' --",
                        "' UNION SELECT * FROM findings --", "%"):
            response = admin.get("/findings", params={"owner": payload})
            assert response.status_code == 200
            assert response.json() == [], payload
        # Enum filters reject injection-shaped values outright.
        for params in ({"kind": "Risk' OR '1'='1"},
                       {"state": "Open' OR '1'='1"},
                       {"triage_status": "open' OR '1'='1"}):
            assert admin.get("/findings", params=params).status_code == 422
        # Directory search is a substring match, not a query language.
        response = admin.get("/identity-directory",
                             params={"q": "' OR '1'='1"})
        assert response.status_code == 200 and response.json()["total"] == 0
        response = admin.get("/identity-detail", params={
            "arn": "arn:aws:iam::111111111111:role/x' OR '1'='1"})
        assert response.status_code == 404
        # Login username injection is just an unknown user.
        response = login(new_client(), "' OR '1'='1", PROBE_PASSWORD)
        assert response.status_code == 401


def test_sql_injection_in_finding_id_and_owner_update(tmp_path, monkeypatch):
    with seeded_findings(tmp_path, monkeypatch) as (store, owned, _xss):
        admin = signed_in()
        response = admin.post("/findings/' OR '1'='1/triage",
                              json={"status": "acknowledged"}, headers=HEADERS)
        assert response.status_code == 409
        response = admin.post(f"/findings/{owned}/triage", headers=HEADERS,
                              json={"owner": "x'; DROP TABLE findings; --"})
        assert response.status_code == 409
        rows = admin.get("/findings").json()
        assert len(rows) == 2  # table and rows intact
        assert {row["triage"]["owner"] for row in rows} == {"kamal", None}


# --- XSS reflection / stored payloads -----------------------------------------

@contextmanager
def inventory_with_identities(identities):
    original = SNAPSHOT.read_bytes()
    snapshot = json.loads(original)
    snapshot["identities"] = identities
    SNAPSHOT.write_text(json.dumps(snapshot), encoding="utf-8")
    try:
        yield
    finally:
        SNAPSHOT.write_bytes(original)


def test_xss_identity_name_is_json_or_escaped_never_html():
    identities = [
        {"arn": "arn:aws:iam::111111111111:role/xss", "name": XSS,
         "kind": "role", "types": [], "classification": "candidate"},
        {"arn": "arn:aws:iam::111111111111:role/formula",
         "name": "=2+5+cmd|' /C calc'!A0", "kind": "role", "types": [],
         "classification": "candidate"},
    ]
    with inventory_with_identities(identities):
        admin = signed_in()
        response = admin.get("/identity-directory", params={"q": "script"})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/json")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.json()["rows"][0]["name"] == XSS  # data, not markup
        # The HTML shell never embeds inventory data server-side.
        for path in PAGES:
            page = admin.get(path)
            assert page.headers["content-type"].startswith("text/html")
            assert XSS not in page.text, path
        # Error reflection: the payload is not echoed back.
        response = admin.get("/identity-detail", params={"arn": XSS})
        assert response.status_code == 404 and XSS not in response.text
        # CSV export: attachment + formula-injection neutralised.
        response = admin.get("/reports/inventory.csv")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")
        assert "'=2+5" in response.text
        assert "\n\"=2+5" not in response.text


def test_xss_finding_payload_in_json_and_pdf(tmp_path, monkeypatch):
    with seeded_findings(tmp_path, monkeypatch) as (_store, owned, _xss):
        admin = signed_in()
        # Stored triage note with markup round-trips as JSON data only.
        response = admin.post(f"/findings/{owned}/triage", headers=HEADERS,
                              json={"note": XSS})
        assert response.status_code == 200
        response = admin.get("/findings")
        assert response.headers["content-type"].startswith("application/json")
        assert XSS in response.text  # present as a JSON string value
        assert_security_headers(response)
        # PDF report escapes markup before ReportLab paragraph parsing.
        response = admin.get("/reports/findings.pdf")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/pdf")
        assert b"<script>alert" not in response.content


def test_dashboard_shell_has_no_html_injection_sinks():
    """Identity/finding strings reach the DOM via textContent only."""
    static = Path(__file__).resolve().parents[1] / "sentinel_nhi" / "static"
    sources = [static / "index.html", static / "governance.js",
               *sorted((static / "pages").glob("*.html"))]
    assert len(sources) >= 10
    for source in sources:
        text = source.read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML",
                     "document.write", "eval(", "new Function"):
            assert sink not in text, (source.name, sink)
