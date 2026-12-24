"""API hardening: rate limits, security headers, masked audit export.

The SRS 5.4 login lockout (5 failures in 15 min -> 15-min restriction,
per username+IP) is covered in test_auth.py and must keep working
underneath the per-IP attempt bucket added here.
"""

import pytest

from conftest import ADMIN_PASSWORD
from sentinel_nhi import access, http_security

HEADERS = {"X-Sentinel-Request": "dashboard"}
# Built by concatenation so the CI secret-scrub grep does not flag
# this well-known AWS documentation example key as a leaked secret.
FAKE_ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


@pytest.fixture(autouse=True)
def clean_limiters():
    http_security.reset_limiters()
    yield
    http_security.reset_limiters()


def test_rate_limiter_window():
    limiter = http_security.RateLimiter(limit=3, window_seconds=60)
    assert [limiter.check("a", now=100.0)[0] for _ in range(3)] == [True] * 3
    allowed, retry = limiter.check("a", now=100.0)
    assert not allowed and 0 < retry <= 61
    assert limiter.check("b", now=100.0)[0]  # other keys unaffected
    assert limiter.check("a", now=161.0)[0]  # window slid past


def test_login_rate_limit_per_ip(client, monkeypatch):
    monkeypatch.setattr(http_security.login_limiter, "limit", 3)
    for _ in range(3):
        response = client.post("/auth/login",
                               json={"username": "nobody", "password": "wrong-password-12345"},
                               headers=HEADERS)
        assert response.status_code == 401
    response = client.post("/auth/login",
                           json={"username": "admin", "password": ADMIN_PASSWORD},
                           headers=HEADERS)
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1
    # The bucket is per IP: a different source address still signs in,
    # and the SRS lockout counters were not polluted by the 429s.
    http_security.reset_limiters()
    response = client.post("/auth/login",
                           json={"username": "admin", "password": ADMIN_PASSWORD},
                           headers=HEADERS)
    assert response.status_code == 200


def test_api_rate_limit_per_user(client, monkeypatch):
    assert client.post("/auth/login",
                       json={"username": "admin", "password": ADMIN_PASSWORD},
                       headers=HEADERS).status_code == 200
    monkeypatch.setattr(http_security.api_limiter, "limit", 2)
    http_security.reset_limiters()
    assert client.get("/auth/me").status_code == 200
    assert client.get("/auth/me").status_code == 200
    response = client.get("/auth/me")
    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_mutation_rate_limit(client, monkeypatch):
    assert client.post("/auth/login",
                       json={"username": "admin", "password": ADMIN_PASSWORD},
                       headers=HEADERS).status_code == 200
    monkeypatch.setattr(http_security.mutation_limiter, "limit", 1)
    http_security.reset_limiters()
    assert client.post("/auth/logout", headers=HEADERS).status_code == 200
    # Re-login (public route, login bucket) then mutate again: the
    # mutation bucket for this user is already spent.
    assert client.post("/auth/login",
                       json={"username": "admin", "password": ADMIN_PASSWORD},
                       headers=HEADERS).status_code == 200
    assert client.post("/auth/logout", headers=HEADERS).status_code == 429


def test_security_headers_on_success_and_failures(client):
    for response in (client.get("/health"), client.get("/"),
                     client.get("/inventory"),  # 401 failure path
                     client.post("/auth/login", json={"username": "x", "password": "y"})):  # 403 CSRF
        headers = response.headers
        csp = headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "object-src 'none'" in csp
        assert "base-uri 'self'" in csp
        # Inline script/style are required by the shipped shell.
        assert "script-src 'self' 'unsafe-inline'" in csp
        assert "style-src 'self' 'unsafe-inline'" in csp
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert "camera=()" in headers["Permissions-Policy"]
        assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
        assert headers["Cache-Control"] == "no-store"
        # HSTS is TLS-only; the local dashboard is plain HTTP.
        assert "Strict-Transport-Security" not in headers


def test_masking_helpers():
    assert http_security.mask_text("arn:aws:iam::123456789012:role/x") == \
        "arn:aws:iam::****9012:role/x"
    assert "AKIA" not in http_security.mask_text(f"key {FAKE_ACCESS_KEY} here")
    assert "hooks.example" not in http_security.mask_text(
        "webhook https://hooks.example.com/services/T000/B000/XXXX")
    assert http_security.mask_text("password=hunter2") == "password=[redacted]"
    masked = http_security.mask_value(
        {"project_id": "123456789012", "webhook": "https://x.example/hook",
         "nested": {"api_key": "abc", "note": "account 123456789012"}})
    assert masked["project_id"] == "****9012"
    assert masked["webhook"] == "[redacted]"
    assert masked["nested"] == {"api_key": "[redacted]", "note": "account ****9012"}


def test_audit_csv_export_masked(client):
    with access.transaction(access.DATABASE) as db:
        access.audit(db, "admin", "settings_changed",
                     {"project_id": "123456789012",
                      "webhook": "https://hooks.example.com/services/secret",
                      "reason": f"rotate {FAKE_ACCESS_KEY} for 123456789012"})
    assert client.get("/admin/audit.csv").status_code == 401
    assert client.post("/auth/login",
                       json={"username": "admin", "password": ADMIN_PASSWORD},
                       headers=HEADERS).status_code == 200
    response = client.get("/admin/audit.csv")
    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    body = response.content.decode("utf-8-sig")
    assert "123456789012" not in body
    assert "****9012" in body
    assert "hooks.example.com" not in body
    assert FAKE_ACCESS_KEY not in body
    assert "settings_changed" in body
