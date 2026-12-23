"""Auth regression tests: SRS idle expiry and login restriction.

SRS 5.4 exact wording: "five failed logins within 15 minutes shall
trigger at least a 15-minute temporary restriction" (and sessions
expire after at most 30 minutes of inactivity).
"""

import sqlite3
import time

import pytest

from sentinel_nhi import access

PASSWORD = "correct-horse-battery-staple"
WRONG = "wrong-password-12345"
INVENTORY = {"project_id": "111111111111", "region": "ap-southeast-2"}


@pytest.fixture()
def db_path(tmp_path):
    path = tmp_path / "dashboard.sqlite3"
    assert access.bootstrap(path, INVENTORY, "admin", PASSWORD, analyst=True)
    with access.transaction(path) as db:
        access.save_user(db, "admin", "viewer1", ("Viewer",), True, PASSWORD)
    return path


def fail(db, username, now, ip="10.0.0.1", times=1):
    results = [access.login(db, username, WRONG, now, ip=ip) for _ in range(times)]
    return results


def test_lockout_after_five_failures(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        for token, error in fail(db, "admin", now, times=5):
            assert token is None
            assert error == "Invalid username or password."
        # Sixth attempt is refused even with the correct password.
        token, error = access.login(db, "admin", PASSWORD, now, ip="10.0.0.1")
        assert token is None
        assert error.startswith("Too many")
        assert "15 minutes" in error
        # Restriction lasts the full 15 minutes from the fifth failure:
        # still refused at +14:59 (the old 5-minute behaviour is gone)...
        token, error = access.login(db, "admin", PASSWORD, now + 899, ip="10.0.0.1")
        assert token is None and error.startswith("Too many")
        # ...and login works again once 15 minutes have elapsed.
        token, error = access.login(db, "admin", PASSWORD, now + 900, ip="10.0.0.1")
        assert token and error is None


def test_lockout_is_per_user_and_per_ip(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        fail(db, "admin", now, ip="10.0.0.1", times=5)
        token, error = access.login(db, "admin", PASSWORD, now, ip="10.0.0.1")
        assert token is None and error.startswith("Too many")
        # Another user from the same address is unaffected (no global lockout).
        token, error = access.login(db, "viewer1", PASSWORD, now, ip="10.0.0.1")
        assert token and error is None
        # The locked user from a different address is unaffected.
        token, error = access.login(db, "admin", PASSWORD, now, ip="10.0.0.2")
        assert token and error is None


def test_success_clears_only_own_failure_count(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        fail(db, "admin", now, times=4)
        token, _ = access.login(db, "admin", PASSWORD, now, ip="10.0.0.1")
        assert token
        # Counter was cleared: four more failures do not lock yet.
        fail(db, "admin", now, times=4)
        token, error = access.login(db, "admin", PASSWORD, now, ip="10.0.0.1")
        assert token and error is None


def test_idle_expiry_after_30_minutes(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        token, _ = access.login(db, "admin", PASSWORD, now)
        assert access.authenticated(db, token, now + 1800) is not None
        token2, _ = access.login(db, "admin", PASSWORD, now)
        assert access.authenticated(db, token2, now + 1801) is None
        # Expired session row is removed.
        assert access.authenticated(db, token2, now + 1802) is None


def test_activity_extends_idle_window_but_not_absolute(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        token, _ = access.login(db, "admin", PASSWORD, now)
        moment = now
        # Stay active every 29 minutes: idle expiry never fires...
        while moment + 29 * 60 < now + access.SESSION_SECONDS:
            moment += 29 * 60
            assert access.authenticated(db, token, moment) is not None
        # ...but the 8-hour absolute cap still ends the session.
        assert access.authenticated(db, token, now + access.SESSION_SECONDS + 1) is None


def test_migration_from_pre_phase1_schema(tmp_path):
    path = tmp_path / "old.sqlite3"
    now = int(time.time())
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL,
                                roles TEXT NOT NULL, enabled INTEGER NOT NULL);
            CREATE TABLE sessions (digest TEXT PRIMARY KEY,
                                   username TEXT NOT NULL REFERENCES users(username),
                                   expires INTEGER NOT NULL);
            CREATE TABLE login_attempts (attempted INTEGER NOT NULL);
            CREATE TABLE settings (version INTEGER PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE audit (id INTEGER PRIMARY KEY, at INTEGER NOT NULL,
                                actor TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL);
        """)
        db.execute("INSERT INTO users VALUES ('admin', 'x:y', '[\"Administrator\"]', 1)")
        db.execute("INSERT INTO sessions VALUES (?, 'admin', ?)",
                   (access.session_digest("old-token"), now + 3600))
        db.execute("INSERT INTO login_attempts VALUES (?)", (now,))
    with access.transaction(path) as db:
        session_columns = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}
        attempt_columns = {row[1] for row in db.execute("PRAGMA table_info(login_attempts)")}
        assert "last_seen" in session_columns
        assert {"username", "ip"} <= attempt_columns
        row = db.execute("SELECT last_seen FROM sessions").fetchone()
        assert now - 5 <= row[0] <= now + 3600
        # Migrated session is usable (fresh idle window from upgrade).
        assert access.authenticated(db, "old-token", now) is not None


def test_lockout_window_is_15_minutes_not_5(db_path):
    """Failures spread over 14 minutes still trigger the restriction."""
    now = int(time.time())
    with access.transaction(db_path) as db:
        for offset in (0, 210, 420, 630):
            fail(db, "admin", now + offset, times=1)
        # Fifth failure at +14 min: all five are within 15 minutes.
        fail(db, "admin", now + 840, times=1)
        token, error = access.login(db, "admin", PASSWORD, now + 840, ip="10.0.0.1")
        assert token is None and error.startswith("Too many")
        # Restriction runs 15 minutes from the fifth failure.
        token, _ = access.login(db, "admin", PASSWORD, now + 840 + 899, ip="10.0.0.1")
        assert token is None
        token, error = access.login(db, "admin", PASSWORD, now + 840 + 900, ip="10.0.0.1")
        assert token and error is None


def test_failures_spread_beyond_15_minutes_do_not_lock(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        for offset in (0, 300, 600, 900):
            fail(db, "admin", now + offset, times=1)
        # Fifth failure is >15 minutes after the first: no 5-in-15 set.
        fail(db, "admin", now + 901, times=1)
        token, error = access.login(db, "admin", PASSWORD, now + 901, ip="10.0.0.1")
        assert token and error is None


def test_blocked_attempts_do_not_extend_restriction(db_path):
    now = int(time.time())
    with access.transaction(db_path) as db:
        fail(db, "admin", now, times=5)
        for offset in (300, 600, 899):
            token, error = access.login(db, "admin", WRONG, now + offset, ip="10.0.0.1")
            assert token is None and error.startswith("Too many")
        token, error = access.login(db, "admin", PASSWORD, now + 900, ip="10.0.0.1")
        assert token and error is None
