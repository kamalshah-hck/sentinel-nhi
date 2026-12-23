"""Local dashboard accounts, scoped configuration, and revocable sessions."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import dataclass
from getpass import getpass
import hashlib
import json
import re
from pathlib import Path
from secrets import compare_digest, token_bytes, token_urlsafe
import sqlite3
import time
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel_nhi.paths import data_dir

DATA = data_dir()
DATABASE = DATA / "dashboard.sqlite3"
COOKIE = "sentinel_session"
SESSION_SECONDS = 8 * 3600
IDLE_SECONDS = 30 * 60
LAST_SEEN_WRITE_SECONDS = 60
LOGIN_FAILURE_LIMIT = 5
# SRS 5.4 (NFR-SEC): "five failed logins within 15 minutes shall
# trigger at least a 15-minute temporary restriction."
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_RESTRICTION_SECONDS = 15 * 60
ROLES = ("Viewer", "Analyst", "Administrator")
USERNAME = r"[a-z0-9][a-z0-9_.-]{2,39}"
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, password TEXT NOT NULL, roles TEXT NOT NULL, enabled INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username),
    expires INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_attempts (
    attempted INTEGER NOT NULL, username TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    version INTEGER PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL
);
"""


def webhook_parts(value):
    try:
        parts = urlsplit(value)
        host = parts.hostname
        valid = (
            parts.scheme == "https" and host and "." in host and not parts.fragment
            and parts.username is None and parts.password is None and parts.port in (None, 443)
            and re.fullmatch(r"[a-zA-Z0-9.-]+", host) and not host.endswith(".")
            and not re.fullmatch(r"[0-9.]+", host) and not re.search(r"[^!-~]", value)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Use an HTTPS hostname on port 443, with no embedded credentials or fragment.")
    return parts


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: str = Field(pattern=r"^\d{12}$")
    region: str = Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-\d+$", max_length=32)
    activity_enabled: bool = True
    experimental_enabled: bool = True
    stale_minutes: int = Field(default=30, ge=5, le=1440)
    protected_operations: list[str] = Field(default_factory=list, max_length=50)
    trusted_deployers: list[str] = Field(default_factory=list, max_length=50)
    trusted_accounts: list[str] = Field(default_factory=list, max_length=50)
    webhook: str = Field(default="", max_length=1500)
    retry_seconds: int = Field(default=60, ge=30, le=3600)

    @field_validator("trusted_accounts")
    @classmethod
    def accounts(cls, values):
        if any(not re.fullmatch(r"[0-9]{12}", value) for value in values):
            raise ValueError("Use 12-digit AWS account IDs.")
        return sorted(set(values))

    @field_validator("protected_operations")
    @classmethod
    def actions(cls, values):
        if any(not re.fullmatch(r"[A-Za-z0-9-]+:[A-Za-z0-9*?]+", value) or len(value) > 120 for value in values):
            raise ValueError("Use service:Action or service:Action* patterns.")
        return sorted(set(values))

    @field_validator("webhook")
    @classmethod
    def endpoint(cls, value):
        if value:
            webhook_parts(value)
        return value

    @model_validator(mode="after")
    def deployers(self):
        prefix = f"arn:aws:iam::{self.project_id}:role/"
        if any(not value.startswith(prefix) or not re.fullmatch(r"[A-Za-z0-9+=,.@_/-]{1,512}", value[len(prefix):])
               for value in self.trusted_deployers):
            raise ValueError("Trusted deployers must be IAM role ARNs in the authorized project.")
        return self


@dataclass(frozen=True)
class Actor:
    username: str
    roles: tuple[str, ...]


@contextmanager
def transaction(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=15)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(SCHEMA)
        migrate(db)
        db.commit()  # DDL above may open a transaction; close it before BEGIN
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def migrate(db):
    """Add Phase-1 auth columns to databases created by earlier versions."""
    session_columns = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}
    if "last_seen" not in session_columns:
        db.execute("ALTER TABLE sessions ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0")
        # Pre-migration sessions get a fresh idle window from upgrade time,
        # still bounded by their absolute expiry.
        db.execute("UPDATE sessions SET last_seen = MIN(?, expires) WHERE last_seen = 0",
                   (int(time.time()),))
    attempt_columns = {row[1] for row in db.execute("PRAGMA table_info(login_attempts)")}
    if "username" not in attempt_columns:
        db.execute("ALTER TABLE login_attempts ADD COLUMN username TEXT NOT NULL DEFAULT ''")
    if "ip" not in attempt_columns:
        db.execute("ALTER TABLE login_attempts ADD COLUMN ip TEXT NOT NULL DEFAULT ''")
    db.execute("CREATE INDEX IF NOT EXISTS login_attempts_scope "
               "ON login_attempts(username, ip, attempted)")


def audit(db, actor, event, detail):
    db.execute("INSERT INTO audit(at,actor,event,detail) VALUES (?,?,?,?)",
               (int(time.time()), actor, event, json.dumps(detail)))


def configuration(db):
    row = db.execute("SELECT * FROM settings ORDER BY version DESC LIMIT 1").fetchone()
    if not row:
        raise ValueError("Run the local dashboard setup first.")
    return row["version"], Settings.model_validate_json(row["value"])


def change_configuration(db, actor, expected, proposed, reason):
    version, current = configuration(db)
    if version != expected:
        raise ValueError("Settings changed. Reload the current version.")
    if (current.project_id, current.region) != (proposed.project_id, proposed.region):
        raise ValueError("This data workspace is bound to one AWS project and Region.")
    if proposed == current:
        return version
    db.execute("INSERT INTO settings VALUES (?,?)", (version + 1, proposed.model_dump_json()))
    changed = [key for key, value in proposed.model_dump().items() if getattr(current, key) != value]
    audit(db, actor, "settings_changed", {"version": version + 1, "changed": changed, "reason": reason})
    return version + 1


def password_hash(password, salt=None):
    salt = salt or token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=256 * 1024**2)
    return salt.hex() + ":" + digest.hex()


def validate_password(password):
    if not 15 <= len(password) <= 128 or len(password.encode()) > 512:
        raise ValueError("Use a password of 15 to 128 characters.")


def save_user(db, operator, username, roles, enabled, password):
    if not re.fullmatch(USERNAME, username) or not roles or not set(roles).issubset(ROLES):
        raise ValueError("Use a valid local username and at least one dashboard role.")
    roles = sorted(set(roles))
    previous = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not previous and password is None:
        raise ValueError("A password is required for a new user.")
    if operator == username and (not enabled or "Administrator" not in roles):
        raise ValueError("Keep your own Administrator access enabled.")
    if password is not None:
        validate_password(password)
        stored = password_hash(password)
    else:
        stored = previous["password"]
    serialized = json.dumps(roles)
    if previous and (stored, serialized, int(enabled)) == (previous["password"], previous["roles"], previous["enabled"]):
        return
    db.execute("""
        INSERT INTO users VALUES (?,?,?,?)
        ON CONFLICT(username) DO UPDATE SET password=excluded.password, roles=excluded.roles, enabled=excluded.enabled
    """, (username, stored, serialized, int(enabled)))
    db.execute("DELETE FROM sessions WHERE username=?", (username,))
    audit(db, operator, "user_updated", {"username": username, "roles": roles, "enabled": enabled,
                                        "password_set": password is not None})


def session_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _login_restricted_until(db, username, ip, now):
    """Restriction end time, or None (SRS 5.4 alignment).

    Five failures whose first-to-fifth span fits the 15-minute window
    trigger a restriction lasting 15 minutes from the fifth failure.
    Blocked attempts are not recorded, so they cannot extend it.
    Failures are scoped per (username, ip): the SRS does not name a
    scope, and per-pair scoping stops one attacker locking out other
    users or the same user from another address.
    """
    horizon = now - LOGIN_WINDOW_SECONDS - LOGIN_RESTRICTION_SECONDS
    db.execute("DELETE FROM login_attempts WHERE attempted <= ?", (horizon,))
    stamps = [row[0] for row in db.execute(
        "SELECT attempted FROM login_attempts WHERE username=? AND ip=? "
        "ORDER BY attempted", (username, ip))]
    until = None
    for index in range(len(stamps) - LOGIN_FAILURE_LIMIT + 1):
        fifth = stamps[index + LOGIN_FAILURE_LIMIT - 1]
        if fifth - stamps[index] <= LOGIN_WINDOW_SECONDS:
            until = max(until or 0, fifth + LOGIN_RESTRICTION_SECONDS)
    return until if until is not None and now < until else None


def login(db, username, password, now, ip=""):
    """Verify credentials; SRS 5.4 login restriction (see helper)."""
    if _login_restricted_until(db, username, ip, now) is not None:
        return None, "Too many failed sign-in attempts. Try again in 15 minutes."
    row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    stored = row["password"] if row else "00" * 16 + ":" + "00" * 64
    verified = compare_digest(stored, password_hash(password, bytes.fromhex(stored.split(":")[0])))
    if not row or not row["enabled"] or not verified:
        db.execute("INSERT INTO login_attempts(attempted, username, ip) VALUES (?,?,?)",
                   (now, username, ip))
        return None, "Invalid username or password."
    db.execute("DELETE FROM login_attempts WHERE username=? AND ip=?", (username, ip))
    db.execute("DELETE FROM sessions WHERE expires <= ? OR last_seen <= ?",
               (now, now - IDLE_SECONDS))
    token = token_urlsafe(32)
    db.execute("INSERT INTO sessions(digest, username, expires, last_seen) VALUES (?,?,?,?)",
               (session_digest(token), username, now + SESSION_SECONDS, now))
    return token, None


def authenticated(db, token, now):
    """Return the session actor, enforcing absolute and 30-minute idle expiry.

    Activity (last_seen) is refreshed at most once a minute. Writes are
    best-effort so read-only connections still enforce expiry correctly.
    """
    digest = session_digest(token)
    row = db.execute("""
        SELECT u.username, u.roles, s.expires, s.last_seen
        FROM sessions s JOIN users u USING(username)
        WHERE s.digest=? AND u.enabled=1
    """, (digest,)).fetchone()
    if row is None:
        return None
    if row["expires"] <= now or now - row["last_seen"] > IDLE_SECONDS:
        try:
            db.execute("DELETE FROM sessions WHERE digest=?", (digest,))
        except sqlite3.OperationalError:
            pass  # read-only connection: expiry is still enforced above
        return None
    if now - row["last_seen"] >= LAST_SEEN_WRITE_SECONDS:
        try:
            db.execute("UPDATE sessions SET last_seen=? WHERE digest=?", (now, digest))
        except sqlite3.OperationalError:
            pass
    return Actor(row["username"], tuple(json.loads(row["roles"])))


def logout(db, token):
    db.execute("DELETE FROM sessions WHERE digest=?", (session_digest(token),))


def bootstrap(path, inventory, username, password, *, analyst=False):
    scope = Settings(project_id=inventory["project_id"], region=inventory["region"])
    with transaction(path) as db:
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return False
        roles = ("Administrator", "Analyst") if analyst else ("Administrator",)
        save_user(db, "local setup", username, roles, True, password)
        db.execute("INSERT INTO settings VALUES (1,?)", (scope.model_dump_json(),))
        audit(db, "local setup", "workspace_initialized", {"version": 1, "project_id": scope.project_id,
                                                          "region": scope.region})
    return True


def main():
    parser = argparse.ArgumentParser(description="Set up the first local Sentinel Administrator.")
    parser.add_argument("--db", type=Path, default=DATABASE)
    args = parser.parse_args()
    with transaction(args.db) as db:
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
    try:
        inventory = json.loads((DATA / "inventory.json").read_text(encoding="utf-8-sig"))
        print("First launch: create your local Sentinel dashboard Administrator.")
        username = input("Username: ").strip().lower()
        password = getpass("Password (at least 15 characters): ")
        if password != getpass("Confirm password: "):
            raise ValueError("Passwords do not match. Run setup again.")
        analyst = input("Also grant this account Analyst access for drift reviews? [y/N]: ").strip().lower() == "y"
        if bootstrap(args.db, inventory, username, password, analyst=analyst):
            print("Administrator created. Use those credentials in your browser.")
    except (OSError, ValueError, EOFError) as exc:
        parser.exit(1, f"Dashboard setup failed: {exc}\n")


if __name__ == "__main__":
    main()
