"""HTTP access controls and the local dashboard administration endpoints."""

from contextlib import contextmanager
import json
import logging
import os
import time
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from sentinel_nhi import access, http_security, reports
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.workspace_pages import PAGES
from sentinel_nhi.postgres_inventory import DSN_KEY, latest_inventory


logger = logging.getLogger(__name__)
router = APIRouter()
PUBLIC = {("GET", path) for path in PAGES} | {
    ("GET", "/health"), ("GET", "/assets/governance.js"), ("POST", "/auth/login"),
}
SCOPE_EXEMPT = {"/auth/me", "/auth/logout", "/admin/settings", "/admin/users",
                "/admin/audit", "/admin/audit.csv"}


def failure(status, message, request=None, retry_after=None):
    response = JSONResponse({"detail": message}, status_code=status)
    if retry_after:
        response.headers["Retry-After"] = str(retry_after)
    return http_security.apply_security_headers(
        response, https=bool(request and request.url.scheme == "https"))


def request_has_intent(request):
    if request.headers.get("X-Sentinel-Request") != "dashboard":
        return False
    origin = request.headers.get("Origin")
    if origin:
        try:
            source = urlsplit(origin)
            if source.scheme != request.url.scheme or source.netloc.lower() != request.url.netloc.lower():
                return False
        except ValueError:
            return False
    return True


def _client_ip(request):
    return request.client.host if request.client else "unknown"


async def guard(request, call_next):
    try:
        return await _guard(request, call_next)
    except Exception:
        # Unhandled errors must not escape as a bare 500 without the
        # security headers (or with internals in the body). Log the
        # traceback server-side; the caller gets a generic message.
        logger.exception("Unhandled dashboard error")
        return failure(500, "Internal server error.", request)


async def _guard(request, call_next):
    from starlette.concurrency import run_in_threadpool

    if request.method not in {"GET", "HEAD", "OPTIONS"} and not request_has_intent(request):
        return failure(403, "Send this action from the local Sentinel dashboard.", request)
    if (request.method, request.url.path) == ("POST", "/auth/login"):
        # Per-IP attempt bucket on top of the SRS 5.4 per-user+IP
        # lockout in access.login (which stays authoritative).
        allowed, retry = http_security.login_limiter.check(_client_ip(request))
        if not allowed:
            return failure(429, "Too many sign-in attempts from this address. "
                                "Try again shortly.", request, retry_after=retry)
    if (request.method, request.url.path) in PUBLIC:
        response = await call_next(request)
    else:
        error = await run_in_threadpool(authorize, request)
        if error is not None:
            return error
        actor = getattr(request.state, "actor", None)
        key = actor.username if actor else _client_ip(request)
        allowed, retry = http_security.api_limiter.check(key)
        if allowed and request.method not in {"GET", "HEAD", "OPTIONS"}:
            allowed, retry = http_security.mutation_limiter.check(key)
        if not allowed:
            return failure(429, "Too many requests. Slow down and try again shortly.",
                           request, retry_after=retry)
        response = await call_next(request)
    return http_security.apply_security_headers(
        response, https=request.url.scheme == "https")


def read_inventory(path, settings):
    dsn = os.environ.get(DSN_KEY)
    if dsn:
        snapshot = latest_inventory(dsn, settings.project_id, settings.region)
        if snapshot is None:
            raise FileNotFoundError("No inventory is archived in the authorized workspace.")
        return snapshot
    return json.loads(path.read_text(encoding="utf-8-sig"))


def authorize(request):
    token = request.cookies.get(access.COOKIE, "")
    path = access.DATABASE
    if not token or len(token) > 128 or not path.is_file():
        return failure(401, "Sign in to Sentinel.", request)
    # Read-write: authenticated() records session activity for idle expiry.
    with access.transaction(path) as db:
        actor = access.authenticated(db, token, int(time.time()))
        if actor is None:
            return failure(401, "Your Sentinel session expired or was revoked.", request)
        _, settings = access.configuration(db)
    request.state.actor = actor
    request.state.settings = settings
    if request.url.path not in SCOPE_EXEMPT:
        try:
            snapshot = read_inventory(SNAPSHOT, settings)
        except FileNotFoundError:
            return failure(404, "No inventory snapshot has been collected.", request)
        except (OSError, ValueError):
            return failure(503, "The saved inventory could not be read.", request)
        if (snapshot.get("project_id"), snapshot.get("region")) != (settings.project_id, settings.region):
            return failure(403, "The saved inventory is outside this dashboard's authorized project and Region.", request)
        request.state.snapshot = snapshot
    return None


def require(request, role):
    actor = request.state.actor
    if role not in actor.roles:
        raise HTTPException(403, f"{role} permission is required.")
    return actor


class Login(BaseModel):
    username: str = Field(max_length=40)
    password: str = Field(max_length=128)


@router.post("/auth/login")
def login(payload: Login, request: Request, response: Response):
    path = access.DATABASE
    if not path.is_file():
        raise HTTPException(503, "Run Start Sentinel NHI.cmd to create the first local Administrator.")
    with access.transaction(path) as db:
        try:
            access.configuration(db)
        except ValueError as exc:
            raise HTTPException(503, "Run Start Sentinel NHI.cmd to create the first local Administrator.") from exc
        client_ip = request.client.host if request.client else ""
        token, error = access.login(db, payload.username.strip().lower(), payload.password,
                                    int(time.time()), ip=client_ip)
        if token:
            previous = request.cookies.get(access.COOKIE)
            if previous:
                access.logout(db, previous)
    if token is None:
        if error.startswith("Too many"):
            # SRS 5.4 restriction: tell callers when to retry (the
            # full restriction length is the honest upper bound).
            raise HTTPException(429, error, headers={
                "Retry-After": str(access.LOGIN_RESTRICTION_SECONDS)})
        raise HTTPException(401, error)
    response.set_cookie(access.COOKIE, token, max_age=access.SESSION_SECONDS, httponly=True,
                        secure=request.url.scheme == "https", samesite="strict")
    return {"signed_in": True}


@router.get("/auth/me")
def current_user(request: Request):
    actor = request.state.actor
    return {"username": actor.username, "roles": actor.roles}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    with access.transaction(access.DATABASE) as db:
        access.logout(db, request.cookies[access.COOKIE])
    response.delete_cookie(access.COOKIE)
    return {"signed_out": True}


class SettingsUpdate(BaseModel):
    version: int = Field(ge=1)
    settings: access.Settings
    reason: str = Field(min_length=1, max_length=500)


class UserUpdate(BaseModel):
    username: str = Field(pattern=f"^{access.USERNAME}$")
    roles: list[Literal["Viewer", "Analyst", "Administrator"]] = Field(min_length=1, max_length=3)
    enabled: bool = True
    password: str | None = Field(default=None, max_length=128)


def current_operator(db, request, role):
    actor = access.authenticated(db, request.cookies[access.COOKIE], int(time.time()))
    if actor is None or role not in actor.roles:
        raise HTTPException(403, f"Active {role} access is required.")
    return actor


@contextmanager
def analyst_mutation(request):
    require(request, "Analyst")
    with access.transaction(access.DATABASE) as db:
        actor = current_operator(db, request, "Analyst")
        _, settings = access.configuration(db)
        if settings != request.state.settings:
            raise HTTPException(409, "Settings changed. Reload before continuing.")
        yield actor


@router.get("/admin/settings")
def get_settings(request: Request):
    require(request, "Administrator")
    with access.transaction(access.DATABASE) as db:
        version, settings = access.configuration(db)
    return {"version": version, "settings": settings}


@router.put("/admin/settings")
def put_settings(payload: SettingsUpdate, request: Request):
    require(request, "Administrator")
    reason = payload.reason.strip()
    if not reason:
        raise HTTPException(422, "Provide a reason for this settings change.")
    try:
        with access.transaction(access.DATABASE) as db:
            actor = current_operator(db, request, "Administrator")
            version = access.change_configuration(db, actor.username, payload.version, payload.settings, reason)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"version": version}


@router.get("/admin/users")
def get_users(request: Request):
    require(request, "Administrator")
    with access.transaction(access.DATABASE) as db:
        rows = db.execute("SELECT username,roles,enabled FROM users ORDER BY username").fetchall()
    return [{"username": row["username"], "roles": json.loads(row["roles"]), "enabled": bool(row["enabled"])}
            for row in rows]


@router.put("/admin/users")
def put_users(payload: UserUpdate, request: Request):
    require(request, "Administrator")
    try:
        with access.transaction(access.DATABASE) as db:
            actor = current_operator(db, request, "Administrator")
            access.save_user(db, actor.username, payload.username, payload.roles, payload.enabled, payload.password)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"saved": True}


@router.get("/admin/audit")
def get_audit(request: Request):
    require(request, "Administrator")
    with access.transaction(access.DATABASE) as db:
        rows = db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    return [{**dict(row), "detail": json.loads(row["detail"])} for row in rows]


@router.get("/admin/audit.csv")
def get_audit_csv(request: Request):
    """Full dashboard audit log as CSV, masked for sharing.

    Account IDs become ****last4; secret-named detail keys, access
    keys, URLs (e.g. webhooks) and secret assignments in free text are
    redacted (http_security.masked_audit_rows). The in-dashboard JSON
    view above stays unmasked for the signed-in Administrator.
    """
    require(request, "Administrator")
    with access.transaction(access.DATABASE) as db:
        rows = db.execute("SELECT * FROM audit ORDER BY id").fetchall()
    metadata = {"export": "dashboard audit log (masked)",
                "masking": "account IDs ****last4; secrets redacted",
                "rows": len(rows)}
    return reports.csv_report("sentinel-audit-log.csv", metadata,
                              http_security.AUDIT_EXPORT_FIELDS,
                              http_security.masked_audit_rows(rows))
