"""Runtime configuration: data directory and AWS scope from the environment.

Nothing account-specific is hardcoded. Live AWS entry points must be given
the expected account explicitly, via SENTINEL_NHI_PROJECT_ID or a parameter,
so a scan can never silently run against the wrong account.
"""

import os
import re
from pathlib import Path

DEFAULT_PROFILE = "sentinel-nhi"
AMBIENT_PROFILE = "none"  # SENTINEL_NHI_PROFILE=none -> ambient credential chain
DEFAULT_REGION = "ap-southeast-2"


def data_dir():
    """Directory holding inventory, databases and lab evidence.

    SENTINEL_NHI_DATA overrides; otherwise ``data/`` beside the package
    (``<project>/data`` when the package is ``<project>/sentinel_nhi``).
    """
    override = os.environ.get("SENTINEL_NHI_DATA", "").strip()
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parents[1] / "data"


def project_id(explicit=None):
    """Expected 12-digit AWS account ID, from the argument or environment."""
    value = (explicit or os.environ.get("SENTINEL_NHI_PROJECT_ID", "")).strip()
    if not re.fullmatch(r"[0-9]{12}", value):
        raise ValueError(
            "Set SENTINEL_NHI_PROJECT_ID to the expected 12-digit AWS account ID "
            "(or pass it explicitly) before running against live AWS."
        )
    return value


def profile(explicit=None):
    """AWS profile name, or None for the ambient credential chain.

    Unset keeps the ``sentinel-nhi`` local-profile default (laptop use).
    ``SENTINEL_NHI_PROFILE=none`` (or passing ``"none"`` explicitly, e.g.
    ``--profile none`` or ``"profile": "none"`` in a config file) returns
    None, so boto3 resolves credentials ambiently: CloudShell, an EC2 /
    ECS task role, or an assumed cross-account audit role. The STS
    account-match gate at every live entry point is unchanged.
    """
    value = (explicit or os.environ.get("SENTINEL_NHI_PROFILE", "")).strip()
    if value.lower() == AMBIENT_PROFILE:
        return None
    return value or DEFAULT_PROFILE


def region(explicit=None):
    return explicit or os.environ.get("SENTINEL_NHI_REGION", "").strip() or DEFAULT_REGION


DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost")


def allowed_hosts(explicit=None):
    """Host headers the dashboard accepts (TrustedHost allowlist).

    Loopback only by default, matching local use. A deployment behind
    a TLS reverse proxy sets SENTINEL_NHI_ALLOWED_HOSTS to its public
    hostname(s), comma-separated; loopback stays allowed so container
    healthchecks against 127.0.0.1 keep working. This is a Host-header
    guard, not authentication — auth is unchanged.
    """
    raw = explicit if explicit is not None else os.environ.get(
        "SENTINEL_NHI_ALLOWED_HOSTS", "")
    extra = [host.strip() for host in raw.split(",") if host.strip()]
    hosts = list(DEFAULT_ALLOWED_HOSTS)
    for host in extra:
        if host not in hosts:
            hosts.append(host)
    return hosts
