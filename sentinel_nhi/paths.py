"""Runtime configuration: data directory and AWS scope from the environment.

Nothing account-specific is hardcoded. Live AWS entry points must be given
the expected account explicitly, via SENTINEL_NHI_PROJECT_ID or a parameter,
so a scan can never silently run against the wrong account.
"""

import os
import re
from pathlib import Path

DEFAULT_PROFILE = "sentinel-nhi"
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
    return explicit or os.environ.get("SENTINEL_NHI_PROFILE", "").strip() or DEFAULT_PROFILE


def region(explicit=None):
    return explicit or os.environ.get("SENTINEL_NHI_REGION", "").strip() or DEFAULT_REGION
