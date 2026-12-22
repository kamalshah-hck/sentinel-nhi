"""Quickstart smoke script + OpenAPI metadata (local only, no AWS)."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_quickstart_smoke_script_passes():
    # The script replaces SENTINEL_NHI_DATA with its own throwaway
    # directory before importing sentinel_nhi, so the conftest data
    # directory is never touched by the subprocess.
    env = {**os.environ}
    env.pop("SENTINEL_NHI_PROJECT_ID", None)
    result = subprocess.run(
        [sys.executable, "scripts/quickstart_smoke.py"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS quickstart smoke" in result.stdout
    assert "synthetic_demo" in result.stdout


def test_openapi_metadata():
    from sentinel_nhi.main import app

    # Docs/OpenAPI HTTP routes stay disabled (the dashboard guard
    # would reject them anyway); the metadata still populates the
    # generated schema for tooling and any future opt-in.
    assert app.docs_url is None and app.openapi_url is None
    info = app.openapi()["info"]
    assert info["title"] == "Sentinel-NHI"
    assert info["version"] == app.version
    assert "non-human identities" in info["description"]
    assert "read" in info["description"].lower()
    assert "synthetic" in info["description"].lower()
    # No invented contact details: name only, never a fabricated email.
    assert "email" not in info.get("contact", {})
    assert "LICENSE" in info["license"]["name"]
