#!/usr/bin/env python3
"""Quickstart smoke check: synthetic demo end to end, zero AWS calls.

Seeds the labelled synthetic demo into a throwaway data directory,
boots the FastAPI app in-process (TestClient, no socket), logs in as
the demo admin, and verifies /health plus the synthetic-labelled
/inventory. Prints PASS and exits 0 on success; any failed check
raises and exits non-zero.

    python scripts/quickstart_smoke.py
"""

import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

# Data paths are resolved at import time in several sentinel_nhi
# modules, so point SENTINEL_NHI_DATA at a throwaway directory before
# importing the package. Any inherited value is deliberately replaced:
# this check must never touch a real data directory.
DATA_DIR = Path(tempfile.mkdtemp(prefix="sentinel-nhi-smoke-"))
os.environ["SENTINEL_NHI_DATA"] = str(DATA_DIR)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main() -> int:
    from fastapi.testclient import TestClient

    from sentinel_nhi import demo
    from sentinel_nhi.main import app

    # Throwaway local-demo password, generated per run, never stored.
    admin_password = secrets.token_urlsafe(24)
    manifest = demo.seed(DATA_DIR, admin_password=admin_password)
    assert manifest["synthetic"] is True, "demo manifest not labelled synthetic"
    assert manifest["data_origin"] == "synthetic_demo"
    assert manifest["project_id"] == "111111111111", "demo must use the fake account"
    print(f"seeded synthetic demo: {len(manifest['identities'])} identities, "
          f"{manifest['open_findings']} open findings (labelled synthetic_demo)")

    client = TestClient(app, base_url="http://127.0.0.1")

    health = client.get("/health")
    assert health.status_code == 200, f"/health -> {health.status_code}"
    assert health.json() == {"status": "ok", "service": "sentinel-nhi"}
    print("GET /health -> 200 ok")

    assert client.get("/inventory").status_code == 401, \
        "unauthenticated /inventory must be rejected"
    login = client.post(
        "/auth/login",
        json={"username": "admin", "password": admin_password},
        headers={"X-Sentinel-Request": "dashboard"},
    )
    assert login.status_code == 200, f"demo admin login -> {login.status_code}"
    print("demo admin login -> 200 (unauthenticated /inventory -> 401)")

    inventory = client.get("/inventory")
    assert inventory.status_code == 200, f"/inventory -> {inventory.status_code}"
    snapshot = inventory.json()
    assert snapshot["synthetic"] is True, "inventory not labelled synthetic"
    assert snapshot["data_origin"] == "synthetic_demo"
    assert snapshot["project_id"] == "111111111111"
    assert len(snapshot["identities"]) == len(manifest["identities"]) == 5
    print("GET /inventory -> 200, 5 identities, synthetic_demo, fake account 111111111111")

    print("PASS quickstart smoke (synthetic demo, zero AWS calls)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    finally:
        shutil.rmtree(DATA_DIR, ignore_errors=True)
