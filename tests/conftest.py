"""Local test setup: synthetic data only, no AWS calls.

SENTINEL_NHI_DATA must point at a throwaway directory before any
sentinel_nhi module is imported, because data paths are resolved at
import time.
"""

import json
import os
import sys
import tempfile
from pathlib import Path

DATA_DIR = Path(tempfile.mkdtemp(prefix="sentinel-nhi-tests-"))
os.environ["SENTINEL_NHI_DATA"] = str(DATA_DIR)
os.environ.pop("AWS_REGION", None)
os.environ.pop("AWS_DEFAULT_REGION", None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from sentinel_nhi import access  # noqa: E402

FAKE_PROJECT_ID = "111111111111"
ADMIN_PASSWORD = "correct-horse-battery-staple"
INVENTORY = {
    "schema_version": 1,
    "project_id": FAKE_PROJECT_ID,
    "region": "ap-southeast-2",
    "collected_at": "2026-12-22T00:00:00+00:00",
    "collection_status": "complete",
    "identities": [],
    "errors": [],
}

(DATA_DIR / "inventory.json").write_text(json.dumps(INVENTORY), encoding="utf-8")
access.bootstrap(access.DATABASE, INVENTORY, "admin", ADMIN_PASSWORD, analyst=True)


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient

    from sentinel_nhi.main import app

    return TestClient(app, base_url="http://127.0.0.1")
