"""Synthetic demo fixture: labelled, zero AWS, full story end to end."""

import csv
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

import pytest

from sentinel_nhi import access, demo, findings, reports
from sentinel_nhi.directory import directory_rows, scan_age
from sentinel_nhi.lifecycle import lifecycle_for
from sentinel_nhi.recommendation import live_readiness

CODE_DIR = Path(__file__).resolve().parents[1]
LAMBDA_ARN = "arn:aws:iam::111111111111:role/demo/Demo-Lambda-Role"


@pytest.fixture(scope="module")
def seeded(tmp_path_factory):
    directory = tmp_path_factory.mktemp("demo-data")
    manifest = demo.seed(directory, admin_password="demo-admin-password-123")
    return directory, manifest


def test_seed_manifest_is_labelled_synthetic(seeded):
    directory, manifest = seeded
    assert manifest["synthetic"] is True
    assert manifest["data_origin"] == "synthetic_demo"
    assert manifest["project_id"] == "111111111111"
    assert [row["types"] for row in manifest["identities"]] == [
        ["T1"], ["T2"], ["T3"], ["T1"], ["T4"]]
    assert manifest["activity"]["accepted"] == 7
    assert manifest["open_findings"] == 6
    assert set(manifest["finding_types"]) == {
        "Grant drift", "Orphan", "Unrotated key", "Usage gap"}
    inventory = json.loads((directory / "inventory.json").read_text())
    assert inventory["synthetic"] is True
    assert inventory["data_origin"] == "synthetic_demo"
    assert "SYNTHETIC" in inventory["coverage"]


def test_seed_refuses_to_overwrite_non_demo_data(tmp_path):
    (tmp_path / "inventory.json").write_text(json.dumps(
        {"project_id": "222222222222", "region": "ap-southeast-2"}))
    with pytest.raises(ValueError, match="non-demo data"):
        demo.seed(tmp_path)


def test_demo_story_drift_candidate_and_risk(seeded):
    directory, _ = seeded
    snapshot = json.loads((directory / "inventory.json").read_text())
    settings = access.Settings(project_id=demo.PROJECT_ID, region=demo.REGION)
    total, rows = directory_rows(snapshot, settings, directory,
                                 directory / "activity.sqlite3")
    assert total == 5
    by_name = {row["name"]: row for row in rows}
    assert by_name["Demo-Orphan-Role"]["lifecycle"]["state"] == "Orphan"
    assert by_name["Demo-Lambda-Role"]["lifecycle"]["state"] == "Active"
    assert by_name["Demo-Lambda-Role"]["risk"]["display_band"] == "Medium"

    identity = next(row for row in snapshot["identities"] if row["arn"] == LAMBDA_ARN)
    lifecycle = lifecycle_for(identity, snapshot, directory,
                              directory / "activity.sqlite3")
    readiness = live_readiness(identity, snapshot, lifecycle,
                               directory / "activity.sqlite3", {})
    assert readiness["status"] == "Unverified"  # draft, never replay-validated
    assert {row["action"] for row in readiness["draft"]["removed"]} == {
        "s3:PutObject", "s3:DeleteObject"}
    assert readiness["usage_gap"]["unused_fraction"] == pytest.approx(2 / 3)

    open_findings = findings.list_findings(directory / "baseline-monitor.sqlite3",
                                           demo.PROJECT_ID, demo.REGION)
    drift = [row for row in open_findings if row.get("finding_type") == "Grant drift"]
    assert len(drift) == 1
    assert drift[0]["severity"] == "High"
    assert drift[0]["evidence"]["data_origin"] == "synthetic_demo"
    assert drift[0]["evidence"]["comparison"]["added"] == 2


def test_demo_reports_carry_synthetic_label(seeded):
    directory, _ = seeded
    snapshot = json.loads((directory / "inventory.json").read_text())
    settings = access.Settings(project_id=demo.PROJECT_ID, region=demo.REGION)
    _, rows = directory_rows(snapshot, settings, directory,
                             directory / "activity.sqlite3")
    meta = reports.metadata(snapshot, scan_age(snapshot, settings), {}, "0" * 64)
    assert meta["synthetic"] is True
    assert meta["data_origin"] == "synthetic_demo"

    csv_body = reports.csv_report("x.csv", meta, reports.INVENTORY_FIELDS,
                                  reports.inventory_rows(rows)).body.decode("utf-8-sig")
    parsed = list(csv.reader(io.StringIO(csv_body)))
    assert parsed[0][0] == "record"
    assert len(parsed) == 2 + 5  # header + metadata + 5 identities
    assert "synthetic_demo" in csv_body

    open_findings = findings.list_findings(directory / "baseline-monitor.sqlite3",
                                           demo.PROJECT_ID, demo.REGION)
    pdf = reports.findings_pdf(meta, open_findings).body
    assert pdf.startswith(b"%PDF")
    assert len(re.findall(rb"/Type\s*/Page[^s]", pdf)) >= 1


def test_demo_server_smoke(tmp_path):
    """Seed -> real uvicorn -> login -> pages -> report downloads."""
    env = {**os.environ, "SENTINEL_NHI_DATA": str(tmp_path),
           "SENTINEL_NHI_DEMO_ADMIN_PASSWORD": "demo-admin-password-123",
           "PYTHONPATH": str(CODE_DIR)}
    env.pop("SENTINEL_NHI_PROJECT_ID", None)
    seed = subprocess.run([sys.executable, "-m", "sentinel_nhi.demo",
                           "--data-dir", str(tmp_path)],
                          capture_output=True, text=True, env=env, timeout=120)
    assert seed.returncode == 0, seed.stderr
    assert "SYNTHETIC DEMO DATA" in seed.stdout

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen(
        [sys.executable, "-m", "sentinel_nhi", "--port", str(port)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar()))
        base = f"http://127.0.0.1:{port}"
        deadline = time.time() + 60
        while True:
            try:
                with opener.open(base + "/health", timeout=5) as response:
                    assert json.load(response)["status"] == "ok"
                break
            except Exception:
                if time.time() > deadline or server.poll() is not None:
                    raise AssertionError("demo server did not start")
                time.sleep(0.5)
        login = urllib.request.Request(
            base + "/auth/login", method="POST",
            data=json.dumps({"username": "admin",
                             "password": "demo-admin-password-123"}).encode(),
            headers={"Content-Type": "application/json",
                     "X-Sentinel-Request": "dashboard"})
        with opener.open(login, timeout=10) as response:
            assert response.status == 200
        for path in ("/inventory", "/identity-directory", "/findings", "/activity",
                     "/risk-lab", "/", "/workspace/findings", "/workspace/risk",
                     "/workspace/least-privilege", "/workspace/activity",
                     "/reports/inventory.csv", "/reports/findings.pdf"):
            with opener.open(base + path, timeout=15) as response:
                body = response.read()
                assert response.status == 200, path
                assert body, path
        with opener.open(base + "/inventory", timeout=10) as response:
            assert json.load(response)["synthetic"] is True
    finally:
        server.terminate()
        server.wait(timeout=15)
