"""Findings triage workflow: status/owner/due/SLA, API, bundle section."""

import csv
import io
import json
from datetime import date

import pytest

from conftest import ADMIN_PASSWORD
from sentinel_nhi import demo, findings, report_bundle

SNAPSHOT = {"project_id": "111111111111", "region": "ap-southeast-2"}
HEADERS = {"X-Sentinel-Request": "dashboard"}


def seed(path, severity="High", observed="2026-12-01T00:00:00+00:00", identity="arn:aws:iam::111111111111:role/a"):
    with findings.transaction(path) as db:
        return findings.upsert(db, findings.finding(
            "Risk", identity, severity, observed,
            {"finding_type": "Risk assessment", "summary": "s", "uncertainty": ""},
            ["Risk assessment", severity]), "")


@pytest.fixture()
def store(tmp_path):
    path = tmp_path / "baseline-monitor.sqlite3"
    finding_id = seed(path)
    return path, finding_id


def test_untriaged_defaults_and_sla_overdue(store):
    path, finding_id = store
    rows = findings.list_findings(path, SNAPSHOT["project_id"], SNAPSHOT["region"],
                                  today=date(2026, 12, 10))
    assert len(rows) == 1
    triage = rows[0]["triage"]
    # High severity: 14-day SLA from first_seen 2026-12-01.
    assert triage == {"status": "open", "owner": None, "due_date": "2026-12-15",
                      "due_date_explicit": False, "sla_days": 14, "overdue": False,
                      "note": None, "updated_by": None, "updated_at": None}
    rows = findings.list_findings(path, SNAPSHOT["project_id"], SNAPSHOT["region"],
                                  today=date(2026, 12, 16))
    assert rows[0]["triage"]["overdue"] is True
    summary = findings.triage_summary(rows, today=date(2026, 12, 16))
    assert summary["by_status"]["open"] == 1
    assert summary["overdue"] == 1
    assert summary["overdue_findings"][0]["days_overdue"] == 1
    assert summary["unassigned_active"] == 1


def test_set_triage_partial_update_and_audit(store):
    path, finding_id = store
    result = findings.set_triage(path, SNAPSHOT, finding_id,
                                 {"status": "in-progress", "owner": "kamal"}, "admin")
    assert result["triage"]["status"] == "in-progress"
    assert result["triage"]["owner"] == "kamal"
    assert result["triage"]["updated_by"] == "admin"
    # Partial update keeps the owner; explicit due date wins over SLA.
    result = findings.set_triage(path, SNAPSHOT, finding_id,
                                 {"due_date": "2027-01-31", "note": "waiting on owner"}, "admin")
    assert result["triage"]["owner"] == "kamal"
    assert result["triage"]["due_date"] == "2027-01-31"
    assert result["triage"]["due_date_explicit"] is True
    assert result["triage"]["overdue"] is False
    # Clearing owner with explicit None.
    result = findings.set_triage(path, SNAPSHOT, finding_id, {"owner": None}, "admin")
    assert result["triage"]["owner"] is None
    audit = findings.audit_rows(path, SNAPSHOT["project_id"], SNAPSHOT["region"])
    triage_ops = [row for row in audit if row["operation"].startswith("Triage:")]
    assert [row["operation"] for row in triage_ops] == [
        "Triage: in-progress", "Triage: in-progress", "Triage: in-progress"]
    assert "owner=kamal" in triage_ops[0]["reason"]


def test_triage_validation(store):
    path, finding_id = store
    with pytest.raises(ValueError, match="status must be"):
        findings.set_triage(path, SNAPSHOT, finding_id, {"status": "bogus"}, "admin")
    with pytest.raises(ValueError, match="at least one"):
        findings.set_triage(path, SNAPSHOT, finding_id, {}, "admin")
    with pytest.raises(ValueError, match="Accepting a risk requires a note"):
        findings.set_triage(path, SNAPSHOT, finding_id, {"status": "accepted-risk"}, "admin")
    result = findings.set_triage(path, SNAPSHOT, finding_id,
                                 {"status": "accepted-risk", "note": "accepted by kamal"}, "admin")
    assert result["triage"]["overdue"] is False
    with pytest.raises(ValueError, match="Due date"):
        findings.set_triage(path, SNAPSHOT, finding_id, {"due_date": "31-01-2027"}, "admin")
    with pytest.raises(ValueError, match="SLA days"):
        findings.set_triage(path, SNAPSHOT, finding_id, {"sla_days": 0}, "admin")
    with pytest.raises(ValueError, match="unavailable"):
        findings.set_triage(path, SNAPSHOT, "0" * 64, {"status": "open"}, "admin")


def test_triage_filters(store):
    path, finding_id = store
    other = seed(path, severity="Low", identity="arn:aws:iam::111111111111:role/b")
    findings.set_triage(path, SNAPSHOT, other, {"status": "acknowledged", "owner": "Naeem"}, "admin")
    args = (path, SNAPSHOT["project_id"], SNAPSHOT["region"])
    rows = findings.list_findings(*args, triage_status="acknowledged")
    assert [row["id"] for row in rows] == [other]
    rows = findings.list_findings(*args, owner="naeem")  # case-insensitive
    assert [row["id"] for row in rows] == [other]
    rows = findings.list_findings(*args, overdue=True, today=date(2026, 12, 20))
    assert [row["id"] for row in rows] == [finding_id]  # High 14d SLA passed; Low 90d not
    rows = findings.list_findings(*args, overdue=False, today=date(2026, 12, 20))
    assert [row["id"] for row in rows] == [other]


def test_sla_days_override(store):
    path, finding_id = store
    findings.set_triage(path, SNAPSHOT, finding_id, {"sla_days": 3}, "admin")
    rows = findings.list_findings(path, SNAPSHOT["project_id"], SNAPSHOT["region"],
                                  today=date(2026, 12, 5))
    assert rows[0]["triage"]["due_date"] == "2026-12-04"
    assert rows[0]["triage"]["overdue"] is True


def test_triage_api_auth_csrf_and_roundtrip(client):
    # Unauthenticated and CSRF-less mutations are refused.
    assert client.post("/findings/" + "0" * 64 + "/triage",
                       json={"status": "open"}, headers=HEADERS).status_code == 401
    assert client.post("/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD},
                       headers=HEADERS).status_code == 200
    assert client.post("/findings/" + "0" * 64 + "/triage",
                       json={"status": "open"}).status_code == 403  # no intent header
    assert client.post("/findings/" + "0" * 64 + "/triage", json={},
                       headers=HEADERS).status_code == 422
    assert client.post("/findings/" + "0" * 64 + "/triage",
                       json={"status": "bogus"}, headers=HEADERS).status_code == 422
    summary = client.get("/findings/triage-summary")
    assert summary.status_code == 200
    assert set(summary.json()["by_status"]) == set(findings.TRIAGE_STATUSES)
    rows = client.get("/findings", params={"triage_status": "open", "overdue": "false"})
    assert rows.status_code == 200
    for row in rows.json():
        assert "triage" in row and row["triage"]["status"] == "open"


def test_bundle_triage_section_and_csv(tmp_path):
    directory = tmp_path / "data"
    demo.seed(directory)
    stored = findings.list_findings(directory / "baseline-monitor.sqlite3",
                                    demo.PROJECT_ID, demo.REGION, limit=10000)
    assert stored
    snapshot = json.loads((directory / "inventory.json").read_text())
    findings.set_triage(directory / "baseline-monitor.sqlite3", snapshot, stored[0]["id"],
                        {"status": "acknowledged", "owner": "kamal",
                         "due_date": "2020-01-01"}, "admin")
    result = report_bundle.create_bundle(data_dir=directory, output_dir=tmp_path / "out")
    triage = result["manifest"]["executive_summary"]["triage"]
    assert triage["by_status"]["acknowledged"] == 1
    assert triage["overdue"] == 1
    assert triage["overdue_findings"][0]["owner"] == "kamal"
    assert "111111111111" not in json.dumps(triage)  # identity masked
    rows = list(csv.DictReader(io.StringIO(
        (result["bundle_dir"] / "findings.csv").read_text(encoding="utf-8-sig"))))
    evidence = [row for row in rows if row["record"] == "evidence"]
    acked = [row for row in evidence if row["triage_status"] == "acknowledged"]
    assert len(acked) == 1
    assert acked[0]["triage_owner"] == "kamal"
    assert acked[0]["triage_due_date"] == "2020-01-01"
    assert acked[0]["sla_overdue"] == "True"
    assert any("SLA-overdue" in step
               for step in result["manifest"]["executive_summary"]["next_steps"])
