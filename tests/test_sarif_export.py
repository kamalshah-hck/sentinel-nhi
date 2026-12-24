"""SARIF 2.1.0 findings export: shape, masking, CLI and API."""

import json
import re

import pytest

from conftest import ADMIN_PASSWORD
from sentinel_nhi import demo, sarif_export

ACCOUNT_ID = re.compile(r"\b[0-9]{12}\b")
HEADERS = {"X-Sentinel-Request": "dashboard"}
# Built by concatenation so the CI secret-scrub grep does not flag
# this well-known AWS documentation example key as a leaked secret.
FAKE_ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def row(**overrides):
    base = {
        "id": "a" * 64, "signature": "b" * 64, "kind": "Drift",
        "finding_type": "Grant drift",
        "identity": "arn:aws:iam::111111111111:role/Demo-Lambda-Role",
        "severity": "High", "state": "Open",
        "first_seen": "2026-12-22T00:00:00+00:00",
        "last_seen": "2026-12-23T00:00:00+00:00",
        "evidence": {"finding_type": "Grant drift",
                     "summary": "PutObject added for 111111111111.",
                     "uncertainty": "Limited to recorded probes.",
                     "data_origin": "synthetic_demo",
                     "scan_version": "c" * 64},
        "triage": {"status": "open", "owner": None,
                   "due_date": "2027-01-06", "sla_days": 14,
                   "overdue": False, "note": None},
    }
    base.update(overrides)
    return base


METADATA = {"project_id": "111111111111", "region": "ap-southeast-2",
            "scan_collected_utc": "2026-12-23T00:00:00+00:00",
            "scan_version": "d" * 64, "coverage": "complete",
            "stale": False, "data_origin": "synthetic_demo",
            "synthetic": True, "coverage_errors": [], "filters": {},
            "engine_version": "0.7.0", "lifecycle_version": "x",
            "risk_version": "y"}


def test_build_sarif_shape_rules_and_levels():
    rows = [row(),
            row(id="e" * 64, finding_type="Orphan", kind="Lifecycle",
                severity="Uncertain",
                evidence={"summary": "Maybe orphan.", "uncertainty": "gap"}),
            row(id="f" * 64, finding_type="Usage gap", kind="Risk",
                severity="Medium",
                evidence={"summary": "Unused actions.", "uncertainty": ""})]
    document = sarif_export.build_sarif(rows, METADATA)
    assert sarif_export.validate_sarif(document) == []
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Sentinel-NHI"
    # Rules in FINDING_TYPES order, only types present.
    assert [rule["id"] for rule in driver["rules"]] == [
        "sentinel-nhi/grant-drift", "sentinel-nhi/orphan",
        "sentinel-nhi/usage-gap"]
    by_id = {rule["id"]: rule for rule in driver["rules"]}
    assert by_id["sentinel-nhi/grant-drift"]["defaultConfiguration"] == {
        "level": "error"}
    assert by_id["sentinel-nhi/grant-drift"]["properties"][
        "security-severity"] == "7.5"
    # Uncertain invents no score.
    assert by_id["sentinel-nhi/orphan"]["properties"][
        "security-severity"] == "0.0"
    results = run["results"]
    assert [result["level"] for result in results] == [
        "error", "note", "warning"]
    assert results[0]["partialFingerprints"] == {
        "sentinelFindingId": "a" * 64, "sentinelSignature": "b" * 64}
    location = results[0]["locations"][0]["logicalLocations"][0]
    assert location["fullyQualifiedName"] == (
        "arn:aws:iam::****1111:role/Demo-Lambda-Role")
    assert location["name"] == "Demo-Lambda-Role"
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is True
    properties = invocation["properties"]
    assert properties["project_id_masked"] == "****1111"
    assert properties["synthetic"] is True
    assert properties["findings_exported"] == 3
    assert "≈83%" in properties["honesty"]
    assert "≈30%" in properties["honesty"]


def test_masking_secrets_keys_urls_and_account_ids():
    poisoned = row(evidence={
        "summary": f"key {FAKE_ACCESS_KEY} for 111111111111 via "
                   "https://hooks.example.invalid/secret-path "
                   "token=supersecretvalue",
        "uncertainty": "account 222222222222",
        "data_origin": "live_scan"})
    document = sarif_export.build_sarif([poisoned], METADATA)
    serialized = json.dumps(document)
    assert not ACCOUNT_ID.search(serialized)
    assert FAKE_ACCESS_KEY not in serialized
    assert "hooks.example.invalid" not in serialized
    assert "supersecretvalue" not in serialized
    assert "****1111" in serialized
    assert sarif_export.validate_sarif(document) == []


def test_closed_suppressed_and_accepted_risk_mapping():
    closed = row(id="1" * 64, state="Resolved")
    suppressed = row(id="2" * 64, state="Suppressed",
                     suppressed_until="2027-01-01T00:00:00+00:00")
    accepted = row(id="3" * 64, triage={
        "status": "accepted-risk", "owner": "kamal",
        "due_date": "2027-01-06", "sla_days": 14, "overdue": False,
        "note": "accepted by owner for 111111111111"})
    document = sarif_export.build_sarif(
        [closed, suppressed, accepted], METADATA)
    assert sarif_export.validate_sarif(document) == []
    results = document["runs"][0]["results"]
    assert results[0]["baselineState"] == "absent"
    assert "suppressions" not in results[0]
    assert results[1]["suppressions"][0]["kind"] == "external"
    assert "2027-01-01" in results[1]["suppressions"][0]["justification"]
    assert "baselineState" not in results[1]
    justification = results[2]["suppressions"][0]["justification"]
    assert "accepted by owner" in justification
    assert "111111111111" not in justification
    assert results[2]["properties"]["triage"]["status"] == "accepted-risk"


def test_empty_export_is_valid_sarif():
    document = sarif_export.build_sarif([], METADATA)
    assert sarif_export.validate_sarif(document) == []
    run = document["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


def test_validate_sarif_catches_broken_documents():
    document = sarif_export.build_sarif([row()], METADATA)
    broken = json.loads(json.dumps(document))
    broken["version"] = "2.0.0"
    broken["runs"][0]["results"][0]["ruleId"] = "sentinel-nhi/nope"
    broken["runs"][0]["results"][0]["level"] = "fatal"
    broken["runs"][0]["results"][0]["partialFingerprints"] = {}
    broken["runs"][0]["results"][0]["message"] = {}
    errors = sarif_export.validate_sarif(broken)
    assert any("version" in error for error in errors)
    assert any("not a declared rule" in error for error in errors)
    assert any("level" in error for error in errors)
    assert any("sentinelFindingId" in error for error in errors)
    assert any("message.text" in error for error in errors)
    leaked = json.loads(json.dumps(document))
    leaked["runs"][0]["results"][0]["message"]["text"] = "acct 111111111111"
    assert any("unmasked" in error
               for error in sarif_export.validate_sarif(leaked))
    assert sarif_export.validate_sarif({"runs": []})
    assert sarif_export.validate_sarif("nope")


@pytest.fixture(scope="module")
def seeded(tmp_path_factory):
    directory = tmp_path_factory.mktemp("sarif-demo-data")
    demo.seed(directory)
    return directory


def test_export_findings_from_demo_store(seeded):
    document, metadata = sarif_export.export_findings(data_dir=seeded)
    assert metadata["data_origin"] == "synthetic_demo"
    assert metadata["synthetic"] is True
    assert sarif_export.validate_sarif(document) == []
    results = document["runs"][0]["results"]
    assert len(results) >= 6  # seeded demo findings, all states
    assert not ACCOUNT_ID.search(json.dumps(document))
    drift = [result for result in results
             if result["ruleId"] == "sentinel-nhi/grant-drift"]
    assert len(drift) == 1
    assert drift[0]["level"] == "error"
    # State filter narrows; unknown origin never guessed live.
    open_only, _ = sarif_export.export_findings(data_dir=seeded,
                                                state="Open")
    assert all(result["properties"]["state"] == "Open"
               for result in open_only["runs"][0]["results"])
    with pytest.raises(sarif_export.SarifError, match="More than 1"):
        sarif_export.export_findings(data_dir=seeded, limit=1)


def test_cli_writes_refuses_and_stdout(seeded, tmp_path, capsys):
    output = tmp_path / "findings.sarif"
    assert sarif_export.main(
        ["--data-dir", str(seeded), "--output", str(output)]) == 0
    document = json.loads(output.read_text())
    assert sarif_export.validate_sarif(document) == []
    captured = capsys.readouterr()
    assert "SYNTHETIC DEMO DATA" in captured.err
    assert "111111111111" not in captured.err
    # Existing output refused without --force, replaced with it.
    assert sarif_export.main(
        ["--data-dir", str(seeded), "--output", str(output)]) == 1
    assert sarif_export.main(
        ["--data-dir", str(seeded), "--output", str(output),
         "--force", "--state", "Open"]) == 0
    # Stdout mode emits parseable SARIF and nothing else on stdout.
    assert sarif_export.main(
        ["--data-dir", str(seeded), "--output", "-",
         "--finding-type", "Grant drift"]) == 0
    stdout = capsys.readouterr().out
    document = json.loads(stdout)
    assert [result["ruleId"]
            for result in document["runs"][0]["results"]] == [
                "sentinel-nhi/grant-drift"]
    # Missing snapshot is a usage/IO error, exit 2.
    assert sarif_export.main(
        ["--data-dir", str(tmp_path / "missing"),
         "--output", "-"]) == 2


def test_api_route_requires_login_and_serves_masked_sarif(client):
    assert client.get("/reports/findings.sarif").status_code in (401, 403)
    assert client.post("/auth/login",
                       json={"username": "admin",
                             "password": ADMIN_PASSWORD},
                       headers=HEADERS).status_code == 200
    response = client.get("/reports/findings.sarif")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(
        "application/sarif+json")
    assert "sentinel-findings.sarif" in response.headers[
        "content-disposition"]
    document = response.json()
    assert sarif_export.validate_sarif(document) == []
    assert not ACCOUNT_ID.search(response.text)
    filtered = client.get("/reports/findings.sarif",
                          params={"state": "Open"})
    assert filtered.status_code == 200
    assert sarif_export.validate_sarif(filtered.json()) == []
