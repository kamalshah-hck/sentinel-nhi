"""Audit report bundle: synthetic labelled, masked, hash-verified."""

import csv
import hashlib
import io
import json
import re
import zipfile
from datetime import datetime, timezone

import pytest

from sentinel_nhi import demo, discovery, findings, report_bundle

ACCOUNT_ID = re.compile(r"\b[0-9]{12}\b")
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def seeded(tmp_path_factory):
    directory = tmp_path_factory.mktemp("bundle-demo-data")
    demo.seed(directory)
    return directory


def _csv_rows(path):
    return list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8-sig"))))


def test_bundle_from_synthetic_demo(seeded, tmp_path):
    result = report_bundle.create_bundle(
        data_dir=seeded, output_dir=tmp_path, make_zip=True, now=NOW)
    bundle = result["bundle_dir"]
    assert bundle.name == "sentinel-nhi-audit-synthetic_demo-1111-2026-12-22"
    assert sorted(path.name for path in bundle.iterdir()) == sorted(
        report_bundle.BUNDLE_FILES)

    manifest = json.loads((bundle / "evidence-manifest.json").read_text())
    assert manifest == result["manifest"]
    assert manifest["data_origin"] == "synthetic_demo"
    assert manifest["synthetic"] is True
    assert manifest["project_id_masked"] == "****1111"
    assert manifest["region"] == demo.REGION
    assert manifest["generated_at"] == NOW.isoformat()
    snapshot = json.loads((seeded / "inventory.json").read_text())
    assert manifest["snapshot"]["collected_at"] == snapshot["collected_at"]
    assert manifest["snapshot"]["collection_status"] == "complete"
    assert manifest["snapshot"]["sha256"] == hashlib.sha256(
        (seeded / "inventory.json").read_bytes()).hexdigest()
    assert manifest["engine_version"]
    assert any("SYNTHETIC DEMO DATA" in note
               for note in manifest["honesty_notes"])
    assert any("FR-20" in note for note in manifest["honesty_notes"])
    assert manifest["coverage"]["activity_coverage_windows"]["complete_windows"] == 5

    # Counts match the snapshot and the stored findings.
    assert manifest["identities"]["total"] == len(snapshot["identities"]) == 5
    assert manifest["identities"]["by_type"] == {
        "T1": 2, "T2": 1, "T3": 1, "T4": 1}
    stored = findings.list_findings(seeded / "baseline-monitor.sqlite3",
                                    demo.PROJECT_ID, demo.REGION, limit=10000)
    assert manifest["findings"]["total"] == len(stored) == 6
    assert sum(manifest["findings"]["by_severity"].values()) == len(stored)
    assert sum(manifest["findings"]["by_type"].values()) == len(stored)

    # Manifest hashes verify against the files on disk.
    assert set(manifest["files"]) == {"report.pdf", "inventory.csv", "findings.csv"}
    for name, entry in manifest["files"].items():
        body = (bundle / name).read_bytes()
        assert entry["sha256"] == hashlib.sha256(body).hexdigest()
        assert entry["size_bytes"] == len(body)

    # No full 12-digit account ID anywhere in the text artifacts or PDF.
    for name in ("evidence-manifest.json", "inventory.csv", "findings.csv"):
        text = (bundle / name).read_text(encoding="utf-8-sig")
        assert not ACCOUNT_ID.search(text), name
        assert "****1111" in text
    pdf = (bundle / "report.pdf").read_bytes()
    assert pdf.startswith(b"%PDF")
    assert b"111111111111" not in pdf
    assert len(re.findall(rb"/Type\s*/Page[^s]", pdf)) >= 1

    inventory = _csv_rows(bundle / "inventory.csv")
    assert [row["record"] for row in inventory] == ["metadata"] + ["evidence"] * 5
    assert inventory[0]["data_origin"] == "synthetic_demo"
    assert inventory[0]["project_id"] == "****1111"
    assert {row["name"] for row in inventory[1:]} == {
        "Demo-Lambda-Role", "Demo-ECS-Role", "Demo-EC2-Role",
        "Demo-Orphan-Role", "demo-legacy-uploader"}
    assert all("****1111" in row["arn"] for row in inventory[1:])

    finding_rows = _csv_rows(bundle / "findings.csv")
    assert [row["record"] for row in finding_rows] == ["metadata"] + ["evidence"] * 6
    assert {row["finding_type"] for row in finding_rows[1:]} == {
        "Grant drift", "Orphan", "Unrotated key", "Usage gap"}

    with zipfile.ZipFile(result["zip_path"]) as archive:
        assert sorted(archive.namelist()) == sorted(
            f"{bundle.name}/{name}" for name in report_bundle.BUNDLE_FILES)
        zipped = json.loads(archive.read(f"{bundle.name}/evidence-manifest.json"))
    assert zipped["data_origin"] == "synthetic_demo"


def test_overwrite_refusal_and_force(seeded, tmp_path):
    first = report_bundle.create_bundle(
        data_dir=seeded, output_dir=tmp_path, name="bundle", now=NOW)
    (first["bundle_dir"] / "stale.txt").write_text("old")
    with pytest.raises(report_bundle.BundleError, match="already exists") as exc:
        report_bundle.create_bundle(
            data_dir=seeded, output_dir=tmp_path, name="bundle", now=NOW)
    assert exc.value.exit_code == 1
    # CLI surfaces the same refusal as exit 1.
    assert report_bundle.main(["--data-dir", str(seeded),
                               "--output-dir", str(tmp_path),
                               "--name", "bundle"]) == 1
    replaced = report_bundle.create_bundle(
        data_dir=seeded, output_dir=tmp_path, name="bundle",
        force=True, now=NOW)
    assert not (replaced["bundle_dir"] / "stale.txt").exists()
    assert (replaced["bundle_dir"] / "evidence-manifest.json").is_file()


def test_unknown_origin_is_labelled_unknown(seeded, tmp_path):
    snapshot = json.loads((seeded / "inventory.json").read_text())
    del snapshot["synthetic"], snapshot["data_origin"]
    stripped = tmp_path / "inventory.json"
    stripped.write_text(json.dumps(snapshot))
    result = report_bundle.create_bundle(
        data_dir=seeded, snapshot_path=stripped, output_dir=tmp_path / "out",
        name="unknown-bundle", now=NOW)
    manifest = result["manifest"]
    assert manifest["data_origin"] == "unknown"
    assert manifest["synthetic"] is False
    assert any("UNKNOWN" in note for note in manifest["honesty_notes"])
    inventory = _csv_rows(result["bundle_dir"] / "inventory.csv")
    assert inventory[0]["data_origin"] == "unknown"
    assert inventory[0]["synthetic"] == "False"


def test_data_origin_derivation_never_guesses():
    assert report_bundle.data_origin(
        {"data_origin": "synthetic_demo", "synthetic": True})[0] == "synthetic_demo"
    assert report_bundle.data_origin({"synthetic": True})[0] == "synthetic_demo"
    assert report_bundle.data_origin(
        {"data_origin": "live_scan", "synthetic": False})[0] == "live"
    assert report_bundle.data_origin({})[0] == "unknown"
    # Conflicting markers are unknown, not whichever looks better.
    assert report_bundle.data_origin(
        {"data_origin": "live_scan", "synthetic": True})[0] == "unknown"
    assert report_bundle.data_origin(
        {"data_origin": "synthetic_demo", "synthetic": False})[0] == "unknown"
    assert report_bundle.data_origin({"data_origin": "imported"})[0] == "unknown"


def test_discovery_scan_stamps_live_origin(monkeypatch):
    class FakeSTS:
        def get_caller_identity(self):
            return {"Account": "111111111111"}

    class FakeSession:
        def __init__(self, profile_name=None, region_name=None):
            pass

        def client(self, name, config=None):
            return FakeSTS()

    monkeypatch.setattr(discovery.boto3, "Session", FakeSession)
    monkeypatch.setattr(discovery, "collect", lambda *a, **k: {
        "identities": [], "errors": [], "collection_status": "complete"})
    monkeypatch.setattr(discovery, "collect_config",
                        lambda client, identities: {"status": "not_collected"})
    monkeypatch.setattr(discovery, "collect_bucket_policies",
                        lambda client, project, region: ({}, []))
    monkeypatch.setattr(discovery, "collect_resource_policies",
                        lambda *a: ({}, []))
    snapshot = discovery.scan(profile="none", expected_project="111111111111")
    assert snapshot["synthetic"] is False
    assert snapshot["data_origin"] == "live_scan"
    assert report_bundle.data_origin(snapshot)[0] == "live"


def test_masking_and_refusals(seeded, tmp_path):
    assert report_bundle.mask_text(
        "arn:aws:iam::222222222222:role/x and 222222222222") == \
        "arn:aws:iam::****2222:role/x and ****2222"
    # Output inside the data directory is refused (exit 2).
    with pytest.raises(report_bundle.BundleError, match="inside the data") as exc:
        report_bundle.create_bundle(data_dir=seeded, output_dir=seeded / "exports")
    assert exc.value.exit_code == 2
    # Unsafe names and missing snapshots are usage errors.
    assert report_bundle.main(["--data-dir", str(seeded),
                               "--output-dir", str(tmp_path),
                               "--name", "../escape"]) == 2
    assert report_bundle.main(["--data-dir", str(tmp_path / "nope"),
                               "--output-dir", str(tmp_path)]) == 2
    assert not list(tmp_path.glob(".sentinel-nhi-audit*"))  # no staging leftovers
