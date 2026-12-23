"""Audit report bundle: synthetic labelled, masked, hash-verified."""

import base64
import csv
import hashlib
import io
import json
import re
import zipfile
import zlib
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


def _pdf_pages(path):
    """Extract reportlab PDF text per page (ASCII85+Flate content streams).

    Literal Tj strings are decoded and whitespace-normalised, so wrapped
    lines assert as single sentences. Non-ASCII glyphs reportlab maps to
    control codes are dropped.
    """
    pages = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream",
                             path.read_bytes(), re.S):
        try:
            data = zlib.decompress(base64.a85decode(match.group(1).strip(),
                                                    adobe=True))
        except (ValueError, zlib.error):
            continue
        if b" Tj" not in data:
            continue
        lines = []
        for string in re.findall(rb"\((?:\\.|[^\\()])*\) Tj", data):
            body = re.sub(rb"\\([0-7]{1,3})",
                          lambda item: bytes([int(item.group(1), 8)]),
                          string[1:-4])
            body = body.replace(rb"\(", b"(").replace(rb"\)", b")")
            lines.append(body.decode("latin-1"))
        text = "".join(char for char in " ".join(lines) if ord(char) >= 32)
        pages.append(re.sub(r"\s+", " ", text))
    return pages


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


def test_executive_summary_is_first_pages(seeded, tmp_path):
    result = report_bundle.create_bundle(
        data_dir=seeded, output_dir=tmp_path, name="exec", now=NOW)
    pages = _pdf_pages(result["bundle_dir"] / "report.pdf")
    assert len(pages) >= 3
    executive = " ".join(pages[:2])
    # Executive summary leads; the findings report starts after it.
    assert "Executive summary" in pages[0]
    # Synthetic label rides the footer of every page, not just page 1.
    assert all("SYNTHETIC DEMO DATA" in page and "not live AWS evidence" in page
               for page in pages)
    assert "Findings report" not in executive
    assert any("Findings report" in page for page in pages[2:])
    for heading in ("Findings by severity", "Top risks", "Candidate policies",
                    "Next steps checklist", "Honesty limits"):
        assert heading in executive, heading
    # Severity counts match the stored findings and the manifest record.
    stored = findings.list_findings(seeded / "baseline-monitor.sqlite3",
                                    demo.PROJECT_ID, demo.REGION, limit=10000)
    record = result["manifest"]["executive_summary"]
    assert record["findings_by_severity"] == {
        "Critical": 0, "High": 2, "Medium": 4, "Low": 0,
        "Uncertain": 0, "Experimental": 0}
    assert sum(record["findings_by_severity"].values()) == len(stored) == 6
    assert "Critical: 0; High: 2; Medium: 4; Low: 0" in executive
    assert record["open_findings"] == 6
    # Top risks: highest severity first, deterministic, with reasons.
    assert [row["name"] for row in record["top_risks"]] == [
        "Demo-Lambda-Role", "Demo-Orphan-Role",
        "demo-legacy-uploader", "Demo-ECS-Role"]
    assert executive.index("Demo-Lambda-Role") < executive.index("Demo-Orphan-Role")
    assert "High Grant drift" in executive
    assert "High Orphan" in executive
    # Candidate summary: drafts, removed actions, validation status.
    candidates = record["candidates"]
    assert candidates["drafts"] == 2
    assert candidates["removed_actions"] == {
        "dynamodb:PutItem": 1, "s3:DeleteObject": 1, "s3:PutObject": 1}
    assert candidates["validation_statuses"] == {"Ineligible": 3, "Unverified": 2}
    assert "Candidate drafts: 2 of 5 identities" in executive
    assert "s3:PutObject" in executive and "s3:DeleteObject" in executive
    assert "validation status: Unverified" in executive
    # Checklist + honesty limits, origin from the snapshot stamp only.
    assert "[ ] Review the 2 Critical/High" in executive
    assert "SYNTHETIC DEMO DATA" in executive
    assert "synthetic_demo" in executive
    assert "FR-20 history disclosed" in executive
    assert "25% worst scenario" in executive  # historical br-09-v2 miss stays disclosed
    assert "12.5% worst scenario" in executive  # v3 wider-cohort number disclosed too
    assert "Provisional orphans are not confirmed orphans" in executive
    assert "SCPs/RCPs and session policies" in executive
    assert "~83%" in executive and "~30%" in executive
    # Masking holds in the extracted PDF text, not just the raw bytes.
    assert not ACCOUNT_ID.search(" ".join(pages))
    assert "****1111" in executive
    assert not ACCOUNT_ID.search(json.dumps(record))


def test_executive_summary_zero_findings_and_origin_labels(seeded, tmp_path):
    # No findings/activity stores: zero findings must render gracefully.
    empty = tmp_path / "empty-data"
    empty.mkdir()
    result = report_bundle.create_bundle(
        data_dir=empty, snapshot_path=seeded / "inventory.json",
        output_dir=tmp_path / "out", name="zero", now=NOW)
    pages = _pdf_pages(result["bundle_dir"] / "report.pdf")
    executive = " ".join(pages[:2])
    assert result["manifest"]["findings"]["total"] == 0
    assert result["manifest"]["executive_summary"]["findings_by_severity"] == {
        "Critical": 0, "High": 0, "Medium": 0, "Low": 0,
        "Uncertain": 0, "Experimental": 0}
    assert "No stored findings were exported" in executive
    assert "not a clean bill of health" in executive
    assert "Candidate policies" in executive
    assert "Next steps checklist" in executive
    assert not ACCOUNT_ID.search(" ".join(pages))

    # Origin label follows the stamp: unknown stays unknown, live only
    # from the live_scan marker (never guessed from the identities).
    snapshot = json.loads((seeded / "inventory.json").read_text())
    for label, markers, expected in (
            ("unknown", {}, "Origin: UNKNOWN"),
            ("live", {"data_origin": "live_scan", "synthetic": False},
             "Origin: live")):
        variant = {**snapshot, **markers}
        if label == "unknown":
            variant.pop("data_origin", None)
            variant.pop("synthetic", None)
        path = tmp_path / f"{label}.json"
        path.write_text(json.dumps(variant))
        bundle = report_bundle.create_bundle(
            data_dir=seeded, snapshot_path=path,
            output_dir=tmp_path / label, name=label, now=NOW)
        text = " ".join(_pdf_pages(bundle["bundle_dir"] / "report.pdf")[:2])
        assert bundle["manifest"]["data_origin"] == label
        assert expected in text
        if label == "unknown":
            assert "must not be presented as live AWS evidence" in text
