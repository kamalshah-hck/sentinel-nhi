"""Evidence-bundle checksum manifest tool: verify + external checksums.

Tamper, missing, extra and malformed bundles must fail verification
(exit 1, every problem named, nothing echoed unmasked); a missing
input is a usage error (exit 2). Synthetic demo data only.
"""

import hashlib
import json
import shutil
import zipfile
from datetime import datetime, timezone

import pytest

from sentinel_nhi import demo, report_bundle

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    data = tmp_path_factory.mktemp("verify-demo-data")
    demo.seed(data)
    out = tmp_path_factory.mktemp("verify-exports")
    result = report_bundle.create_bundle(
        data_dir=data, output_dir=out, make_zip=True, now=NOW)
    return result["bundle_dir"], result["zip_path"]


@pytest.fixture()
def bundle(built, tmp_path):
    source, _ = built
    target = tmp_path / source.name
    shutil.copytree(source, target)
    return target


def test_verify_directory_and_zip_ok(built, bundle):
    _, zip_path = built
    for path in (bundle, zip_path):
        result = report_bundle.verify_bundle(path)
        assert result["ok"] is True, result["problems"]
        assert result["problems"] == []
        assert [entry["name"] for entry in result["checked"]] == list(
            report_bundle.BUNDLE_FILES)
        assert result["manifest"]["data_origin"] == "synthetic_demo"
        assert result["manifest"]["project_id_masked"] == "****1111"
    assert report_bundle.main(["verify", str(bundle)]) == 0
    assert report_bundle.main(["verify", str(zip_path), "--json"]) == 0


def test_verify_tampered_file_fails(bundle, capsys):
    target = bundle / "findings.csv"
    target.write_bytes(target.read_bytes() + b"tampered,row\n")
    result = report_bundle.verify_bundle(bundle)
    assert result["ok"] is False
    assert any("sha256 mismatch: findings.csv" in p for p in result["problems"])
    assert any("size mismatch: findings.csv" in p for p in result["problems"])
    assert report_bundle.main(["verify", str(bundle)]) == 1
    assert "FAILED" in capsys.readouterr().err


def test_verify_missing_and_extra_files_fail(bundle):
    (bundle / "inventory.csv").unlink()
    (bundle / "notes.txt").write_text("extra", encoding="utf-8")
    result = report_bundle.verify_bundle(bundle)
    assert result["ok"] is False
    assert "missing bundle file: inventory.csv" in result["problems"]
    assert "unexpected file in bundle: notes.txt" in result["problems"]


def test_verify_missing_manifest_and_malformed_manifest(bundle):
    (bundle / "evidence-manifest.json").unlink()
    result = report_bundle.verify_bundle(bundle)
    assert result["ok"] is False
    assert "missing bundle file: evidence-manifest.json" in result["problems"]
    assert result["manifest"] is None

    (bundle / "evidence-manifest.json").write_text("{not json", encoding="utf-8")
    result = report_bundle.verify_bundle(bundle)
    assert result["ok"] is False
    assert any("not valid JSON" in p for p in result["problems"])


def test_verify_manifest_hash_table_tamper(bundle):
    path = bundle / "evidence-manifest.json"
    manifest = json.loads(path.read_text())
    manifest["files"]["report.pdf"]["sha256"] = "0" * 64
    del manifest["files"]["findings.csv"]
    manifest["files"]["evil.csv"] = {"sha256": "0" * 64, "size_bytes": 1}
    path.write_text(json.dumps(manifest), encoding="utf-8")
    result = report_bundle.verify_bundle(bundle)
    assert result["ok"] is False
    assert any("sha256 mismatch: report.pdf" in p for p in result["problems"])
    assert "manifest does not list findings.csv" in result["problems"]
    assert "manifest lists unexpected file evil.csv" in result["problems"]


def test_verify_unmasked_account_id_flagged_without_echo(bundle):
    path = bundle / "inventory.csv"
    path.write_bytes(path.read_bytes() + b"123456789012\n")
    result = report_bundle.verify_bundle(bundle)
    assert result["ok"] is False
    assert any("unmasked 12-digit account ID in inventory.csv" in p
               for p in result["problems"])
    assert "123456789012" not in " ".join(result["problems"])


def test_external_checksums_cover_manifest_itself(bundle, tmp_path):
    sums = tmp_path / "bundle.sha256"
    assert report_bundle.main(
        ["checksums", str(bundle), "--output", str(sums)]) == 0
    lines = sums.read_text().splitlines()
    assert [line.split("  ")[1] for line in lines] == list(
        report_bundle.BUNDLE_FILES)
    for line in lines:
        digest, name = line.split("  ")
        assert digest == hashlib.sha256((bundle / name).read_bytes()).hexdigest()
    assert report_bundle.verify_bundle(bundle, sha256sums_path=sums)["ok"]

    # Consistent tamper: change a file AND its manifest entry. Internal
    # verification passes (hashes are not a signature); the separately
    # kept external checksums must catch it.
    target = bundle / "findings.csv"
    target.write_bytes(target.read_bytes() + b"x\n")
    manifest_path = bundle / "evidence-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    body = target.read_bytes()
    manifest["files"]["findings.csv"] = {
        "sha256": hashlib.sha256(body).hexdigest(), "size_bytes": len(body)}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert report_bundle.verify_bundle(bundle)["ok"] is True
    result = report_bundle.verify_bundle(bundle, sha256sums_path=sums)
    assert result["ok"] is False
    assert any("external sha256 mismatch: findings.csv" in p
               for p in result["problems"])
    assert any("external sha256 mismatch: evidence-manifest.json" in p
               for p in result["problems"])
    assert report_bundle.main(
        ["verify", str(bundle), "--sha256sums", str(sums)]) == 1


def test_checksums_refuses_inside_bundle_and_overwrite(bundle, tmp_path):
    assert report_bundle.main(
        ["checksums", str(bundle), "--output", str(bundle / "sums.txt")]) == 2
    assert not (bundle / "sums.txt").exists()
    sums = tmp_path / "sums.txt"
    sums.write_text("keep", encoding="utf-8")
    assert report_bundle.main(
        ["checksums", str(bundle), "--output", str(sums)]) == 1
    assert sums.read_text() == "keep"


def test_verify_zip_tamper_missing_and_duplicate(built, tmp_path):
    _, zip_path = built
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(zip_path) as source, \
            zipfile.ZipFile(tampered, "w") as target:
        for info in source.infolist():
            body = source.read(info.filename)
            if info.filename.endswith("inventory.csv"):
                body += b"tamper\n"
            if info.filename.endswith("findings.csv"):
                continue  # dropped member
            target.writestr(info.filename, body)
        target.writestr("extra.txt", b"extra")
    result = report_bundle.verify_bundle(tampered)
    assert result["ok"] is False
    assert any("sha256 mismatch: inventory.csv" in p for p in result["problems"])
    assert "missing bundle file: findings.csv" in result["problems"]
    assert any("unexpected file in bundle: extra.txt" in p
               for p in result["problems"])


def test_verify_missing_input_is_usage_error(tmp_path, capsys):
    with pytest.raises(report_bundle.BundleError) as excinfo:
        report_bundle.verify_bundle(tmp_path / "nope")
    assert excinfo.value.exit_code == 2
    assert report_bundle.main(["verify", str(tmp_path / "nope")]) == 2
    not_zip = tmp_path / "bundle.txt"
    not_zip.write_text("nope", encoding="utf-8")
    assert report_bundle.main(["verify", str(not_zip)]) == 2
    assert report_bundle.main(
        ["verify", str(tmp_path), "--sha256sums", str(tmp_path / "nope")]) == 2
