#!/usr/bin/env python3
"""Backup/restore drill: synthetic demo end to end, zero AWS calls.

Exercises NFR-REL-05 the way an operator would after losing the data
directory, entirely on labelled synthetic demo data in a throwaway
directory:

    python scripts/backup_restore_drill.py [--work-dir DIR] [--keep] [--json]

Steps: seed the synthetic demo, add a lock/temp file (must be excluded)
and a nested evidence file, build a report bundle, back up with
``sentinel_nhi.backup``, verify the archive, prove a tampered copy fails
verification and is refused on restore, restore into a fresh directory,
check every restored file's SHA-256 against the backup manifest, check
SQLite integrity and per-table row counts against the source, then
regenerate the report bundle from the restored data and compare
identity/finding counts, snapshot hash and CSV hashes with the
pre-backup bundle.

Exit codes: 0 drill passed, 1 a drill check failed, 2 usage or I/O
error (including a non-empty --work-dir, which is never clobbered).
Output is masked: counts and the masked project ID only, no file
contents, no full account ID, no absolute paths. A temporary work
directory is removed afterwards unless --keep; an explicit --work-dir
is always kept for inspection.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

# Fixed clock so the before/after bundles are directly comparable.
FIXED_NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)
BUNDLE_NAME = "drill-bundle"
NOTE_NAME = "evidence/drill-note.json"


class DrillError(Exception):
    """A drill failure with a process exit code (1 check, 2 usage/IO)."""

    def __init__(self, message, exit_code=1):
        super().__init__(message)
        self.exit_code = exit_code


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sqlite_state(path):
    """Integrity result plus {table: row count} for one database."""
    uri = path.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        tables = [row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        counts = {table: conn.execute(
            f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            for table in tables}
    return integrity, counts


def _tampered_copy(archive, destination):
    """Copy the archive with one data file altered at the same length."""
    with zipfile.ZipFile(archive) as src, \
            zipfile.ZipFile(destination, "w") as dst:
        for info in src.infolist():
            payload = src.read(info.filename)
            if info.filename == "data/" + NOTE_NAME:
                payload = payload.replace(b"synthetic", b"tampered!")
                assert len(payload) == info.file_size
            dst.writestr(info.filename, payload)


def run_drill(work_dir=None, keep=False):
    """Run the drill; return the masked summary dict.

    Raises DrillError (exit 1) if any check fails, DrillError (exit 2)
    for usage/I/O problems. ``work_dir`` must not exist or be empty.
    """
    temporary = work_dir is None
    if temporary:
        root = Path(tempfile.mkdtemp(prefix="sentinel-nhi-drill-"))
    else:
        root = Path(work_dir).expanduser()
        if root.exists() and (not root.is_dir() or any(root.iterdir())):
            raise DrillError(
                f"--work-dir {root.name} exists and is not an empty "
                "directory; refusing to clobber it", exit_code=2)
        root.mkdir(parents=True, exist_ok=True)
    try:
        return _run(root)
    finally:
        if temporary and not keep:
            shutil.rmtree(root, ignore_errors=True)


def _run(root):
    source = root / "data-source"
    restored = root / "data-restored"
    archive = root / "backup.zip"
    # Data paths are resolved at import time in several sentinel_nhi
    # modules; point them at the drill source before importing, unless
    # the package is already loaded (tests), in which case every call
    # below passes explicit directories and never touches the default.
    if "sentinel_nhi" not in sys.modules:
        os.environ["SENTINEL_NHI_DATA"] = str(source)
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from sentinel_nhi import backup, demo, report_bundle

    checks = []

    def check(name, condition, detail=""):
        checks.append({"name": name, "ok": bool(condition), "detail": detail})
        if not condition:
            raise DrillError(f"check failed: {name} {detail}".strip())
        return condition

    try:
        # 1. Synthetic source data (labelled demo, fake account).
        manifest = demo.seed(source, now=FIXED_NOW)
        (source / "scheduler.lock").write_text("", encoding="utf-8")
        (source / "stale.tmp").write_text("junk", encoding="utf-8")
        note = source / NOTE_NAME
        note.parent.mkdir(parents=True, exist_ok=True)
        note.write_text(json.dumps(
            {"synthetic": True, "purpose": "backup/restore drill"}) + "\n",
            encoding="utf-8")
        check("seed synthetic demo", manifest["synthetic"] is True
              and manifest["data_origin"] == "synthetic_demo",
              f"identities={len(manifest['identities'])} "
              f"open_findings={manifest['open_findings']}")

        # 2. Pre-backup report bundle (the counts restore must reproduce).
        before = report_bundle.create_bundle(
            data_dir=source, output_dir=root / "bundle-before",
            name=BUNDLE_NAME, now=FIXED_NOW)["manifest"]

        # 3. Backup + verify.
        backup_manifest = backup.create_backup(source, archive)
        check("backup excludes lock/temp files",
              {"scheduler.lock", "stale.tmp"}
              <= set(backup_manifest["excluded"]),
              f"excluded={sorted(backup_manifest['excluded'])}")
        check("backup manifest labels synthetic snapshot",
              backup_manifest["snapshot"].get("synthetic") is True)
        result = backup.verify_backup(archive)
        check("archive verifies against manifest", result["ok"],
              f"files={backup_manifest['file_count']} "
              f"bytes={backup_manifest['total_bytes']}")

        # 4. Tamper evidence: altered copy must fail verify and restore.
        tampered = root / "tampered.zip"
        _tampered_copy(archive, tampered)
        tamper_result = backup.verify_backup(tampered)
        check("tampered archive fails verification",
              not tamper_result["ok"]
              and any(NOTE_NAME in p for p in tamper_result["mismatch"]),
              f"mismatch={tamper_result['mismatch']}")
        try:
            backup.restore_backup(tampered, root / "tamper-target")
        except backup.BackupError as exc:
            check("tampered archive refused on restore",
                  exc.exit_code == 1
                  and not (root / "tamper-target").exists())
        else:
            check("tampered archive refused on restore", False,
                  "restore unexpectedly succeeded")

        # 5. Restore into a fresh directory; hashes must match manifest.
        outcome = backup.restore_backup(archive, restored)
        entries = {entry["path"]: entry
                   for entry in backup_manifest["files"]}
        restored_files = {path.relative_to(restored).as_posix()
                          for path in restored.rglob("*") if path.is_file()}
        check("restored file set matches manifest",
              restored_files == set(entries)
              and outcome["restored"] == len(entries),
              f"restored={outcome['restored']}")
        mismatched = [name for name, entry in entries.items()
                      if _sha256_file(restored / name) != entry["sha256"]
                      or (restored / name).stat().st_size != entry["size"]]
        check("restored SHA-256 hashes match manifest", not mismatched,
              f"verified={len(entries) - len(mismatched)}/{len(entries)}")
        check("excluded files not restored",
              not (restored / "scheduler.lock").exists()
              and not (restored / "stale.tmp").exists())

        # 6. SQLite integrity + row counts, source vs restored.
        sqlite_files = [name for name in entries
                        if Path(name).suffix.lower() in backup.SQLITE_SUFFIXES]
        row_counts = {}
        for name in sqlite_files:
            src_integrity, src_counts = _sqlite_state(source / name)
            dst_integrity, dst_counts = _sqlite_state(restored / name)
            check(f"sqlite integrity {name}",
                  src_integrity == dst_integrity == "ok")
            check(f"sqlite row counts {name}", src_counts == dst_counts,
                  f"tables={len(dst_counts)} "
                  f"rows={sum(dst_counts.values())}")
            row_counts[name] = dst_counts

        # 7. Regenerate the bundle from restored data; compare counts.
        after = report_bundle.create_bundle(
            data_dir=restored, output_dir=root / "bundle-after",
            name=BUNDLE_NAME, now=FIXED_NOW)["manifest"]
        check("bundle identity counts match",
              after["identities"] == before["identities"],
              f"identities={after['identities']['total']}")
        check("bundle finding counts match",
              after["findings"] == before["findings"],
              f"findings={after['findings']['total']} "
              f"by_severity={after['findings']['by_severity']}")
        check("bundle snapshot hash matches",
              after["snapshot"]["sha256"] == before["snapshot"]["sha256"]
              and after["snapshot"]["scan_version"]
              == before["snapshot"]["scan_version"])
        csv_names = ("inventory.csv", "findings.csv")
        check("bundle CSV hashes match",
              all(after["files"][name]["sha256"]
                  == before["files"][name]["sha256"] for name in csv_names))
        check("bundle origin stays synthetic",
              after["data_origin"] == "synthetic_demo"
              and after["synthetic"] is True)
    except backup.BackupError as exc:
        raise DrillError(f"backup error: {exc}",
                         exit_code=exc.exit_code) from exc
    except report_bundle.BundleError as exc:
        raise DrillError(f"report bundle error: {exc}",
                         exit_code=exc.exit_code) from exc
    except OSError as exc:
        raise DrillError(f"I/O error: {exc}", exit_code=2) from exc

    return {
        "ok": True,
        "synthetic": True,
        "data_origin": "synthetic_demo",
        "project_id_masked": backup_manifest["snapshot"].get(
            "project_id_masked"),
        "identities": before["identities"]["total"],
        "findings_before": before["findings"]["total"],
        "findings_after": after["findings"]["total"],
        "files_backed_up": backup_manifest["file_count"],
        "archive_bytes": archive.stat().st_size,
        "excluded": sorted(backup_manifest["excluded"]),
        "sqlite_files": sqlite_files,
        "sqlite_rows": {name: sum(counts.values())
                        for name, counts in row_counts.items()},
        "checks": checks,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Backup/restore drill on synthetic demo data "
                    "(zero AWS calls).")
    parser.add_argument("--work-dir", type=Path, default=None,
                        help="empty/nonexistent directory to run in and "
                             "keep (default: throwaway temp directory)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary work directory")
    parser.add_argument("--json", action="store_true",
                        help="print the masked summary as JSON")
    args = parser.parse_args(argv)
    try:
        summary = run_drill(work_dir=args.work_dir, keep=args.keep)
    except DrillError as exc:
        print(f"FAIL backup/restore drill: {exc}", file=sys.stderr)
        return exc.exit_code
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print("SYNTHETIC DEMO DATA drill (generated fixture, "
              "not live AWS evidence)")
        for entry in summary["checks"]:
            print(f"  ok {entry['name']}"
                  + (f" ({entry['detail']})" if entry["detail"] else ""))
        print(f"  project {summary['project_id_masked']}  "
              f"identities {summary['identities']}  "
              f"findings {summary['findings_before']} -> "
              f"{summary['findings_after']}  "
              f"files backed up {summary['files_backed_up']}  "
              f"archive {summary['archive_bytes']} bytes")
        print(f"PASS backup/restore drill "
              f"({len(summary['checks'])} checks, synthetic demo, "
              "zero AWS calls)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
