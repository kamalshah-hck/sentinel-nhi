"""Backup, verify and restore the Sentinel-NHI data directory (NFR-REL-05).

The data directory (``paths.data_dir()``: ``SENTINEL_NHI_DATA`` or
``<project>/data``, ``/data`` in Docker) holds everything stateful:
``inventory.json``, the SQLite stores (``dashboard.sqlite3``,
``activity.sqlite3``, ``baseline-monitor.sqlite3``,
``binding-history.sqlite3``), ``scheduler-status.json`` and lab
evidence JSON. This module archives that directory into a single zip
with a hash manifest, verifies an archive against its manifest, and
restores it safely:

    python -m sentinel_nhi.backup create [--data-dir DIR] [--output FILE.zip]
    python -m sentinel_nhi.backup verify FILE.zip
    python -m sentinel_nhi.backup restore FILE.zip [--data-dir DIR] [--force]

Archive layout: ``manifest.json`` at the zip root plus every data file
under ``data/<relative path>``. The manifest records the creation
time, engine version, a synthetic/live hint from ``inventory.json``
when present (account ID masked to its last four digits), and the
SHA-256 + size of every file.

Consistency: SQLite databases (``.sqlite3``/``.db``/``.sqlite``) are
snapshotted through the sqlite3 online backup API rather than copied
raw, so a database being written by the scheduler still yields a
consistent image; WAL/journal sidecars are therefore excluded, as are
lock files (``scheduler.lock``) and temp files. Cross-file atomicity
is *not* guaranteed: for an exact point-in-time archive, stop the
dashboard/scheduler writers first. Hash verification proves the
archive was not altered or corrupted after creation; it is not a
signature, so anyone who can rewrite the zip can also rewrite the
manifest.

Exit codes: 0 success, 1 verification failed or restore refused
(tampered archive, non-empty target without ``--force``), 2 usage or
I/O error (missing data directory/archive, unreadable zip, output
inside the data directory, ...). No file contents or secrets are
printed.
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
from pathlib import Path, PurePosixPath

from sentinel_nhi import paths

MANIFEST_NAME = "manifest.json"
DATA_PREFIX = "data/"
FORMAT_VERSION = 1
SQLITE_SUFFIXES = {".sqlite3", ".db", ".sqlite"}
# Lock/temp files and SQLite sidecars never belong in an archive: the
# lock is runtime state, and the backup API already folds committed
# WAL/journal content into the database image.
EXCLUDED_SUFFIXES = (".lock", ".tmp", ".temp", "~", "-wal", "-shm", "-journal")
EXCLUDED_NAMES = {".ds_store"}
EXCLUDED_DIRS = {"__pycache__", ".git"}


class BackupError(Exception):
    """A backup/verify/restore failure with a process exit code."""

    def __init__(self, message, exit_code=2):
        super().__init__(message)
        self.exit_code = exit_code


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_excluded(relative):
    name = relative.name.lower()
    if name in EXCLUDED_NAMES:
        return True
    if any(part in EXCLUDED_DIRS for part in relative.parts[:-1]):
        return True
    return name.endswith(EXCLUDED_SUFFIXES)


def _snapshot_hint(data_dir):
    """Synthetic/live hint from inventory.json; never raises, masks IDs."""
    inventory = data_dir / "inventory.json"
    if not inventory.is_file():
        return {"present": False}
    try:
        snapshot = json.loads(inventory.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {"present": True, "readable": False}
    if not isinstance(snapshot, dict):
        return {"present": True, "readable": False}
    hint = {"present": True, "readable": True}
    if "synthetic" in snapshot:
        hint["synthetic"] = bool(snapshot["synthetic"])
    for key in ("data_origin", "collection_status", "collected_at", "region"):
        if isinstance(snapshot.get(key), str):
            hint[key] = snapshot[key]
    project_id = snapshot.get("project_id")
    if isinstance(project_id, str) and len(project_id) >= 4:
        hint["project_id_masked"] = "****" + project_id[-4:]
    return hint


def _engine_version():
    try:
        from sentinel_nhi.engine import ENGINE_VERSION

        return ENGINE_VERSION
    except Exception:  # pragma: no cover - engine import is local and cheap
        return None


def _sqlite_snapshot(source, destination):
    """Consistent copy of a live SQLite database via the backup API."""
    uri = source.resolve().as_uri() + "?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True) as src, \
                sqlite3.connect(destination) as dst:
            src.backup(dst)
    except sqlite3.Error as exc:
        raise BackupError(
            f"could not snapshot SQLite database {source.name}: {exc}") from exc


def create_backup(data_dir, output):
    """Archive ``data_dir`` to ``output``; return the manifest dict."""
    data_dir = Path(data_dir).expanduser()
    output = Path(output).expanduser()
    if not data_dir.is_dir():
        raise BackupError(f"data directory does not exist: {data_dir}")
    data_resolved = data_dir.resolve()
    output_resolved = (output if output.is_absolute()
                       else Path.cwd() / output).resolve()
    if output_resolved == data_resolved or data_resolved in output_resolved.parents:
        raise BackupError(
            "refusing to write the backup inside the data directory "
            f"({data_resolved}); choose an --output outside it")
    if output.exists():
        raise BackupError(f"output already exists, not overwriting: {output}")
    if output.suffix.lower() != ".zip":
        raise BackupError(f"output must end in .zip: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    files, excluded = [], []
    for path in sorted(data_dir.rglob("*")):
        relative = path.relative_to(data_dir)
        if path.is_symlink():
            excluded.append(relative.as_posix() + " (symlink)")
        elif path.is_dir():
            continue
        elif _is_excluded(relative):
            excluded.append(relative.as_posix())
        else:
            files.append((path, relative))

    entries = []
    with tempfile.TemporaryDirectory(prefix="sentinel-nhi-backup-") as staging:
        staging = Path(staging)
        # Stage every file first (SQLite via the backup API) so hashes
        # describe exactly the bytes that land in the zip.
        staged = []
        for index, (path, relative) in enumerate(files):
            target = staging / str(index)
            kind = "file"
            if path.suffix.lower() in SQLITE_SUFFIXES:
                _sqlite_snapshot(path, target)
                kind = "sqlite"
            else:
                shutil.copyfile(path, target)
            staged.append((target, relative))
            entries.append({
                "path": relative.as_posix(),
                "size": target.stat().st_size,
                "sha256": _sha256_file(target),
                "kind": kind,
            })
        manifest = {
            "format_version": FORMAT_VERSION,
            "tool": "sentinel_nhi.backup",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "engine_version": _engine_version(),
            "snapshot": _snapshot_hint(data_dir),
            "file_count": len(entries),
            "total_bytes": sum(entry["size"] for entry in entries),
            "excluded": excluded,
            "files": entries,
        }
        # Write beside the destination, then rename: a failed create
        # never leaves a half-written archive at the output path.
        handle, temp_name = tempfile.mkstemp(
            prefix=output.name + ".", suffix=".tmp", dir=output.parent)
        os.close(handle)
        try:
            with zipfile.ZipFile(temp_name, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    MANIFEST_NAME,
                    json.dumps(manifest, indent=2, sort_keys=True) + "\n")
                for target, relative in staged:
                    archive.write(target, DATA_PREFIX + relative.as_posix())
            os.replace(temp_name, output)
        except BaseException:
            Path(temp_name).unlink(missing_ok=True)
            raise
    return manifest


def _entry_problem(name):
    """Why a zip entry name is unsafe, or None if it is safe."""
    if not name or name.endswith("/"):
        return None  # directory entries carry no data
    if "\\" in name:
        return "backslash in entry name"
    pure = PurePosixPath(name)
    if pure.is_absolute() or name.startswith("/"):
        return "absolute entry path"
    if ".." in pure.parts:
        return "path traversal (..) in entry"
    return None


def _read_manifest(archive, archive_path):
    try:
        raw = archive.read(MANIFEST_NAME)
    except KeyError:
        raise BackupError(
            f"{archive_path} has no {MANIFEST_NAME}; not a Sentinel-NHI backup")
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        raise BackupError(f"cannot read manifest in {archive_path}: {exc}")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BackupError(f"manifest in {archive_path} is not valid JSON: {exc}")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise BackupError(f"manifest in {archive_path} has no file list")
    for entry in manifest["files"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) \
                or not isinstance(entry.get("sha256"), str) \
                or not isinstance(entry.get("size"), int):
            raise BackupError(f"manifest in {archive_path} has a malformed file entry")
        if _entry_problem(DATA_PREFIX + entry["path"]):
            raise BackupError(
                f"manifest in {archive_path} lists an unsafe path: {entry['path']}")
    return manifest


def verify_backup(archive_path):
    """Check an archive against its manifest.

    Returns a result dict: ``ok``, ``manifest``, and sorted lists
    ``missing`` / ``extra`` / ``mismatch`` / ``unsafe`` (relative data
    paths, except ``unsafe`` which holds raw entry names). Raises
    BackupError for a missing/unreadable archive or manifest.
    """
    archive_path = Path(archive_path).expanduser()
    if not archive_path.is_file():
        raise BackupError(f"archive does not exist: {archive_path}")
    try:
        archive = zipfile.ZipFile(archive_path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise BackupError(f"cannot open {archive_path} as a zip: {exc}")
    with archive:
        manifest = _read_manifest(archive, archive_path)
        expected = {entry["path"]: entry for entry in manifest["files"]}
        seen, unsafe, extra = {}, [], []
        for info in archive.infolist():
            name = info.filename
            if name == MANIFEST_NAME or name.endswith("/"):
                continue
            problem = _entry_problem(name)
            if problem:
                unsafe.append(f"{name} ({problem})")
                continue
            if not name.startswith(DATA_PREFIX):
                extra.append(name)
                continue
            relative = name[len(DATA_PREFIX):]
            if relative in seen:
                extra.append(name + " (duplicate entry)")
                continue
            seen[relative] = info
            if relative not in expected:
                extra.append(relative)
        missing = sorted(set(expected) - set(seen))
        mismatch = []
        for relative in sorted(set(expected) & set(seen)):
            entry, info = expected[relative], seen[relative]
            if info.file_size != entry["size"]:
                mismatch.append(f"{relative} (size {info.file_size} != {entry['size']})")
                continue
            digest = hashlib.sha256()
            try:
                with archive.open(info) as handle:
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(chunk)
            except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                mismatch.append(f"{relative} (unreadable: {exc})")
                continue
            if digest.hexdigest() != entry["sha256"]:
                mismatch.append(f"{relative} (sha256 mismatch)")
    result = {
        "ok": not (missing or extra or mismatch or unsafe),
        "manifest": manifest,
        "missing": missing,
        "extra": sorted(extra),
        "mismatch": mismatch,
        "unsafe": sorted(unsafe),
    }
    return result


def restore_backup(archive_path, data_dir, force=False):
    """Verify, then restore ``archive_path`` into ``data_dir``.

    Refuses (exit code 1) a tampered archive or a non-empty target
    without ``force``. Extraction happens in a temp directory beside
    the target; the swap is a rename where possible, falling back to
    copy-in-place for targets that cannot be renamed (e.g. a Docker
    volume mount point at ``/data``).
    """
    archive_path = Path(archive_path).expanduser()
    data_dir = Path(data_dir).expanduser()
    target = (data_dir if data_dir.is_absolute()
              else Path.cwd() / data_dir).resolve()
    if target == Path(target.anchor):
        raise BackupError("refusing to restore over the filesystem root")
    if archive_path.is_file() and target in archive_path.resolve().parents:
        raise BackupError(
            "refusing to restore from an archive inside the target "
            "directory; move the archive out first")
    result = verify_backup(archive_path)
    if not result["ok"]:
        problems = (result["unsafe"] + result["mismatch"]
                    + [f"{p} (missing)" for p in result["missing"]]
                    + [f"{p} (extra)" for p in result["extra"]])
        raise BackupError(
            "archive failed verification, not restoring: "
            + "; ".join(problems), exit_code=1)
    manifest = result["manifest"]
    if target.exists() and not target.is_dir():
        raise BackupError(f"restore target exists and is not a directory: {target}")
    if target.is_dir() and any(target.iterdir()) and not force:
        raise BackupError(
            f"restore target is not empty: {target} "
            "(re-run with --force to replace its contents)", exit_code=1)

    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(
        prefix=".sentinel-nhi-restore-", dir=target.parent))
    try:
        extracted = staging / "data"
        extracted.mkdir()
        with zipfile.ZipFile(archive_path) as archive:
            for entry in manifest["files"]:
                relative = PurePosixPath(entry["path"])
                destination = extracted.joinpath(*relative.parts)
                # Belt and braces: verify already rejected traversal,
                # but never write outside the staging directory.
                if extracted.resolve() not in destination.resolve().parents:
                    raise BackupError(
                        f"unsafe path in archive: {entry['path']}", exit_code=1)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(DATA_PREFIX + entry["path"]) as src, \
                        open(destination, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        _swap_in(extracted, target, staging)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return {"restored": manifest["file_count"], "manifest": manifest,
            "data_dir": str(target)}


def _swap_in(extracted, target, staging):
    if not target.exists():
        os.replace(extracted, target)
        return
    previous = staging / "previous"
    try:
        os.replace(target, previous)
    except OSError:
        # Target cannot be renamed (volume mount point, busy dir):
        # clear it and copy the verified tree in place.
        for child in target.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
        shutil.copytree(extracted, target, dirs_exist_ok=True)
        return
    try:
        os.replace(extracted, target)
    except OSError:
        os.replace(previous, target)  # roll back; nothing was lost
        raise
    shutil.rmtree(previous, ignore_errors=True)


def _default_output():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path.cwd() / f"sentinel-nhi-backup-{stamp}.zip"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m sentinel_nhi.backup",
        description="Backup, verify and restore the Sentinel-NHI data "
                    "directory (inventory, SQLite stores, evidence).")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="archive the data directory")
    create.add_argument("--data-dir", type=Path, default=None,
                        help="default: SENTINEL_NHI_DATA or <project>/data")
    create.add_argument("--output", type=Path, default=None,
                        help="default: ./sentinel-nhi-backup-<UTC timestamp>.zip")

    verify = sub.add_parser("verify", help="check an archive against its manifest")
    verify.add_argument("archive", type=Path)

    restore = sub.add_parser("restore", help="verify, then restore an archive")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--data-dir", type=Path, default=None,
                         help="default: SENTINEL_NHI_DATA or <project>/data")
    restore.add_argument("--force", action="store_true",
                         help="replace the contents of a non-empty target")

    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            data_dir = args.data_dir or paths.data_dir()
            output = args.output or _default_output()
            manifest = create_backup(data_dir, output)
            snapshot = manifest["snapshot"]
            origin = ("synthetic" if snapshot.get("synthetic")
                      else "live/unknown" if snapshot.get("present")
                      else "no inventory.json")
            print(f"backup written: {output}")
            print(f"files: {manifest['file_count']}  "
                  f"bytes: {manifest['total_bytes']}  "
                  f"excluded: {len(manifest['excluded'])}  "
                  f"snapshot: {origin}")
            if manifest["file_count"] == 0:
                print("warning: data directory held no files to back up",
                      file=sys.stderr)
            return 0
        if args.command == "verify":
            result = verify_backup(args.archive)
            manifest = result["manifest"]
            print(f"archive: {args.archive}")
            print(f"created_at: {manifest.get('created_at')}  "
                  f"engine_version: {manifest.get('engine_version')}  "
                  f"files: {manifest.get('file_count')}")
            for label in ("unsafe", "mismatch", "missing", "extra"):
                for problem in result[label]:
                    print(f"{label}: {problem}")
            print("verify: OK" if result["ok"] else "verify: FAILED")
            return 0 if result["ok"] else 1
        data_dir = args.data_dir or paths.data_dir()
        outcome = restore_backup(args.archive, data_dir, force=args.force)
        print(f"restored {outcome['restored']} file(s) to {outcome['data_dir']}")
        return 0
    except BackupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
