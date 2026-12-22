"""Backup/restore (NFR-REL-05): round-trip, tamper, traversal, SQLite."""

import hashlib
import json
import sqlite3
import zipfile

import pytest

from sentinel_nhi import backup


def make_data(tmp_path):
    data = tmp_path / "data"
    (data / "evidence").mkdir(parents=True)
    (data / "inventory.json").write_text(json.dumps({
        "project_id": "111111111111", "region": "ap-southeast-2",
        "synthetic": True, "data_origin": "synthetic_demo",
        "collection_status": "complete",
        "collected_at": "2026-12-22T00:00:00+00:00", "identities": [],
    }), encoding="utf-8")
    (data / "scheduler-status.json").write_text('{"status": "complete"}')
    (data / "evidence" / "drift.json").write_text('{"events": []}')
    (data / "scheduler.lock").write_text("")
    (data / "stale.tmp").write_text("junk")
    return data


def rewrite_zip(source, destination, mutate):
    """Copy a zip, applying mutate(name, bytes) -> bytes | None (drop)."""
    with zipfile.ZipFile(source) as src, \
            zipfile.ZipFile(destination, "w") as dst:
        for info in src.infolist():
            payload = mutate(info.filename, src.read(info.filename))
            if payload is not None:
                dst.writestr(info.filename, payload)


def test_round_trip_and_manifest(tmp_path):
    data = make_data(tmp_path)
    archive = tmp_path / "backup.zip"
    manifest = backup.create_backup(data, archive)

    assert manifest["file_count"] == 3
    assert manifest["total_bytes"] == sum(f["size"] for f in manifest["files"])
    assert manifest["engine_version"]
    assert manifest["created_at"]
    assert manifest["snapshot"]["synthetic"] is True
    assert manifest["snapshot"]["project_id_masked"] == "****1111"
    assert "111111111111" not in json.dumps(manifest)
    assert set(manifest["excluded"]) == {"scheduler.lock", "stale.tmp"}
    for entry in manifest["files"]:
        payload = (data / entry["path"]).read_bytes()
        assert entry["size"] == len(payload)
        assert entry["sha256"] == hashlib.sha256(payload).hexdigest()

    result = backup.verify_backup(archive)
    assert result["ok"] and result["missing"] == result["extra"] == []

    target = tmp_path / "restored"
    outcome = backup.restore_backup(archive, target)
    assert outcome["restored"] == 3
    assert (target / "inventory.json").read_bytes() == \
        (data / "inventory.json").read_bytes()
    assert (target / "evidence" / "drift.json").exists()
    assert not (target / "scheduler.lock").exists()


def test_create_refuses_output_inside_data_dir(tmp_path):
    data = make_data(tmp_path)
    with pytest.raises(backup.BackupError, match="inside the data directory"):
        backup.create_backup(data, data / "backup.zip")
    with pytest.raises(backup.BackupError, match="does not exist"):
        backup.create_backup(tmp_path / "nope", tmp_path / "b.zip")


def test_tampered_file_fails_verify_and_restore(tmp_path):
    data = make_data(tmp_path)
    archive = tmp_path / "backup.zip"
    backup.create_backup(data, archive)
    tampered = tmp_path / "tampered.zip"
    rewrite_zip(archive, tampered, lambda name, payload:
                payload.replace(b"complete", b"tampered!")
                if name == "data/scheduler-status.json" else payload)

    result = backup.verify_backup(tampered)
    assert not result["ok"]
    assert any("scheduler-status.json" in p for p in result["mismatch"])
    assert backup.main(["verify", str(tampered)]) == 1
    with pytest.raises(backup.BackupError, match="failed verification") as exc:
        backup.restore_backup(tampered, tmp_path / "restored")
    assert exc.value.exit_code == 1
    assert not (tmp_path / "restored").exists()


def test_missing_and_extra_entries_reported(tmp_path):
    data = make_data(tmp_path)
    archive = tmp_path / "backup.zip"
    backup.create_backup(data, archive)
    broken = tmp_path / "broken.zip"
    rewrite_zip(archive, broken, lambda name, payload:
                None if name == "data/evidence/drift.json" else payload)
    with zipfile.ZipFile(broken, "a") as zf:
        zf.writestr("data/sneaky.json", "{}")
    result = backup.verify_backup(broken)
    assert not result["ok"]
    assert result["missing"] == ["evidence/drift.json"]
    assert result["extra"] == ["sneaky.json"]


def test_traversal_entry_rejected(tmp_path):
    data = make_data(tmp_path)
    archive = tmp_path / "backup.zip"
    backup.create_backup(data, archive)
    evil = tmp_path / "evil.zip"
    rewrite_zip(archive, evil, lambda name, payload: payload)
    with zipfile.ZipFile(evil, "a") as zf:
        zf.writestr("../escape.txt", "pwned")
        zf.writestr("/absolute.txt", "pwned")
    result = backup.verify_backup(evil)
    assert not result["ok"] and len(result["unsafe"]) == 2
    with pytest.raises(backup.BackupError, match="failed verification"):
        backup.restore_backup(evil, tmp_path / "restored")
    assert not (tmp_path / "escape.txt").exists()


def test_overwrite_refusal_then_force(tmp_path):
    data = make_data(tmp_path)
    archive = tmp_path / "backup.zip"
    backup.create_backup(data, archive)
    target = tmp_path / "live"
    target.mkdir()
    (target / "inventory.json").write_text('{"old": true}')
    (target / "leftover.json").write_text("{}")

    with pytest.raises(backup.BackupError, match="--force") as exc:
        backup.restore_backup(archive, target)
    assert exc.value.exit_code == 1
    assert json.loads((target / "inventory.json").read_text()) == {"old": True}

    backup.restore_backup(archive, target, force=True)
    assert json.loads((target / "inventory.json").read_text())["synthetic"]
    assert not (target / "leftover.json").exists()


def test_sqlite_backup_consistency(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    db = data / "activity.sqlite3"
    with sqlite3.connect(db) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE events (id INTEGER, kind TEXT)")
        conn.executemany("INSERT INTO events VALUES (?, ?)",
                         [(1, "assumed"), (2, "drift")])
    # Leave the WAL sidecar in place; it must be excluded, not copied raw.
    archive = tmp_path / "backup.zip"
    manifest = backup.create_backup(data, archive)
    assert manifest["files"][0]["kind"] == "sqlite"
    assert all(not f["path"].endswith(("-wal", "-shm"))
               for f in manifest["files"])

    target = tmp_path / "restored"
    backup.restore_backup(archive, target)
    with sqlite3.connect(target / "activity.sqlite3") as conn:
        rows = conn.execute("SELECT kind FROM events ORDER BY id").fetchall()
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert rows == [("assumed",), ("drift",)]


def test_cli_create_verify_restore_exit_codes(tmp_path, capsys):
    data = make_data(tmp_path)
    archive = tmp_path / "cli.zip"
    assert backup.main(["create", "--data-dir", str(data),
                        "--output", str(archive)]) == 0
    assert backup.main(["verify", str(archive)]) == 0
    assert "verify: OK" in capsys.readouterr().out
    target = tmp_path / "cli-restored"
    assert backup.main(["restore", str(archive),
                        "--data-dir", str(target)]) == 0
    assert (target / "inventory.json").exists()
    # Refusals and I/O errors carry distinct exit codes.
    assert backup.main(["restore", str(archive),
                        "--data-dir", str(target)]) == 1
    assert backup.main(["verify", str(tmp_path / "missing.zip")]) == 2
    not_a_backup = tmp_path / "plain.zip"
    with zipfile.ZipFile(not_a_backup, "w") as zf:
        zf.writestr("hello.txt", "hi")
    assert backup.main(["verify", str(not_a_backup)]) == 2
