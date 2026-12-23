"""Backup/restore drill script (NFR-REL-05 exercise, synthetic only)."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "backup_restore_drill", ROOT / "scripts" / "backup_restore_drill.py")
drill = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(drill)


def test_drill_round_trip_counts_and_hashes(tmp_path):
    summary = drill.run_drill(work_dir=tmp_path / "drill")
    assert summary["ok"] is True
    assert summary["synthetic"] is True
    assert summary["data_origin"] == "synthetic_demo"
    assert summary["project_id_masked"] == "****1111"
    assert summary["identities"] == 5
    assert summary["findings_before"] == summary["findings_after"] == 6
    assert summary["files_backed_up"] == 6
    assert summary["excluded"] == ["scheduler.lock", "stale.tmp"]
    assert set(summary["sqlite_files"]) == {
        "activity.sqlite3", "baseline-monitor.sqlite3"}
    assert all(rows > 0 for rows in summary["sqlite_rows"].values())
    assert len(summary["checks"]) == 18
    assert all(entry["ok"] for entry in summary["checks"])
    # Artifacts kept for inspection under an explicit work dir.
    assert (tmp_path / "drill" / "backup.zip").is_file()
    assert (tmp_path / "drill" / "data-restored" / "inventory.json").is_file()
    assert not (tmp_path / "drill" / "tamper-target").exists()


def test_drill_main_exit_zero_and_masked_output(tmp_path, capsys):
    assert drill.main(["--work-dir", str(tmp_path / "drill")]) == 0
    out = capsys.readouterr().out
    assert "PASS backup/restore drill" in out
    assert "****1111" in out
    assert "111111111111" not in out
    assert str(tmp_path) not in out


def test_drill_refuses_nonempty_work_dir(tmp_path, capsys):
    work = tmp_path / "occupied"
    work.mkdir()
    (work / "keep.txt").write_text("keep", encoding="utf-8")
    assert drill.main(["--work-dir", str(work)]) == 2
    assert "refusing to clobber" in capsys.readouterr().err
    assert (work / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_drill_script_standalone_passes():
    # The script points SENTINEL_NHI_DATA at its own throwaway directory
    # before importing sentinel_nhi, so the conftest data directory is
    # never touched by the subprocess.
    env = {**os.environ}
    env.pop("SENTINEL_NHI_PROJECT_ID", None)
    result = subprocess.run(
        [sys.executable, "scripts/backup_restore_drill.py"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS backup/restore drill" in result.stdout
    assert "synthetic" in result.stdout.lower()
