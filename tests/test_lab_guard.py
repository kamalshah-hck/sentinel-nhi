"""Lab harnesses live in sentinel_nhi.lab and refuse live AWS by default."""

import importlib
import pkgutil

import pytest

import sentinel_nhi.lab as lab


def test_lab_modules_registered_and_importable():
    modules = {m.name for m in pkgutil.iter_modules(lab.__path__)}
    assert modules == set(lab.LAB_MODULES)
    for name in modules:
        importlib.import_module(f"sentinel_nhi.lab.{name}")


def test_guard_refuses_without_confirmation(monkeypatch):
    monkeypatch.delenv(lab.CONFIRM_ENV, raising=False)
    with pytest.raises(SystemExit, match="Refusing to run"):
        lab.require_live_confirmation([], mutating=True, module="sentinel_nhi.lab.seed_lab")
    with pytest.raises(SystemExit, match="reads from a real AWS"):
        lab.require_live_confirmation([], mutating=False, module="sentinel_nhi.lab.check_engine")


def test_guard_accepts_flag_or_env(monkeypatch):
    monkeypatch.delenv(lab.CONFIRM_ENV, raising=False)
    assert lab.require_live_confirmation([lab.CONFIRM_FLAG], mutating=True) is True
    monkeypatch.setenv(lab.CONFIRM_ENV, "1")
    assert lab.require_live_confirmation([], mutating=True) is True


def test_every_lab_entry_point_refuses_by_default(monkeypatch):
    monkeypatch.delenv(lab.CONFIRM_ENV, raising=False)
    monkeypatch.setattr("sys.argv", ["prog"])
    entry_points = [name for name in lab.LAB_MODULES
                    if name not in ("lambda_probe", "lambda_candidate_replay", "lambda_candidate_families")]
    assert len(entry_points) == 23
    for name in entry_points:
        module = importlib.import_module(f"sentinel_nhi.lab.{name}")
        with pytest.raises(SystemExit, match="Refusing to run"):
            module.main()


def test_old_module_paths_still_import_as_shims():
    from sentinel_nhi import check_operators, seed_lab

    assert len(seed_lab.FIXTURES) == 3
    assert check_operators.CONTEXT_TYPES
    assert seed_lab.main is importlib.import_module("sentinel_nhi.lab.seed_lab").main
