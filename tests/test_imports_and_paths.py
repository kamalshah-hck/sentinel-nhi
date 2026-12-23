"""Every module imports locally; runtime config comes from the environment."""

import importlib
import os
import pkgutil

import pytest

import sentinel_nhi
from sentinel_nhi import paths


def test_all_modules_import_without_aws_config():
    assert "AWS_REGION" not in os.environ  # lambda_probe must not need it
    modules = [m.name for m in pkgutil.iter_modules(sentinel_nhi.__path__)]
    assert len(modules) >= 56
    for name in modules:
        importlib.import_module(f"sentinel_nhi.{name}")


def test_data_dir_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_NHI_DATA", str(tmp_path / "elsewhere"))
    assert paths.data_dir() == tmp_path / "elsewhere"


def test_project_id_requires_explicit_value(monkeypatch):
    monkeypatch.delenv("SENTINEL_NHI_PROJECT_ID", raising=False)
    with pytest.raises(ValueError, match="SENTINEL_NHI_PROJECT_ID"):
        paths.project_id()
    assert paths.project_id("111111111111") == "111111111111"
    monkeypatch.setenv("SENTINEL_NHI_PROJECT_ID", "222222222222")
    assert paths.project_id() == "222222222222"
    with pytest.raises(ValueError):
        paths.project_id("not-an-account")


def test_profile_and_region_defaults_and_overrides(monkeypatch):
    monkeypatch.delenv("SENTINEL_NHI_PROFILE", raising=False)
    monkeypatch.delenv("SENTINEL_NHI_REGION", raising=False)
    assert paths.profile() == "sentinel-nhi"
    assert paths.region() == "ap-southeast-2"
    assert paths.profile("other") == "other"
    assert paths.region("eu-west-1") == "eu-west-1"


def test_package_version_is_single_sourced():
    from sentinel_nhi.main import app
    assert sentinel_nhi.__version__ == "0.2.0"
    assert app.version == sentinel_nhi.__version__
