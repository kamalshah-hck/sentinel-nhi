"""Ambient credential mode: SENTINEL_NHI_PROFILE=none -> profile_name=None.

CloudShell, EC2/ECS task roles and assumed cross-account audit roles have
no named local profile; boto3 must resolve the ambient credential chain.
The STS account-match gate stays enforced in every mode.
"""

import pytest

from sentinel_nhi import activity, discovery, paths


def test_profile_resolution_unset_explicit_and_none(monkeypatch):
    monkeypatch.delenv("SENTINEL_NHI_PROFILE", raising=False)
    assert paths.profile() == "sentinel-nhi"  # laptop back-compat default
    assert paths.profile("other") == "other"
    assert paths.profile("none") is None
    assert paths.profile(" None ") is None
    monkeypatch.setenv("SENTINEL_NHI_PROFILE", "none")
    assert paths.profile() is None
    assert paths.profile("other") == "other"  # explicit wins over ambient env
    monkeypatch.setenv("SENTINEL_NHI_PROFILE", "client-audit")
    assert paths.profile() == "client-audit"


class _FakeSTS:
    def __init__(self, account):
        self._account = account

    def get_caller_identity(self):
        return {"Account": self._account}


def _fake_session_factory(captured, account):
    class FakeSession:
        def __init__(self, profile_name=None, region_name=None):
            captured.update(profile_name=profile_name, region_name=region_name)

        def client(self, name, config=None):
            assert name == "sts"
            return _FakeSTS(account)

    return FakeSession


def test_aws_session_ambient_passes_profile_name_none(monkeypatch):
    captured = {}
    monkeypatch.setenv("SENTINEL_NHI_PROFILE", "none")
    monkeypatch.setattr(activity.boto3, "Session",
                        _fake_session_factory(captured, "111111111111"))
    inventory = {"region": "ap-southeast-2", "project_id": "111111111111"}
    session, _config = activity.aws_session(None, inventory)
    assert captured == {"profile_name": None, "region_name": "ap-southeast-2"}
    assert session is not None
    # Config-file spelling ("profile": "none") resolves the same way.
    activity.aws_session("none", inventory)
    assert captured["profile_name"] is None


def test_aws_session_account_mismatch_still_refused_ambient(monkeypatch):
    captured = {}
    monkeypatch.setenv("SENTINEL_NHI_PROFILE", "none")
    monkeypatch.setattr(activity.boto3, "Session",
                        _fake_session_factory(captured, "222222222222"))
    inventory = {"region": "ap-southeast-2", "project_id": "111111111111"}
    with pytest.raises(ValueError, match="different projects"):
        activity.aws_session(None, inventory)
    assert captured["profile_name"] is None


def test_discovery_scan_ambient_and_account_gate(monkeypatch):
    captured = {}
    monkeypatch.setenv("SENTINEL_NHI_PROFILE", "none")
    monkeypatch.setattr(discovery.boto3, "Session",
                        _fake_session_factory(captured, "222222222222"))
    with pytest.raises(ValueError, match="different project"):
        discovery.scan(expected_project="111111111111")
    assert captured["profile_name"] is None
