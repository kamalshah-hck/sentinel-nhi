"""Stage 1 (sprint 5): scheduler --regions + built-in assume-role.

Fakes only. The External ID must come from the environment only and
must never appear in status files, error text, or printed output.
"""

import json
from datetime import datetime, timezone

import pytest

from sentinel_nhi import scheduler
from sentinel_nhi.aws_session import (
    EXTERNAL_ID_ENV, SessionFactory, mask_role_arn, redact_external_id,
    validate_role_arn,
)
from sentinel_nhi.scheduler import Dependencies, SchedulerConfig, parse_regions, run_once

ROLE = "arn:aws:iam::222222222222:role/SentinelNHIAuditReadOnly"
SECRET = "ext-id-super-secret-value-1234"


class FakeSTS:
    def __init__(self, calls, fail_with=None):
        self.calls = calls
        self.fail_with = fail_with

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail_with:
            raise RuntimeError(self.fail_with)
        return {"Credentials": {"AccessKeyId": "AKIAFAKE",
                                "SecretAccessKey": "fake-secret",
                                "SessionToken": "fake-token"}}


class FakeSession:
    def __init__(self, calls, fail_with=None, **kwargs):
        self.calls = calls
        self.fail_with = fail_with
        self.kwargs = kwargs

    def client(self, name, config=None):
        assert name == "sts"
        return FakeSTS(self.calls, self.fail_with)


class FakeBoto3:
    def __init__(self, fail_with=None):
        self.assume_calls = []
        self.sessions = []
        self.fail_with = fail_with

    def Session(self, **kwargs):  # noqa: N802 - boto3 API shape
        session = FakeSession(self.assume_calls, self.fail_with, **kwargs)
        self.sessions.append(session)
        return session


def test_validate_role_arn():
    assert validate_role_arn(f"  {ROLE} ") == ROLE
    assert validate_role_arn(None) is None
    for bad in ("", "222222222222", "arn:aws:iam::222222222222:user/x",
                "arn:aws:iam::123:role/x", "role/Sentinel"):
        with pytest.raises(ValueError):
            validate_role_arn(bad)


def test_assume_role_uses_env_external_id_and_reuses_credentials():
    fake = FakeBoto3()
    factory = SessionFactory("none", ROLE, boto3_module=fake,
                             environ={EXTERNAL_ID_ENV: SECRET})
    first = factory("ap-southeast-2")
    second = factory("eu-west-1")
    assert len(fake.assume_calls) == 1  # assumed once, reused per Region
    call = fake.assume_calls[0]
    assert call["RoleArn"] == ROLE
    assert call["ExternalId"] == SECRET
    assert call["RoleSessionName"] == "sentinel-nhi-audit"
    assert first.kwargs["aws_session_token"] == "fake-token"
    assert second.kwargs["region_name"] == "eu-west-1"
    assert second.kwargs["aws_access_key_id"] == "AKIAFAKE"


def test_assume_role_without_env_sends_no_external_id():
    fake = FakeBoto3()
    SessionFactory("none", ROLE, boto3_module=fake, environ={})("us-east-1")
    assert "ExternalId" not in fake.assume_calls[0]


def test_no_role_means_plain_profile_session():
    fake = FakeBoto3()
    session = SessionFactory("none", None, boto3_module=fake,
                             environ={EXTERNAL_ID_ENV: SECRET})("us-east-1")
    assert fake.assume_calls == []
    assert session.kwargs == {"profile_name": None, "region_name": "us-east-1"}


def test_external_id_redacted_from_assume_errors():
    fake = FakeBoto3(fail_with=f"denied for external id {SECRET} oops")
    factory = SessionFactory("none", ROLE, boto3_module=fake,
                             environ={EXTERNAL_ID_ENV: SECRET})
    with pytest.raises(RuntimeError) as caught:
        factory("us-east-1")
    assert SECRET not in str(caught.value)
    assert "[external-id-redacted]" in str(caught.value)
    assert redact_external_id(f"x{SECRET}y", {EXTERNAL_ID_ENV: SECRET}) == \
        "x[external-id-redacted]y"


def test_mask_role_arn():
    assert mask_role_arn(ROLE) == "arn:aws:iam::****2222:role/SentinelNHIAuditReadOnly"
    assert mask_role_arn(None) is None


def test_parse_regions():
    assert parse_regions(None) is None
    assert parse_regions("ap-southeast-2, eu-west-1,ap-southeast-2") == \
        ["ap-southeast-2", "eu-west-1"]
    assert parse_regions(["us-east-1"], region="us-east-1") == ["us-east-1"]
    with pytest.raises(ValueError):
        parse_regions("not a region!")
    with pytest.raises(ValueError):
        parse_regions("eu-west-1", region="us-east-1")
    with pytest.raises(ValueError):
        parse_regions(" , ")


def _deps(calls, scan_error=None):
    def scan(**kwargs):
        calls.append(("scan", kwargs))
        if scan_error:
            raise RuntimeError(scan_error)
        return {"collection_status": "complete", "identities": [], "errors": []}
    return Dependencies(
        scan=scan,
        save_inventory=lambda path, snap: calls.append(("save", path)),
        import_history=lambda *a, **kw: calls.append(("activity", a, kw)) or
        {"accepted": 0, "duplicates": 0, "quarantined": 0,
         "outside_scope": 0, "matched_roles": 0},
        record_scan=lambda db, snap, **kw: {"state": "checked", "scan_version": "v1",
                                            "checks": []},
        flush_webhooks=lambda directory: {"status": "unconfigured"},
        now=lambda: datetime(2026, 12, 23, tzinfo=timezone.utc),
        monotonic=lambda: 0.0,
    )


def test_scheduler_cycle_passes_regions_and_role_masked_in_status(tmp_path, monkeypatch):
    monkeypatch.setenv(EXTERNAL_ID_ENV, SECRET)
    calls = []
    config = SchedulerConfig(profile="none", data_dir=tmp_path,
                             regions="ap-southeast-2,eu-west-1",
                             assume_role_arn=ROLE)
    record = run_once(config, _deps(calls))
    assert record["status"] == "complete"
    scan_kwargs = calls[0][1]
    assert scan_kwargs["regions"] == ["ap-southeast-2", "eu-west-1"]
    assert scan_kwargs["assume_role_arn"] == ROLE
    activity = [c for c in calls if c[0] == "activity"][0]
    assert activity[2] == {"assume_role_arn": ROLE}
    assert record["regions"] == ["ap-southeast-2", "eu-west-1"]
    assert record["assume_role_arn"] == "arn:aws:iam::****2222:role/SentinelNHIAuditReadOnly"
    on_disk = (tmp_path / "scheduler-status.json").read_text()
    assert SECRET not in on_disk and SECRET not in json.dumps(record)
    assert "222222222222" not in on_disk


def test_scheduler_error_text_never_contains_external_id(tmp_path, monkeypatch):
    monkeypatch.setenv(EXTERNAL_ID_ENV, SECRET)
    config = SchedulerConfig(profile="none", data_dir=tmp_path, assume_role_arn=ROLE)
    record = run_once(config, _deps([], scan_error=f"boom {SECRET}"))
    assert record["status"] == "failed"
    assert SECRET not in json.dumps(record)
    assert SECRET not in (tmp_path / "scheduler-status.json").read_text()


def test_scheduler_config_rejects_bad_role_and_regions(tmp_path):
    with pytest.raises(ValueError):
        SchedulerConfig(data_dir=tmp_path, assume_role_arn="not-an-arn")
    with pytest.raises(ValueError):
        SchedulerConfig(data_dir=tmp_path, regions="eu-west-1", region="us-east-1")


def test_scheduler_cli_help_documents_env_only_external_id(capsys):
    with pytest.raises(SystemExit):
        scheduler.main(["--help"])
    out = capsys.readouterr().out
    assert "--regions" in out and "--assume-role-arn" in out
    assert EXTERNAL_ID_ENV in out
