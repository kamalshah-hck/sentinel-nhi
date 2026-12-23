"""Cross-account harness: fake-client lifecycle, no AWS, no secret leaks."""

import json
import re
import os
import shutil
import stat

import pytest

from sentinel_nhi.aws_session import EXTERNAL_ID_ENV
from sentinel_nhi.lab import check_cross_account_lab as harness

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{harness.ROLE_NAME}"
ASSUMED_ARN = (f"arn:aws:sts::{ACCOUNT}:assumed-role/{harness.ROLE_NAME}/"
               "sentinel-nhi-audit")
TEMPLATE = "Parameters:\n  AuditRoleName: {}\n  ExternalId:\n    NoEcho: true\n"


class NoSuchEntity(Exception):
    pass


class AccessDenied(Exception):
    response = {"Error": {"Code": "AccessDenied"}}


class FakeIAM:
    class exceptions:
        NoSuchEntityException = NoSuchEntity

    def __init__(self, *, pre_existing_role=False):
        self.calls = []
        self.role_exists = pre_existing_role
        self.stack_created = False

    def get_role(self, RoleName):
        self.calls.append(("get_role", RoleName))
        assert RoleName == harness.ROLE_NAME
        if not (self.role_exists or self.stack_created):
            raise NoSuchEntity(RoleName)
        return {"Role": {"RoleName": RoleName, "Arn": ROLE_ARN, "Tags": [
            {"Key": "Purpose", "Value": "SentinelNHI-Audit"},
            {"Key": "AccessLevel", "Value": "ReadOnly"}]}}


class FakeCFN:
    def __init__(self, iam, *, pre_existing_status=None, create_statuses=(),
                 delete_statuses=(), fail_create=False):
        self.iam = iam
        self.calls = []
        self.status = pre_existing_status
        self.create_statuses = list(create_statuses)
        self.delete_statuses = list(delete_statuses)
        self.fail_create = fail_create
        self.parameters = {}

    def describe_stacks(self, StackName):
        self.calls.append(("describe_stacks", StackName))
        assert StackName == harness.STACK_NAME
        if self.status is None:
            raise Exception(f"Stack with id {StackName} does not exist")
        if self.create_statuses and self.status == "CREATE_IN_PROGRESS":
            self.status = self.create_statuses.pop(0)
        elif self.delete_statuses and self.status == "DELETE_IN_PROGRESS":
            self.status = self.delete_statuses.pop(0)
            if self.status is None:
                raise Exception(f"Stack with id {StackName} does not exist")
        stack = {"StackName": StackName, "StackStatus": self.status,
                 "Tags": [{"Key": "SentinelNHILab", "Value": harness.LAB_TAG}]}
        if self.status == "CREATE_COMPLETE":
            stack["Outputs"] = [{"OutputKey": "AuditRoleArn",
                                 "OutputValue": ROLE_ARN}]
        return {"Stacks": [stack]}

    def create_stack(self, **kwargs):
        self.calls.append(("create_stack", kwargs["StackName"]))
        assert kwargs["Capabilities"] == ["CAPABILITY_NAMED_IAM"]
        self.parameters = {row["ParameterKey"]: row["ParameterValue"]
                           for row in kwargs["Parameters"]}
        assert self.parameters["AuditorAccountId"] == ACCOUNT
        assert self.parameters["AuditRoleName"] == harness.ROLE_NAME
        assert self.parameters["PermissionMode"] == "CustomScoped"
        assert len(self.parameters["ExternalId"]) >= 16
        if self.fail_create:
            raise RuntimeError("create_stack boom")
        self.status = "CREATE_IN_PROGRESS"
        self.iam.stack_created = True
        return {"StackId": "fake"}

    def delete_stack(self, StackName):
        self.calls.append(("delete_stack", StackName))
        self.status = "DELETE_IN_PROGRESS"
        self.iam.stack_created = False
        return {}


class FakeSTS:
    """Denies wrong/missing External IDs unless told to let one through."""

    def __init__(self, *, allow_wrong=False):
        self.calls = []
        self.allow_wrong = allow_wrong

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        if self.allow_wrong and kwargs.get("ExternalId") == harness.WRONG_EXTERNAL_ID:
            return {"Credentials": {}}
        raise AccessDenied("not authorized")


class FakeAssumedSession:
    def client(self, name, config=None):
        assert name == "sts"

        class _STS:
            def get_caller_identity(self):
                return {"Account": ACCOUNT, "Arn": ASSUMED_ARN}
        return _STS()


def make(tmp_path, *, iam=None, cfn=None, sts=None, cycle_record=None,
         assume_failures=0, environ=None, template=TEMPLATE):
    iam = iam or FakeIAM()
    cfn = cfn or FakeCFN(iam, create_statuses=["CREATE_COMPLETE"],
                         delete_statuses=[None])
    sts = sts or FakeSTS()
    seen = {"assume": [], "cycle": []}

    def assume_fn(role_arn, external_id, region):
        seen["assume"].append((role_arn, external_id, region))
        if len(seen["assume"]) <= assume_failures:
            raise AccessDenied("role not yet assumable")
        return FakeAssumedSession()

    def cycle_fn(role_arn, region, project_id, data_dir):
        seen["cycle"].append((role_arn, region, project_id, data_dir))
        return cycle_record or {
            "status": "complete", "errors": [],
            "steps": {"discovery": {"status": "complete", "identities": 21,
                                    "errors": 0},
                      "activity": {"status": "complete"},
                      "baseline": {"status": "complete"},
                      "webhooks": {"status": "unconfigured"}}}

    external_id_path = tmp_path / "external-id.txt"
    report = harness.run_cross_account_lab(
        cfn, iam, sts, template_body=template, project_id=ACCOUNT,
        external_id_path=external_id_path, region=REGION,
        assume_fn=assume_fn, cycle_fn=cycle_fn,
        environ={} if environ is None else environ,
        sleep_fn=lambda _: None, poll_seconds=0)
    return report, iam, cfn, sts, seen, external_id_path


def test_happy_path_verified_stack_deleted_no_secret_in_report(tmp_path):
    environ = {}
    report, iam, cfn, sts, seen, path = make(tmp_path, environ=environ)
    assert report["status"] == "verified"
    assert report["same_account_simulation"] is True
    assert report["cleanup"]["stack_absent_verified"] is True
    assert report["cleanup"]["external_id_file_removed"] is True
    assert not path.exists()
    assert EXTERNAL_ID_ENV not in environ  # restored
    checks = report["checks"]
    assert checks["wrong_external_id_denied"] == {
        "denied": True, "error_code": "AccessDenied"}
    assert checks["missing_external_id_denied"]["denied"] is True
    assert checks["correct_external_id_assume"]["verified"] is True
    assert checks["scheduler_cycle"]["identities"] == 21
    # The generated secret reached assume/cycle wiring but not the report.
    secret = cfn.parameters["ExternalId"]
    assert seen["assume"][0][1] == secret
    assert secret not in json.dumps(report)
    assert harness.WRONG_EXTERNAL_ID not in json.dumps(report)
    assert ACCOUNT not in json.dumps(report)
    assert [c[0] for c in cfn.calls].count("delete_stack") == 1
    # Wrong/missing attempts carried no correct secret.
    assert all(call.get("ExternalId") != secret for call in sts.calls)


def test_external_id_file_is_0600_during_run(tmp_path):
    modes = []

    def cycle_fn(role_arn, region, project_id, data_dir):
        modes.append(stat.S_IMODE(os.stat(tmp_path / "external-id.txt").st_mode))
        return {"status": "partial", "errors": [{"step": "discovery"}],
                "steps": {"discovery": {"status": "partial", "identities": 5,
                                        "errors": 2}}}

    iam = FakeIAM()
    cfn = FakeCFN(iam, create_statuses=["CREATE_COMPLETE"], delete_statuses=[None])
    report = harness.run_cross_account_lab(
        cfn, iam, FakeSTS(), template_body=TEMPLATE, project_id=ACCOUNT,
        external_id_path=tmp_path / "external-id.txt", region=REGION,
        assume_fn=lambda *args: FakeAssumedSession(), cycle_fn=cycle_fn,
        environ={}, sleep_fn=lambda _: None, poll_seconds=0)
    assert modes == [0o600]
    # A partial cycle (audit-policy scope gaps) still verifies, recorded.
    assert report["status"] == "verified"
    assert report["checks"]["scheduler_cycle"]["status"] == "partial"


def test_pre_existing_stack_refuses_and_deletes_nothing(tmp_path):
    iam = FakeIAM()
    cfn = FakeCFN(iam, pre_existing_status="CREATE_COMPLETE")
    report, *_rest, path = make(tmp_path, iam=iam, cfn=cfn)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0] in ("create_stack", "delete_stack") for c in cfn.calls)
    assert cfn.status == "CREATE_COMPLETE"  # untouched


def test_pre_existing_role_refuses_and_creates_nothing(tmp_path):
    iam = FakeIAM(pre_existing_role=True)
    cfn = FakeCFN(iam)
    report, *_ = make(tmp_path, iam=iam, cfn=cfn)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0] == "create_stack" for c in cfn.calls)


def test_stale_template_refused_before_any_call(tmp_path):
    iam = FakeIAM()
    cfn = FakeCFN(iam)
    report, *_ = make(tmp_path, iam=iam, cfn=cfn,
                      template="RoleName: SentinelNHI-Audit-ReadOnly\n")
    assert report["status"] == "incomplete"
    assert "stale template" in report["error"]
    assert cfn.calls == [] and iam.calls == []


def test_wrong_external_id_allowed_fails_gate_but_deletes_stack(tmp_path):
    report, iam, cfn, *_rest, path = make(tmp_path, sts=FakeSTS(allow_wrong=True))
    assert report["status"] == "incomplete"
    assert "External ID gate failed" in report["error"]
    assert report["checks"]["wrong_external_id_denied"]["denied"] is False
    assert report["cleanup"]["stack_absent_verified"] is True
    assert not path.exists()


def test_create_rollback_still_deletes_stack(tmp_path):
    iam = FakeIAM()
    cfn = FakeCFN(iam, create_statuses=["ROLLBACK_COMPLETE"],
                  delete_statuses=["DELETE_COMPLETE"])
    report, *_rest, path = make(tmp_path, iam=iam, cfn=cfn)
    assert report["status"] == "incomplete"
    assert "ROLLBACK_COMPLETE" in report["error"]
    assert any(c[0] == "delete_stack" for c in cfn.calls)
    assert report["cleanup"]["stack_absent_verified"] is True
    assert not path.exists()


def test_assume_propagation_retries_then_succeeds(tmp_path):
    report, iam, cfn, sts, seen, _path = make(tmp_path, assume_failures=2)
    assert report["status"] == "verified"
    assert report["checks"]["correct_external_id_assume"]["attempts"] == 3


def test_failed_cycle_is_incomplete_but_stack_deleted(tmp_path):
    record = {"status": "failed", "errors": [{"step": "cycle"}],
              "steps": {"discovery": {"status": "failed", "identities": 0,
                                      "errors": 1}}}
    report, iam, cfn, *_rest, path = make(tmp_path, cycle_record=record)
    assert report["status"] == "incomplete"
    assert "did not complete" in report["error"]
    assert report["cleanup"]["stack_absent_verified"] is True
    assert "scheduler_data_dir_kept" in report
    shutil.rmtree(report["scheduler_data_dir_kept"], ignore_errors=True)


def test_delete_failure_keeps_external_id_file(tmp_path):
    iam = FakeIAM()
    cfn = FakeCFN(iam, create_statuses=["CREATE_COMPLETE"],
                  delete_statuses=["DELETE_FAILED"])
    report, *_rest, path = make(tmp_path, iam=iam, cfn=cfn)
    assert report["status"] == "incomplete"
    assert report["cleanup"]["stack_absent_verified"] is False
    assert report["cleanup"]["external_id_file_removed"] is False
    assert path.exists()  # kept for manual revocation; path only in report
    assert cfn.parameters["ExternalId"] not in json.dumps(report)


def test_real_template_resolves_and_has_role_name_parameter():
    path = harness.template_path(environ={})
    body = path.read_text(encoding="utf-8")
    assert "AuditRoleName" in body
    assert "Default: SentinelNHI-Audit-ReadOnly" in body
    assert "RoleName: {Ref: AuditRoleName}" in body
    assert "NoEcho: true" in body


def test_template_env_override_missing_file_fails_closed(tmp_path):
    with pytest.raises(FileNotFoundError):
        harness.template_path(environ={harness.TEMPLATE_ENV: str(tmp_path / "nope.yaml")})


def test_custom_scoped_policy_covers_discovery_reads_cfn_tf_parity():
    # Live Wed 2026-12-23 cross-account cycle: partial, 2 discovery
    # errors -- discovery calls iam:ListInstanceProfiles (global profile
    # listing) and events:ListEventBuses, neither was granted.
    cfn = harness.template_path(environ={}).read_text(encoding="utf-8")
    tf_path = harness.template_path(environ={}).with_name(
        "sentinel-nhi-audit-role.tf")
    tf = tf_path.read_text(encoding="utf-8")
    cfn_actions = set(re.findall(r"-\s+([a-z]+:[A-Za-z]+)\n", cfn))
    tf_actions = set(re.findall(r'"([a-z]+:[A-Za-z]+)"', tf)) - {
        "sts:AssumeRole", "sts:ExternalId"}
    assert cfn_actions == tf_actions
    assert {"iam:ListInstanceProfiles", "events:ListEventBuses"} <= cfn_actions
    # Read-only: every granted action is a read verb.
    assert all(re.match(r"[a-z]+:(List|Get|Describe|Lookup)", a)
               for a in cfn_actions)
