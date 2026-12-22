"""T4 legacy fixture harness: fake-client lifecycle tests, no AWS."""

import json

from sentinel_nhi.lab import check_legacy_lab as harness

ACCOUNT = "111111111111"
ARN = f"arn:aws:iam::{ACCOUNT}:user/sentinel-nhi-lab/{harness.USER_NAME}"
SECRET = "fake-secret-that-must-never-appear"
KEY_ID = "AKIAFAKEEXAMPLEWXYZ"
POLICY = {"Version": "2012-10-17", "Statement": [
    {"Sid": "ReadTestObjects", "Effect": "Allow", "Action": "s3:GetObject",
     "Resource": "arn:aws:s3:::example/examples/*"}]}


class NoSuchEntity(Exception):
    pass


class FakeIAM:
    class exceptions:
        NoSuchEntityException = NoSuchEntity

    def __init__(self, *, pre_existing=False, fail_put_policy=False):
        self.calls = []
        self.exists = pre_existing
        self.fail_put_policy = fail_put_policy

    def get_user(self, UserName):
        self.calls.append(("get_user", UserName))
        if not self.exists:
            raise NoSuchEntity(UserName)
        return {"User": {"UserName": UserName, "Arn": ARN}}

    def create_user(self, UserName, Path, Tags):
        self.calls.append(("create_user", UserName, Path, Tags))
        self.exists = True
        return {"User": {"UserName": UserName, "Arn": ARN}}

    def create_access_key(self, UserName):
        self.calls.append(("create_access_key", UserName))
        return {"AccessKey": {"AccessKeyId": KEY_ID, "SecretAccessKey": SECRET,
                              "Status": "Active", "UserName": UserName}}

    def put_user_policy(self, UserName, PolicyName, PolicyDocument):
        self.calls.append(("put_user_policy", UserName, PolicyName,
                           json.loads(PolicyDocument)))
        if self.fail_put_policy:
            raise RuntimeError("put denied")
        return {}

    def generate_credential_report(self):
        self.calls.append(("generate_credential_report",))
        return {"State": "COMPLETE"}

    def delete_access_key(self, UserName, AccessKeyId):
        self.calls.append(("delete_access_key", UserName, AccessKeyId))
        return {}

    def delete_user_policy(self, UserName, PolicyName):
        self.calls.append(("delete_user_policy", UserName, PolicyName))
        return {}

    def delete_user(self, UserName):
        self.calls.append(("delete_user", UserName))
        self.exists = False
        return {}


def good_snapshot():
    return {"identities": [{
        "arn": ARN, "name": harness.USER_NAME, "kind": "iam_user",
        "types": ["T4"], "classification": "candidate",
        "console_access": False, "console_access_source": "iam:GetLoginProfile",
        "access_keys": [{"status": "Active", "created_at": "2026-12-23T00:00:00+00:00"}],
        "permission_policies": {"status": "collected", "documents": [
            {"kind": "inline", "source": harness.POLICY_NAME}]},
    }], "errors": []}


def run(iam, scan_fn=good_snapshot):
    return harness.run_legacy_lab(
        iam, scan_fn=scan_fn, policy_document=POLICY, project_id=ACCOUNT,
        region="ap-southeast-2", sleep_fn=lambda _seconds: None)


def test_create_classify_cleanup_and_no_secret_in_report():
    iam = FakeIAM()
    report = run(iam)
    assert report["status"] == "verified"
    assert report["observed_types"] == ["T4"]
    assert report["observed_classification"] == "candidate"
    assert report["console_password_created"] is False
    assert report["inline_policy_collected"] is True
    assert report["findings_check"]["active_access_keys"] == 1
    assert report["findings_check"]["unrotated_key_finding_expected"] is False
    assert report["findings_check"]["external_trust_finding_expected"] is False
    assert report["cleanup"] == {
        "access_key_deleted": True, "inline_policy_deleted": True,
        "user_deleted": True, "errors": [], "user_absent_verified": True}
    assert report["cleanup_completed"] is True
    # Exact fixture shape: name, path, tags, inline ReadExample-like policy.
    create = next(c for c in iam.calls if c[0] == "create_user")
    assert create[1] == "SentinelNHI-Lab-Legacy"
    assert create[2] == "/sentinel-nhi-lab/"
    assert {t["Key"]: t["Value"] for t in create[3]}["SentinelNHILab"] == "legacy-t4-v1"
    put = next(c for c in iam.calls if c[0] == "put_user_policy")
    assert put[2] == harness.POLICY_NAME and put[3] == POLICY
    # No console password API exists on the fake; nothing tried to call one.
    assert not any("login_profile" in c[0] for c in iam.calls)
    # Secret discarded; only masked key id + masked account are reported.
    blob = json.dumps(report)
    assert SECRET not in blob
    assert KEY_ID not in blob
    assert ACCOUNT not in blob
    assert report["access_key_id_last4"] == KEY_ID[-4:]
    assert report["project"] == "****1111"
    assert "****1111" in report["identity_arn"]


def test_cleanup_runs_on_classification_failure():
    def bad_snapshot():
        snap = good_snapshot()
        snap["identities"][0]["types"] = []
        snap["identities"][0]["classification"] = "mixed_access"
        snap["identities"][0]["console_access"] = True
        return snap

    iam = FakeIAM()
    report = run(iam, scan_fn=bad_snapshot)
    assert report["status"] == "incomplete"
    assert "T4 discovery check failed" in report["error"]
    assert report["observed_classification"] == "mixed_access"
    assert report["cleanup_completed"] is True
    names = [c[0] for c in iam.calls]
    assert names.index("delete_access_key") < names.index("delete_user_policy") \
        < names.index("delete_user")
    assert SECRET not in json.dumps(report)


def test_cleanup_runs_when_policy_put_fails():
    iam = FakeIAM(fail_put_policy=True)
    report = run(iam)
    assert report["status"] == "incomplete"
    assert report["cleanup"]["access_key_deleted"] is True
    assert report["cleanup"]["inline_policy_deleted"] is False  # never created
    assert report["cleanup"]["user_deleted"] is True
    assert report["cleanup_completed"] is True
    assert SECRET not in json.dumps(report)


def test_pre_existing_user_is_refused_and_untouched():
    iam = FakeIAM(pre_existing=True)
    report = run(iam)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert [c[0] for c in iam.calls] == ["get_user"]
    assert iam.exists is True
