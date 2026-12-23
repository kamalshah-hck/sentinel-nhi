"""EC2 instance harness: fake-client lifecycle, no AWS, no spend."""

import json

import pytest

from sentinel_nhi.lab import check_ec2_instance_lab as harness

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.EC2_ROLE_NAME}"
RUN_ID = "testrun1"
NAMES = harness.fixture_names(RUN_ID)
PROFILE_ARN = (f"arn:aws:iam::{ACCOUNT}:instance-profile/"
               f"sentinel-nhi-lab/{NAMES['profile']}")
INSTANCE_ID = "i-0123456789abcdef0"
AMI_ID = "ami-0123456789abcdef0"
VPC_ID = "vpc-0123456789abcdef0"
SUBNET_ID = "subnet-0123456789abcdef0"
GROUP_ID = "sg-0123456789abcdef0"


class FakeError(Exception):
    def __init__(self, code, message=""):
        super().__init__(f"{code}: {message}")
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeIAM:
    """Tag-checked input role plus the disposable instance profile."""

    class exceptions:
        class NoSuchEntityException(Exception):
            pass

    def __init__(self, *, tags=None, profile_exists=False,
                 fail_delete_profile=False):
        self.calls = []
        self.tags = tags if tags is not None else [
            {"Key": "Project", "Value": "Sentinel-NHI"},
            {"Key": "SentinelNHILab", "Value": "discovery-v1"}]
        self.profile = ({"InstanceProfileName": NAMES["profile"],
                         "Arn": PROFILE_ARN, "Roles": []}
                        if profile_exists else None)
        self.fail_delete_profile = fail_delete_profile

    def get_role(self, RoleName):
        self.calls.append(("get_role", RoleName))
        assert RoleName == harness.EC2_ROLE_NAME
        return {"Role": {"RoleName": RoleName, "Arn": ROLE_ARN, "Tags": self.tags}}

    def get_instance_profile(self, InstanceProfileName):
        self.calls.append(("get_instance_profile", InstanceProfileName))
        if self.profile is None:
            raise self.exceptions.NoSuchEntityException("NoSuchEntity")
        return {"InstanceProfile": dict(self.profile)}

    def create_instance_profile(self, InstanceProfileName, Path, Tags):
        self.calls.append(("create_instance_profile", InstanceProfileName, Path))
        assert InstanceProfileName == NAMES["profile"]
        assert Path == "/sentinel-nhi-lab/"
        assert {t["Key"]: t["Value"] for t in Tags}["SentinelNHILab"] == harness.LAB_TAG
        self.profile = {"InstanceProfileName": InstanceProfileName,
                        "Arn": PROFILE_ARN, "Roles": []}
        return {"InstanceProfile": dict(self.profile)}

    def add_role_to_instance_profile(self, InstanceProfileName, RoleName):
        self.calls.append(("add_role_to_instance_profile",
                           InstanceProfileName, RoleName))
        assert RoleName == harness.EC2_ROLE_NAME
        self.profile["Roles"] = [{"RoleName": RoleName, "Arn": ROLE_ARN}]

    def remove_role_from_instance_profile(self, InstanceProfileName, RoleName):
        self.calls.append(("remove_role_from_instance_profile",
                           InstanceProfileName, RoleName))
        self.profile["Roles"] = []

    def delete_instance_profile(self, InstanceProfileName):
        self.calls.append(("delete_instance_profile", InstanceProfileName))
        if self.fail_delete_profile:
            raise RuntimeError("delete_instance_profile boom")
        assert self.profile["Roles"] == [], "profile deleted with role attached"
        self.profile = None


class FakeSSM:
    def __init__(self):
        self.calls = []

    def get_parameter(self, Name):
        self.calls.append(("get_parameter", Name))
        assert Name == harness.AMI_SSM_PARAMETER
        return {"Parameter": {"Value": AMI_ID}}


class FakeEC2:
    def __init__(self, *, group_exists=False, tagged_instance=False,
                 pending_polls=1, instance_overrides=None,
                 profile_lag_failures=0, sg_delete_dependency=0,
                 fail_run=False, shutting_down_polls=0):
        self.calls = []
        self.group_exists = group_exists
        self.group = None  # created group dict
        self.tagged_instance = tagged_instance
        self.instance = None
        self.pending_polls = pending_polls
        self.instance_overrides = instance_overrides or {}
        self.profile_lag_failures = profile_lag_failures
        self.sg_delete_dependency = sg_delete_dependency
        self.fail_run = fail_run
        # Describes after terminate that still report shutting-down
        # before flipping to terminated (None = never terminates).
        self.shutting_down_polls = shutting_down_polls
        self._describes = 0
        self._terminate_describes = 0

    def describe_vpcs(self, Filters):
        self.calls.append(("describe_vpcs", Filters))
        return {"Vpcs": [{"VpcId": VPC_ID, "IsDefault": True}]}

    def describe_subnets(self, Filters):
        self.calls.append(("describe_subnets", Filters))
        return {"Subnets": [{"SubnetId": SUBNET_ID, "State": "available",
                             "MapPublicIpOnLaunch": True}]}

    def describe_security_groups(self, Filters=None, GroupIds=None):
        self.calls.append(("describe_security_groups", Filters, GroupIds))
        if GroupIds:
            if self.group is None:
                raise FakeError("InvalidGroup.NotFound", "gone")
            return {"SecurityGroups": [dict(self.group)]}
        if self.group_exists or self.group is not None:
            return {"SecurityGroups": [{"GroupId": GROUP_ID,
                                        "GroupName": NAMES["security_group"]}]}
        return {"SecurityGroups": []}

    def create_security_group(self, GroupName, Description, VpcId, TagSpecifications):
        self.calls.append(("create_security_group", GroupName, VpcId))
        assert GroupName == NAMES["security_group"] and VpcId == VPC_ID
        self.group = {"GroupId": GROUP_ID, "GroupName": GroupName,
                      "IpPermissions": [],
                      "IpPermissionsEgress": [{
                          "IpProtocol": "-1",
                          "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
        return {"GroupId": GROUP_ID}

    def revoke_security_group_egress(self, GroupId, IpPermissions):
        self.calls.append(("revoke_security_group_egress", GroupId))
        self.group["IpPermissionsEgress"] = []

    def delete_security_group(self, GroupId):
        self.calls.append(("delete_security_group", GroupId))
        assert self.instance is None or \
            self.instance["State"]["Name"] in ("terminated", "shutting-down"), \
            "security group deleted before instance terminated"
        if self.sg_delete_dependency:
            self.sg_delete_dependency -= 1
            raise FakeError("DependencyViolation", "ENI still attached")
        self.group = None

    def describe_instances(self, Filters=None, InstanceIds=None):
        self.calls.append(("describe_instances", Filters, InstanceIds))
        if InstanceIds:
            if self.instance is None:
                raise FakeError("InvalidInstanceID.NotFound", "gone")
            self._describes += 1
            instance = dict(self.instance)
            if (instance["State"]["Name"] == "pending"
                    and self._describes > self.pending_polls):
                instance["State"] = {"Name": "running"}
                self.instance["State"] = {"Name": "running"}
            if instance["State"]["Name"] == "shutting-down":
                self._terminate_describes += 1
                if (self.shutting_down_polls is not None
                        and self._terminate_describes
                        > self.shutting_down_polls):
                    instance["State"] = {"Name": "terminated"}
                    self.instance["State"] = {"Name": "terminated"}
            return {"Reservations": [{"Instances": [instance]}]}
        if self.tagged_instance:
            return {"Reservations": [{"Instances": [
                {"InstanceId": "i-foreign000000000",
                 "State": {"Name": "running"}}]}]}
        return {"Reservations": []}

    def describe_images(self, ImageIds):
        self.calls.append(("describe_images", tuple(ImageIds)))
        return {"Images": [{"ImageId": AMI_ID, "Architecture": "x86_64",
                            "RootDeviceName": "/dev/xvda",
                            "BlockDeviceMappings": [{
                                "DeviceName": "/dev/xvda",
                                "Ebs": {"VolumeSize": 8}}]}]}

    def run_instances(self, **kwargs):
        self.calls.append(("run_instances", kwargs))
        if self.profile_lag_failures:
            self.profile_lag_failures -= 1
            raise FakeError("InvalidParameterValue",
                            "Value for parameter iamInstanceProfile.arn "
                            "is invalid. Invalid IAM Instance Profile ARN")
        if self.fail_run:
            raise FakeError("InsufficientInstanceCapacity", "no capacity")
        assert kwargs["InstanceType"] == "t3.micro"
        assert kwargs["MinCount"] == kwargs["MaxCount"] == 1
        assert kwargs["ClientToken"] == NAMES["instance"]
        assert kwargs["IamInstanceProfile"] == {"Arn": PROFILE_ARN}
        assert "KeyName" not in kwargs and "UserData" not in kwargs
        interface = kwargs["NetworkInterfaces"][0]
        assert interface["AssociatePublicIpAddress"] is False
        assert interface["Groups"] == [GROUP_ID]
        assert interface["SubnetId"] == SUBNET_ID
        assert kwargs["MetadataOptions"]["HttpTokens"] == "required"
        ebs = kwargs["BlockDeviceMappings"][0]["Ebs"]
        assert ebs["Encrypted"] is True and ebs["VolumeType"] == "gp3"
        assert ebs["DeleteOnTermination"] is True and ebs["VolumeSize"] >= 8
        self.instance = {
            "InstanceId": INSTANCE_ID, "State": {"Name": "pending"},
            "InstanceType": "t3.micro",
            "IamInstanceProfile": {"Arn": PROFILE_ARN, "Id": "AIPAEXAMPLE"},
            **self.instance_overrides}
        return {"Instances": [dict(self.instance)]}

    def terminate_instances(self, InstanceIds):
        self.calls.append(("terminate_instances", tuple(InstanceIds)))
        assert InstanceIds == [INSTANCE_ID]
        self.instance["State"] = {"Name": "shutting-down"}
        return {"TerminatingInstances": [{"InstanceId": INSTANCE_ID}]}


def snapshot_with_binding():
    return {
        "identities": [{"arn": ROLE_ARN,
                        "ec2_workloads": [{
                            "instance_id": INSTANCE_ID,
                            "profile_arn": PROFILE_ARN,
                            "profile_id": "AIPAEXAMPLE",
                            "state": "running", "live": True,
                            "source": "ec2:DescribeInstances"}],
                        "ec2_instance_profiles": [{
                            "arn": PROFILE_ARN, "name": NAMES["profile"],
                            "id": "AIPAEXAMPLE", "role_arn": ROLE_ARN,
                            "live": False,
                            "source": "iam:ListInstanceProfiles"}]}],
        "ec2_binding_coverage": {
            "status": "collected", "bindings_seen": 1, "errors": [],
            "unresolved_profile_instances": [],
            "sources": {
                "instances": {"status": "collected", "items_seen": 1,
                              "errors": []},
                "instance_profiles": {"status": "collected", "items_seen": 1,
                                      "errors": []}}},
    }


def run(iam=None, ec2=None, scan_fn=None, **kwargs):
    return harness.run_ec2_instance_lab(
        iam or FakeIAM(), ec2 or FakeEC2(), FakeSSM(),
        scan_fn=scan_fn or snapshot_with_binding,
        project_id=ACCOUNT, sleep_fn=lambda _: None, run_id=RUN_ID, **kwargs)


def test_happy_path_verified_isolated_and_cleaned_up():
    iam, ec2 = FakeIAM(), FakeEC2()
    report = run(iam, ec2)
    assert report["status"] == "verified"
    assert report["cleanup_completed"] is True
    assert report["cleanup"]["instance_absent_verified"] is True
    assert report["cleanup"]["instance_final_state"] == "terminated"
    assert report["cleanup"]["instance_terminate_poll_attempts"] >= 1
    assert report["cleanup"]["profile_absent_verified"] is True
    assert report["cleanup"]["security_group_absent_verified"] is True
    assert report["instance_state"]["state"] == "running"
    assert report["instance_state"]["public_ip_present"] is False
    assert report["fixtures"]["public_ip"] is False
    assert "cent" in report["cost_note"]
    assert "instance_launch_to_cleanup_seconds" in report
    assert all(v["verified"] for v in report["bindings"].values())
    assert ACCOUNT not in json.dumps(report)
    # Input role never modified: only read + profile attach/detach.
    assert [c[0] for c in iam.calls] == [
        "get_role", "get_instance_profile", "create_instance_profile",
        "add_role_to_instance_profile", "remove_role_from_instance_profile",
        "delete_instance_profile", "get_instance_profile"]
    order = [c[0] for c in ec2.calls]
    assert (order.index("terminate_instances")
            < order.index("delete_security_group"))
    assert ec2.instance["State"]["Name"] == "terminated"
    assert ec2.group is None and iam.profile is None


def test_pre_existing_profile_refuses_and_creates_nothing():
    iam, ec2 = FakeIAM(profile_exists=True), FakeEC2()
    report = run(iam, ec2)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0].startswith(("create_", "run_", "delete_",
                                    "terminate_")) for c in ec2.calls)
    assert iam.profile is not None  # untouched


def test_pre_existing_security_group_refuses():
    ec2 = FakeEC2(group_exists=True)
    report = run(ec2=ec2)
    assert report["status"] == "incomplete"
    assert "Security group" in report["error"]
    assert not any(c[0] in ("create_security_group", "run_instances")
                   for c in ec2.calls)


def test_pre_existing_tagged_instance_refuses():
    ec2 = FakeEC2(tagged_instance=True)
    report = run(ec2=ec2)
    assert report["status"] == "incomplete"
    assert "already exist" in report["error"]
    assert not any(c[0] in ("create_security_group", "run_instances",
                            "terminate_instances") for c in ec2.calls)


def test_untagged_input_role_refuses_before_creating():
    ec2 = FakeEC2()
    report = run(iam=FakeIAM(tags=[]), ec2=ec2)
    assert report["status"] == "incomplete"
    assert "not found" in report["error"]
    assert ec2.calls == []


def test_profile_propagation_lag_retried_with_same_client_token():
    ec2 = FakeEC2(profile_lag_failures=2)
    report = run(ec2=ec2)
    assert report["status"] == "verified"
    launches = [c for c in ec2.calls if c[0] == "run_instances"]
    assert len(launches) == 3
    assert {c[1]["ClientToken"] for c in launches} == {NAMES["instance"]}


def test_launch_failure_still_cleans_up_profile_and_group():
    iam, ec2 = FakeIAM(), FakeEC2(fail_run=True)
    report = run(iam, ec2)
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is True
    assert iam.profile is None and ec2.group is None
    assert not any(c[0] == "terminate_instances" for c in ec2.calls)


def test_public_ip_instance_rejected_but_terminated():
    ec2 = FakeEC2(instance_overrides={"PublicIpAddress": "203.0.113.10"})
    report = run(ec2=ec2)
    assert report["status"] == "incomplete"
    assert "isolated running instance" in report["error"]
    assert report["cleanup_completed"] is True
    assert ec2.instance["State"]["Name"] == "terminated"


def test_missing_binding_fails_but_terminates():
    ec2 = FakeEC2()
    empty = {"identities": [{"arn": ROLE_ARN, "ec2_workloads": [],
                             "ec2_instance_profiles": []}],
             "ec2_binding_coverage": {
                 "status": "collected", "bindings_seen": 0, "errors": [],
                 "unresolved_profile_instances": [],
                 "sources": {
                     "instances": {"status": "collected", "items_seen": 1,
                                   "errors": []},
                     "instance_profiles": {"status": "collected",
                                           "items_seen": 1, "errors": []}}}}
    report = run(ec2=ec2, scan_fn=lambda: empty)
    assert report["status"] == "incomplete"
    assert "ec2_instance_profile_association" in report["error"]
    assert report["cleanup_completed"] is True
    assert ec2.instance["State"]["Name"] == "terminated"


def test_sg_delete_dependency_violation_retried():
    ec2 = FakeEC2(sg_delete_dependency=2)
    report = run(ec2=ec2)
    assert report["status"] == "verified"
    assert [c[0] for c in ec2.calls].count("delete_security_group") == 3


def test_cleanup_failure_is_honest_incomplete():
    report = run(iam=FakeIAM(fail_delete_profile=True))
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is False
    assert any("delete_instance_profile" in e
               for e in report["cleanup"]["errors"])


def test_verify_rejects_stopped_or_wrong_profile():
    expected = {"ec2_role_arn": ROLE_ARN, "instance_id": INSTANCE_ID,
                "profile_arn": PROFILE_ARN, "profile_name": NAMES["profile"]}
    snapshot = snapshot_with_binding()
    snapshot["identities"][0]["ec2_workloads"][0]["state"] = "stopped"
    snapshot["identities"][0]["ec2_workloads"][0]["live"] = False
    verdict = harness.verify_bindings(
        snapshot, expected)["ec2_instance_profile_association"]
    assert verdict["verified"] is False
    assert any("state=" in p for p in verdict["problems"])

    snapshot = snapshot_with_binding()
    snapshot["ec2_binding_coverage"]["sources"]["instances"]["status"] = "partial"
    verdict = harness.verify_bindings(
        snapshot, expected)["ec2_instance_profile_association"]
    assert verdict["verified"] is False
    assert any("instances coverage" in p for p in verdict["problems"])


def test_unique_names_and_strict_validation():
    a, b = harness.fixture_names("aaaa1111"), harness.fixture_names("bbbb2222")
    assert len({a["profile"], b["profile"], a["instance"], b["instance"],
                a["security_group"], b["security_group"]}) == 6
    assert a["profile"].startswith(harness.PROFILE_PREFIX)
    report = run()
    assert report["run_id"] == RUN_ID
    assert report["fixtures"]["instance_profile"] == NAMES["profile"]
    assert harness.fixture_names()["run_id"] != harness.fixture_names()["run_id"]
    for key, bad in (("profile", "SentinelNHI-Lab-Profile"),
                     ("instance", "sentinelnhi-lab-ec2-instance-other999"),
                     ("security_group", "default")):
        with pytest.raises(ValueError):
            harness.validate_fixture_names(dict(a, **{key: bad}))


def test_invalid_run_id_rejected_before_any_aws_call():
    ec2 = FakeEC2()
    for bad in ("", "SHORT", "has-dash-123", "under_score1", "x" * 17, 12345678):
        with pytest.raises(ValueError):
            harness.run_ec2_instance_lab(
                FakeIAM(), ec2, FakeSSM(), scan_fn=snapshot_with_binding,
                project_id=ACCOUNT, sleep_fn=lambda _: None, run_id=bad)
    assert ec2.calls == []


def test_slow_shutting_down_polled_through_to_terminated():
    # Live Wed 2026-12-23: instance still shutting-down when the
    # cleanup wait expired; shutting-down is the normal transition
    # into terminated and must be polled through (bounded 300s).
    assert harness.TERMINATE_POLL_SECONDS == 300
    ec2 = FakeEC2(shutting_down_polls=4)
    report = run(ec2=ec2)
    assert report["status"] == "verified"
    assert report["cleanup_completed"] is True
    assert report["cleanup"]["instance_final_state"] == "terminated"
    assert report["cleanup"]["instance_terminate_poll_attempts"] == 5
    assert ec2.instance["State"]["Name"] == "terminated"


def test_terminate_timeout_honest_with_final_state():
    ec2 = FakeEC2(shutting_down_polls=None)  # never terminates
    report = run(ec2=ec2, cleanup_poll_seconds=10)
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is False
    assert report["cleanup"]["instance_terminated"] is False
    assert report["cleanup"]["instance_final_state"] == "shutting-down"
    assert report["cleanup"]["instance_terminate_poll_attempts"] == 3
    assert any("final state 'shutting-down'" in e
               for e in report["cleanup"]["errors"])
    # Profile cleanup still attempted despite the stuck instance.
    assert report["cleanup"]["profile_deleted"] is True
