"""Binding-fixture harness: fake-client lifecycle tests, no AWS."""

import json

import pytest

import sentinel_nhi.lab as lab
from sentinel_nhi.lab import check_binding_fixtures_lab as harness

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ECS_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.ECS_ROLE_NAME}"
EC2_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.EC2_ROLE_NAME}"
SCHEDULE_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.SCHEDULE_ROLE_NAME}"
PROFILE_ARN = f"arn:aws:iam::{ACCOUNT}:instance-profile/sentinel-nhi-lab/{harness.PROFILE_NAME}"
CLUSTER_ARN = f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/{harness.CLUSTER_NAME}"
TASK_DEF_ARN = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task-definition/{harness.TASK_FAMILY}:1"
SCHEDULE_ARN = f"arn:aws:scheduler:{REGION}:{ACCOUNT}:schedule/default/{harness.SCHEDULE_NAME}"
PROBE_ARN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{harness.PROBE_FUNCTION}"


class NoSuchEntity(Exception):
    pass


class ResourceNotFound(Exception):
    pass


class FakeIAM:
    class exceptions:
        NoSuchEntityException = NoSuchEntity

    def __init__(self, *, pre_existing_profile=False, fail_add_role=False):
        self.calls = []
        self.profile_exists = pre_existing_profile
        self.schedule_role_exists = False
        self.fail_add_role = fail_add_role

    def get_role(self, RoleName):
        self.calls.append(("get_role", RoleName))
        if RoleName == harness.SCHEDULE_ROLE_NAME:
            if not self.schedule_role_exists:
                raise NoSuchEntity(RoleName)
            return {"Role": {"RoleName": RoleName, "Arn": SCHEDULE_ROLE_ARN, "Tags": []}}
        arn = {harness.ECS_ROLE_NAME: ECS_ROLE_ARN,
               harness.EC2_ROLE_NAME: EC2_ROLE_ARN}[RoleName]
        return {"Role": {"RoleName": RoleName, "Arn": arn,
                         "Tags": [{"Key": "SentinelNHILab", "Value": "discovery-v1"}]}}

    def get_instance_profile(self, InstanceProfileName):
        self.calls.append(("get_instance_profile", InstanceProfileName))
        if not self.profile_exists:
            raise NoSuchEntity(InstanceProfileName)
        return {"InstanceProfile": {"InstanceProfileName": InstanceProfileName,
                                    "Arn": PROFILE_ARN, "Roles": []}}

    def create_instance_profile(self, InstanceProfileName, Path, Tags):
        self.calls.append(("create_instance_profile", InstanceProfileName, Path, Tags))
        self.profile_exists = True
        return {"InstanceProfile": {"InstanceProfileName": InstanceProfileName,
                                    "Arn": PROFILE_ARN, "Roles": []}}

    def add_role_to_instance_profile(self, InstanceProfileName, RoleName):
        self.calls.append(("add_role_to_instance_profile", InstanceProfileName, RoleName))
        if self.fail_add_role:
            raise RuntimeError("add role denied")
        return {}

    def remove_role_from_instance_profile(self, InstanceProfileName, RoleName):
        self.calls.append(("remove_role_from_instance_profile", InstanceProfileName, RoleName))
        return {}

    def delete_instance_profile(self, InstanceProfileName):
        self.calls.append(("delete_instance_profile", InstanceProfileName))
        self.profile_exists = False
        return {}

    def create_role(self, RoleName, Path, AssumeRolePolicyDocument, Description, Tags):
        self.calls.append(("create_role", RoleName, Path,
                           json.loads(AssumeRolePolicyDocument), Tags))
        self.schedule_role_exists = True
        return {"Role": {"RoleName": RoleName, "Arn": SCHEDULE_ROLE_ARN}}

    def delete_role(self, RoleName):
        self.calls.append(("delete_role", RoleName))
        self.schedule_role_exists = False
        return {}


class FakeECS:
    def __init__(self, *, pre_existing_cluster=False):
        self.calls = []
        self.cluster_exists = pre_existing_cluster
        self.definitions = []

    def describe_clusters(self, clusters):
        self.calls.append(("describe_clusters", tuple(clusters)))
        if not self.cluster_exists:
            return {"clusters": [], "failures": [{"arn": CLUSTER_ARN, "reason": "MISSING"}]}
        return {"clusters": [{"clusterName": harness.CLUSTER_NAME,
                              "clusterArn": CLUSTER_ARN, "status": "ACTIVE"}],
                "failures": []}

    def list_task_definitions(self, familyPrefix, status):
        self.calls.append(("list_task_definitions", familyPrefix, status))
        return {"taskDefinitionArns": list(self.definitions) if status == "ACTIVE" else []}

    def create_cluster(self, clusterName, tags):
        self.calls.append(("create_cluster", clusterName, tags))
        self.cluster_exists = True
        return {"cluster": {"clusterName": clusterName, "clusterArn": CLUSTER_ARN,
                            "status": "ACTIVE"}}

    def register_task_definition(self, **kwargs):
        self.calls.append(("register_task_definition", kwargs))
        self.definitions.append(TASK_DEF_ARN)
        return {"taskDefinition": {"taskDefinitionArn": TASK_DEF_ARN, "status": "ACTIVE"}}

    def deregister_task_definition(self, taskDefinition):
        self.calls.append(("deregister_task_definition", taskDefinition))
        return {"taskDefinition": {"taskDefinitionArn": taskDefinition, "status": "INACTIVE"}}

    def delete_task_definitions(self, taskDefinitions):
        self.calls.append(("delete_task_definitions", tuple(taskDefinitions)))
        return {"taskDefinitions": [], "failures": []}

    def delete_cluster(self, cluster):
        self.calls.append(("delete_cluster", cluster))
        self.cluster_exists = False
        return {"cluster": {"clusterName": cluster, "status": "INACTIVE"}}


class FakeScheduler:
    class exceptions:
        ResourceNotFoundException = ResourceNotFound

    def __init__(self, *, fail_create=False):
        self.calls = []
        self.exists = False
        self.fail_create = fail_create

    def get_schedule(self, Name, GroupName):
        self.calls.append(("get_schedule", Name, GroupName))
        if not self.exists:
            raise ResourceNotFound(Name)
        return {"Name": Name, "Arn": SCHEDULE_ARN, "State": "DISABLED"}

    def create_schedule(self, **kwargs):
        self.calls.append(("create_schedule", kwargs))
        if self.fail_create:
            raise RuntimeError("schedule create denied")
        self.exists = True
        return {"ScheduleArn": SCHEDULE_ARN}

    def delete_schedule(self, Name, GroupName):
        self.calls.append(("delete_schedule", Name, GroupName))
        self.exists = False
        return {}


class FakeLambda:
    def __init__(self):
        self.calls = []

    def get_function(self, FunctionName):
        self.calls.append(("get_function", FunctionName))
        return {"Configuration": {"FunctionName": FunctionName,
                                  "FunctionArn": PROBE_ARN}}


def good_snapshot():
    return {
        "identities": [
            {"arn": ECS_ROLE_ARN, "name": harness.ECS_ROLE_NAME, "kind": "role",
             "ecs_definitions": [{"arn": TASK_DEF_ARN, "role_field": "taskRoleArn",
                                  "state": "ACTIVE", "service_arns": [], "live": False,
                                  "source": "ecs:DescribeTaskDefinition"}]},
            {"arn": EC2_ROLE_ARN, "name": harness.EC2_ROLE_NAME, "kind": "role",
             "ec2_instance_profiles": [{"arn": PROFILE_ARN, "name": harness.PROFILE_NAME,
                                        "id": "AIPAEXAMPLE", "role_arn": EC2_ROLE_ARN,
                                        "live": False,
                                        "source": "iam:ListInstanceProfiles"}]},
            {"arn": SCHEDULE_ROLE_ARN, "name": harness.SCHEDULE_ROLE_NAME, "kind": "role",
             "schedule_workloads": [{"arn": SCHEDULE_ARN, "name": harness.SCHEDULE_NAME,
                                     "target_arn": PROBE_ARN,
                                     "role_field": "Target.RoleArn", "state": "DISABLED",
                                     "expression": "rate(1 day)", "live": False,
                                     "source": "scheduler:GetSchedule"}]},
        ],
        "ecs_binding_coverage": {"status": "collected", "bindings_seen": 1,
                                 "clusters": [CLUSTER_ARN], "errors": []},
        "instance_profile_coverage": {"status": "collected", "profiles_seen": 1,
                                      "profile_bindings_seen": 1, "errors": []},
        "ec2_binding_coverage": {"status": "collected", "bindings_seen": 0, "errors": []},
        "eventbridge_binding_coverage": {"status": "collected", "bindings_seen": 1,
                                         "errors": []},
        "schedule_coverage": {"status": "collected", "bindings_seen": 1, "errors": []},
        "errors": [],
    }


def run(iam=None, ecs=None, scheduler=None, scan_fn=good_snapshot):
    return harness.run_binding_fixtures_lab(
        iam or FakeIAM(), ecs or FakeECS(), scheduler or FakeScheduler(),
        FakeLambda(), scan_fn=scan_fn, project_id=ACCOUNT, region=REGION,
        sleep_fn=lambda _seconds: None)


def test_guard_refuses_without_confirmation(monkeypatch):
    monkeypatch.delenv(lab.CONFIRM_ENV, raising=False)
    monkeypatch.setattr("sys.argv", ["prog"])
    with pytest.raises(SystemExit, match="Refusing to run"):
        harness.main()


def test_happy_path_creates_verifies_and_cleans_up_masked():
    iam, ecs, scheduler = FakeIAM(), FakeECS(), FakeScheduler()
    report = run(iam, ecs, scheduler)
    assert report["status"] == "verified"
    assert report["cleanup_completed"] is True
    assert all(v["verified"] for v in report["bindings"].values())
    assert report["bindings"]["ecs_task_definition"]["cluster_seen"] is True
    assert report["bindings"]["ecs_task_definition"]["coverage"]["status"] == "collected"
    assert report["bindings"]["ec2_instance_profile"]["coverage"]["profile_bindings_seen"] == 1
    assert report["bindings"]["scheduler_schedule"]["coverage"]["bindings_seen"] == 1
    # Fixture shapes: task role only (no execution role/service/task),
    # profile carries the existing EC2 role, schedule DISABLED with the
    # disposable role and no permissions attached to it.
    register = next(c[1] for c in ecs.calls if c[0] == "register_task_definition")
    assert register["family"] == "sentinelnhi-lab-task"
    assert register["taskRoleArn"] == ECS_ROLE_ARN
    assert "executionRoleArn" not in register
    assert not any("run_task" in c[0] or "create_service" in c[0] for c in ecs.calls)
    assert ("add_role_to_instance_profile", harness.PROFILE_NAME,
            harness.EC2_ROLE_NAME) in iam.calls
    create_role = next(c for c in iam.calls if c[0] == "create_role")
    trust = create_role[3]["Statement"][0]
    assert trust["Principal"] == {"Service": "scheduler.amazonaws.com"}
    assert not any("policy" in c[0] and c[0] != "create_role" for c in iam.calls)
    create_schedule = next(c[1] for c in scheduler.calls if c[0] == "create_schedule")
    assert create_schedule["State"] == "DISABLED"
    assert create_schedule["ScheduleExpression"] == "rate(1 day)"
    assert create_schedule["Target"] == {"Arn": PROBE_ARN, "RoleArn": SCHEDULE_ROLE_ARN}
    # Cleanup ran in reverse creation order and verified absence.
    cleanup = report["cleanup"]
    assert cleanup["schedule_absent_verified"] is True
    assert cleanup["schedule_role_absent_verified"] is True
    assert cleanup["profile_absent_verified"] is True
    assert cleanup["errors"] == []
    assert scheduler.exists is False and iam.profile_exists is False
    assert iam.schedule_role_exists is False and ecs.cluster_exists is False
    # Account masked everywhere in the report.
    blob = json.dumps(report)
    assert ACCOUNT not in blob
    assert report["project"] == "****1111"
    assert "****1111" in blob


def test_cleanup_runs_when_binding_verification_fails():
    def bad_snapshot():
        snap = good_snapshot()
        snap["identities"][2]["schedule_workloads"] = []
        return snap

    iam, ecs, scheduler = FakeIAM(), FakeECS(), FakeScheduler()
    report = run(iam, ecs, scheduler, scan_fn=bad_snapshot)
    assert report["status"] == "incomplete"
    assert "scheduler_schedule" in report["error"]
    assert report["bindings"]["ecs_task_definition"]["verified"] is True
    assert report["bindings"]["scheduler_schedule"]["verified"] is False
    assert report["bindings"]["scheduler_schedule"]["problems"]
    assert report["cleanup_completed"] is True
    assert scheduler.exists is False and ecs.cluster_exists is False
    assert iam.profile_exists is False and iam.schedule_role_exists is False


def test_cleanup_runs_when_creation_fails_partway():
    iam, ecs, scheduler = FakeIAM(), FakeECS(), FakeScheduler(fail_create=True)
    report = run(iam, ecs, scheduler)
    assert report["status"] == "incomplete"
    assert "schedule create denied" in report["error"]
    assert report["cleanup"]["schedule_deleted"] is False  # never created
    assert report["cleanup"]["schedule_role_deleted"] is True
    assert report["cleanup"]["profile_deleted"] is True
    assert report["cleanup"]["task_definition_deregistered"] is True
    assert report["cleanup"]["cluster_deleted"] is True
    assert report["cleanup_completed"] is True
    assert ecs.cluster_exists is False and iam.schedule_role_exists is False


def test_pre_existing_cluster_is_refused_and_untouched():
    iam, ecs, scheduler = FakeIAM(), FakeECS(pre_existing_cluster=True), FakeScheduler()
    report = run(iam, ecs, scheduler)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0] in ("create_cluster", "register_task_definition",
                            "delete_cluster") for c in ecs.calls)
    assert not any(c[0].startswith("create_") for c in iam.calls)
    assert not any(c[0] == "create_schedule" for c in scheduler.calls)
    assert ecs.cluster_exists is True
    assert report["cleanup_completed"] is True  # nothing created, nothing owed


def test_pre_existing_profile_is_refused_and_untouched():
    iam, ecs, scheduler = FakeIAM(pre_existing_profile=True), FakeECS(), FakeScheduler()
    report = run(iam, ecs, scheduler)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0].startswith(("create_", "delete_", "add_", "remove_"))
                   for c in iam.calls)
    assert not any(c[0] in ("create_cluster", "register_task_definition")
                   for c in ecs.calls)
    assert iam.profile_exists is True
