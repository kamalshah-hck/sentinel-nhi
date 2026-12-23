"""ECS running-task harness: fake-client lifecycle, no AWS, no spend."""

import json

import pytest

from sentinel_nhi.lab import check_ecs_running_task_lab as harness

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.ECS_ROLE_NAME}"
RUN_ID = "testrun1"
NAMES = harness.fixture_names(RUN_ID)
CLUSTER_ARN = f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/{NAMES['cluster']}"
TASK_DEF_ARN = (f"arn:aws:ecs:{REGION}:{ACCOUNT}:task-definition/"
                f"{NAMES['task_family']}:1")
SERVICE_ARN = (f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/"
               f"{NAMES['cluster']}/{NAMES['service']}")
TASK_ARN = f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/{NAMES['cluster']}/abc123"
EXEC_ROLE_ARN = (f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/"
                 f"{NAMES['execution_role']}")
VPC_ID = "vpc-0123456789abcdef0"
SUBNET_ID = "subnet-0123456789abcdef0"
GROUP_ID = "sg-0123456789abcdef0"


class FakeError(Exception):
    def __init__(self, code, message=""):
        super().__init__(f"{code}: {message}")
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeIAM:
    """Tag-checked input role plus the disposable execution role."""

    class exceptions:
        class NoSuchEntityException(Exception):
            pass

    def __init__(self, *, tags=None, exec_role_exists=False,
                 fail_put_policy=False):
        self.calls = []
        self.tags = tags if tags is not None else [
            {"Key": "Project", "Value": "Sentinel-NHI"},
            {"Key": "SentinelNHILab", "Value": "discovery-v1"}]
        self.exec_role = ({"RoleName": NAMES["execution_role"],
                           "Arn": EXEC_ROLE_ARN}
                          if exec_role_exists else None)
        self.exec_policy = None
        self.fail_put_policy = fail_put_policy

    def get_role(self, RoleName):
        self.calls.append(("get_role", RoleName))
        if RoleName == harness.ECS_ROLE_NAME:
            return {"Role": {"RoleName": RoleName, "Arn": ROLE_ARN,
                             "Tags": self.tags}}
        assert RoleName == NAMES["execution_role"]
        if self.exec_role is None:
            raise self.exceptions.NoSuchEntityException("NoSuchEntity")
        return {"Role": dict(self.exec_role)}

    def create_role(self, RoleName, Path, AssumeRolePolicyDocument,
                    Description, Tags):
        self.calls.append(("create_role", RoleName, Path))
        assert RoleName == NAMES["execution_role"]
        trust = json.loads(AssumeRolePolicyDocument)
        assert trust["Statement"][0]["Principal"] == {
            "Service": "ecs-tasks.amazonaws.com"}
        assert {t["Key"]: t["Value"] for t in Tags}["SentinelNHILab"] == harness.LAB_TAG
        self.exec_role = {"RoleName": RoleName, "Arn": EXEC_ROLE_ARN}
        return {"Role": dict(self.exec_role)}

    def put_role_policy(self, RoleName, PolicyName, PolicyDocument):
        self.calls.append(("put_role_policy", RoleName, PolicyName))
        if self.fail_put_policy:
            raise RuntimeError("put_role_policy boom")
        policy = json.loads(PolicyDocument)
        actions = policy["Statement"][0]["Action"]
        assert set(actions) == {"ecr-public:GetAuthorizationToken",
                                "sts:GetServiceBearerToken"}, \
            "execution role must stay scoped to public-image pull"
        self.exec_policy = PolicyName

    def delete_role_policy(self, RoleName, PolicyName):
        self.calls.append(("delete_role_policy", RoleName, PolicyName))
        self.exec_policy = None

    def delete_role(self, RoleName):
        self.calls.append(("delete_role", RoleName))
        assert self.exec_policy is None, "role deleted with inline policy"
        self.exec_role = None


class FakeEC2:
    """Default VPC/subnet and the disposable security group only."""

    def __init__(self, *, group_exists=False, sg_delete_dependency=0):
        self.calls = []
        self.group_exists = group_exists
        self.group = None
        self.sg_delete_dependency = sg_delete_dependency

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

    def create_security_group(self, GroupName, Description, VpcId,
                              TagSpecifications):
        self.calls.append(("create_security_group", GroupName, VpcId))
        assert GroupName == NAMES["security_group"]
        self.group = {"GroupId": GROUP_ID, "GroupName": GroupName,
                      "IpPermissions": [],
                      "IpPermissionsEgress": [{
                          "IpProtocol": "-1",
                          "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
        return {"GroupId": GROUP_ID}

    def revoke_security_group_egress(self, GroupId, IpPermissions):
        self.calls.append(("revoke_security_group_egress", GroupId))
        self.group["IpPermissionsEgress"] = []

    def authorize_security_group_egress(self, GroupId, IpPermissions):
        self.calls.append(("authorize_security_group_egress", GroupId,
                           IpPermissions))
        assert IpPermissions == [{
            "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        self.group["IpPermissionsEgress"] = IpPermissions

    def delete_security_group(self, GroupId):
        self.calls.append(("delete_security_group", GroupId))
        if self.sg_delete_dependency:
            self.sg_delete_dependency -= 1
            raise FakeError("DependencyViolation", "ENI still attached")
        self.group = None


class FakeECS:
    def __init__(self, *, cluster_status=None, task_revisions=(),
                 leftover_service=False, task_statuses=("RUNNING",),
                 stopped_reason=None, service_lag_failures=0,
                 fail_create_service=False):
        self.calls = []
        self.cluster_status = cluster_status
        self.task_revisions = list(task_revisions)
        self.service = self._service("ACTIVE") if leftover_service else None
        self.task_statuses = list(task_statuses)
        self.task = None
        self.stopped_reason = stopped_reason
        self.service_lag_failures = service_lag_failures
        self.fail_create_service = fail_create_service

    def _service(self, status, desired=1):
        return {"serviceName": NAMES["service"], "serviceArn": SERVICE_ARN,
                "status": status, "desiredCount": desired,
                "runningCount": 1 if status == "ACTIVE" and desired else 0,
                "pendingCount": 0, "taskDefinition": TASK_DEF_ARN}

    def describe_clusters(self, clusters):
        self.calls.append(("describe_clusters", tuple(clusters)))
        if self.cluster_status is None:
            return {"clusters": [], "failures": [{"arn": clusters[0],
                                                  "reason": "MISSING"}]}
        return {"clusters": [{"clusterName": NAMES["cluster"],
                              "clusterArn": CLUSTER_ARN,
                              "status": self.cluster_status}], "failures": []}

    def describe_services(self, cluster, services):
        self.calls.append(("describe_services", cluster, tuple(services)))
        if self.cluster_status is None:
            raise FakeError("ClusterNotFoundException", "cluster missing")
        if self.service is None:
            return {"services": [], "failures": [{"arn": services[0],
                                                  "reason": "MISSING"}]}
        return {"services": [dict(self.service)], "failures": []}

    def list_task_definitions(self, familyPrefix, status):
        self.calls.append(("list_task_definitions", familyPrefix, status))
        return {"taskDefinitionArns": [arn for arn, state in self.task_revisions
                                       if state == status]}

    def create_cluster(self, clusterName, tags):
        self.calls.append(("create_cluster", clusterName))
        assert clusterName == NAMES["cluster"]
        self.cluster_status = "ACTIVE"
        return {"cluster": {"clusterName": clusterName,
                            "clusterArn": CLUSTER_ARN, "status": "ACTIVE"}}

    def register_task_definition(self, **kwargs):
        self.calls.append(("register_task_definition", kwargs))
        assert kwargs["family"] == NAMES["task_family"]
        assert kwargs["taskRoleArn"] == ROLE_ARN
        assert kwargs["executionRoleArn"] == EXEC_ROLE_ARN
        assert kwargs["requiresCompatibilities"] == ["FARGATE"]
        assert kwargs["cpu"] == "256" and kwargs["memory"] == "512"
        container = kwargs["containerDefinitions"][0]
        assert container["command"] == [f"sleep {harness.SLEEP_SECONDS}"]
        assert "portMappings" not in container
        assert "logConfiguration" not in container
        self.task_revisions.append((TASK_DEF_ARN, "ACTIVE"))
        return {"taskDefinition": {"taskDefinitionArn": TASK_DEF_ARN,
                                   "status": "ACTIVE"}}

    def create_service(self, **kwargs):
        self.calls.append(("create_service", kwargs))
        assert kwargs["desiredCount"] == 1
        assert kwargs["launchType"] == "FARGATE"
        assert kwargs["enableExecuteCommand"] is False
        awsvpc = kwargs["networkConfiguration"]["awsvpcConfiguration"]
        assert awsvpc["assignPublicIp"] == "ENABLED"
        assert awsvpc["securityGroups"] == [GROUP_ID]
        assert awsvpc["subnets"] == [SUBNET_ID]
        if self.service_lag_failures:
            self.service_lag_failures -= 1
            raise FakeError("AccessDeniedException",
                            "ECS was unable to assume the role "
                            f"{NAMES['execution_role']}")
        if self.fail_create_service:
            raise RuntimeError("create_service boom")
        self.service = self._service("ACTIVE", desired=1)
        self.task = {"taskArn": TASK_ARN, "clusterArn": CLUSTER_ARN,
                     "taskDefinitionArn": TASK_DEF_ARN,
                     "lastStatus": self.task_statuses[0],
                     "desiredStatus": "RUNNING", "launchType": "FARGATE",
                     "containers": [{"name": "probe"}]}
        if self.stopped_reason:
            self.task["stoppedReason"] = self.stopped_reason
        return {"service": dict(self.service)}

    def list_tasks(self, cluster, serviceName, desiredStatus):
        self.calls.append(("list_tasks", cluster, serviceName, desiredStatus))
        if self.task is None or self.task["desiredStatus"] != "RUNNING":
            return {"taskArns": []}
        return {"taskArns": [TASK_ARN]}

    def describe_tasks(self, cluster, tasks):
        self.calls.append(("describe_tasks", cluster, tuple(tasks)))
        if self.task is None:
            return {"tasks": [], "failures": []}
        if len(self.task_statuses) > 1:
            self.task_statuses.pop(0)
            self.task["lastStatus"] = self.task_statuses[0]
        return {"tasks": [dict(self.task)], "failures": []}

    def update_service(self, cluster, service, desiredCount):
        self.calls.append(("update_service", cluster, service, desiredCount))
        self.service["desiredCount"] = desiredCount
        return {"service": dict(self.service)}

    def stop_task(self, cluster, task, reason):
        self.calls.append(("stop_task", cluster, task, reason))
        assert self.service["desiredCount"] == 0, \
            "task stopped before service scaled to zero"
        self.task["lastStatus"] = "STOPPED"
        self.task["desiredStatus"] = "STOPPED"
        return {"task": dict(self.task)}

    def delete_service(self, cluster, service, force):
        self.calls.append(("delete_service", cluster, service, force))
        self.service = self._service("INACTIVE", desired=0)
        return {"service": dict(self.service)}

    def deregister_task_definition(self, taskDefinition):
        self.calls.append(("deregister_task_definition", taskDefinition))
        self.task_revisions = [(arn, "INACTIVE" if arn == taskDefinition
                                else state)
                               for arn, state in self.task_revisions]
        return {"taskDefinition": {"taskDefinitionArn": taskDefinition,
                                   "status": "INACTIVE"}}

    def delete_task_definitions(self, taskDefinitions):
        self.calls.append(("delete_task_definitions", tuple(taskDefinitions)))
        self.task_revisions = [(arn, state) for arn, state in self.task_revisions
                               if arn not in taskDefinitions]
        return {"taskDefinitions": [], "failures": []}

    def delete_cluster(self, cluster):
        self.calls.append(("delete_cluster", cluster))
        assert self.service is None or self.service["status"] == "INACTIVE"
        self.cluster_status = "INACTIVE"
        return {"cluster": {"clusterName": cluster, "clusterArn": CLUSTER_ARN,
                            "status": "INACTIVE"}}


def snapshot_with_binding(*, exec_binding=True):
    identities = [{
        "arn": ROLE_ARN,
        "ecs_workloads": [{
            "arn": TASK_ARN, "cluster_arn": CLUSTER_ARN,
            "task_definition_arn": TASK_DEF_ARN,
            "role_field": "taskRoleArn", "state": "RUNNING",
            "source": "ecs:DescribeTasks"}],
        "ecs_definitions": [{
            "arn": TASK_DEF_ARN, "role_field": "taskRoleArn",
            "state": "ACTIVE", "service_arns": [SERVICE_ARN],
            "live": True, "source": "ecs:DescribeTaskDefinition"}]}]
    if exec_binding:
        identities.append({
            "arn": EXEC_ROLE_ARN,
            "ecs_workloads": [{
                "arn": TASK_ARN, "cluster_arn": CLUSTER_ARN,
                "task_definition_arn": TASK_DEF_ARN,
                "role_field": "executionRoleArn", "state": "RUNNING",
                "source": "ecs:DescribeTasks"}]})
    return {
        "identities": identities,
        "ecs_binding_coverage": {
            "status": "collected", "bindings_seen": 2, "errors": [],
            "clusters": [CLUSTER_ARN],
            "sources": {"tasks": {"status": "collected", "items_seen": 1,
                                  "errors": []}}},
    }


def run(iam=None, ecs=None, ec2=None, scan_fn=None, **kwargs):
    return harness.run_ecs_running_task_lab(
        iam or FakeIAM(), ecs or FakeECS(), ec2 or FakeEC2(),
        scan_fn=scan_fn or snapshot_with_binding,
        project_id=ACCOUNT, sleep_fn=lambda _: None, run_id=RUN_ID, **kwargs)


def test_happy_path_verified_and_cleaned_up():
    iam, ecs, ec2 = FakeIAM(), FakeECS(
        task_statuses=("PROVISIONING", "PENDING", "RUNNING")), FakeEC2()
    report = run(iam, ecs, ec2)
    assert report["status"] == "verified"
    assert report["cleanup_completed"] is True
    for key in ("task_absent_verified", "service_absent_verified",
                "task_definition_absent_verified", "cluster_absent_verified",
                "security_group_absent_verified",
                "execution_role_absent_verified"):
        assert report["cleanup"][key] is True, key
    assert report["task_state"]["last_status"] == "RUNNING"
    assert report["fixtures"]["assign_public_ip"] == "ENABLED"
    assert "NAT" in report["fixtures"]["public_ip_reason"]
    assert "cent" in report["cost_note"]
    verdict = report["bindings"]["ecs_running_task_role"]
    assert verdict["verified"] is True
    assert verdict["execution_role_binding"]["role_field"] == "executionRoleArn"
    assert ACCOUNT not in json.dumps(report)
    # Cleanup order: scale 0, stop, delete service, definition, cluster.
    order = [c[0] for c in ecs.calls]
    assert (order.index("update_service") < order.index("stop_task")
            < order.index("delete_service")
            < order.index("deregister_task_definition")
            < order.index("delete_cluster"))
    assert ecs.task["lastStatus"] == "STOPPED"
    assert ecs.cluster_status == "INACTIVE" and ecs.task_revisions == []
    assert iam.exec_role is None and ec2.group is None


def test_execution_role_binding_reported_not_gated():
    report = run(scan_fn=lambda: snapshot_with_binding(exec_binding=False))
    assert report["status"] == "verified"
    verdict = report["bindings"]["ecs_running_task_role"]
    assert verdict["execution_role_binding"] is None
    assert verdict["execution_role_identity_seen"] is False


def test_pre_existing_cluster_refuses_and_creates_nothing():
    iam, ecs, ec2 = FakeIAM(), FakeECS(cluster_status="INACTIVE"), FakeEC2()
    report = run(iam, ecs, ec2)
    assert report["status"] == "incomplete"
    assert "already exists (INACTIVE)" in report["error"]
    assert not any(c[0].startswith(("create_", "register_", "delete_"))
                   for c in ecs.calls)
    assert iam.exec_role is None and ec2.group is None


def test_pre_existing_execution_role_refuses():
    iam, ecs = FakeIAM(exec_role_exists=True), FakeECS()
    report = run(iam, ecs)
    assert report["status"] == "incomplete"
    assert "Execution role" in report["error"]
    assert iam.exec_role is not None  # untouched
    assert not any(c[0] in ("create_cluster", "create_service")
                   for c in ecs.calls)


def test_pre_existing_task_family_refuses():
    ecs = FakeECS(task_revisions=[(TASK_DEF_ARN, "ACTIVE")])
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "already has ACTIVE revisions" in report["error"]
    assert ecs.task_revisions == [(TASK_DEF_ARN, "ACTIVE")]


def test_untagged_input_role_refuses_before_creating():
    ecs, ec2 = FakeECS(), FakeEC2()
    report = run(iam=FakeIAM(tags=[]), ecs=ecs, ec2=ec2)
    assert report["status"] == "incomplete"
    assert "not found" in report["error"]
    assert ecs.calls == [] and ec2.calls == []


def test_execution_role_propagation_lag_retried():
    ecs = FakeECS(service_lag_failures=2)
    report = run(ecs=ecs)
    assert report["status"] == "verified"
    assert [c[0] for c in ecs.calls].count("create_service") == 3


def test_task_stopped_before_running_fails_with_reason_and_cleans_up():
    iam, ecs, ec2 = (FakeIAM(),
                     FakeECS(task_statuses=("STOPPED",),
                             stopped_reason="CannotPullContainerError"),
                     FakeEC2())
    report = run(iam, ecs, ec2)
    assert report["status"] == "incomplete"
    assert "CannotPullContainerError" in report["error"]
    assert report["cleanup_completed"] is True
    assert ecs.service["status"] == "INACTIVE"
    assert iam.exec_role is None and ec2.group is None


def test_create_service_failure_still_cleans_up_everything():
    iam, ecs, ec2 = FakeIAM(), FakeECS(fail_create_service=True), FakeEC2()
    report = run(iam, ecs, ec2)
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is True
    assert ecs.task_revisions == [] and ecs.cluster_status == "INACTIVE"
    assert iam.exec_role is None and ec2.group is None


def test_put_policy_failure_still_deletes_execution_role():
    iam = FakeIAM(fail_put_policy=True)
    report = run(iam=iam)
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is True
    assert iam.exec_role is None


def test_missing_binding_fails_but_stops_task():
    ecs = FakeECS()
    empty = {"identities": [{"arn": ROLE_ARN, "ecs_workloads": [],
                             "ecs_definitions": []}],
             "ecs_binding_coverage": {
                 "status": "collected", "bindings_seen": 0, "errors": [],
                 "clusters": [CLUSTER_ARN],
                 "sources": {"tasks": {"status": "collected",
                                       "items_seen": 1, "errors": []}}}}
    report = run(ecs=ecs, scan_fn=lambda: empty)
    assert report["status"] == "incomplete"
    assert "ecs_running_task_role" in report["error"]
    assert report["cleanup_completed"] is True
    assert ecs.task["lastStatus"] == "STOPPED"


def test_sg_delete_dependency_violation_retried():
    ec2 = FakeEC2(sg_delete_dependency=2)
    report = run(ec2=ec2)
    assert report["status"] == "verified"
    assert [c[0] for c in ec2.calls].count("delete_security_group") == 3


def test_verify_rejects_pending_or_uncollected():
    expected = {"ecs_role_arn": ROLE_ARN, "cluster_arn": CLUSTER_ARN,
                "task_definition_arn": TASK_DEF_ARN,
                "service_arn": SERVICE_ARN, "task_arn": TASK_ARN,
                "execution_role_arn": EXEC_ROLE_ARN}
    snapshot = snapshot_with_binding()
    snapshot["identities"][0]["ecs_workloads"][0]["state"] = "PENDING"
    verdict = harness.verify_bindings(snapshot, expected)["ecs_running_task_role"]
    assert verdict["verified"] is False
    assert any("state=" in p for p in verdict["problems"])

    snapshot = snapshot_with_binding()
    snapshot["ecs_binding_coverage"]["sources"]["tasks"]["status"] = "partial"
    verdict = harness.verify_bindings(snapshot, expected)["ecs_running_task_role"]
    assert verdict["verified"] is False
    assert any("tasks coverage" in p for p in verdict["problems"])


def test_unique_names_and_strict_validation():
    a, b = harness.fixture_names("aaaa1111"), harness.fixture_names("bbbb2222")
    assert len({a[k] for k in a if k != "run_id"}
               | {b[k] for k in b if k != "run_id"}) == 10
    report = run()
    assert report["run_id"] == RUN_ID
    assert report["fixtures"]["cluster"] == NAMES["cluster"]
    assert harness.fixture_names()["run_id"] != harness.fixture_names()["run_id"]
    for key, bad in (("cluster", "SentinelNHI-Lab-Svc-Cluster-testrun1"),
                     ("service", "sentinelnhi-lab-service-testrun1"),
                     ("execution_role", "SentinelNHI-Lab-ECS"),
                     ("security_group", "default")):
        with pytest.raises(ValueError):
            harness.validate_fixture_names(dict(a, **{key: bad}))


def test_invalid_run_id_rejected_before_any_aws_call():
    ecs, ec2 = FakeECS(), FakeEC2()
    for bad in ("", "SHORT", "has-dash-123", "under_score1", "x" * 17, 12345678):
        with pytest.raises(ValueError):
            harness.run_ecs_running_task_lab(
                FakeIAM(), ecs, ec2, scan_fn=snapshot_with_binding,
                project_id=ACCOUNT, sleep_fn=lambda _: None, run_id=bad)
    assert ecs.calls == [] and ec2.calls == []
