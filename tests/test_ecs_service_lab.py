"""ECS service harness: fake-client lifecycle, no AWS."""

import json

from sentinel_nhi.lab import check_ecs_service_lab as harness

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.ECS_ROLE_NAME}"
RUN_ID = "testrun1"
NAMES = harness.fixture_names(RUN_ID)
CLUSTER_ARN = f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/{NAMES['cluster']}"
TASK_ARN = (f"arn:aws:ecs:{REGION}:{ACCOUNT}:task-definition/"
            f"{NAMES['task_family']}:1")
SERVICE_ARN = (f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/"
               f"{NAMES['cluster']}/{NAMES['service']}")


class FakeIAM:
    """Only the tag-checked input role; the harness must never modify it."""

    def __init__(self, *, tags=None):
        self.calls = []
        self.tags = tags if tags is not None else [
            {"Key": "Project", "Value": "Sentinel-NHI"},
            {"Key": "SentinelNHILab", "Value": "discovery-v1"}]

    def get_role(self, RoleName):
        self.calls.append(("get_role", RoleName))
        assert RoleName == harness.ECS_ROLE_NAME
        return {"Role": {"RoleName": RoleName, "Arn": ROLE_ARN, "Tags": self.tags}}


class FakeECS:
    def __init__(self, *, cluster_status=None, task_revisions=(),
                 leftover_service=False, service_state=None,
                 fail_create_service=False, delete_lag=0,
                 leftover_status="ACTIVE", leftover_disappears_after=None):
        self.calls = []
        self.cluster_status = cluster_status  # None = absent
        self.task_revisions = list(task_revisions)  # (arn, status)
        self.service_state = service_state or {}
        self.service = None
        if leftover_service:
            self.service = self._service(leftover_status)
        self.delete_lag = delete_lag  # describes staying ACTIVE post-delete
        self.leftover_disappears_after = leftover_disappears_after
        self._describes_since_delete = 0
        self._leftover_describes = 0
        self.fail_create_service = fail_create_service

    def _service(self, status):
        return {"serviceName": NAMES['service'], "serviceArn": SERVICE_ARN,
                "status": status, "desiredCount": 0, "runningCount": 0,
                "pendingCount": 0, "taskDefinition": TASK_ARN,
                **self.service_state}

    def describe_clusters(self, clusters):
        self.calls.append(("describe_clusters", tuple(clusters)))
        if self.cluster_status is None:
            return {"clusters": [], "failures": [{"arn": clusters[0],
                                                  "reason": "MISSING"}]}
        return {"clusters": [{"clusterName": NAMES['cluster'],
                              "clusterArn": CLUSTER_ARN,
                              "status": self.cluster_status}], "failures": []}

    def list_task_definitions(self, familyPrefix, status):
        self.calls.append(("list_task_definitions", familyPrefix, status))
        return {"taskDefinitionArns": [arn for arn, state in self.task_revisions
                                       if state == status]}

    def create_cluster(self, clusterName, tags):
        self.calls.append(("create_cluster", clusterName, tags))
        assert {tag["key"]: tag["value"] for tag in tags}[
            "SentinelNHILab"] == harness.LAB_TAG
        self.cluster_status = "ACTIVE"
        return {"cluster": {"clusterName": clusterName,
                            "clusterArn": CLUSTER_ARN, "status": "ACTIVE"}}

    def register_task_definition(self, **kwargs):
        self.calls.append(("register_task_definition", kwargs))
        assert kwargs["family"] == NAMES['task_family']
        assert kwargs["taskRoleArn"] == ROLE_ARN
        assert "executionRoleArn" not in kwargs
        self.task_revisions.append((TASK_ARN, "ACTIVE"))
        return {"taskDefinition": {"taskDefinitionArn": TASK_ARN,
                                   "status": "ACTIVE"}}

    def create_service(self, **kwargs):
        self.calls.append(("create_service", kwargs))
        assert kwargs["desiredCount"] == 0, "a task must never be desired"
        assert kwargs["taskDefinition"] == TASK_ARN
        assert "roleArn" not in kwargs
        if self.fail_create_service:
            raise RuntimeError("create_service boom")
        self.service = self._service("ACTIVE")
        self.leftover_disappears_after = None
        return {"service": dict(self.service)}

    def describe_services(self, cluster, services):
        self.calls.append(("describe_services", cluster, tuple(services)))
        if self.service is not None and self._describes_since_delete:
            self._describes_since_delete += 1
            if self._describes_since_delete > self.delete_lag:
                self.service = self._service("INACTIVE")
        elif (self.service is not None
              and self.leftover_disappears_after is not None):
            self._leftover_describes += 1
            if self._leftover_describes > self.leftover_disappears_after:
                self.service = None
        if self.service is None:
            return {"services": [], "failures": [{"arn": services[0],
                                                  "reason": "MISSING"}]}
        return {"services": [dict(self.service)], "failures": []}

    def delete_service(self, cluster, service, force):
        self.calls.append(("delete_service", cluster, service, force))
        if self.delete_lag:
            self._describes_since_delete = 1  # stays ACTIVE, async delete
        else:
            self.service = self._service("INACTIVE")
        return {"service": dict(self.service)}

    def deregister_task_definition(self, taskDefinition):
        self.calls.append(("deregister_task_definition", taskDefinition))
        self.task_revisions = [(arn, "INACTIVE" if arn == taskDefinition else state)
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
        assert self.service is None or self.service["status"] == "INACTIVE", \
            "cluster deleted before service"
        self.cluster_status = "INACTIVE"
        return {"cluster": {"clusterName": cluster, "clusterArn": CLUSTER_ARN,
                            "status": "INACTIVE"}}


def snapshot_with_binding():
    return {
        "identities": [{"arn": ROLE_ARN,
                        "ecs_definitions": [{
                            "arn": TASK_ARN, "role_field": "taskRoleArn",
                            "state": "ACTIVE", "service_arns": [SERVICE_ARN],
                            "live": True,
                            "source": "ecs:DescribeTaskDefinition"}],
                        "ecs_workloads": []}],
        "ecs_binding_coverage": {
            "status": "collected", "bindings_seen": 1, "errors": [],
            "clusters": [CLUSTER_ARN],
            "sources": {"services": {"status": "collected", "items_seen": 1,
                                     "errors": []}}},
    }


def run(iam=None, ecs=None, scan_fn=None):
    return harness.run_ecs_service_lab(
        iam or FakeIAM(), ecs or FakeECS(),
        scan_fn=scan_fn or snapshot_with_binding,
        project_id=ACCOUNT, sleep_fn=lambda _: None, run_id=RUN_ID)


def test_happy_path_verified_and_cleaned_up():
    iam, ecs = FakeIAM(), FakeECS()
    report = run(iam, ecs)
    assert report["status"] == "verified"
    assert report["cleanup_completed"] is True
    assert report["cleanup"]["service_absent_verified"] is True
    assert report["cleanup"]["task_definition_absent_verified"] is True
    assert report["cleanup"]["cluster_absent_verified"] is True
    assert report["service_state"] == {
        "status": "ACTIVE", "desired_count": 0, "running_count": 0,
        "pending_count": 0, "task_definition_matches": True}
    assert all(v["verified"] for v in report["bindings"].values())
    assert ACCOUNT not in json.dumps(report)
    # Input role only read, never modified.
    assert [c[0] for c in iam.calls] == ["get_role"]
    # Cleanup order: service, task definition, cluster.
    order = [c[0] for c in ecs.calls]
    assert (order.index("delete_service")
            < order.index("deregister_task_definition")
            < order.index("delete_task_definitions")
            < order.index("delete_cluster"))
    assert ecs.cluster_status == "INACTIVE" and ecs.task_revisions == []


def test_pre_existing_inactive_unique_cluster_refuses():
    # Unique name should never pre-exist; even INACTIVE = collision.
    ecs = FakeECS(cluster_status="INACTIVE")
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "already exists (INACTIVE)" in report["error"]
    assert not any(c[0].startswith(("create_", "register_", "delete_"))
                   for c in ecs.calls)
    assert ecs.cluster_status == "INACTIVE"  # untouched


def test_pre_existing_active_cluster_refuses_and_creates_nothing():
    ecs = FakeECS(cluster_status="ACTIVE")
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0].startswith(("create_", "register_", "delete_",
                                    "deregister_")) for c in ecs.calls)
    assert ecs.cluster_status == "ACTIVE"  # untouched


def test_pre_existing_task_family_refuses_and_creates_nothing():
    ecs = FakeECS(task_revisions=[(TASK_ARN, "INACTIVE")])
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "already has INACTIVE revisions" in report["error"]
    assert not any(c[0] in ("create_cluster", "create_service")
                   for c in ecs.calls)
    assert ecs.task_revisions == [(TASK_ARN, "INACTIVE")]  # untouched


def test_leftover_service_under_unique_name_refuses():
    ecs = FakeECS(leftover_service=True)
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0] in ("create_cluster", "register_task_definition",
                            "create_service", "delete_service")
                   for c in ecs.calls)
    assert ecs.service["status"] == "ACTIVE"  # untouched
    assert report["cleanup_completed"] is True
    assert ecs.cluster_status is None  # never created


def test_untagged_input_role_refuses_before_creating():
    ecs = FakeECS()
    report = run(iam=FakeIAM(tags=[]), ecs=ecs)
    assert report["status"] == "incomplete"
    assert "not found" in report["error"]
    assert ecs.calls == []


def test_create_service_failure_still_cleans_up():
    ecs = FakeECS(fail_create_service=True)
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is True
    assert ecs.task_revisions == [] and ecs.cluster_status == "INACTIVE"


def test_running_task_state_is_rejected_but_cleaned_up():
    ecs = FakeECS(service_state={"runningCount": 1})
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "desiredCount 0" in report["error"]
    assert report["cleanup_completed"] is True
    assert ecs.service["status"] == "INACTIVE"


def test_missing_binding_fails_but_cleans_up():
    ecs = FakeECS()
    empty = {"identities": [{"arn": ROLE_ARN, "ecs_definitions": [],
                             "ecs_workloads": []}],
             "ecs_binding_coverage": {"status": "collected", "bindings_seen": 0,
                                      "errors": [], "clusters": [CLUSTER_ARN],
                                      "sources": {"services": {
                                          "status": "collected",
                                          "items_seen": 1, "errors": []}}}}
    report = run(ecs=ecs, scan_fn=lambda: empty)
    assert report["status"] == "incomplete"
    assert "ecs_service_task_role" in report["error"]
    assert report["cleanup_completed"] is True
    assert ecs.cluster_status == "INACTIVE"


def test_verify_rejects_undeployed_or_running_variants():
    expected = {"ecs_role_arn": ROLE_ARN, "cluster_arn": CLUSTER_ARN,
                "task_definition_arn": TASK_ARN, "service_arn": SERVICE_ARN}
    snapshot = snapshot_with_binding()
    entry = snapshot["identities"][0]["ecs_definitions"][0]
    entry["service_arns"] = []
    entry["live"] = False
    verdict = harness.verify_bindings(snapshot, expected)["ecs_service_task_role"]
    assert verdict["verified"] is False
    assert any("service_arns" in problem for problem in verdict["problems"])

    snapshot = snapshot_with_binding()
    snapshot["identities"][0]["ecs_workloads"] = [{
        "arn": f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/x/abc",
        "cluster_arn": CLUSTER_ARN, "role_field": "taskRoleArn",
        "state": "RUNNING", "source": "ecs:DescribeTasks"}]
    verdict = harness.verify_bindings(snapshot, expected)["ecs_service_task_role"]
    assert verdict["verified"] is False
    assert verdict["running_tasks_seen"] == 1


def test_async_service_delete_polled_until_inactive():
    # Live Wed 2026-12-23: bindings verified but exit 1 -- service still
    # ACTIVE desiredCount 0 immediately after delete_service.
    ecs = FakeECS(delete_lag=3)
    sleeps = []
    report = harness.run_ecs_service_lab(
        FakeIAM(), ecs, scan_fn=snapshot_with_binding, project_id=ACCOUNT,
        sleep_fn=sleeps.append, run_id=RUN_ID)
    assert report["status"] == "verified"
    assert report["cleanup"]["service_absent_verified"] is True
    assert report["cleanup"]["service_final_state"] == "INACTIVE"
    assert report["cleanup"]["service_absent_poll_attempts"] == 3
    assert sleeps == [5, 5]


def test_service_delete_poll_timeout_is_honest_failure():
    ecs = FakeECS(delete_lag=10 ** 6)
    report = harness.run_ecs_service_lab(
        FakeIAM(), ecs, scan_fn=snapshot_with_binding, project_id=ACCOUNT,
        sleep_fn=lambda _: None, cleanup_poll_seconds=10, run_id=RUN_ID)
    assert report["status"] == "incomplete"
    assert report["cleanup"]["service_absent_verified"] is False
    assert report["cleanup"]["service_final_state"] == "ACTIVE"
    assert report["cleanup"]["service_absent_poll_attempts"] == 3
    assert any("still ACTIVE after 10s" in e
               for e in report["cleanup"]["errors"])


def test_inactive_leftover_service_under_unique_name_refuses():
    ecs = FakeECS(leftover_service=True, leftover_status="INACTIVE")
    report = run(ecs=ecs)
    assert report["status"] == "incomplete"
    assert "already exists (INACTIVE)" in report["error"]
    assert not any(c[0] in ("create_cluster", "register_task_definition",
                            "create_service", "delete_service")
                   for c in ecs.calls)
    assert ecs.cluster_status is None  # never created


def test_unique_names_per_run_and_reported():
    a = harness.fixture_names("aaaa1111")
    b = harness.fixture_names("bbbb2222")
    assert len({a["cluster"], b["cluster"], a["service"], b["service"],
                a["task_family"], b["task_family"]}) == 6
    assert a["cluster"].startswith(harness.CLUSTER_PREFIX)
    assert a["service"].startswith(harness.SERVICE_PREFIX)
    assert a["task_family"].startswith(harness.TASK_FAMILY_PREFIX)
    report = run()
    assert report["run_id"] == RUN_ID
    assert report["fixtures"]["cluster"] == NAMES["cluster"]
    assert report["fixtures"]["service"] == NAMES["service"]
    assert report["fixtures"]["task_family"] == NAMES["task_family"]
    # Random live run-ids are unique and valid.
    assert harness.fixture_names()["run_id"] != harness.fixture_names()["run_id"]


def test_invalid_run_id_rejected_before_any_aws_call():
    import pytest
    ecs = FakeECS()
    for bad in ("", "SHORT", "has-dash-123", "under_score1", "x" * 17,
                "../escape1", None.__class__):
        with pytest.raises(ValueError):
            harness.run_ecs_service_lab(
                FakeIAM(), ecs, scan_fn=snapshot_with_binding,
                project_id=ACCOUNT, sleep_fn=lambda _: None,
                run_id=bad if isinstance(bad, str) else 12345678)
    assert ecs.calls == []


def test_strict_prefix_validation_rejects_foreign_names():
    import pytest
    good = harness.fixture_names(RUN_ID)
    for key, bad in (("cluster", harness.LEGACY_CLUSTER_NAME),
                     ("service", "sentinelnhi-lab-service-other999"),
                     ("task_family", "other-family-testrun1")):
        names = dict(good, **{key: bad})
        with pytest.raises(ValueError):
            harness.validate_fixture_names(names)


def test_cleanup_only_touches_own_unique_names():
    ecs = FakeECS()
    report = run(ecs=ecs)
    assert report["status"] == "verified"
    touched = set()
    for call in ecs.calls:
        for arg in call[1:]:
            if isinstance(arg, str):
                touched.add(arg)
            elif isinstance(arg, tuple):
                touched.update(x for x in arg if isinstance(x, str))
            elif isinstance(arg, dict):
                touched.update(v for v in arg.values()
                               if isinstance(v, str))
    legacy = {harness.LEGACY_CLUSTER_NAME, harness.LEGACY_SERVICE_NAME,
              harness.LEGACY_TASK_FAMILY}
    assert not (touched & legacy), "legacy lingering names must be ignored"
    deletes = [c for c in ecs.calls if c[0].startswith("delete_")]
    assert ("delete_service", NAMES["cluster"], NAMES["service"], True) in deletes
    assert ("delete_cluster", NAMES["cluster"]) in deletes
