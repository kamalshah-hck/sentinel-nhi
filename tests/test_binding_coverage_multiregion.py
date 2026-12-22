"""Binding coverage (ECS/EC2/EventBridge) and multi-region discovery.

Fake clients only; no AWS calls. Coverage semantics under test:
collected = no read failed, partial = some data plus recorded
errors, unavailable = listing failed with nothing usable. A partial
or unavailable source must never read as proof a binding is absent.
"""

from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError

from sentinel_nhi import binding_history, discovery
from sentinel_nhi.schedules import collect_schedule_role_bindings
from sentinel_nhi.workload_bindings import collect_ec2, collect_ecs, collect_instance_profiles

ACCOUNT = "111111111111"
ROLE_A = f"arn:aws:iam::{ACCOUNT}:role/app"
ROLE_B = f"arn:aws:iam::{ACCOUNT}:role/exec"
CREATED = datetime(2026, 1, 1, tzinfo=timezone.utc)


def denied():
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Op")


class FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        pages = self._pages(kwargs) if callable(self._pages) else self._pages
        if isinstance(pages, Exception):
            raise pages
        yield from pages


class FakeClient:
    """pages: operation -> [page, ...] | Exception | callable(kwargs).

    methods: name -> callable(**kwargs) | value | Exception.
    """

    def __init__(self, pages=None, methods=None):
        self._pages = pages or {}
        self._methods = methods or {}
        self.calls = []

    def get_paginator(self, operation):
        self.calls.append(operation)
        return FakePaginator(self._pages[operation])

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        target = self._methods[name]

        def call(**kwargs):
            self.calls.append(name)
            if callable(target):
                return target(**kwargs)
            if isinstance(target, Exception):
                raise target
            return target
        return call


def roles(*specs):
    return {arn: {"arn": arn, "name": arn.rsplit("/", 1)[-1], "types": list(types)}
            for arn, types in specs}


def collector(iam=None):
    return discovery._Collector(iam or FakeClient())


# ---------------------------------------------------------------- ECS

def ecs_client(*, service_error_cluster=None):
    cluster1 = f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:cluster/one"
    cluster2 = f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:cluster/two"
    definition = f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:task-definition/app:3"
    service = f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:service/one/app"
    task = f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:task/one/abc"

    def list_services(kwargs):
        if kwargs["cluster"] == service_error_cluster:
            return denied()
        if kwargs["cluster"] == cluster1:
            return [{"serviceArns": [service]}]
        return [{"serviceArns": []}]

    return FakeClient(
        pages={
            "list_clusters": [{"clusterArns": [cluster1]}, {"clusterArns": [cluster2]}],
            "list_services": list_services,
            "list_tasks": lambda kw: [{"taskArns": [task]}] if kw["cluster"] == cluster1
                                     else [{"taskArns": []}],
            "list_task_definitions": lambda kw: (
                [{"taskDefinitionArns": [definition]}] if kw["status"] == "ACTIVE"
                else [{"taskDefinitionArns": [definition.replace(":3", ":2")]}]),
        },
        methods={
            "describe_services": lambda **kw: {"services": [{
                "serviceArn": service, "serviceName": "app", "status": "ACTIVE",
                "roleArn": ROLE_B, "taskDefinition": definition,
                "deployments": [{"taskDefinition": definition}]}], "failures": []},
            "describe_tasks": lambda **kw: {"tasks": [{
                "taskArn": task, "lastStatus": "RUNNING",
                "taskDefinitionArn": definition, "overrides": {}}], "failures": []},
            "describe_task_definition": lambda **kw: {"taskDefinition": {
                "taskRoleArn": ROLE_A, "executionRoleArn": ROLE_B, "status": "ACTIVE"}},
        })


def test_ecs_binds_tasks_services_and_deployed_definitions():
    found = roles((ROLE_A, ["T2"]), (ROLE_B, ["T2"]))
    coll = collector()
    coverage = collect_ecs(found, ecs_client(), coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "collected"
    assert coverage["revisions_collected"] is False
    assert {name: src["status"] for name, src in coverage["sources"].items()} == {
        "clusters": "collected", "services": "collected",
        "tasks": "collected", "task_definitions": "collected"}
    assert coverage["clusters_seen"] == 2  # both paginator pages
    assert [row["role_field"] for row in found[ROLE_A]["ecs_workloads"]] == ["taskRoleArn"]
    assert [row["role_field"] for row in found[ROLE_B]["ecs_workloads"]] == ["executionRoleArn"]
    assert found[ROLE_B]["ecs_services"][0]["role_field"] == "roleArn"
    assert found[ROLE_B]["ecs_services"][0]["live"] is True
    definition = found[ROLE_A]["ecs_definitions"][0]
    assert definition["live"] is True and definition["service_arns"]
    assert coverage["bindings_seen"] == 5


def test_ecs_extended_revisions_include_inactive_undeployed():
    found = roles((ROLE_A, ["T2"]), (ROLE_B, ["T2"]))
    coll = collector()
    coverage = collect_ecs(found, ecs_client(), coll.items, coll.attempt, coll.errors,
                           include_revisions=True)
    assert coverage["status"] == "collected" and coverage["revisions_collected"] is True
    assert coverage["task_definitions_seen"] == 2
    live = sorted(row["live"] for row in found[ROLE_A]["ecs_definitions"])
    assert live == [False, True]


def test_ecs_unavailable_when_cluster_listing_fails():
    found = roles((ROLE_A, ["T2"]))
    coll = collector()
    client = FakeClient(pages={"list_clusters": denied()})
    coverage = collect_ecs(found, client, coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "unavailable"
    assert coverage["sources"]["clusters"]["status"] == "unavailable"
    assert coverage["sources"]["services"]["blocked_by"] == "clusters"
    assert coverage["errors"] and coverage["errors"][0]["code"] == "AccessDenied"
    assert "ecs_workloads" not in found[ROLE_A]


def test_ecs_partial_when_one_cluster_fails():
    cluster2 = f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:cluster/two"
    found = roles((ROLE_A, ["T2"]), (ROLE_B, ["T2"]))
    coll = collector()
    coverage = collect_ecs(found, ecs_client(service_error_cluster=cluster2),
                           coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "partial"
    assert coverage["sources"]["services"]["status"] == "partial"
    assert found[ROLE_A]["ecs_workloads"]  # other cluster still collected
    assert coll.errors


# ---------------------------------------------------------------- EC2

PROFILE = f"arn:aws:iam::{ACCOUNT}:instance-profile/app"
PROFILE2 = f"arn:aws:iam::{ACCOUNT}:instance-profile/other"


def profile(arn, name, role_arn):
    return {"Arn": arn, "InstanceProfileName": name, "InstanceProfileId": f"ID-{name}",
            "Roles": [{"Arn": role_arn}] if role_arn else []}


def ec2_client(instances):
    return FakeClient(pages={"describe_instances": [
        {"Reservations": [{"Instances": instances}]}]})


def instance(instance_id, profile_arn=None, profile_id=None, state="running"):
    row = {"InstanceId": instance_id, "State": {"Name": state}}
    if profile_arn or profile_id:
        row["IamInstanceProfile"] = {"Arn": profile_arn, "Id": profile_id}
    return row


def test_ec2_profiles_and_instances_bind_and_unresolved_reported():
    iam = FakeClient(pages={"list_instance_profiles": [
        {"InstanceProfiles": [profile(PROFILE, "app", ROLE_A)]},
        {"InstanceProfiles": [profile(PROFILE2, "other", ROLE_B)]}]})
    found = roles((ROLE_A, ["T3"]), (ROLE_B, ["T3"]))
    coll = collector(iam)
    state = collect_instance_profiles(found, coll.items, coll.errors)
    assert state["coverage"]["status"] == "collected"
    assert state["coverage"]["profiles_seen"] == 2  # both pages
    assert found[ROLE_A]["ec2_instance_profiles"][0]["live"] is False

    client = ec2_client([
        instance("i-1", PROFILE, "ID-app"),
        instance("i-2", None, "ID-other"),                 # resolved by profile Id
        instance("i-3", f"arn:aws:iam::{ACCOUNT}:instance-profile/ghost", "ID-ghost"),
        instance("i-4"),                                   # no profile
    ])
    coverage = collect_ec2(found, client, coll.items, coll.errors, profile_state=state)
    assert coverage["status"] == "collected"
    assert coverage["instances_seen"] == 4
    assert [row["instance_id"] for row in found[ROLE_A]["ec2_workloads"]] == ["i-1"]
    assert [row["instance_id"] for row in found[ROLE_B]["ec2_workloads"]] == ["i-2"]
    assert [row["instance_id"] for row in coverage["unresolved_profile_instances"]] == ["i-3"]


def test_ec2_profile_listing_failure_falls_back_per_role_partial():
    iam = FakeClient(pages={
        "list_instance_profiles": denied(),
        "list_instance_profiles_for_role": [{"InstanceProfiles": [profile(PROFILE, "app", ROLE_A)]}]})
    found = roles((ROLE_A, ["T3"]))
    coll = collector(iam)
    state = collect_instance_profiles(found, coll.items, coll.errors)
    assert state["coverage"]["status"] == "partial"
    assert state["coverage"]["fallback_used"] is True
    coverage = collect_ec2(found, ec2_client([instance("i-1", PROFILE)]),
                           coll.items, coll.errors, profile_state=state)
    assert coverage["status"] == "partial"
    assert found[ROLE_A]["ec2_workloads"][0]["instance_id"] == "i-1"


def test_ec2_unavailable_when_profiles_and_instances_fail():
    iam = FakeClient(pages={"list_instance_profiles": denied(),
                            "list_instance_profiles_for_role": denied()})
    found = roles((ROLE_A, ["T3"]))
    coll = collector(iam)
    client = FakeClient(pages={"describe_instances": denied()})
    coverage = collect_ec2(found, client, coll.items, coll.errors)
    assert coverage["status"] == "unavailable"
    assert coverage["sources"]["instance_profiles"]["status"] == "unavailable"
    assert coverage["sources"]["instances"]["status"] == "unavailable"
    assert len(coverage["errors"]) == 3


# ---------------------------------------------------------- EventBridge

SCHEDULE = f"arn:aws:scheduler:ap-southeast-2:{ACCOUNT}:schedule/default/nightly"
RULE = f"arn:aws:events:ap-southeast-2:{ACCOUNT}:rule/app-bus/deploy"


def scheduler_client(*, fail=False):
    details = {"Name": "nightly", "Arn": SCHEDULE, "State": "ENABLED",
               "ScheduleExpression": "rate(1 day)",
               "Target": {"Arn": f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:job",
                          "RoleArn": ROLE_A}}
    return FakeClient(
        pages={"list_schedules": denied() if fail else [
            {"Schedules": [{"Name": "nightly", "GroupName": "default", "Arn": SCHEDULE,
                            "Target": {"Arn": details["Target"]["Arn"]}}]},
            {"Schedules": []}]},
        methods={"get_schedule": details})


def events_client(*, fail=False, buses_fail=False):
    rule = {"Name": "deploy", "Arn": RULE, "State": "DISABLED",
            "ScheduleExpression": "cron(0 1 * * ? *)", "RoleArn": ROLE_B}
    return FakeClient(
        pages={
            "list_rules": denied() if fail else lambda kw: (
                [{"Rules": [rule]}] if kw["EventBusName"] == "app-bus" else [{"Rules": []}]),
            "list_targets_by_rule": [{"Targets": [{
                "Id": "1", "Arn": f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:cluster/one",
                "RoleArn": ROLE_A}]}],
        },
        methods={"list_event_buses": denied() if buses_fail else {
            "EventBuses": [{"Name": "default"}, {"Name": "app-bus"}]}})


def test_eventbridge_schedule_role_bindings():
    found = roles((ROLE_A, []), (ROLE_B, []))
    coll = collector()
    coverage = collect_schedule_role_bindings(
        found, events_client(), scheduler_client(), coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "collected"
    assert coverage["bindings_seen"] == 3
    fields = sorted((row["source"], row["role_field"], row["live"])
                    for row in found[ROLE_A]["schedule_workloads"])
    assert fields == [("events:ListTargetsByRule", "Target.RoleArn", False),
                      ("scheduler:GetSchedule", "Target.RoleArn", True)]
    rule_binding = found[ROLE_B]["schedule_workloads"][0]
    assert rule_binding["role_field"] == "Rule.RoleArn"
    assert rule_binding["event_bus"] == "app-bus" and rule_binding["live"] is False
    assert all(row["schedule_reads_complete"] for row in found[ROLE_A]["schedule_workloads"])


def test_eventbridge_partial_and_unavailable():
    found = roles((ROLE_A, []), (ROLE_B, []))
    coll = collector()
    coverage = collect_schedule_role_bindings(
        found, events_client(), scheduler_client(fail=True), coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "partial"
    assert coverage["sources"]["scheduler"]["status"] == "unavailable"
    assert coverage["sources"]["events_rules"]["status"] == "collected"
    assert found[ROLE_B]["schedule_workloads"]  # events side still bound

    found = roles((ROLE_A, []))
    coll = collector()
    coverage = collect_schedule_role_bindings(
        found, events_client(fail=True), scheduler_client(fail=True),
        coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "unavailable"
    assert len(coverage["errors"]) >= 2


def test_eventbridge_bus_listing_failure_is_partial_not_silent():
    found = roles((ROLE_A, []), (ROLE_B, []))
    coll = collector()
    coverage = collect_schedule_role_bindings(
        found, events_client(buses_fail=True), None, coll.items, coll.attempt, coll.errors)
    assert coverage["status"] == "partial"  # fell back to default bus only
    assert coverage["sources"]["scheduler"]["status"] == "not_collected"
    assert coll.errors[0]["operation"] == "list_event_buses"


# ------------------------------------------------------------- collect()

def iam_client():
    return FakeClient(
        pages={
            "list_roles": [{"Roles": [{
                "Arn": ROLE_A, "RoleName": "app", "RoleId": "AROA1",
                "CreateDate": CREATED, "AssumeRolePolicyDocument": {}}]}],
            "list_users": [{"Users": []}],
            "list_instance_profiles": [{"InstanceProfiles": []}],
        },
        methods={"list_open_id_connect_providers": {"OpenIDConnectProviderList": []}})


def test_collect_lambda_unavailable_and_schedule_binding_summary():
    result = discovery.collect(
        iam_client(),
        lambda_client=FakeClient(pages={"list_functions": denied()}),
        events_client=events_client(), scheduler_client=scheduler_client(),
        project_id=ACCOUNT)
    assert result["lambda_binding_coverage"]["status"] == "unavailable"
    assert result["eventbridge_binding_coverage"]["status"] == "collected"
    assert result["schedule_coverage"]["status"] == "collected"
    assert result["schedule_coverage"]["target_coverage"]["status"] == "not_applicable"
    assert result["binding_coverage"]["lambda"] == "unavailable"
    assert result["collection_status"] == "partial"
    identity = result["identities"][0]
    assert identity["schedule_workloads"]
    assert all("region" not in row for row in identity["schedule_workloads"])


# --------------------------------------------------------- multi-region

def regional_clients(region, *, lambda_fail=False, ecs_crash=False):
    function = {"FunctionName": "job",
                "FunctionArn": f"arn:aws:lambda:{region}:{ACCOUNT}:function:job",
                "Role": ROLE_A}
    return {
        "lambda": FakeClient(pages={"list_functions": denied() if lambda_fail
                                    else [{"Functions": [function]}]}),
        "ecs": FakeClient(pages={"list_clusters": RuntimeError("boom") if ecs_crash
                                 else [{"clusterArns": []}],
                                 "list_services": [{"serviceArns": []}],
                                 "list_tasks": [{"taskArns": []}],
                                 "list_task_definitions": [{"taskDefinitionArns": []}]}),
        "ec2": FakeClient(pages={"describe_instances": [{"Reservations": []}],
                                 "describe_launch_templates": [{"LaunchTemplates": []}]}),
        "events": FakeClient(pages={"list_rules": [{"Rules": []}],
                                    "list_rule_names_by_target": [{"RuleNames": []}],
                                    "list_targets_by_rule": [{"Targets": []}]},
                             methods={"list_event_buses": {"EventBuses": [{"Name": "default"}]}}),
        "scheduler": FakeClient(pages={"list_schedules": [{"Schedules": []}]}),
        "autoscaling": FakeClient(pages={"describe_auto_scaling_groups": [{"AutoScalingGroups": []}]}),
        "config": FakeClient(), "s3": FakeClient(), "kms": FakeClient(),
    }


def fake_scan(monkeypatch, per_region):
    iam = iam_client()
    iam._pages["list_instance_profiles"] = [
        {"InstanceProfiles": [profile(PROFILE, "app", ROLE_A)]}]
    sessions = {}

    class FakeSession:
        def __init__(self, profile_name=None, region_name=None):
            self.region = region_name
            sessions[region_name] = self

        def client(self, name, config=None):
            if name == "sts":
                return FakeClient(methods={"get_caller_identity": {"Account": ACCOUNT}})
            if name == "iam":
                return iam
            return per_region[self.region][name]

    monkeypatch.setattr(discovery.boto3, "Session", FakeSession)
    monkeypatch.setattr(discovery, "collect_config",
                        lambda client, identities: {"status": "collected"})
    monkeypatch.setattr(discovery, "collect_bucket_policies",
                        lambda client, project, region: ({}, []))
    resource_regions = []
    monkeypatch.setattr(discovery, "collect_resource_policies",
                        lambda client, kms, identities, region=None:
                        (resource_regions.append(region), ({}, []))[1])
    monkeypatch.setattr("sentinel_nhi.effective_permissions.observed_resources",
                        lambda path, project, region: [])
    monkeypatch.setattr("sentinel_nhi.effective_permissions.permission_sets",
                        lambda snapshot: {})
    return iam, resource_regions


def test_scan_multi_region_merges_identities_and_isolates_errors(monkeypatch):
    per_region = {"ap-southeast-2": regional_clients("ap-southeast-2"),
                  "us-east-1": regional_clients("us-east-1", lambda_fail=True)}
    iam, resource_regions = fake_scan(monkeypatch, per_region)
    snapshot = discovery.scan(profile="none", expected_project=ACCOUNT,
                              regions="ap-southeast-2, us-east-1, ap-southeast-2")
    assert snapshot["region"] == "ap-southeast-2"
    assert snapshot["regions"] == ["ap-southeast-2", "us-east-1"]
    assert len(snapshot["identities"]) == 1
    assert iam.calls.count("list_roles") == 1  # IAM global, collected once
    identity = snapshot["identities"][0]
    assert [(row["arn"], row["region"]) for row in identity["lambda_workloads"]] == [
        (f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:job", "ap-southeast-2")]
    assert identity["ec2_instance_profiles"]  # global profile, bound once
    regional = snapshot["regional_coverage"]
    assert regional["ap-southeast-2"]["lambda_binding_coverage"]["status"] == "collected"
    assert regional["us-east-1"]["lambda_binding_coverage"]["status"] == "unavailable"
    assert snapshot["lambda_binding_coverage"]["status"] == "partial"
    assert snapshot["lambda_binding_coverage"]["bindings_seen"] == 1
    assert snapshot["collection_status"] == "partial"
    assert any(error.get("region") == "us-east-1" for error in snapshot["errors"])
    assert set(snapshot["pagination_by_region"]) == {"ap-southeast-2", "us-east-1"}
    assert set(snapshot["config_inventory_by_region"]) == {"ap-southeast-2", "us-east-1"}
    assert resource_regions == ["ap-southeast-2", "us-east-1"]


def test_scan_multi_region_same_role_both_regions(monkeypatch):
    per_region = {"ap-southeast-2": regional_clients("ap-southeast-2"),
                  "us-east-1": regional_clients("us-east-1")}
    fake_scan(monkeypatch, per_region)
    snapshot = discovery.scan(profile="none", expected_project=ACCOUNT,
                              regions=["ap-southeast-2", "us-east-1"])
    identity = snapshot["identities"][0]
    assert sorted(row["region"] for row in identity["lambda_workloads"]) == [
        "ap-southeast-2", "us-east-1"]
    assert snapshot["lambda_binding_coverage"]["status"] == "collected"
    assert snapshot["lambda_binding_coverage"]["bindings_seen"] == 2
    assert snapshot["collection_status"] == "complete"


def test_scan_multi_region_unexpected_failure_isolated(monkeypatch):
    per_region = {"ap-southeast-2": regional_clients("ap-southeast-2"),
                  "us-east-1": regional_clients("us-east-1", ecs_crash=True)}
    fake_scan(monkeypatch, per_region)
    snapshot = discovery.scan(profile="none", expected_project=ACCOUNT,
                              regions="ap-southeast-2,us-east-1")
    regional = snapshot["regional_coverage"]
    assert regional["ap-southeast-2"]["ecs_binding_coverage"]["status"] == "collected"
    assert regional["us-east-1"]["ecs_binding_coverage"]["status"] == "partial"
    assert any(error["code"] == "RuntimeError" and error["region"] == "us-east-1"
               for error in snapshot["errors"])
    assert snapshot["identities"][0]["lambda_workloads"]  # both Regions' Lambda kept


def test_resolve_regions_validation():
    assert discovery._resolve_regions(None, "us-east-1") == (["us-east-1"], "us-east-1", False)
    assert discovery._resolve_regions("us-east-1", ["ap-southeast-2", "us-east-1"])[1] == "us-east-1"
    with pytest.raises(ValueError, match="Invalid AWS Region"):
        discovery._resolve_regions(None, "not a region")
    with pytest.raises(ValueError, match="must be included"):
        discovery._resolve_regions("eu-west-1", "us-east-1,ap-southeast-2")
    with pytest.raises(ValueError, match="at least one"):
        discovery._resolve_regions(None, " , ")


def test_cli_regions_argument(monkeypatch):
    captured = {}
    monkeypatch.setattr(discovery, "scan", lambda **kw: captured.update(kw) or {
        "identities": [], "collection_status": "complete", "region": "us-east-1",
        "regions": ["us-east-1", "ap-southeast-2"], "errors": []})
    monkeypatch.setattr(discovery, "save_inventory", lambda path, result: None)
    assert discovery.main(["--regions", "us-east-1,ap-southeast-2",
                           "--project-id", ACCOUNT]) == 0
    assert captured["regions"] == "us-east-1,ap-southeast-2"
    with pytest.raises(SystemExit):
        discovery.main(["--region", "us-east-1", "--regions", "ap-southeast-2"])


def test_binding_history_new_fields_and_regional_keys():
    identity = {
        "schedule_workloads": [{"arn": SCHEDULE, "name": "nightly", "source": "scheduler:GetSchedule",
                                "live": True, "role_field": "Target.RoleArn",
                                "target_arn": "arn:aws:lambda:::function:job", "schedules": []}],
        "ecs_services": [{"arn": "arn:aws:ecs:::service/one/app", "name": "app",
                          "source": "ecs:DescribeServices", "live": True, "role_field": "roleArn"}],
        "ec2_instance_profiles": [{"arn": PROFILE, "name": "app",
                                   "source": "iam:ListInstanceProfiles", "live": False}],
        "ec2_workloads": [
            {"instance_id": "i-1", "source": "ec2:DescribeInstances", "region": "us-east-1"},
            {"instance_id": "i-1", "source": "ec2:DescribeInstances", "region": "ap-southeast-2"},
            {"instance_id": "i-2", "source": "ec2:DescribeInstances"}],
    }
    bindings = list(binding_history.read_bindings(identity, "2026-12-23T00:00:00+00:00", live=True))
    assert {row["service"] for row in bindings} == {
        "schedule", "ecs_service", "ec2_instance_profile", "ec2"}
    keys = [binding_history.binding_key(row) for row in bindings if row["service"] == "ec2"]
    assert len(set(keys)) == 3
    assert keys[2] == ("ec2", "i-2", None)  # legacy key shape preserved
    profile_row = next(row for row in bindings if row["service"] == "ec2_instance_profile")
    assert profile_row["live"] is False
