"""Binding-fixture harness: ECS definition, EC2 profile, Scheduler role.

Creates only disposable, non-running fixtures -- an ECS cluster plus a
task definition whose task role is the existing ``SentinelNHI-Lab-ECS``
role (no service, no task), an IAM instance profile carrying the
existing ``SentinelNHI-Lab-EC2`` role (no instance), and a DISABLED
EventBridge Scheduler schedule targeting the retained ActivityProbe
Lambda under a disposable schedule role with no permission policies --
then runs read-only discovery and checks each binding appears:

- ``ecs_definitions`` on the ECS role (``role_field=taskRoleArn``,
  ACTIVE, ``live`` False because nothing deploys it) and the cluster
  in ``ecs_binding_coverage.clusters``;
- ``ec2_instance_profiles`` on the EC2 role (``live`` False: a profile
  alone is not a workload);
- ``schedule_workloads`` on the disposable schedule role
  (``role_field=Target.RoleArn``, DISABLED, ``live`` False).

Cleanup always runs in reverse creation order (schedule, schedule
role, profile role removal + profile, task-definition deregister +
delete, cluster), even when a check fails, and the cleanup outcome is
part of the report. If any fixture name already exists the harness
refuses before creating anything and touches nothing -- it never
deletes a pre-existing resource it did not create. The existing lab
roles and the ActivityProbe function are inputs only and are never
modified. The AWS account ID is masked everywhere in the report.
"""

from datetime import datetime, timezone
import json
from time import sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import FUNCTION as PROBE_FUNCTION, lab_session

CLUSTER_NAME = "SentinelNHI-Lab-Cluster"
TASK_FAMILY = "sentinelnhi-lab-task"
PROFILE_NAME = "SentinelNHI-Lab-Profile"
SCHEDULE_NAME = "sentinelnhi-lab-schedule"
SCHEDULE_GROUP = "default"
SCHEDULE_ROLE_NAME = "SentinelNHI-Lab-Schedule"
ECS_ROLE_NAME = "SentinelNHI-Lab-ECS"
EC2_ROLE_NAME = "SentinelNHI-Lab-EC2"
SCHEDULE_EXPRESSION = "rate(1 day)"
# Same pinned public image as check_compute_lab; never pulled (no task runs).
ECS_IMAGE = "public.ecr.aws/aws-cli/aws-cli:2.27.41"
LAB_TAG = "binding-fixtures-v1"
TAGS = [{"Key": "Project", "Value": "Sentinel-NHI"},
        {"Key": "SentinelNHILab", "Value": LAB_TAG}]


def _masked(value, project_id):
    """Deep-copy ``value`` with every occurrence of the account ID masked."""
    if isinstance(value, dict):
        return {key: _masked(item, project_id) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_masked(item, project_id) for item in value]
    if isinstance(value, str) and project_id and str(project_id) in value:
        return value.replace(str(project_id), "****" + str(project_id)[-4:])
    return value


def _identity(snapshot, arn):
    rows = [row for row in snapshot.get("identities", []) if row.get("arn") == arn]
    return rows[0] if len(rows) == 1 else None


def _coverage(snapshot, key):
    coverage = snapshot.get(key) or {}
    return {"status": coverage.get("status", "missing"),
            "bindings_seen": coverage.get("bindings_seen"),
            "errors": coverage.get("errors", [])}


def verify_bindings(snapshot, expected):
    """Per-binding verified/failed verdicts from one discovery snapshot.

    ``expected`` carries the exact ARNs/names this run created (plus the
    input role/probe ARNs). A binding is verified only when the exact
    entry is present with the expected role field and non-live state;
    coverage status is reported alongside, never used to claim a
    binding is absent (partial/unavailable proves nothing).
    """
    verdicts = {}

    ecs_role = _identity(snapshot, expected["ecs_role_arn"])
    ecs_cov = _coverage(snapshot, "ecs_binding_coverage")
    definitions = (ecs_role or {}).get("ecs_definitions") or []
    match = next((row for row in definitions
                  if row.get("arn") == expected["task_definition_arn"]), None)
    cluster_seen = expected["cluster_arn"] in (
        (snapshot.get("ecs_binding_coverage") or {}).get("clusters") or [])
    problems = []
    if ecs_role is None:
        problems.append("ECS lab role identity missing or ambiguous")
    if match is None:
        problems.append("task definition not in ecs_definitions for the ECS role")
    else:
        if match.get("role_field") != "taskRoleArn":
            problems.append(f"role_field={match.get('role_field')!r}, expected 'taskRoleArn'")
        if match.get("state") != "ACTIVE":
            problems.append(f"definition state={match.get('state')!r}, expected 'ACTIVE'")
        if match.get("live") is not False:
            problems.append("definition reported live, but no service deploys it")
    if not cluster_seen:
        problems.append("cluster not in ecs_binding_coverage.clusters")
    verdicts["ecs_task_definition"] = {
        "verified": not problems, "problems": problems,
        "field": "ecs_definitions", "role": ECS_ROLE_NAME,
        "binding": match, "cluster_seen": cluster_seen, "coverage": ecs_cov}

    ec2_role = _identity(snapshot, expected["ec2_role_arn"])
    profile_cov = snapshot.get("instance_profile_coverage") or {}
    profiles = (ec2_role or {}).get("ec2_instance_profiles") or []
    match = next((row for row in profiles if row.get("name") == PROFILE_NAME), None)
    problems = []
    if ec2_role is None:
        problems.append("EC2 lab role identity missing or ambiguous")
    if match is None:
        problems.append("instance profile not in ec2_instance_profiles for the EC2 role")
    else:
        if match.get("arn") != expected["profile_arn"]:
            problems.append("profile ARN does not match the created profile")
        if match.get("live") is not False:
            problems.append("profile reported live, but no instance carries it")
    verdicts["ec2_instance_profile"] = {
        "verified": not problems, "problems": problems,
        "field": "ec2_instance_profiles", "role": EC2_ROLE_NAME,
        "binding": match,
        "coverage": {"status": profile_cov.get("status", "missing"),
                     "profiles_seen": profile_cov.get("profiles_seen"),
                     "profile_bindings_seen": profile_cov.get("profile_bindings_seen"),
                     "errors": profile_cov.get("errors", [])},
        "ec2_binding_coverage": _coverage(snapshot, "ec2_binding_coverage")}

    schedule_role = _identity(snapshot, expected["schedule_role_arn"])
    schedules = (schedule_role or {}).get("schedule_workloads") or []
    match = next((row for row in schedules if row.get("name") == SCHEDULE_NAME), None)
    problems = []
    if schedule_role is None:
        problems.append("schedule role identity missing or ambiguous")
    if match is None:
        problems.append("schedule not in schedule_workloads for the schedule role")
    else:
        if match.get("arn") != expected["schedule_arn"]:
            problems.append("schedule ARN does not match the created schedule")
        if match.get("role_field") != "Target.RoleArn":
            problems.append(f"role_field={match.get('role_field')!r}, expected 'Target.RoleArn'")
        if match.get("target_arn") != expected["probe_arn"]:
            problems.append("schedule target is not the ActivityProbe function")
        if match.get("state") != "DISABLED":
            problems.append(f"schedule state={match.get('state')!r}, expected 'DISABLED'")
        if match.get("expression") != SCHEDULE_EXPRESSION:
            problems.append(f"expression={match.get('expression')!r}, expected {SCHEDULE_EXPRESSION!r}")
        if match.get("live") is not False:
            problems.append("disabled schedule reported live")
    verdicts["scheduler_schedule"] = {
        "verified": not problems, "problems": problems,
        "field": "schedule_workloads", "role": SCHEDULE_ROLE_NAME,
        "binding": match,
        "coverage": _coverage(snapshot, "eventbridge_binding_coverage"),
        "schedule_coverage_status": (snapshot.get("schedule_coverage") or {}).get("status")}
    return verdicts


def _lab_role_arn(iam, name, project_id):
    """Resolve an existing tagged lab role; it is an input, never modified."""
    role = iam.get_role(RoleName=name)["Role"]
    tags = {tag["Key"]: tag["Value"] for tag in role.get("Tags", [])}
    expected = f"arn:aws:iam::{project_id}:role/sentinel-nhi-lab/{name}"
    if role["Arn"] != expected or tags.get("SentinelNHILab") != "discovery-v1":
        raise RuntimeError(f"The expected tagged lab role {name} was not found.")
    return role["Arn"]


def _refuse_pre_existing(iam, ecs, scheduler):
    """Refuse (creating nothing) if any disposable fixture name exists."""
    clusters = ecs.describe_clusters(clusters=[CLUSTER_NAME]).get("clusters", [])
    if any(cluster.get("status") != "INACTIVE" for cluster in clusters):
        raise RuntimeError(f"ECS cluster {CLUSTER_NAME} already exists; refusing to touch it.")
    for status in ("ACTIVE", "INACTIVE"):
        arns = ecs.list_task_definitions(
            familyPrefix=TASK_FAMILY, status=status).get("taskDefinitionArns", [])
        if any(f":task-definition/{TASK_FAMILY}:" in arn for arn in arns):
            raise RuntimeError(
                f"Task definition family {TASK_FAMILY} already has {status} revisions; "
                "refusing to touch them.")
    try:
        iam.get_instance_profile(InstanceProfileName=PROFILE_NAME)
    except iam.exceptions.NoSuchEntityException:
        pass
    else:
        raise RuntimeError(f"Instance profile {PROFILE_NAME} already exists; refusing to touch it.")
    try:
        iam.get_role(RoleName=SCHEDULE_ROLE_NAME)
    except iam.exceptions.NoSuchEntityException:
        pass
    else:
        raise RuntimeError(f"Role {SCHEDULE_ROLE_NAME} already exists; refusing to touch it.")
    try:
        scheduler.get_schedule(Name=SCHEDULE_NAME, GroupName=SCHEDULE_GROUP)
    except scheduler.exceptions.ResourceNotFoundException:
        pass
    else:
        raise RuntimeError(f"Schedule {SCHEDULE_NAME} already exists; refusing to touch it.")


def _create_schedule(scheduler, probe_arn, schedule_role_arn, sleep_fn):
    """Create the DISABLED schedule, tolerating IAM role propagation lag."""
    trust_hint = ("role", "assum", "not authorized", "accessdenied")
    for attempt in range(8):
        try:
            return scheduler.create_schedule(
                Name=SCHEDULE_NAME, GroupName=SCHEDULE_GROUP,
                ScheduleExpression=SCHEDULE_EXPRESSION, State="DISABLED",
                FlexibleTimeWindow={"Mode": "OFF"},
                Description="Temporary disabled Sentinel NHI binding fixture; never fires.",
                Target={"Arn": probe_arn, "RoleArn": schedule_role_arn})["ScheduleArn"]
        except Exception as exc:
            if attempt == 7 or not any(hint in str(exc).lower() for hint in trust_hint):
                raise
            sleep_fn(3)


def run_binding_fixtures_lab(iam, ecs, scheduler, lambda_client, *, scan_fn,
                             project_id, region=REGION, sleep_fn=sleep, attempts=3):
    """Create, verify, and always clean up the binding fixtures.

    Clients and ``scan_fn`` are injected so unit tests can drive the
    whole lifecycle with fakes; ``main()`` wires the live ones. The
    report never contains the full account ID.
    """
    report = {"kind": "binding-fixtures", "project": mask_account(project_id),
              "region": region, "status": "started",
              "fixtures": {"cluster": CLUSTER_NAME, "task_family": TASK_FAMILY,
                           "instance_profile": PROFILE_NAME, "schedule": SCHEDULE_NAME,
                           "schedule_role": SCHEDULE_ROLE_NAME,
                           "schedule_expression": SCHEDULE_EXPRESSION,
                           "schedule_state": "DISABLED"},
              "inputs": {"ecs_role": ECS_ROLE_NAME, "ec2_role": EC2_ROLE_NAME,
                         "probe_function": PROBE_FUNCTION},
              "started_at": datetime.now(timezone.utc).isoformat(),
              "bindings": {},
              "cleanup": {"schedule_deleted": False, "schedule_role_deleted": False,
                          "profile_role_removed": False, "profile_deleted": False,
                          "task_definition_deregistered": False,
                          "task_definition_deleted": False, "cluster_deleted": False,
                          "errors": []}}
    created = {"cluster": False, "task_definition": None, "profile": False,
               "profile_role": False, "schedule_role": False, "schedule": False}
    try:
        ecs_role_arn = _lab_role_arn(iam, ECS_ROLE_NAME, project_id)
        ec2_role_arn = _lab_role_arn(iam, EC2_ROLE_NAME, project_id)
        probe_arn = lambda_client.get_function(
            FunctionName=PROBE_FUNCTION)["Configuration"]["FunctionArn"]
        _refuse_pre_existing(iam, ecs, scheduler)

        ecs_tags = [{"key": tag["Key"], "value": tag["Value"]}
                    for tag in [*TAGS, {"Key": "Name", "Value": CLUSTER_NAME}]]
        cluster_arn = ecs.create_cluster(
            clusterName=CLUSTER_NAME, tags=ecs_tags)["cluster"]["clusterArn"]
        created["cluster"] = True
        task_definition_arn = ecs.register_task_definition(
            family=TASK_FAMILY, taskRoleArn=ecs_role_arn, networkMode="awsvpc",
            tags=[{"key": tag["Key"], "value": tag["Value"]}
                  for tag in [*TAGS, {"Key": "Name", "Value": TASK_FAMILY}]],
            containerDefinitions=[{"name": "probe", "image": ECS_IMAGE,
                                   "essential": True, "cpu": 128, "memory": 128}],
        )["taskDefinition"]["taskDefinitionArn"]
        created["task_definition"] = task_definition_arn

        profile = iam.create_instance_profile(
            InstanceProfileName=PROFILE_NAME, Path="/sentinel-nhi-lab/",
            Tags=[*TAGS, {"Key": "Name", "Value": PROFILE_NAME}])["InstanceProfile"]
        created["profile"] = True
        iam.add_role_to_instance_profile(
            InstanceProfileName=PROFILE_NAME, RoleName=EC2_ROLE_NAME)
        created["profile_role"] = True

        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": str(project_id)}}}]}
        schedule_role = iam.create_role(
            RoleName=SCHEDULE_ROLE_NAME, Path="/sentinel-nhi-lab/",
            AssumeRolePolicyDocument=json.dumps(trust),
            Description="Temporary Sentinel NHI schedule binding fixture; no permissions.",
            Tags=[*TAGS, {"Key": "Name", "Value": SCHEDULE_ROLE_NAME}])["Role"]
        created["schedule_role"] = True
        schedule_arn = _create_schedule(
            scheduler, probe_arn, schedule_role["Arn"], sleep_fn)
        created["schedule"] = True

        report["created"] = _masked({
            "cluster_arn": cluster_arn, "task_definition_arn": task_definition_arn,
            "profile_arn": profile["Arn"], "schedule_role_arn": schedule_role["Arn"],
            "schedule_arn": schedule_arn}, project_id)
        expected = {"ecs_role_arn": ecs_role_arn, "ec2_role_arn": ec2_role_arn,
                    "cluster_arn": cluster_arn,
                    "task_definition_arn": task_definition_arn,
                    "profile_arn": profile["Arn"],
                    "schedule_role_arn": schedule_role["Arn"],
                    "schedule_arn": schedule_arn, "probe_arn": probe_arn}
        verdicts = {}
        for attempt in range(attempts):
            snapshot = scan_fn()
            verdicts = verify_bindings(snapshot, expected)
            if all(verdict["verified"] for verdict in verdicts.values()):
                break
            if attempt < attempts - 1:
                sleep_fn(3)
        report["bindings"] = _masked(verdicts, project_id)
        failed = [name for name, verdict in verdicts.items() if not verdict["verified"]]
        if failed:
            raise RuntimeError(
                "Binding verification failed for: " + ", ".join(sorted(failed)))
        report["status"] = "workload_verified"
    except Exception as exc:  # cleanup below runs regardless; error is reported
        report.update(status="incomplete",
                      error=str(_masked(str(exc), project_id)))
    finally:
        cleanup = report["cleanup"]

        def step(key, action, label):
            try:
                action()
                cleanup[key] = True
            except Exception as exc:
                cleanup["errors"].append(
                    f"{label}: {_masked(str(exc), project_id)}")

        if created["schedule"]:
            step("schedule_deleted", lambda: scheduler.delete_schedule(
                Name=SCHEDULE_NAME, GroupName=SCHEDULE_GROUP), "delete_schedule")
            if cleanup["schedule_deleted"]:
                try:
                    scheduler.get_schedule(Name=SCHEDULE_NAME, GroupName=SCHEDULE_GROUP)
                except scheduler.exceptions.ResourceNotFoundException:
                    cleanup["schedule_absent_verified"] = True
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_schedule_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["schedule_absent_verified"] = False
                    cleanup["errors"].append("temporary schedule still visible after cleanup")
        if created["schedule_role"]:
            step("schedule_role_deleted", lambda: iam.delete_role(
                RoleName=SCHEDULE_ROLE_NAME), "delete_role")
            if cleanup["schedule_role_deleted"]:
                try:
                    iam.get_role(RoleName=SCHEDULE_ROLE_NAME)
                except iam.exceptions.NoSuchEntityException:
                    cleanup["schedule_role_absent_verified"] = True
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_schedule_role_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["schedule_role_absent_verified"] = False
                    cleanup["errors"].append("temporary schedule role still visible after cleanup")
        if created["profile_role"]:
            step("profile_role_removed", lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=PROFILE_NAME, RoleName=EC2_ROLE_NAME),
                "remove_role_from_instance_profile")
        if created["profile"]:
            step("profile_deleted", lambda: iam.delete_instance_profile(
                InstanceProfileName=PROFILE_NAME), "delete_instance_profile")
            if cleanup["profile_deleted"]:
                try:
                    iam.get_instance_profile(InstanceProfileName=PROFILE_NAME)
                except iam.exceptions.NoSuchEntityException:
                    cleanup["profile_absent_verified"] = True
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_profile_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["profile_absent_verified"] = False
                    cleanup["errors"].append("temporary instance profile still visible after cleanup")
        if created["task_definition"]:
            arn = created["task_definition"]
            step("task_definition_deregistered", lambda: ecs.deregister_task_definition(
                taskDefinition=arn), "deregister_task_definition")
            if cleanup["task_definition_deregistered"]:
                step("task_definition_deleted", lambda: ecs.delete_task_definitions(
                    taskDefinitions=[arn]), "delete_task_definitions")
        if created["cluster"]:
            def delete_cluster():
                result = ecs.delete_cluster(cluster=CLUSTER_NAME)
                status = (result.get("cluster") or {}).get("status")
                if status not in (None, "INACTIVE"):
                    raise RuntimeError(f"cluster status after delete: {status}")
            step("cluster_deleted", delete_cluster, "delete_cluster")

    cleanup = report["cleanup"]
    cleanup_done = not cleanup["errors"] and all(
        not created[key] or cleanup[flag] for key, flag in (
            ("schedule", "schedule_deleted"),
            ("schedule_role", "schedule_role_deleted"),
            ("profile_role", "profile_role_removed"),
            ("profile", "profile_deleted"),
            ("cluster", "cluster_deleted"))) and (
        not created["task_definition"] or (
            cleanup["task_definition_deregistered"]
            and cleanup["task_definition_deleted"]))
    report["cleanup_completed"] = bool(cleanup_done)
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "fixtures verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return report


def main():
    require_live_confirmation(mutating=True,
                              module="sentinel_nhi.lab.check_binding_fixtures_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    path = SNAPSHOT.with_name("binding-fixtures-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_binding_fixtures_lab(
        session.client("iam", config=config),
        session.client("ecs", config=config),
        session.client("scheduler", config=config),
        session.client("lambda", config=config),
        scan_fn=scan, project_id=PROJECT)
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
