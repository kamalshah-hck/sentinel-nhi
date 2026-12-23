"""ECS service binding-fixture harness (live, guarded).

Creates only disposable, non-running fixtures -- an ECS cluster, a
task definition whose task role is the existing ``SentinelNHI-Lab-ECS``
role, and an ECS service deploying that definition with
``desiredCount=0`` (EC2 launch type, bridge networking, no container
instances, no running or pending task, no cost) -- then runs read-only
discovery and checks the service path binds the task role:

- ``ecs_definitions`` on the ECS role for the fixture revision
  (``role_field=taskRoleArn``, ACTIVE) with ``service_arns``
  containing the fixture service and ``live`` True: an ACTIVE service
  deployment is what marks a definition live in discovery, even at
  desiredCount 0. This is the service -> task-definition -> task-role
  path; the separate ``ecs_services`` field only carries a service's
  legacy ``roleArn`` (ELB service role), which this fixture
  deliberately does not set, so no ``ecs_services`` entry is expected.
- the cluster in ``ecs_binding_coverage.clusters`` and the
  ``services`` coverage source collected with the fixture seen;
- no ``ecs_workloads`` entry for the fixture cluster: desiredCount 0
  means no task ever runs.

The service itself is also described directly before discovery
(ACTIVE, desired/running/pending all 0, exact task definition), so a
discovery verdict can never be read as "a task ran".

This complements ``check_binding_fixtures_lab`` (undeployed definition,
``live`` False, no service) and ``check_compute_lab`` (a real running
task): the deployed-but-scaled-to-zero service path was previously
fake-tested only.

Cleanup always runs in reverse creation order (delete service,
deregister + delete task definition, delete cluster; each
absent-verified), even when a check fails, and the cleanup outcome is
part of the report. ECS service deletion is asynchronous: after
``delete_service`` the service can stay ACTIVE (desiredCount 0) for a
while, so cleanup polls ``describe_services`` for up to 120s and
accepts INACTIVE or not-found as absent, recording the final state
and poll count. A pre-existing INACTIVE service of the fixture name
(the residue of an earlier cleanup) is likewise polled for up to
120s before anything is created; if it is still visible the harness
refuses with that state rather than reactivating the cluster and
colliding with the name. If the cluster (non-INACTIVE), a service of the
fixture name, or any revision of the task family already exists the
harness refuses before creating the service and touches nothing it did
not create. The existing lab role is an input only: tag-checked, never
modified. The AWS account ID is masked everywhere in the report.

Live run (parent/operator, CloudShell):
``python -m sentinel_nhi.lab.check_ecs_service_lab --i-understand-live-aws``
"""

from datetime import datetime, timezone
import json
from time import sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import (
    ECS_IMAGE, ECS_ROLE_NAME, _coverage, _identity, _lab_role_arn, _masked)
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session

CLUSTER_NAME = "SentinelNHI-Lab-Svc-Cluster"
TASK_FAMILY = "sentinelnhi-lab-service-task"
SERVICE_NAME = "sentinelnhi-lab-service"
LAB_TAG = "ecs-service-v1"
TAGS = [{"Key": "Project", "Value": "Sentinel-NHI"},
        {"Key": "SentinelNHILab", "Value": LAB_TAG}]


def _ecs_tags(name):
    return [{"key": tag["Key"], "value": tag["Value"]}
            for tag in [*TAGS, {"Key": "Name", "Value": name}]]


def verify_bindings(snapshot, expected):
    """Service-path binding verdicts from one discovery snapshot."""
    role = _identity(snapshot, expected["ecs_role_arn"])
    definitions = (role or {}).get("ecs_definitions") or []
    match = next((row for row in definitions
                  if row.get("arn") == expected["task_definition_arn"]
                  and row.get("role_field") == "taskRoleArn"), None)
    workloads = (role or {}).get("ecs_workloads") or []
    running = [row for row in workloads
               if row.get("cluster_arn") == expected["cluster_arn"]]
    coverage = snapshot.get("ecs_binding_coverage") or {}
    services_source = (coverage.get("sources") or {}).get("services") or {}
    cluster_seen = expected["cluster_arn"] in (coverage.get("clusters") or [])

    problems = []
    if role is None:
        problems.append("ECS lab role identity missing or ambiguous")
    if match is None:
        problems.append("task definition not in ecs_definitions for the ECS role")
    else:
        if match.get("state") != "ACTIVE":
            problems.append(f"definition state={match.get('state')!r}, expected 'ACTIVE'")
        if expected["service_arn"] not in (match.get("service_arns") or []):
            problems.append("fixture service not in definition service_arns")
        if match.get("live") is not True:
            problems.append("definition not live, but an ACTIVE service deploys it")
        if match.get("source") != "ecs:DescribeTaskDefinition":
            problems.append(f"source={match.get('source')!r}, "
                            "expected 'ecs:DescribeTaskDefinition'")
    if not cluster_seen:
        problems.append("cluster not in ecs_binding_coverage.clusters")
    if services_source.get("status") != "collected":
        problems.append(f"services coverage status={services_source.get('status')!r}, "
                        "expected 'collected'")
    if not services_source.get("items_seen"):
        problems.append("services coverage saw no services")
    if running:
        problems.append("ecs_workloads entry for the fixture cluster: "
                        "a task ran despite desiredCount=0")
    return {"ecs_service_task_role": {
        "verified": not problems, "problems": problems,
        "field": "ecs_definitions", "role": ECS_ROLE_NAME,
        "binding": match, "cluster_seen": cluster_seen,
        "running_tasks_seen": len(running),
        "coverage": _coverage(snapshot, "ecs_binding_coverage"),
        "services_source": {
            "status": services_source.get("status", "missing"),
            "items_seen": services_source.get("items_seen"),
            "errors": services_source.get("errors", [])}}}


def _describe_service(ecs, cluster):
    """The fixture service dict, or None when ECS reports it missing."""
    try:
        result = ecs.describe_services(cluster=cluster, services=[SERVICE_NAME])
    except Exception as exc:
        if "ClusterNotFound" in str(exc):
            return None
        raise
    services = [row for row in result.get("services", [])
                if row.get("serviceName") == SERVICE_NAME]
    return services[0] if services else None


def _poll_service_absent(ecs, *, sleep_fn, poll_seconds, interval=5,
                         accept_inactive=True):
    """Poll until the fixture service is INACTIVE/not-found or timeout.

    Returns (absent, final_status, attempts). ECS deletion is async:
    a just-deleted service may remain ACTIVE at desiredCount 0.
    """
    attempts = max(1, int(poll_seconds // interval) + 1)
    final = None
    for attempt in range(1, attempts + 1):
        leftover = _describe_service(ecs, CLUSTER_NAME)
        final = None if leftover is None else leftover.get("status")
        if leftover is None or (accept_inactive and final == "INACTIVE"):
            return True, final, attempt
        if attempt < attempts:
            sleep_fn(interval)
    return False, final, attempts


def _refuse_pre_existing(ecs, *, sleep_fn=sleep, poll_seconds=120):
    """Refuse (creating nothing) if any disposable fixture name exists.

    An INACTIVE cluster is the residue of a previous cleanup
    (``delete_cluster`` leaves it visible as INACTIVE); creating a
    cluster of the same name reactivates it, so only a non-INACTIVE
    cluster is a refusal. A leftover service inside a reactivated
    cluster is checked separately after creation, before the service
    is created.
    """
    clusters = ecs.describe_clusters(clusters=[CLUSTER_NAME]).get("clusters", [])
    if any(cluster.get("status") != "INACTIVE" for cluster in clusters):
        raise RuntimeError(
            f"ECS cluster {CLUSTER_NAME} already exists; refusing to touch it.")
    if clusters:
        leftover = _describe_service(ecs, CLUSTER_NAME)
        if leftover is not None and leftover.get("status") != "INACTIVE":
            raise RuntimeError(
                f"ECS service {SERVICE_NAME} already exists in {CLUSTER_NAME}; "
                "refusing to touch it.")
        if leftover is not None:
            # INACTIVE residue of an earlier cleanup: the name may not
            # be reusable until ECS drops it. Wait bounded, then refuse
            # honestly instead of reactivating and colliding.
            absent, final, _ = _poll_service_absent(
                ecs, sleep_fn=sleep_fn, poll_seconds=poll_seconds,
                accept_inactive=False)
            # INACTIVE counts as absent for cleanup, but a still-visible
            # INACTIVE record can block same-name creation; only a
            # not-found result clears the name.
            if final is not None:
                raise RuntimeError(
                    f"ECS service {SERVICE_NAME} still visible as {final} in "
                    f"{CLUSTER_NAME} after waiting {poll_seconds}s; refusing "
                    "to reuse the name until ECS drops it. Re-run later.")
    for status in ("ACTIVE", "INACTIVE"):
        arns = ecs.list_task_definitions(
            familyPrefix=TASK_FAMILY, status=status).get("taskDefinitionArns", [])
        if any(f":task-definition/{TASK_FAMILY}:" in arn for arn in arns):
            raise RuntimeError(
                f"Task definition family {TASK_FAMILY} already has {status} "
                "revisions; refusing to touch them.")


def run_ecs_service_lab(iam, ecs, *, scan_fn, project_id, region=REGION,
                        sleep_fn=sleep, attempts=3, cleanup_poll_seconds=120):
    """Create, verify, and always clean up the ECS service fixtures.

    Clients and ``scan_fn`` are injected so unit tests can drive the
    whole lifecycle with fakes; ``main()`` wires the live ones. The
    report never contains the full account ID.
    """
    report = {"kind": "ecs-service-fixtures",
              "project": mask_account(project_id), "region": region,
              "status": "started",
              "fixtures": {"cluster": CLUSTER_NAME, "task_family": TASK_FAMILY,
                           "service": SERVICE_NAME, "desired_count": 0,
                           "launch_type": "EC2", "network_mode": "bridge"},
              "inputs": {"ecs_role": ECS_ROLE_NAME},
              "started_at": datetime.now(timezone.utc).isoformat(),
              "bindings": {},
              "cleanup": {"service_deleted": False,
                          "task_definition_deregistered": False,
                          "task_definition_deleted": False,
                          "cluster_deleted": False, "errors": []}}
    created = {"cluster": False, "task_definition": None, "service": False}
    try:
        ecs_role_arn = _lab_role_arn(iam, ECS_ROLE_NAME, project_id)
        _refuse_pre_existing(ecs, sleep_fn=sleep_fn,
                             poll_seconds=cleanup_poll_seconds)

        cluster_arn = ecs.create_cluster(
            clusterName=CLUSTER_NAME,
            tags=_ecs_tags(CLUSTER_NAME))["cluster"]["clusterArn"]
        created["cluster"] = True
        leftover = _describe_service(ecs, CLUSTER_NAME)
        if leftover is not None and leftover.get("status") != "INACTIVE":
            raise RuntimeError(
                f"ECS service {SERVICE_NAME} already exists in {CLUSTER_NAME}; "
                "refusing to touch it.")

        task_definition_arn = ecs.register_task_definition(
            family=TASK_FAMILY, taskRoleArn=ecs_role_arn, networkMode="bridge",
            tags=_ecs_tags(TASK_FAMILY),
            containerDefinitions=[{"name": "probe", "image": ECS_IMAGE,
                                   "essential": True, "cpu": 128, "memory": 128}],
        )["taskDefinition"]["taskDefinitionArn"]
        created["task_definition"] = task_definition_arn

        service = ecs.create_service(
            cluster=CLUSTER_NAME, serviceName=SERVICE_NAME,
            taskDefinition=task_definition_arn, desiredCount=0,
            launchType="EC2", schedulingStrategy="REPLICA",
            enableExecuteCommand=False,
            tags=_ecs_tags(SERVICE_NAME),
            propagateTags="SERVICE")["service"]
        created["service"] = True
        service_arn = service["serviceArn"]

        described = _describe_service(ecs, CLUSTER_NAME) or {}
        report["service_state"] = {
            "status": described.get("status"),
            "desired_count": described.get("desiredCount"),
            "running_count": described.get("runningCount"),
            "pending_count": described.get("pendingCount"),
            "task_definition_matches":
                described.get("taskDefinition") == task_definition_arn}
        state = report["service_state"]
        if (state["status"] != "ACTIVE" or state["desired_count"] != 0
                or state["running_count"] != 0 or state["pending_count"] != 0
                or not state["task_definition_matches"]):
            raise RuntimeError(f"Fixture service is not ACTIVE at desiredCount 0 "
                               f"with no tasks: {json.dumps(state)}")

        report["created"] = _masked({
            "cluster_arn": cluster_arn,
            "task_definition_arn": task_definition_arn,
            "service_arn": service_arn}, project_id)
        expected = {"ecs_role_arn": ecs_role_arn, "cluster_arn": cluster_arn,
                    "task_definition_arn": task_definition_arn,
                    "service_arn": service_arn}
        verdicts = {}
        for attempt in range(attempts):
            verdicts = verify_bindings(scan_fn(), expected)
            if all(verdict["verified"] for verdict in verdicts.values()):
                break
            if attempt < attempts - 1:
                sleep_fn(3)
        report["bindings"] = _masked(verdicts, project_id)
        failed = [name for name, verdict in verdicts.items()
                  if not verdict["verified"]]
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

        if created["service"]:
            # force=True only ever applies to this desiredCount=0 fixture;
            # it guarantees cleanup even if a deployment is still settling.
            step("service_deleted", lambda: ecs.delete_service(
                cluster=CLUSTER_NAME, service=SERVICE_NAME, force=True),
                "delete_service")
            if cleanup["service_deleted"]:
                try:
                    absent, final, polls = _poll_service_absent(
                        ecs, sleep_fn=sleep_fn,
                        poll_seconds=cleanup_poll_seconds)
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_service_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["service_absent_verified"] = absent
                    cleanup["service_final_state"] = final
                    cleanup["service_absent_poll_attempts"] = polls
                    if not absent:
                        cleanup["errors"].append(
                            f"temporary service still {final} after "
                            f"{cleanup_poll_seconds}s cleanup poll")
        if created["task_definition"]:
            arn = created["task_definition"]
            step("task_definition_deregistered",
                 lambda: ecs.deregister_task_definition(taskDefinition=arn),
                 "deregister_task_definition")
            if cleanup["task_definition_deregistered"]:
                step("task_definition_deleted",
                     lambda: ecs.delete_task_definitions(taskDefinitions=[arn]),
                     "delete_task_definitions")
                if cleanup["task_definition_deleted"]:
                    try:
                        remaining = ecs.list_task_definitions(
                            familyPrefix=TASK_FAMILY,
                            status="INACTIVE").get("taskDefinitionArns", [])
                    except Exception as exc:
                        cleanup["errors"].append(
                            "verify_task_definition_absent: "
                            f"{_masked(str(exc), project_id)}")
                    else:
                        cleanup["task_definition_absent_verified"] = not any(
                            f":task-definition/{TASK_FAMILY}:" in item
                            for item in remaining)
                        if not cleanup["task_definition_absent_verified"]:
                            cleanup["errors"].append(
                                "temporary task definition still visible "
                                "after cleanup")
        if created["cluster"]:
            def delete_cluster():
                result = ecs.delete_cluster(cluster=CLUSTER_NAME)
                status = (result.get("cluster") or {}).get("status")
                if status not in (None, "INACTIVE"):
                    raise RuntimeError(f"cluster status after delete: {status}")
            step("cluster_deleted", delete_cluster, "delete_cluster")
            if cleanup["cluster_deleted"]:
                try:
                    clusters = ecs.describe_clusters(
                        clusters=[CLUSTER_NAME]).get("clusters", [])
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_cluster_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["cluster_absent_verified"] = all(
                        cluster.get("status") == "INACTIVE"
                        for cluster in clusters)
                    if not cleanup["cluster_absent_verified"]:
                        cleanup["errors"].append(
                            "temporary cluster still active after cleanup")

    cleanup = report["cleanup"]
    report["cleanup_completed"] = bool(
        not cleanup["errors"] and all(
            not created[key] or cleanup[flag] for key, flag in (
                ("service", "service_deleted"),
                ("cluster", "cluster_deleted"))) and (
            not created["task_definition"] or (
                cleanup["task_definition_deregistered"]
                and cleanup["task_definition_deleted"])))
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "fixtures verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return report


def main():
    require_live_confirmation(mutating=True,
                              module="sentinel_nhi.lab.check_ecs_service_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    path = SNAPSHOT.with_name("ecs-service-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_ecs_service_lab(
        session.client("iam", config=config),
        session.client("ecs", config=config),
        scan_fn=scan, project_id=PROJECT)
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
