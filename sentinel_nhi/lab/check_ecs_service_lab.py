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

Fixture names are unique per run: cluster, service, and task family
carry the same random run-id suffix under strict fixed prefixes
(``SentinelNHI-Lab-Svc-Cluster-<run>``,
``sentinelnhi-lab-service-<run>``,
``sentinelnhi-lab-service-task-<run>``), validated before any AWS
call. This is deliberate: ECS deletion is asynchronous and a deleted
service/cluster can linger visible as INACTIVE under its old name, so
reusing fixed names made reruns collide with that residue. A unique
name never collides with a previous run's INACTIVE record, and the
harness only ever describes, creates, or deletes its own run's names.
If anything already exists under this run's unique names (any status,
including INACTIVE) the harness refuses before creating and touches
nothing. Cleanup always runs in reverse creation order (delete
service, deregister + delete task definition, delete cluster; each
absent-verified), even when a check fails, and only for fixtures this
run created under its validated names. Cleanup polls
``describe_services`` for up to 120s and accepts INACTIVE or
not-found as absent, recording the final state and poll count. The
existing lab role is an input only: tag-checked, never modified. The
AWS account ID is masked everywhere in the report; the run's fixture
names are reported in full.

Live run (parent/operator, CloudShell):
``python -m sentinel_nhi.lab.check_ecs_service_lab --i-understand-live-aws``
"""

from datetime import datetime, timezone
import json
import re
import secrets
from time import sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import (
    ECS_IMAGE, ECS_ROLE_NAME, _coverage, _identity, _lab_role_arn, _masked)
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session

CLUSTER_PREFIX = "SentinelNHI-Lab-Svc-Cluster-"
TASK_FAMILY_PREFIX = "sentinelnhi-lab-service-task-"
SERVICE_PREFIX = "sentinelnhi-lab-service-"
# Legacy fixed names (pre-unique-name runs); may linger INACTIVE in ECS.
# This harness never describes, reuses, or deletes them.
LEGACY_CLUSTER_NAME = CLUSTER_PREFIX.rstrip("-")
LEGACY_TASK_FAMILY = TASK_FAMILY_PREFIX.rstrip("-")
LEGACY_SERVICE_NAME = SERVICE_PREFIX.rstrip("-")
_RUN_ID_RE = re.compile(r"^[a-z0-9]{8,16}$")


def fixture_names(run_id=None):
    """This run's unique fixture names, strictly prefix-validated.

    ``run_id`` is injectable for tests; live runs get a random suffix
    so a previous run's lingering INACTIVE service/cluster record can
    never block or be mistaken for this run's fixtures.
    """
    if run_id is None:
        run_id = secrets.token_hex(5)  # 10 lowercase hex chars
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ValueError(
            f"run_id {run_id!r} invalid: must match {_RUN_ID_RE.pattern}")
    names = {"run_id": run_id,
             "cluster": CLUSTER_PREFIX + run_id,
             "task_family": TASK_FAMILY_PREFIX + run_id,
             "service": SERVICE_PREFIX + run_id}
    validate_fixture_names(names)
    return names


def validate_fixture_names(names):
    """Refuse any name outside this harness's strict own-name shape.

    Cleanup/describe calls are gated on this so the harness can only
    ever touch fixtures under its own prefixes with one shared run-id.
    """
    run_id = names.get("run_id", "")
    expected = {"cluster": CLUSTER_PREFIX + run_id,
                "task_family": TASK_FAMILY_PREFIX + run_id,
                "service": SERVICE_PREFIX + run_id}
    if not _RUN_ID_RE.match(run_id or "") or any(
            names.get(key) != value for key, value in expected.items()):
        raise ValueError(f"fixture names fail strict prefix validation: {names!r}")
    return names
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


def _describe_service(ecs, names):
    """This run's fixture service dict, or None when ECS reports it missing."""
    validate_fixture_names(names)
    try:
        result = ecs.describe_services(cluster=names["cluster"],
                                       services=[names["service"]])
    except Exception as exc:
        if "ClusterNotFound" in str(exc):
            return None
        raise
    services = [row for row in result.get("services", [])
                if row.get("serviceName") == names["service"]]
    return services[0] if services else None


def _poll_service_absent(ecs, names, *, sleep_fn, poll_seconds, interval=5,
                         accept_inactive=True):
    """Poll until the fixture service is INACTIVE/not-found or timeout.

    Returns (absent, final_status, attempts). ECS deletion is async:
    a just-deleted service may remain ACTIVE at desiredCount 0.
    """
    attempts = max(1, int(poll_seconds // interval) + 1)
    final = None
    for attempt in range(1, attempts + 1):
        leftover = _describe_service(ecs, names)
        final = None if leftover is None else leftover.get("status")
        if leftover is None or (accept_inactive and final == "INACTIVE"):
            return True, final, attempt
        if attempt < attempts:
            sleep_fn(interval)
    return False, final, attempts


def _refuse_pre_existing(ecs, names):
    """Refuse (creating nothing) if this run's unique names already exist.

    Unique per-run names should never pre-exist; any hit -- including
    an INACTIVE record -- means a collision or a reused run-id, so the
    harness refuses and touches nothing. Previous runs' lingering
    INACTIVE fixtures live under different (legacy or other-run)
    names and are never described here.
    """
    validate_fixture_names(names)
    clusters = ecs.describe_clusters(
        clusters=[names["cluster"]]).get("clusters", [])
    if clusters:
        status = clusters[0].get("status")
        raise RuntimeError(
            f"ECS cluster {names['cluster']} already exists ({status}); "
            "refusing to touch it.")
    leftover = _describe_service(ecs, names)
    if leftover is not None:
        raise RuntimeError(
            f"ECS service {names['service']} already exists "
            f"({leftover.get('status')}) in {names['cluster']}; "
            "refusing to touch it.")
    for status in ("ACTIVE", "INACTIVE"):
        arns = ecs.list_task_definitions(
            familyPrefix=names["task_family"],
            status=status).get("taskDefinitionArns", [])
        if any(f":task-definition/{names['task_family']}:" in arn
               for arn in arns):
            raise RuntimeError(
                f"Task definition family {names['task_family']} already "
                f"has {status} revisions; refusing to touch them.")


def run_ecs_service_lab(iam, ecs, *, scan_fn, project_id, region=REGION,
                        sleep_fn=sleep, attempts=3, cleanup_poll_seconds=120,
                        run_id=None):
    """Create, verify, and always clean up the ECS service fixtures.

    Clients and ``scan_fn`` are injected so unit tests can drive the
    whole lifecycle with fakes; ``main()`` wires the live ones. The
    report never contains the full account ID.
    """
    names = fixture_names(run_id)  # validated before any AWS call
    report = {"kind": "ecs-service-fixtures",
              "project": mask_account(project_id), "region": region,
              "status": "started", "run_id": names["run_id"],
              "fixtures": {"cluster": names["cluster"],
                           "task_family": names["task_family"],
                           "service": names["service"], "desired_count": 0,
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
        _refuse_pre_existing(ecs, names)

        cluster_arn = ecs.create_cluster(
            clusterName=names["cluster"],
            tags=_ecs_tags(names["cluster"]))["cluster"]["clusterArn"]
        created["cluster"] = True
        leftover = _describe_service(ecs, names)
        if leftover is not None:
            raise RuntimeError(
                f"ECS service {names['service']} already exists in {names['cluster']}; "
                "refusing to touch it.")

        task_definition_arn = ecs.register_task_definition(
            family=names["task_family"], taskRoleArn=ecs_role_arn, networkMode="bridge",
            tags=_ecs_tags(names["task_family"]),
            containerDefinitions=[{"name": "probe", "image": ECS_IMAGE,
                                   "essential": True, "cpu": 128, "memory": 128}],
        )["taskDefinition"]["taskDefinitionArn"]
        created["task_definition"] = task_definition_arn

        service = ecs.create_service(
            cluster=names["cluster"], serviceName=names["service"],
            taskDefinition=task_definition_arn, desiredCount=0,
            launchType="EC2", schedulingStrategy="REPLICA",
            enableExecuteCommand=False,
            tags=_ecs_tags(names["service"]),
            propagateTags="SERVICE")["service"]
        created["service"] = True
        service_arn = service["serviceArn"]

        described = _describe_service(ecs, names) or {}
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
            validate_fixture_names(names)
            step("service_deleted", lambda: ecs.delete_service(
                cluster=names["cluster"], service=names["service"],
                force=True),
                "delete_service")
            if cleanup["service_deleted"]:
                try:
                    absent, final, polls = _poll_service_absent(
                        ecs, names, sleep_fn=sleep_fn,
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
                            familyPrefix=names["task_family"],
                            status="INACTIVE").get("taskDefinitionArns", [])
                    except Exception as exc:
                        cleanup["errors"].append(
                            "verify_task_definition_absent: "
                            f"{_masked(str(exc), project_id)}")
                    else:
                        cleanup["task_definition_absent_verified"] = not any(
                            f":task-definition/{names['task_family']}:" in item
                            for item in remaining)
                        if not cleanup["task_definition_absent_verified"]:
                            cleanup["errors"].append(
                                "temporary task definition still visible "
                                "after cleanup")
        if created["cluster"]:
            def delete_cluster():
                result = ecs.delete_cluster(cluster=names["cluster"])
                status = (result.get("cluster") or {}).get("status")
                if status not in (None, "INACTIVE"):
                    raise RuntimeError(f"cluster status after delete: {status}")
            step("cluster_deleted", delete_cluster, "delete_cluster")
            if cleanup["cluster_deleted"]:
                try:
                    clusters = ecs.describe_clusters(
                        clusters=[names["cluster"]]).get("clusters", [])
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
