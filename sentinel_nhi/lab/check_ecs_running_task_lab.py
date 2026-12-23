"""ECS running-task binding harness (live, guarded, billable).

Runs one real Fargate task (``sleep``, 256 CPU / 512 MiB) under an
ECS service with ``desiredCount=1`` whose task definition's task role
is the existing ``SentinelNHI-Lab-ECS`` role, waits for the task to
reach ``RUNNING``, runs read-only discovery, and checks the
running-task binding:

- ``ecs_workloads`` on the ECS role for the exact task ARN
  (``role_field=taskRoleArn``, state ``RUNNING``, source
  ``ecs:DescribeTasks``), in the fixture cluster, on the fixture
  task-definition revision;
- ``ecs_definitions`` on the ECS role for the fixture revision
  (ACTIVE, ``live`` True, fixture service in ``service_arns``);
- the cluster in ``ecs_binding_coverage.clusters`` and the ``tasks``
  coverage source ``collected`` with at least the fixture task seen.

The disposable execution role's own ``ecs_workloads`` entry
(``role_field=executionRoleArn``) is reported alongside but is not a
gate: the subject is the task-role binding, and a just-created
role's identity listing can lag. This complements
``check_ecs_service_lab`` (service at desiredCount=0, no task ever
runs) and ``check_binding_fixtures_lab`` (undeployed definition):
here a task genuinely runs and discovery must bind it while running.

Networking, honestly: the task runs in a default-VPC public subnet
(ap-southeast-2 via the lab region config) with
``assignPublicIp=ENABLED``. That is deliberate, not an oversight --
the default VPC has no NAT gateway and no VPC endpoints, so with
``DISABLED`` a Fargate task in a public subnet has no route to pull
the (public ECR gallery) container image and would never start.
The public IP exists only for the image pull / ECS control-plane
egress: the disposable security group has **no ingress rules** and
egress restricted to TCP 443. Nothing listens in the container
(``sleep`` only, no port mappings, no log driver, Execute Command
disabled).

Execution role: Fargate needs one for image pull; this harness
creates a disposable role per run (trust ``ecs-tasks.amazonaws.com``)
with a scoped inline policy -- only the public-ECR authorization
token actions (``ecr-public:GetAuthorizationToken``,
``sts:GetServiceBearerToken``), which do not support resource-level
scoping. No private-ECR, log, or secret permissions: the image is
public and no log driver is configured. (The managed
``AmazonECSTaskExecutionRolePolicy`` would also work but grants
private-ECR and CloudWatch Logs access this fixture never uses.)
The role is deleted in cleanup, absent-verified.

Cost warning: this harness spends real money. One Fargate task at
0.25 vCPU / 0.5 GiB for the few minutes of a normal run, plus a
public IPv4 address for the same minutes, is on the order of a cent
or less. The report records the measured task-running window and a
cost note. Cleanup always runs in ``finally`` (scale service to 0,
stop task + wait STOPPED, delete service, deregister + delete task
definition, delete cluster, delete security group, delete execution
role; each absent-verified), even when verification fails. If
cleanup itself fails the report says so; a leftover service at
desiredCount=1 would keep replacing the task and keep billing --
check the report's ``cleanup`` block.

Fixture names are unique per run under strict fixed prefixes
(``SentinelNHI-Lab-RunTask-Cluster-<run>``,
``sentinelnhi-lab-running-task-<run>`` (service and task family),
``SentinelNHI-Lab-RunTask-Exec-<run>``,
``sentinelnhi-lab-running-task-sg-<run>``), validated before any AWS
call. If anything already exists under this run's unique names (any
status, including INACTIVE cluster/service records) the harness
refuses before creating and touches nothing. The existing lab role
is an input only: tag-checked, never modified. The AWS account ID
is masked everywhere in the report.

Live run (parent/operator, CloudShell):
``python -m sentinel_nhi.lab.check_ecs_running_task_lab --i-understand-live-aws``
"""

from datetime import datetime, timezone
import json
import re
import secrets
from time import monotonic, sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import (
    ECS_IMAGE, ECS_ROLE_NAME, _coverage, _identity, _lab_role_arn, _masked)
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session

CLUSTER_PREFIX = "SentinelNHI-Lab-RunTask-Cluster-"
SERVICE_PREFIX = "sentinelnhi-lab-running-task-"
TASK_FAMILY_PREFIX = "sentinelnhi-lab-running-task-task-"
EXECUTION_ROLE_PREFIX = "SentinelNHI-Lab-RunTask-Exec-"
SECURITY_GROUP_PREFIX = "sentinelnhi-lab-running-task-sg-"
_RUN_ID_RE = re.compile(r"^[a-z0-9]{8,16}$")
LAB_TAG = "ecs-running-task-v1"
TAGS = [{"Key": "Project", "Value": "Sentinel-NHI"},
        {"Key": "SentinelNHILab", "Value": LAB_TAG}]
TASK_CPU = "256"
TASK_MEMORY = "512"
# Long enough for discovery attempts, short enough that a cleanup
# failure cannot leave a task running for long (the service would
# still replace it -- see the cost warning).
SLEEP_SECONDS = 600
EXECUTION_POLICY_NAME = "SentinelNHI-Lab-RunTask-Exec-Policy"
COST_NOTE = (
    "Billable: one Fargate task (0.25 vCPU / 0.5 GiB, per-second "
    "billing) plus one public IPv4 address for the measured "
    "running window -- on the order of a cent or less for a normal "
    "run. The public IP is required to pull the public image from "
    "a default-VPC public subnet with no NAT/endpoints; the "
    "security group has no ingress and egress is TCP 443 only. If "
    "cleanup did not complete, a leftover service at desiredCount=1 "
    "keeps replacing the task and keeps billing until deleted.")


def fixture_names(run_id=None):
    """This run's unique fixture names, strictly prefix-validated."""
    if run_id is None:
        run_id = secrets.token_hex(5)  # 10 lowercase hex chars
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ValueError(
            f"run_id {run_id!r} invalid: must match {_RUN_ID_RE.pattern}")
    names = {"run_id": run_id,
             "cluster": CLUSTER_PREFIX + run_id,
             "service": SERVICE_PREFIX + run_id,
             "task_family": TASK_FAMILY_PREFIX + run_id,
             "execution_role": EXECUTION_ROLE_PREFIX + run_id,
             "security_group": SECURITY_GROUP_PREFIX + run_id}
    validate_fixture_names(names)
    return names


def validate_fixture_names(names):
    """Refuse any name outside this harness's strict own-name shape."""
    run_id = names.get("run_id", "")
    expected = {"cluster": CLUSTER_PREFIX + run_id,
                "service": SERVICE_PREFIX + run_id,
                "task_family": TASK_FAMILY_PREFIX + run_id,
                "execution_role": EXECUTION_ROLE_PREFIX + run_id,
                "security_group": SECURITY_GROUP_PREFIX + run_id}
    if not _RUN_ID_RE.match(run_id or "") or any(
            names.get(key) != value for key, value in expected.items()):
        raise ValueError(f"fixture names fail strict prefix validation: {names!r}")
    return names


def _tags(name):
    return [*TAGS, {"Key": "Name", "Value": name}]


def _ecs_tags(name):
    return [{"key": tag["Key"], "value": tag["Value"]} for tag in _tags(name)]


def _error_code(exc):
    response = getattr(exc, "response", None) or {}
    return (response.get("Error") or {}).get("Code", "")


def _is_not_found(exc, *codes):
    return _error_code(exc) in codes or any(
        code in str(exc) for code in codes)


def verify_bindings(snapshot, expected):
    """Running-task binding verdicts from one discovery snapshot."""
    role = _identity(snapshot, expected["ecs_role_arn"])
    workloads = (role or {}).get("ecs_workloads") or []
    match = next((row for row in workloads
                  if row.get("arn") == expected["task_arn"]
                  and row.get("role_field") == "taskRoleArn"), None)
    definitions = (role or {}).get("ecs_definitions") or []
    definition_match = next(
        (row for row in definitions
         if row.get("arn") == expected["task_definition_arn"]
         and row.get("role_field") == "taskRoleArn"), None)
    exec_role = _identity(snapshot, expected["execution_role_arn"])
    exec_match = next(
        (row for row in (exec_role or {}).get("ecs_workloads") or []
         if row.get("arn") == expected["task_arn"]
         and row.get("role_field") == "executionRoleArn"), None)
    coverage = snapshot.get("ecs_binding_coverage") or {}
    tasks_source = (coverage.get("sources") or {}).get("tasks") or {}
    cluster_seen = expected["cluster_arn"] in (coverage.get("clusters") or [])

    problems = []
    if role is None:
        problems.append("ECS lab role identity missing or ambiguous")
    if match is None:
        problems.append("running task not in ecs_workloads for the ECS role")
    else:
        if match.get("cluster_arn") != expected["cluster_arn"]:
            problems.append("ecs_workloads cluster_arn is not the fixture cluster")
        if match.get("task_definition_arn") != expected["task_definition_arn"]:
            problems.append("ecs_workloads task_definition_arn is not the fixture revision")
        if match.get("state") != "RUNNING":
            problems.append(f"task state={match.get('state')!r}, expected 'RUNNING'")
        if match.get("source") != "ecs:DescribeTasks":
            problems.append(f"source={match.get('source')!r}, "
                            "expected 'ecs:DescribeTasks'")
    if definition_match is None:
        problems.append("task definition not in ecs_definitions for the ECS role")
    else:
        if definition_match.get("state") != "ACTIVE":
            problems.append(f"definition state={definition_match.get('state')!r}, "
                            "expected 'ACTIVE'")
        if definition_match.get("live") is not True:
            problems.append("definition not live, but an ACTIVE service deploys it")
        if expected["service_arn"] not in (definition_match.get("service_arns") or []):
            problems.append("fixture service not in definition service_arns")
    if not cluster_seen:
        problems.append("cluster not in ecs_binding_coverage.clusters")
    if tasks_source.get("status") != "collected":
        problems.append(f"tasks coverage status={tasks_source.get('status')!r}, "
                        "expected 'collected'")
    if not tasks_source.get("items_seen"):
        problems.append("tasks coverage saw no tasks")
    return {"ecs_running_task_role": {
        "verified": not problems, "problems": problems,
        "field": "ecs_workloads", "role": ECS_ROLE_NAME,
        "binding": match, "definition_binding": definition_match,
        # Reported, not gated (see module docstring).
        "execution_role_binding": exec_match,
        "execution_role_identity_seen": exec_role is not None,
        "cluster_seen": cluster_seen,
        "coverage": _coverage(snapshot, "ecs_binding_coverage"),
        "tasks_source": {"status": tasks_source.get("status", "missing"),
                         "items_seen": tasks_source.get("items_seen"),
                         "errors": tasks_source.get("errors", [])}}}


def _default_network(ec2):
    """Default VPC and one available public default subnet (read-only).

    The subnet must auto-assign public IPs (default-for-az subnets in
    a default VPC do): with no NAT gateway or VPC endpoints, that
    public route is the only way the task can pull its image.
    """
    vpcs = ec2.describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
    if len(vpcs) != 1:
        raise RuntimeError("A single default VPC is required; none created.")
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "default-for-az", "Values": ["true"]}])["Subnets"]
    available = sorted(subnet["SubnetId"] for subnet in subnets
                       if subnet["State"] == "available"
                       and subnet.get("MapPublicIpOnLaunch"))
    if not available:
        raise RuntimeError("No available public default subnet in the "
                           "default VPC (image pull would have no route).")
    return vpc_id, available[0]


def _describe_service(ecs, names):
    """This run's fixture service dict, or None when ECS reports it missing."""
    validate_fixture_names(names)
    try:
        result = ecs.describe_services(cluster=names["cluster"],
                                       services=[names["service"]])
    except Exception as exc:
        if _is_not_found(exc, "ClusterNotFoundException", "ClusterNotFound"):
            return None
        raise
    services = [row for row in result.get("services", [])
                if row.get("serviceName") == names["service"]]
    return services[0] if services else None


def _refuse_pre_existing(iam, ecs, ec2, names, vpc_id):
    """Refuse (creating nothing) if this run's unique names already exist."""
    validate_fixture_names(names)
    clusters = ecs.describe_clusters(
        clusters=[names["cluster"]]).get("clusters", [])
    if clusters:
        raise RuntimeError(
            f"ECS cluster {names['cluster']} already exists "
            f"({clusters[0].get('status')}); refusing to touch it.")
    leftover = _describe_service(ecs, names)
    if leftover is not None:
        raise RuntimeError(
            f"ECS service {names['service']} already exists "
            f"({leftover.get('status')}); refusing to touch it.")
    for status in ("ACTIVE", "INACTIVE"):
        arns = ecs.list_task_definitions(
            familyPrefix=names["task_family"],
            status=status).get("taskDefinitionArns", [])
        if any(f":task-definition/{names['task_family']}:" in arn
               for arn in arns):
            raise RuntimeError(
                f"Task definition family {names['task_family']} already "
                f"has {status} revisions; refusing to touch them.")
    try:
        iam.get_role(RoleName=names["execution_role"])
    except Exception as exc:
        if not _is_not_found(exc, "NoSuchEntity"):
            raise
    else:
        raise RuntimeError(
            f"Execution role {names['execution_role']} already exists; "
            "refusing to touch it.")
    groups = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [names["security_group"]]},
        {"Name": "vpc-id", "Values": [vpc_id]}]).get("SecurityGroups", [])
    if groups:
        raise RuntimeError(
            f"Security group {names['security_group']} already exists in "
            "the default VPC; refusing to touch it.")


def _create_security_group(ec2, names, vpc_id, created):
    """Disposable SG: no ingress, egress TCP 443 only, verified."""
    validate_fixture_names(names)
    group_id = ec2.create_security_group(
        GroupName=names["security_group"],
        Description="Temporary Sentinel NHI ECS running-task fixture; "
                    "no ingress, egress 443 only",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": _tags(names["security_group"])}])["GroupId"]
    created["security_group"] = group_id  # cleanup owns it from here
    described = ec2.describe_security_groups(
        GroupIds=[group_id])["SecurityGroups"][0]
    if described.get("IpPermissions"):
        raise RuntimeError("Fixture security group unexpectedly has ingress rules.")
    egress = described.get("IpPermissionsEgress") or []
    if egress:
        ec2.revoke_security_group_egress(GroupId=group_id, IpPermissions=egress)
    ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    described = ec2.describe_security_groups(
        GroupIds=[group_id])["SecurityGroups"][0]
    if described.get("IpPermissions"):
        raise RuntimeError("Fixture security group unexpectedly has ingress rules.")
    return group_id


def _create_execution_role(iam, names, created):
    """Disposable Fargate execution role, scoped to public-ECR auth only."""
    validate_fixture_names(names)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(
        RoleName=names["execution_role"], Path="/sentinel-nhi-lab/",
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="Temporary Sentinel NHI ECS running-task execution "
                    "role; public-image pull only, deleted after the run.",
        Tags=_tags(names["execution_role"]))["Role"]
    created["execution_role"] = True  # cleanup owns it from here
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["ecr-public:GetAuthorizationToken",
                   "sts:GetServiceBearerToken"],
        # Token actions do not support resource-level scoping.
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=names["execution_role"],
                        PolicyName=EXECUTION_POLICY_NAME,
                        PolicyDocument=json.dumps(policy))
    created["execution_policy"] = True
    return role["Arn"]


def _create_service(ecs, names, task_definition_arn, subnet_id, group_id,
                    *, sleep_fn):
    """Create the desiredCount=1 Fargate service.

    Retries only IAM execution-role propagation lag (the service is
    not created by a rejected call; a describe check guards against
    ever creating a second service under the same name).
    """
    validate_fixture_names(names)
    trust_hint = ("role", "assum", "not authorized", "accessdenied")
    for attempt in range(8):
        try:
            return ecs.create_service(
                cluster=names["cluster"], serviceName=names["service"],
                taskDefinition=task_definition_arn, desiredCount=1,
                launchType="FARGATE", schedulingStrategy="REPLICA",
                enableExecuteCommand=False,
                deploymentConfiguration={
                    "maximumPercent": 100, "minimumHealthyPercent": 0},
                networkConfiguration={"awsvpcConfiguration": {
                    "subnets": [subnet_id], "securityGroups": [group_id],
                    # Required for image pull: default VPC, no NAT
                    # or VPC endpoints (see module docstring).
                    "assignPublicIp": "ENABLED"}},
                tags=_ecs_tags(names["service"]),
                propagateTags="SERVICE")["service"]
        except Exception as exc:
            if attempt == 7 or not any(
                    hint in str(exc).lower() for hint in trust_hint):
                raise
            if _describe_service(ecs, names) is not None:
                raise RuntimeError(
                    "Service creation outcome ambiguous and the fixture "
                    "service now exists; refusing to retry.") from exc
            sleep_fn(3)


def _wait_task_running(ecs, names, *, sleep_fn, poll_seconds, interval=5):
    """Poll the fixture service's task until RUNNING; return (task, polls).

    Raises with the stopped reason if the task stops first (image
    pull failure, capacity, ...), or on timeout.
    """
    validate_fixture_names(names)
    attempts = max(1, int(poll_seconds // interval) + 1)
    for attempt in range(1, attempts + 1):
        arns = ecs.list_tasks(cluster=names["cluster"],
                              serviceName=names["service"],
                              desiredStatus="RUNNING").get("taskArns", [])
        if arns:
            tasks = ecs.describe_tasks(
                cluster=names["cluster"], tasks=arns).get("tasks", [])
            for task in tasks:
                if task.get("lastStatus") == "RUNNING":
                    return task, attempt
                if task.get("lastStatus") in ("STOPPED", "DELETED"):
                    containers = task.get("containers") or [{}]
                    reason = (task.get("stoppedReason")
                              or containers[0].get("reason")
                              or task.get("lastStatus"))
                    raise RuntimeError(
                        f"Fixture task stopped before RUNNING: {reason}")
        if attempt < attempts:
            sleep_fn(interval)
    raise RuntimeError(f"Fixture task did not reach RUNNING within "
                       f"{poll_seconds}s.")


def _poll_service_absent(ecs, names, *, sleep_fn, poll_seconds, interval=5):
    """Poll until the fixture service is INACTIVE/not-found or timeout."""
    attempts = max(1, int(poll_seconds // interval) + 1)
    final = None
    for attempt in range(1, attempts + 1):
        leftover = _describe_service(ecs, names)
        final = None if leftover is None else leftover.get("status")
        if leftover is None or final == "INACTIVE":
            return True, final, attempt
        if attempt < attempts:
            sleep_fn(interval)
    return False, final, attempts


def run_ecs_running_task_lab(iam, ecs, ec2, *, scan_fn, project_id,
                             region=REGION, sleep_fn=sleep, attempts=3,
                             run_poll_seconds=300,
                             cleanup_poll_seconds=300, run_id=None):
    """Create, verify, and always clean up the running-task fixtures.

    Clients and ``scan_fn`` are injected so unit tests can drive the
    whole lifecycle with fakes; ``main()`` wires the live ones. The
    report never contains the full account ID.
    """
    names = fixture_names(run_id)  # validated before any AWS call
    report = {"kind": "ecs-running-task",
              "project": mask_account(project_id), "region": region,
              "status": "started", "run_id": names["run_id"],
              "fixtures": {"cluster": names["cluster"],
                           "service": names["service"],
                           "task_family": names["task_family"],
                           "execution_role": names["execution_role"],
                           "security_group": names["security_group"],
                           "desired_count": 1, "launch_type": "FARGATE",
                           "cpu": TASK_CPU, "memory": TASK_MEMORY,
                           "image": ECS_IMAGE,
                           "command": f"sleep {SLEEP_SECONDS}",
                           "assign_public_ip": "ENABLED",
                           "public_ip_reason": "image pull from a "
                           "default-VPC public subnet with no NAT "
                           "gateway or VPC endpoints; SG has no "
                           "ingress, egress TCP 443 only"},
              "inputs": {"ecs_role": ECS_ROLE_NAME},
              "cost_note": COST_NOTE,
              "started_at": datetime.now(timezone.utc).isoformat(),
              "bindings": {},
              "cleanup": {"service_scaled_to_zero": False,
                          "task_stopped": False,
                          "service_deleted": False,
                          "task_definition_deregistered": False,
                          "task_definition_deleted": False,
                          "cluster_deleted": False,
                          "security_group_deleted": False,
                          "execution_role_deleted": False, "errors": []}}
    created = {"security_group": None, "execution_role": False,
               "execution_policy": False, "cluster": False,
               "task_definition": None, "service": False, "task": None}
    running_since = None
    try:
        ecs_role_arn = _lab_role_arn(iam, ECS_ROLE_NAME, project_id)
        vpc_id, subnet_id = _default_network(ec2)
        _refuse_pre_existing(iam, ecs, ec2, names, vpc_id)

        group_id = _create_security_group(ec2, names, vpc_id, created)

        execution_role_arn = _create_execution_role(iam, names, created)

        cluster_arn = ecs.create_cluster(
            clusterName=names["cluster"],
            tags=_ecs_tags(names["cluster"]))["cluster"]["clusterArn"]
        created["cluster"] = True
        if _describe_service(ecs, names) is not None:
            raise RuntimeError(
                f"ECS service {names['service']} already exists in "
                f"{names['cluster']}; refusing to touch it.")

        task_definition_arn = ecs.register_task_definition(
            family=names["task_family"], taskRoleArn=ecs_role_arn,
            executionRoleArn=execution_role_arn, networkMode="awsvpc",
            requiresCompatibilities=["FARGATE"],
            cpu=TASK_CPU, memory=TASK_MEMORY,
            tags=_ecs_tags(names["task_family"]),
            containerDefinitions=[{
                "name": "probe", "image": ECS_IMAGE, "essential": True,
                "entryPoint": ["/bin/sh", "-c"],
                "command": [f"sleep {SLEEP_SECONDS}"],
                # No portMappings, no logConfiguration: nothing
                # listens, nothing is logged.
            }],
        )["taskDefinition"]["taskDefinitionArn"]
        created["task_definition"] = task_definition_arn

        service = _create_service(ecs, names, task_definition_arn,
                                  subnet_id, group_id, sleep_fn=sleep_fn)
        created["service"] = True
        service_arn = service["serviceArn"]

        task, polls = _wait_task_running(
            ecs, names, sleep_fn=sleep_fn, poll_seconds=run_poll_seconds)
        created["task"] = task["taskArn"]
        running_since = monotonic()
        described = _describe_service(ecs, names) or {}
        report["task_state"] = {
            "last_status": task.get("lastStatus"),
            "desired_status": task.get("desiredStatus"),
            "launch_type": task.get("launchType"),
            "task_definition_matches":
                task.get("taskDefinitionArn") == task_definition_arn,
            "service_status": described.get("status"),
            "service_desired_count": described.get("desiredCount"),
            "service_running_count": described.get("runningCount"),
            "running_poll_attempts": polls}
        state = report["task_state"]
        if (state["last_status"] != "RUNNING"
                or not state["task_definition_matches"]
                or state["service_status"] != "ACTIVE"
                or state["service_desired_count"] != 1):
            raise RuntimeError(
                "Fixture task/service is not the expected running "
                f"deployment: {json.dumps(state)}")

        report["created"] = _masked({
            "cluster_arn": cluster_arn,
            "task_definition_arn": task_definition_arn,
            "service_arn": service_arn, "task_arn": task["taskArn"],
            "execution_role_arn": execution_role_arn,
            "security_group_id": group_id, "subnet_id": subnet_id,
            "vpc_id": vpc_id}, project_id)
        expected = {"ecs_role_arn": ecs_role_arn, "cluster_arn": cluster_arn,
                    "task_definition_arn": task_definition_arn,
                    "service_arn": service_arn, "task_arn": task["taskArn"],
                    "execution_role_arn": execution_role_arn}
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
        if running_since is not None:
            report["task_running_to_cleanup_seconds"] = round(
                monotonic() - running_since, 1)

        def step(key, action, label):
            try:
                action()
                cleanup[key] = True
            except Exception as exc:
                cleanup["errors"].append(
                    f"{label}: {_masked(str(exc), project_id)}")

        if created["service"]:
            # Scale to 0 first so the service cannot replace the task
            # while it is being stopped/deleted.
            step("service_scaled_to_zero", lambda: ecs.update_service(
                cluster=names["cluster"], service=names["service"],
                desiredCount=0), "update_service")
        # Stop every task this run's service still wants running, not
        # only the one that was verified (a replacement may exist if
        # verification ran long).
        task_arns = {created["task"]} if created["task"] else set()
        if created["service"]:
            try:
                task_arns.update(ecs.list_tasks(
                    cluster=names["cluster"], serviceName=names["service"],
                    desiredStatus="RUNNING").get("taskArns", []))
            except Exception as exc:
                cleanup["errors"].append(
                    f"list_tasks_for_cleanup: {_masked(str(exc), project_id)}")
        if task_arns:
            def stop_tasks():
                for arn in sorted(task_arns):
                    tasks = ecs.describe_tasks(
                        cluster=names["cluster"], tasks=[arn]).get("tasks", [])
                    if tasks and tasks[0].get("lastStatus") not in (
                            "STOPPED", "DELETED"):
                        ecs.stop_task(
                            cluster=names["cluster"], task=arn,
                            reason="Sentinel NHI running-task lab cleanup")
                attempts_left = max(1, int(cleanup_poll_seconds // 5) + 1)
                for attempt in range(attempts_left):
                    tasks = ecs.describe_tasks(
                        cluster=names["cluster"],
                        tasks=sorted(task_arns)).get("tasks", [])
                    remaining = [task for task in tasks
                                 if task.get("lastStatus") not in
                                 ("STOPPED", "DELETED")]
                    if not remaining:
                        return
                    if attempt == attempts_left - 1:
                        raise RuntimeError(
                            "temporary task(s) still "
                            f"{remaining[0].get('lastStatus')} after "
                            f"{cleanup_poll_seconds}s cleanup poll")
                    sleep_fn(5)
            step("task_stopped", stop_tasks, "stop_task")
            if cleanup["task_stopped"]:
                cleanup["task_absent_verified"] = True
        if created["service"]:
            step("service_deleted", lambda: ecs.delete_service(
                cluster=names["cluster"], service=names["service"],
                force=True), "delete_service")
            if cleanup["service_deleted"]:
                try:
                    absent, final, polls = _poll_service_absent(
                        ecs, names, sleep_fn=sleep_fn,
                        poll_seconds=min(cleanup_poll_seconds, 120))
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
                            "cleanup poll")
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
        if created["security_group"]:
            group_id = created["security_group"]

            def delete_group():
                # ENI release can lag task stop; retry the dependency
                # violation, never force anything else.
                attempts_left = max(1, int(cleanup_poll_seconds // 5) + 1)
                for attempt in range(attempts_left):
                    try:
                        ec2.delete_security_group(GroupId=group_id)
                        return
                    except Exception as exc:
                        if _is_not_found(exc, "InvalidGroup.NotFound"):
                            return
                        if (_error_code(exc) != "DependencyViolation"
                                or attempt == attempts_left - 1):
                            raise
                        sleep_fn(5)
            step("security_group_deleted", delete_group, "delete_security_group")
            if cleanup["security_group_deleted"]:
                try:
                    remaining = ec2.describe_security_groups(
                        GroupIds=[group_id]).get("SecurityGroups", [])
                except Exception as exc:
                    if _is_not_found(exc, "InvalidGroup.NotFound"):
                        cleanup["security_group_absent_verified"] = True
                    else:
                        cleanup["errors"].append(
                            "verify_security_group_absent: "
                            f"{_masked(str(exc), project_id)}")
                else:
                    cleanup["security_group_absent_verified"] = not remaining
                    if remaining:
                        cleanup["errors"].append(
                            "temporary security group still visible after cleanup")
        if created["execution_role"]:
            def delete_execution_role():
                if created["execution_policy"]:
                    iam.delete_role_policy(
                        RoleName=names["execution_role"],
                        PolicyName=EXECUTION_POLICY_NAME)
                iam.delete_role(RoleName=names["execution_role"])
            step("execution_role_deleted", delete_execution_role,
                 "delete_execution_role")
            if cleanup["execution_role_deleted"]:
                try:
                    iam.get_role(RoleName=names["execution_role"])
                except Exception as exc:
                    if _is_not_found(exc, "NoSuchEntity"):
                        cleanup["execution_role_absent_verified"] = True
                    else:
                        cleanup["errors"].append(
                            "verify_execution_role_absent: "
                            f"{_masked(str(exc), project_id)}")
                else:
                    cleanup["execution_role_absent_verified"] = False
                    cleanup["errors"].append(
                        "temporary execution role still visible after cleanup")

    cleanup = report["cleanup"]
    report["cleanup_completed"] = bool(
        not cleanup["errors"] and all(
            not created[key] or cleanup[flag] for key, flag in (
                ("service", "service_deleted"),
                ("task", "task_stopped"),
                ("task_definition", "task_definition_deleted"),
                ("cluster", "cluster_deleted"),
                ("security_group", "security_group_deleted"),
                ("execution_role", "execution_role_deleted"))))
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "fixtures verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return report


def main():
    require_live_confirmation(
        mutating=True, module="sentinel_nhi.lab.check_ecs_running_task_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    path = SNAPSHOT.with_name("ecs-running-task-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_ecs_running_task_lab(
        session.client("iam", config=config),
        session.client("ecs", config=config),
        session.client("ec2", config=config),
        scan_fn=scan, project_id=PROJECT)
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
