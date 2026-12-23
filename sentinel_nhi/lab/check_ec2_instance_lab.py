"""EC2 instance-profile association harness (live, guarded, billable).

Launches one real, short-lived EC2 instance carrying a disposable IAM
instance profile whose role is the existing ``SentinelNHI-Lab-EC2``
role, waits for it to reach ``running``, runs read-only discovery, and
checks the instance -> profile -> role binding:

- ``ec2_workloads`` on the EC2 role for the exact instance ID, with
  the fixture profile ARN, state ``running``, ``live`` True, source
  ``ec2:DescribeInstances``;
- ``ec2_instance_profiles`` on the EC2 role for the fixture profile
  (``live`` False: the profile itself is not the workload, the
  running instance is);
- ``ec2_binding_coverage`` sources ``instances`` and
  ``instance_profiles`` both ``collected``.

This complements ``check_binding_fixtures_lab`` (profile with no
instance, ``live`` False) and ``check_compute_lab`` (instance plus an
in-instance STS identity call, public IP, launch template): here the
association itself is the subject, with the instance fully isolated
and every fixture under unique per-run names.

Isolation: default VPC (ap-southeast-2 via the lab region config), a
disposable security group with **no ingress rules and no egress
rules** (the default allow-all egress is revoked and verified empty),
no public IP (explicitly not associated even though the default
subnet would assign one), no key pair, no user data. IMDSv2 tokens
are required (hop limit 1). The root volume is encrypted gp3,
delete-on-termination, sized to the AMI snapshot (minimum 8 GiB).
The AMI is the current Amazon Linux 2023 x86_64 image resolved from
the AWS SSM public parameter, so the instance type is ``t3.micro``
(x86; the ARM ``t4g`` family would need a different AMI). Instance
type choice is the smallest general-purpose x86 type in the region;
nothing runs on the instance beyond the OS.

Cost warning: this harness spends real money, unlike the
desiredCount=0 / profile-only fixtures. A t3.micro billed per second
(minimum 60s) for the few minutes this run takes, plus a prorated
gp3 root volume for the same minutes, is on the order of a cent or
less; there is no public IPv4 charge (no public IP) and no data
transfer. The report records the measured launch-to-terminate
seconds and a cost note. Cleanup terminates the instance in
``finally`` even when verification fails; if cleanup itself fails
the report says so and the instance keeps billing until terminated
manually -- check the report's ``cleanup`` block.

Fixture names are unique per run under strict fixed prefixes
(``SentinelNHI-Lab-EC2Inst-Profile-<run>``,
``sentinelnhi-lab-ec2-instance-<run>``,
``sentinelnhi-lab-ec2-instance-sg-<run>``), validated before any AWS
call. If anything already exists under this run's unique names
(profile, security group, or a non-terminated instance tagged with
the fixture name) the harness refuses before creating and touches
nothing. Cleanup runs in reverse order (terminate + wait terminated,
remove role from profile, delete profile, delete security group;
each absent-verified), only for fixtures this run created. The
existing lab role is an input only: tag-checked, never modified
(adding/removing it to/from the disposable profile does not modify
the role). The AWS account ID is masked everywhere in the report.

Live run (parent/operator, CloudShell):
``python -m sentinel_nhi.lab.check_ec2_instance_lab --i-understand-live-aws``
"""

from datetime import datetime, timezone
import json
import re
import secrets
from time import monotonic, sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import (
    EC2_ROLE_NAME, _coverage, _identity, _lab_role_arn, _masked)
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session

PROFILE_PREFIX = "SentinelNHI-Lab-EC2Inst-Profile-"
INSTANCE_PREFIX = "sentinelnhi-lab-ec2-instance-"
SECURITY_GROUP_PREFIX = "sentinelnhi-lab-ec2-instance-sg-"
_RUN_ID_RE = re.compile(r"^[a-z0-9]{8,16}$")
LAB_TAG = "ec2-instance-v1"
TAGS = [{"Key": "Project", "Value": "Sentinel-NHI"},
        {"Key": "SentinelNHILab", "Value": LAB_TAG}]
INSTANCE_TYPE = "t3.micro"
# Bounded wait for shutdown -> terminated during cleanup. Live Wed
# 2026-12-23 the instance was still shutting-down when a shorter
# wait expired (later read-only check: terminated, SG/profile
# absent), so cleanup polls a full 300s before honest failure.
TERMINATE_POLL_SECONDS = 300
# AWS-maintained public parameter: current AL2023 x86_64 AMI in-region.
AMI_SSM_PARAMETER = ("/aws/service/ami-amazon-linux-latest/"
                     "al2023-ami-kernel-default-x86_64")
COST_NOTE = (
    "Billable: one t3.micro (per-second billing, 60s minimum) plus a "
    "prorated encrypted gp3 root volume for the measured "
    "launch-to-terminate window -- on the order of a cent or less "
    "for a normal run. No public IPv4 (none associated), no key "
    "pair, no data transfer. If cleanup did not complete, the "
    "instance keeps billing until terminated manually.")


def fixture_names(run_id=None):
    """This run's unique fixture names, strictly prefix-validated."""
    if run_id is None:
        run_id = secrets.token_hex(5)  # 10 lowercase hex chars
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ValueError(
            f"run_id {run_id!r} invalid: must match {_RUN_ID_RE.pattern}")
    names = {"run_id": run_id,
             "profile": PROFILE_PREFIX + run_id,
             "instance": INSTANCE_PREFIX + run_id,
             "security_group": SECURITY_GROUP_PREFIX + run_id}
    validate_fixture_names(names)
    return names


def validate_fixture_names(names):
    """Refuse any name outside this harness's strict own-name shape."""
    run_id = names.get("run_id", "")
    expected = {"profile": PROFILE_PREFIX + run_id,
                "instance": INSTANCE_PREFIX + run_id,
                "security_group": SECURITY_GROUP_PREFIX + run_id}
    if not _RUN_ID_RE.match(run_id or "") or any(
            names.get(key) != value for key, value in expected.items()):
        raise ValueError(f"fixture names fail strict prefix validation: {names!r}")
    return names


def _tags(name):
    return [*TAGS, {"Key": "Name", "Value": name}]


def _error_code(exc):
    response = getattr(exc, "response", None) or {}
    return (response.get("Error") or {}).get("Code", "")


def _is_not_found(exc, *codes):
    return _error_code(exc) in codes or any(
        code in str(exc) for code in codes)


def verify_bindings(snapshot, expected):
    """Instance -> profile -> role verdicts from one discovery snapshot."""
    role = _identity(snapshot, expected["ec2_role_arn"])
    workloads = (role or {}).get("ec2_workloads") or []
    match = next((row for row in workloads
                  if row.get("instance_id") == expected["instance_id"]), None)
    profiles = (role or {}).get("ec2_instance_profiles") or []
    profile_match = next((row for row in profiles
                          if row.get("name") == expected["profile_name"]), None)
    coverage = snapshot.get("ec2_binding_coverage") or {}
    sources = coverage.get("sources") or {}

    problems = []
    if role is None:
        problems.append("EC2 lab role identity missing or ambiguous")
    if match is None:
        problems.append("instance not in ec2_workloads for the EC2 role")
    else:
        if match.get("profile_arn") != expected["profile_arn"]:
            problems.append("ec2_workloads profile_arn is not the fixture profile")
        if match.get("state") != "running":
            problems.append(f"instance state={match.get('state')!r}, expected 'running'")
        if match.get("live") is not True:
            problems.append("running instance not reported live")
        if match.get("source") != "ec2:DescribeInstances":
            problems.append(f"source={match.get('source')!r}, "
                            "expected 'ec2:DescribeInstances'")
    if profile_match is None:
        problems.append("fixture profile not in ec2_instance_profiles for the EC2 role")
    else:
        if profile_match.get("arn") != expected["profile_arn"]:
            problems.append("ec2_instance_profiles ARN is not the fixture profile")
        if profile_match.get("live") is not False:
            problems.append("profile reported live; only the instance is the workload")
    for source in ("instances", "instance_profiles"):
        status = (sources.get(source) or {}).get("status")
        if status != "collected":
            problems.append(f"{source} coverage status={status!r}, expected 'collected'")
    if expected["instance_id"] in {
            row.get("instance_id")
            for row in coverage.get("unresolved_profile_instances") or []}:
        problems.append("instance listed as unresolved profile instance")
    return {"ec2_instance_profile_association": {
        "verified": not problems, "problems": problems,
        "field": "ec2_workloads", "role": EC2_ROLE_NAME,
        "binding": match, "profile_binding": profile_match,
        "coverage": _coverage(snapshot, "ec2_binding_coverage"),
        "sources": {name: {"status": (sources.get(name) or {}).get("status", "missing"),
                           "items_seen": (sources.get(name) or {}).get("items_seen")}
                    for name in ("instances", "instance_profiles")}}}


def _default_network(ec2):
    """Default VPC and one available default subnet (read-only)."""
    vpcs = ec2.describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
    if len(vpcs) != 1:
        raise RuntimeError("A single default VPC is required; none created.")
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "default-for-az", "Values": ["true"]}])["Subnets"]
    available = sorted(subnet["SubnetId"] for subnet in subnets
                       if subnet["State"] == "available")
    if not available:
        raise RuntimeError("No available default subnet in the default VPC.")
    return vpc_id, available[0]


def _refuse_pre_existing(iam, ec2, names, vpc_id):
    """Refuse (creating nothing) if this run's unique names already exist."""
    validate_fixture_names(names)
    try:
        iam.get_instance_profile(InstanceProfileName=names["profile"])
    except Exception as exc:
        if not _is_not_found(exc, "NoSuchEntity"):
            raise
    else:
        raise RuntimeError(
            f"Instance profile {names['profile']} already exists; "
            "refusing to touch it.")
    groups = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [names["security_group"]]},
        {"Name": "vpc-id", "Values": [vpc_id]}]).get("SecurityGroups", [])
    if groups:
        raise RuntimeError(
            f"Security group {names['security_group']} already exists in "
            "the default VPC; refusing to touch it.")
    reservations = ec2.describe_instances(Filters=[
        {"Name": "tag:Name", "Values": [names["instance"]]},
        {"Name": "instance-state-name",
         "Values": ["pending", "running", "stopping", "stopped"]}]).get(
             "Reservations", [])
    existing = [instance["InstanceId"] for reservation in reservations
                for instance in reservation.get("Instances", [])]
    if existing:
        raise RuntimeError(
            f"Non-terminated instance(s) tagged {names['instance']} "
            f"already exist ({', '.join(existing)}); refusing to touch them.")


def _describe_instance(ec2, instance_id):
    try:
        reservations = ec2.describe_instances(
            InstanceIds=[instance_id]).get("Reservations", [])
    except Exception as exc:
        if _is_not_found(exc, "InvalidInstanceID.NotFound"):
            return None
        raise
    for reservation in reservations:
        for instance in reservation.get("Instances", []):
            if instance["InstanceId"] == instance_id:
                return instance
    return None


def _poll_instance_state(ec2, instance_id, wanted, *, sleep_fn,
                         poll_seconds, interval=5, state_sink=None):
    """Poll until the instance reaches ``wanted``; return (instance, polls).

    Raises on a terminal state other than the wanted one, or timeout
    (naming the last seen state). A not-found instance counts as
    terminated (absent) only when ``wanted`` is ``terminated``.
    ``shutting-down`` is the normal transition into ``terminated``
    (live Wed 2026-12-23: it can persist past a short wait), so when
    waiting for termination it is polled through, never treated as
    failure; likewise ``stopping``/``stopped`` observed mid-terminate
    are polled through until the bounded wait expires. ``state_sink``,
    if given, is updated with ``final_state``/``poll_attempts`` on
    every poll so cleanup reports the final state even on timeout.
    """
    attempts = max(1, int(poll_seconds // interval) + 1)
    last_state = None
    for attempt in range(1, attempts + 1):
        instance = _describe_instance(ec2, instance_id)
        if instance is None:
            if state_sink is not None:
                state_sink.update(final_state="absent",
                                  poll_attempts=attempt)
            if wanted == "terminated":
                return None, attempt
            raise RuntimeError(f"Instance {instance_id} disappeared while "
                               f"waiting for {wanted}.")
        state = (instance.get("State") or {}).get("Name")
        last_state = state
        if state_sink is not None:
            state_sink.update(final_state=state, poll_attempts=attempt)
        if state == wanted:
            return instance, attempt
        if wanted != "terminated" and state in (
                "shutting-down", "terminated", "stopped", "stopping"):
            raise RuntimeError(
                f"Instance {instance_id} entered {state} while waiting "
                f"for {wanted}.")
        if attempt < attempts:
            sleep_fn(interval)
    raise RuntimeError(f"Instance {instance_id} did not reach {wanted} "
                       f"within {poll_seconds}s "
                       f"(final state {last_state!r}).")


def _create_isolated_security_group(ec2, names, vpc_id, created):
    """Disposable SG with no ingress and no egress, verified empty."""
    validate_fixture_names(names)
    group_id = ec2.create_security_group(
        GroupName=names["security_group"],
        Description="Temporary Sentinel NHI EC2 instance fixture; "
                    "no ingress, no egress",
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
    described = ec2.describe_security_groups(
        GroupIds=[group_id])["SecurityGroups"][0]
    if described.get("IpPermissions") or described.get("IpPermissionsEgress"):
        raise RuntimeError("Fixture security group is not fully isolated "
                           "(ingress/egress rules remain).")
    return group_id


def _launch_instance(ec2, ssm, names, subnet_id, group_id, profile_arn,
                     created, *, sleep_fn):
    """Run one isolated instance; retry only IAM profile propagation lag."""
    validate_fixture_names(names)
    image_id = ssm.get_parameter(Name=AMI_SSM_PARAMETER)["Parameter"]["Value"]
    images = ec2.describe_images(ImageIds=[image_id]).get("Images", [])
    if len(images) != 1:
        raise RuntimeError(f"AMI {image_id} from SSM parameter not describable.")
    image = images[0]
    if image.get("Architecture") not in (None, "x86_64"):
        raise RuntimeError(f"AMI architecture {image.get('Architecture')!r} "
                           f"does not match {INSTANCE_TYPE} (x86_64).")
    root_device = image["RootDeviceName"]
    root_size = 8
    for mapping in image.get("BlockDeviceMappings", []):
        if mapping.get("DeviceName") == root_device:
            root_size = max(8, (mapping.get("Ebs") or {}).get("VolumeSize") or 8)
    kwargs = {
        "ImageId": image_id, "InstanceType": INSTANCE_TYPE,
        "MinCount": 1, "MaxCount": 1,
        # Idempotency: a retried launch under the same unique name
        # can never create a second instance.
        "ClientToken": names["instance"],
        "IamInstanceProfile": {"Arn": profile_arn},
        # No KeyName, no UserData: nothing to log into, nothing runs.
        "NetworkInterfaces": [{
            "DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [group_id],
            "AssociatePublicIpAddress": False, "DeleteOnTermination": True}],
        "MetadataOptions": {"HttpTokens": "required",
                            "HttpEndpoint": "enabled",
                            "HttpPutResponseHopLimit": 1},
        "BlockDeviceMappings": [{
            "DeviceName": root_device,
            "Ebs": {"VolumeType": "gp3", "VolumeSize": root_size,
                    "Encrypted": True, "DeleteOnTermination": True}}],
        "CreditSpecification": {"CpuCredits": "standard"},
        "InstanceInitiatedShutdownBehavior": "terminate",
        "DisableApiTermination": False,
        "Monitoring": {"Enabled": False},
        "TagSpecifications": [
            {"ResourceType": resource, "Tags": _tags(names["instance"])}
            for resource in ("instance", "volume")],
    }
    for attempt in range(8):
        try:
            result = ec2.run_instances(**kwargs)
            break
        except Exception as exc:
            message = str(exc).lower()
            if (attempt == 7 or _error_code(exc) != "InvalidParameterValue"
                    or "profile" not in message):
                raise
            sleep_fn(5)  # IAM instance-profile propagation lag
    instances = result.get("Instances", [])
    if instances:
        created["instance"] = instances[0]["InstanceId"]
    if len(instances) != 1:
        raise RuntimeError(f"run_instances returned {len(instances)} instances, "
                           "expected exactly 1.")
    return instances[0]["InstanceId"], image_id, root_size


def run_ec2_instance_lab(iam, ec2, ssm, *, scan_fn, project_id,
                         region=REGION, sleep_fn=sleep, attempts=3,
                         run_poll_seconds=300,
                         cleanup_poll_seconds=TERMINATE_POLL_SECONDS,
                         run_id=None):
    """Create, verify, and always clean up the EC2 instance fixtures.

    Clients and ``scan_fn`` are injected so unit tests can drive the
    whole lifecycle with fakes; ``main()`` wires the live ones. The
    report never contains the full account ID.
    """
    names = fixture_names(run_id)  # validated before any AWS call
    report = {"kind": "ec2-instance-profile-association",
              "project": mask_account(project_id), "region": region,
              "status": "started", "run_id": names["run_id"],
              "fixtures": {"instance_profile": names["profile"],
                           "instance_name": names["instance"],
                           "security_group": names["security_group"],
                           "instance_type": INSTANCE_TYPE,
                           "ami_ssm_parameter": AMI_SSM_PARAMETER,
                           "public_ip": False, "key_pair": None,
                           "ingress_rules": 0, "egress_rules": 0,
                           "imdsv2_required": True},
              "inputs": {"ec2_role": EC2_ROLE_NAME},
              "cost_note": COST_NOTE,
              "started_at": datetime.now(timezone.utc).isoformat(),
              "bindings": {},
              "cleanup": {"instance_terminated": False,
                          "profile_role_removed": False,
                          "profile_deleted": False,
                          "security_group_deleted": False, "errors": []}}
    created = {"security_group": None, "profile": False,
               "profile_role": False, "instance": None}
    launched_at = None
    try:
        ec2_role_arn = _lab_role_arn(iam, EC2_ROLE_NAME, project_id)
        vpc_id, subnet_id = _default_network(ec2)
        _refuse_pre_existing(iam, ec2, names, vpc_id)

        group_id = _create_isolated_security_group(ec2, names, vpc_id, created)

        profile = iam.create_instance_profile(
            InstanceProfileName=names["profile"], Path="/sentinel-nhi-lab/",
            Tags=_tags(names["profile"]))["InstanceProfile"]
        created["profile"] = True
        iam.add_role_to_instance_profile(
            InstanceProfileName=names["profile"], RoleName=EC2_ROLE_NAME)
        created["profile_role"] = True
        profile_arn = profile["Arn"]

        launched_at = monotonic()
        instance_id, image_id, root_size = _launch_instance(
            ec2, ssm, names, subnet_id, group_id, profile_arn, created,
            sleep_fn=sleep_fn)

        instance, polls = _poll_instance_state(
            ec2, instance_id, "running", sleep_fn=sleep_fn,
            poll_seconds=run_poll_seconds)
        described_profile = instance.get("IamInstanceProfile") or {}
        report["instance_state"] = {
            "state": (instance.get("State") or {}).get("Name"),
            "instance_type": instance.get("InstanceType"),
            "profile_arn_matches": described_profile.get("Arn") == profile_arn,
            "public_ip_present": bool(instance.get("PublicIpAddress")),
            "key_pair": instance.get("KeyName"),
            "running_poll_attempts": polls}
        state = report["instance_state"]
        if (state["state"] != "running" or not state["profile_arn_matches"]
                or state["public_ip_present"] or state["key_pair"]):
            raise RuntimeError(
                "Fixture instance is not an isolated running instance "
                f"carrying the fixture profile: {json.dumps(state)}")

        report["created"] = _masked({
            "instance_id": instance_id, "ami": image_id,
            "root_volume_gib": root_size, "profile_arn": profile_arn,
            "security_group_id": group_id, "subnet_id": subnet_id,
            "vpc_id": vpc_id}, project_id)
        expected = {"ec2_role_arn": ec2_role_arn, "instance_id": instance_id,
                    "profile_arn": profile_arn, "profile_name": names["profile"]}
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
        if launched_at is not None:
            report["instance_launch_to_cleanup_seconds"] = round(
                monotonic() - launched_at, 1)

        def step(key, action, label):
            try:
                action()
                cleanup[key] = True
            except Exception as exc:
                cleanup["errors"].append(
                    f"{label}: {_masked(str(exc), project_id)}")

        if created["instance"]:
            instance_id = created["instance"]

            def terminate():
                ec2.terminate_instances(InstanceIds=[instance_id])
                sink = {}
                try:
                    _poll_instance_state(
                        ec2, instance_id, "terminated", sleep_fn=sleep_fn,
                        poll_seconds=cleanup_poll_seconds, state_sink=sink)
                finally:
                    cleanup["instance_final_state"] = sink.get("final_state")
                    cleanup["instance_terminate_poll_attempts"] = sink.get(
                        "poll_attempts")
            step("instance_terminated", terminate, "terminate_instances")
            if cleanup["instance_terminated"]:
                cleanup["instance_absent_verified"] = True
        if created["profile_role"]:
            step("profile_role_removed",
                 lambda: iam.remove_role_from_instance_profile(
                     InstanceProfileName=names["profile"],
                     RoleName=EC2_ROLE_NAME),
                 "remove_role_from_instance_profile")
        if created["profile"]:
            step("profile_deleted",
                 lambda: iam.delete_instance_profile(
                     InstanceProfileName=names["profile"]),
                 "delete_instance_profile")
            if cleanup["profile_deleted"]:
                try:
                    iam.get_instance_profile(
                        InstanceProfileName=names["profile"])
                except Exception as exc:
                    if _is_not_found(exc, "NoSuchEntity"):
                        cleanup["profile_absent_verified"] = True
                    else:
                        cleanup["errors"].append(
                            "verify_profile_absent: "
                            f"{_masked(str(exc), project_id)}")
                else:
                    cleanup["profile_absent_verified"] = False
                    cleanup["errors"].append(
                        "temporary instance profile still visible after cleanup")
        if created["security_group"]:
            group_id = created["security_group"]

            def delete_group():
                # ENI release can lag instance termination; retry the
                # dependency violation, never force anything else.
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

    cleanup = report["cleanup"]
    report["cleanup_completed"] = bool(
        not cleanup["errors"] and all(
            not created[key] or cleanup[flag] for key, flag in (
                ("instance", "instance_terminated"),
                ("profile_role", "profile_role_removed"),
                ("profile", "profile_deleted"),
                ("security_group", "security_group_deleted"))))
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "fixtures verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return report


def main():
    require_live_confirmation(mutating=True,
                              module="sentinel_nhi.lab.check_ec2_instance_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    path = SNAPSHOT.with_name("ec2-instance-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_ec2_instance_lab(
        session.client("iam", config=config),
        session.client("ec2", config=config),
        session.client("ssm", config=config),
        scan_fn=scan, project_id=PROJECT)
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
