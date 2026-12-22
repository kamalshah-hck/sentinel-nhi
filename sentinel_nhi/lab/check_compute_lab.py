"""Run one short ECS or EC2 fixture in the Sentinel NHI sandbox."""

import argparse
import base64
import binascii
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import re
from time import sleep
from uuid import uuid4

from botocore.exceptions import ClientError

from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab.seed_lambda_probe import lab_session
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

TAGS = {"Project": "Sentinel-NHI", "SentinelNHILab": "compute-probe-v1"}
ECS_IMAGE = "public.ecr.aws/aws-cli/aws-cli:2.27.41"
AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
WAITER = {"Delay": 5, "MaxAttempts": 48}


def tag_list(name):
    return [{"Key": key, "Value": value} for key, value in {**TAGS, "Name": name}.items()]


def tagged_role(iam, kind):
    PROJECT = project()
    name = f"SentinelNHI-Lab-{kind.upper()}"
    role = iam.get_role(RoleName=name)["Role"]
    tags = {tag["Key"]: tag["Value"] for tag in role.get("Tags", [])}
    if (role["Arn"] != f"arn:aws:iam::{PROJECT}:role/sentinel-nhi-lab/{name}"
            or tags.get("SentinelNHILab") != "discovery-v1"):
        raise RuntimeError("The expected tagged lab role was not found.")
    return role["Arn"]


def delete_security_group(ec2, group):
    for _ in range(20):
        try:
            ec2.delete_security_group(GroupId=group)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
        sleep(3)
    raise RuntimeError(f"Network interface cleanup is pending for security group {group}.")


def lab_network(ec2, cleanup, name):
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
    if len(vpcs) != 1:
        raise RuntimeError("A single default lab VPC is required.")
    vpc = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "default-for-az", "Values": ["true"]},
    ])["Subnets"]
    subnet = min((item["SubnetId"] for item in subnets
                  if item["State"] == "available" and item["MapPublicIpOnLaunch"]), default=None)
    if subnet is None:
        raise RuntimeError("No suitable default lab subnet was found.")
    group = ec2.create_security_group(
        GroupName=name, Description="Temporary Sentinel NHI workload with no ingress", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list(name)}],
    )["GroupId"]
    cleanup.callback(delete_security_group, ec2, group)
    permissions = ec2.describe_security_groups(GroupIds=[group])["SecurityGroups"][0]["IpPermissionsEgress"]
    if permissions:
        ec2.revoke_security_group_egress(GroupId=group, IpPermissions=permissions)
    ec2.authorize_security_group_egress(GroupId=group, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ])
    return subnet, group


def capture_binding(kind, role_arn, identity_key, workload):
    snapshot = scan()
    coverage = snapshot[f"{kind}_binding_coverage"]
    role = next(role for role in snapshot["identities"] if role["arn"] == role_arn)
    matches = [row for row in role.get(f"{kind}_workloads", []) if row[identity_key] == workload]
    if coverage["status"] != "collected" or len(matches) != 1:
        raise RuntimeError(f"The live {kind.upper()} binding could not be verified.")
    save_json(SNAPSHOT.with_name(f"{kind}-lab-inventory.json"), snapshot)
    return matches[0]


def cleanup_task(ecs, cluster, task):
    result = ecs.describe_tasks(cluster=cluster, tasks=[task])
    if result["tasks"] and result["tasks"][0]["lastStatus"] != "STOPPED":
        ecs.stop_task(cluster=cluster, task=task, reason="Sentinel NHI short lab cleanup")
        ecs.get_waiter("tasks_stopped").wait(cluster=cluster, tasks=[task], WaiterConfig=WAITER)


def delete_definition(ecs, arn):
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def run_ecs(session, config, cleanup, name, subnet, group, role_arn):
    ecs = session.client("ecs", config=config)
    tags = [{"key": row["Key"], "value": row["Value"]} for row in tag_list(name)]
    cluster = ecs.create_cluster(clusterName=name, tags=tags)["cluster"]["clusterArn"]
    cleanup.callback(ecs.delete_cluster, cluster=cluster)
    definition = ecs.register_task_definition(
        family=name, taskRoleArn=role_arn, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=tags,
        containerDefinitions=[{
            "name": "probe", "image": ECS_IMAGE, "essential": True,
            "entryPoint": ["/bin/sh", "-c"],
            "command": [f"aws sts get-caller-identity --region {REGION} --no-cli-pager "
                        "--cli-connect-timeout 5 --cli-read-timeout 8 && sleep 75"],
            "environment": [{"name": "AWS_MAX_ATTEMPTS", "value": "2"}],
        }],
    )["taskDefinition"]["taskDefinitionArn"]
    cleanup.callback(delete_definition, ecs, definition)
    result = ecs.run_task(
        cluster=cluster, taskDefinition=definition, launchType="FARGATE", count=1, clientToken=name,
        tags=tags, networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet], "securityGroups": [group], "assignPublicIp": "ENABLED",
        }},
    )
    for task in result.get("tasks", []):
        cleanup.callback(cleanup_task, ecs, cluster, task["taskArn"])
    if result.get("failures") or len(result.get("tasks", [])) != 1:
        raise RuntimeError(f"ECS task placement failed: {result.get('failures')}.")
    task = result["tasks"][0]["taskArn"]
    print("ECS task submitted; waiting for it to run.", flush=True)
    try:
        ecs.get_waiter("tasks_running").wait(cluster=cluster, tasks=[task], WaiterConfig=WAITER)
    except Exception as exc:
        details = ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"]
        reasons = [row.get("stoppedReason") or row["lastStatus"] for row in details]
        raise RuntimeError(f"ECS did not reach RUNNING: {reasons}") from exc
    binding = capture_binding("ecs", role_arn, "arn", task)
    print("Sentinel found the ECS task-to-role binding; waiting for its exit status.", flush=True)
    ecs.get_waiter("tasks_stopped").wait(cluster=cluster, tasks=[task], WaiterConfig=WAITER)
    final = ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"][0]
    container = next(row for row in final["containers"] if row["name"] == "probe")
    if container.get("exitCode") != 0:
        raise RuntimeError(f"ECS probe failed: {container.get('reason') or final.get('stoppedReason')}.")
    return {"binding": binding, "workload_id": task.rsplit("/", 1)[-1], "exit_code": 0,
            "image_digest": container.get("imageDigest"), "task_arn": task}


def terminate_instance(ec2, instance):
    ec2.terminate_instances(InstanceIds=[instance])
    ec2.get_waiter("instance_terminated").wait(InstanceIds=[instance], WaiterConfig=WAITER)


def console_text(output):
    if not output:
        return ""
    try:
        return base64.b64decode(output, validate=True).decode(errors="replace")
    except binascii.Error:
        return output


def run_ec2(session, config, ec2, cleanup, name, subnet, group, role_arn):
    PROJECT = project()
    iam = session.client("iam", config=config)
    role_name = role_arn.rsplit("/", 1)[-1]
    profile = iam.create_instance_profile(InstanceProfileName=name, Path="/sentinel-nhi-lab/",
                                          Tags=tag_list(name))["InstanceProfile"]
    cleanup.callback(iam.delete_instance_profile, InstanceProfileName=name)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role_name)
    cleanup.callback(iam.remove_role_from_instance_profile, InstanceProfileName=name, RoleName=role_name)
    iam.get_waiter("instance_profile_exists").wait(InstanceProfileName=name, WaiterConfig=WAITER)
    image = session.client("ssm", config=config).get_parameter(Name=AL2023)["Parameter"]["Value"]
    root = ec2.describe_images(ImageIds=[image])["Images"][0]["RootDeviceName"]
    user_data = f"""#!/bin/bash
shutdown -h +5
export AWS_MAX_ATTEMPTS=2 AWS_PAGER=""
for attempt in 1 2 3; do
  if caller=$(aws sts get-caller-identity --region {REGION} --query Arn --output text --cli-connect-timeout 5 --cli-read-timeout 8); then
    printf 'SENTINEL_EC2_CALLER=%s\n' "$caller" >/dev/console
    exit 0
  fi
  sleep 5
done
printf 'SENTINEL_EC2_PROBE_FAILED\n' >/dev/console
"""
    template = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": image, "InstanceType": "t3.micro", "IamInstanceProfile": {"Arn": profile["Arn"]},
            "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group],
                                   "AssociatePublicIpAddress": True, "DeleteOnTermination": True}],
            "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled",
                                "HttpPutResponseHopLimit": 1},
            "BlockDeviceMappings": [{"DeviceName": root, "Ebs": {"Encrypted": True, "DeleteOnTermination": True}}],
            "CreditSpecification": {"CpuCredits": "standard"},
            "InstanceInitiatedShutdownBehavior": "terminate",
            "UserData": base64.b64encode(user_data.encode()).decode(),
            "TagSpecifications": [{"ResourceType": resource, "Tags": tag_list(name)}
                                  for resource in ("instance", "volume")],
        },
    )["LaunchTemplate"]["LaunchTemplateId"]
    cleanup.callback(ec2.delete_launch_template, LaunchTemplateId=template)
    for attempt in range(8):
        try:
            result = ec2.run_instances(LaunchTemplate={"LaunchTemplateId": template, "Version": "1"},
                                       MinCount=1, MaxCount=1, ClientToken=name)
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if (attempt == 7 or error["Code"] != "InvalidParameterValue"
                    or "profile" not in error["Message"].lower()):
                raise
            sleep(5)
    instance = result["Instances"][0]["InstanceId"]
    cleanup.callback(terminate_instance, ec2, instance)
    print("EC2 instance submitted; waiting for its profile binding.", flush=True)
    ec2.get_waiter("instance_running").wait(InstanceIds=[instance], WaiterConfig=WAITER)
    binding = capture_binding("ec2", role_arn, "instance_id", instance)
    expected = f"arn:aws:sts::{PROJECT}:assumed-role/{role_name}/{instance}"
    print("Sentinel found the instance-profile binding; checking the workload identity call.", flush=True)
    for _ in range(24):
        response = ec2.get_console_output(InstanceId=instance, Latest=True)
        output = console_text(response.get("Output"))
        match = re.search(r"SENTINEL_EC2_CALLER=(arn:[^\s]+)", output)
        if match:
            if match[1] != expected:
                raise RuntimeError("The EC2 caller did not match the expected instance session.")
            return {"binding": binding, "workload_id": instance, "session_arn": match[1], "ami": image}
        if "SENTINEL_EC2_PROBE_FAILED" in output:
            raise RuntimeError("The EC2 identity call failed inside the instance.")
        sleep(5)
    raise RuntimeError("The EC2 console did not show the identity marker within the test window.")


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.check_compute_lab")
    PROJECT = project()
    parser = argparse.ArgumentParser(description="Run a temporary AWS compute lab workload")
    add_confirmation_argument(parser)
    parser.add_argument("kind", choices=("ecs", "ec2"))
    kind = parser.parse_args().kind
    session, config, _ = lab_session()
    role_arn = tagged_role(session.client("iam", config=config), kind)
    ec2 = session.client("ec2", config=config)
    name = f"sentinelnhi-{kind}-{uuid4().hex[:10]}"
    path = SNAPSHOT.with_name(f"{kind}-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = {"kind": kind, "role_arn": role_arn, "project": PROJECT, "region": REGION,
              "started_at": datetime.now(timezone.utc).isoformat(), "status": "started", "fixture": name}
    try:
        with ExitStack() as cleanup:
            subnet, group = lab_network(ec2, cleanup, name)
            if kind == "ecs":
                report.update(run_ecs(session, config, cleanup, name, subnet, group, role_arn))
            else:
                report.update(run_ec2(session, config, ec2, cleanup, name, subnet, group, role_arn))
            report["status"] = "workload_verified"
            save_json(path, report)
    except Exception as exc:
        report.update(status="incomplete", error=str(exc))
        save_json(path, report)
        raise
    report.update(status="verified", cleanup_completed=True, finished_at=datetime.now(timezone.utc).isoformat())
    save_json(path, report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
