"""Read-only binding collection for ECS tasks and EC2 instance profiles."""


def collect_ecs(roles, ecs, items, attempt, errors, *, include_revisions=False):
    before = len(errors)
    definitions, deployments = {}, {}

    def definition_details(arn):
        if arn not in definitions:
            definitions[arn] = attempt("describe_task_definition", arn,
                                       lambda: ecs.describe_task_definition(taskDefinition=arn))
        return (definitions[arn] or {}).get("taskDefinition", {})

    clusters = items("list_clusters", "clusterArns", client=ecs)
    for cluster in clusters:
        if include_revisions:
            services = items("list_services", "serviceArns", client=ecs, cluster=cluster)
            for offset in range(0, len(services), 10):
                batch = services[offset:offset + 10]
                response = attempt("describe_services", cluster,
                                   lambda: ecs.describe_services(cluster=cluster, services=batch)) or {}
                for failure in response.get("failures", []):
                    errors.append({"operation": "describe_services", "subject": failure.get("arn", cluster),
                                   "code": failure.get("reason", "Unknown")})
                for service in response.get("services", []):
                    if service.get("status") != "ACTIVE":
                        continue
                    revisions = {service.get("taskDefinition")} | {row.get("taskDefinition")
                                                                    for row in service.get("deployments", [])}
                    for arn in revisions - {None}:
                        deployments.setdefault(arn, set()).add(service["serviceArn"])
        arns = items("list_tasks", "taskArns", client=ecs, cluster=cluster, desiredStatus="RUNNING")
        for index in range(0, len(arns), 100):
            batch = arns[index:index + 100]
            result = attempt("describe_tasks", cluster, lambda: ecs.describe_tasks(cluster=cluster, tasks=batch))
            if result is None:
                continue
            for failure in result.get("failures", []):
                errors.append({"operation": "describe_tasks", "subject": failure.get("arn", cluster),
                               "code": failure.get("reason", "Unknown")})
            for task in result.get("tasks", []):
                if task["lastStatus"] in {"STOPPED", "DELETED"}:
                    continue
                definition = task["taskDefinitionArn"]
                declared = definition_details(definition)
                for key in ("taskRoleArn", "executionRoleArn"):
                    role_arn = task.get("overrides", {}).get(key) or declared.get(key)
                    if role_arn in roles:
                        roles[role_arn].setdefault("ecs_workloads", []).append({
                            "arn": task["taskArn"], "cluster_arn": cluster, "task_definition_arn": definition,
                            "role_field": key, "state": task["lastStatus"], "source": "ecs:DescribeTasks",
                        })
    if include_revisions:
        revisions = set(definitions) | deployments.keys()
        for status in ("ACTIVE", "INACTIVE"):
            revisions.update(items("list_task_definitions", "taskDefinitionArns", client=ecs, status=status))
        for arn in sorted(revisions):
            declared = definition_details(arn)
            for field in ("taskRoleArn", "executionRoleArn"):
                role = roles.get(declared.get(field))
                if role is not None:
                    role.setdefault("ecs_definitions", []).append({
                        "arn": arn, "role_field": field, "state": declared.get("status"),
                        "service_arns": sorted(deployments.get(arn, [])), "live": arn in deployments,
                        "source": "ecs:DescribeTaskDefinition",
                    })
    return {"status": "partial" if len(errors) > before else "collected",
            "scope": "Running tasks, services and visible active/inactive ECS revisions" if include_revisions
                     else "ECS tasks with desired status RUNNING in the selected Region",
            "revisions_collected": include_revisions, "clusters": clusters,
            "bindings_seen": sum(len(role.get("ecs_workloads", [])) + len(role.get("ecs_definitions", []))
                                 for role in roles.values())}


def collect_ec2(roles, ec2, items, errors, *, autoscaling=None):
    before = len(errors)
    profiles, profiles_by_name = {}, {}
    groups = items("describe_auto_scaling_groups", "AutoScalingGroups", client=autoscaling) if autoscaling is not None else []
    group_instances = {row["InstanceId"] for group in groups for row in group.get("Instances", [])}
    for arn, role in roles.items():
        if "T3" in role["types"]:
            for profile in items("list_instance_profiles_for_role", "InstanceProfiles", RoleName=role["name"]):
                profiles[profile["Arn"]] = arn
                profiles_by_name[profile.get("InstanceProfileName", profile["Arn"].rsplit("/", 1)[-1])] = arn
    if profiles:
        filters = [{"Name": "iam-instance-profile.arn", "Values": sorted(profiles)},
                   {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
        for reservation in items("describe_instances", "Reservations", client=ec2, Filters=filters):
            for instance in reservation.get("Instances", []):
                profile_arn = instance.get("IamInstanceProfile", {}).get("Arn")
                if profile_arn in profiles:
                    roles[profiles[profile_arn]].setdefault("ec2_workloads", []).append({
                        "instance_id": instance["InstanceId"], "profile_arn": profile_arn,
                        "state": instance["State"]["Name"], "source": "ec2:DescribeInstances",
                        **({"live": instance["State"]["Name"] in {"running", "pending"} or
                                    instance["InstanceId"] in group_instances} if autoscaling is not None else {}),
                    })
    if autoscaling is not None and profiles:
        collect_launch_templates(roles, ec2, items, groups, profiles, profiles_by_name)
    return {"status": "partial" if len(errors) > before else "collected",
            "scope": "EC2 instance profiles, launch-template versions and Auto Scaling references" if autoscaling is not None
                     else "Non-terminated EC2 instances with profiles attached to discovered T3 roles",
            "templates_collected": autoscaling is not None,
            "bindings_seen": sum(len(role.get("ec2_workloads", [])) + len(role.get("ec2_launch_templates", []))
                                 for role in roles.values())}


def collect_launch_templates(roles, ec2, items, groups, profiles, profiles_by_name):
    references = {}
    for group in groups:
        mixed = group.get("MixedInstancesPolicy", {}).get("LaunchTemplate", {})
        specs = [group.get("LaunchTemplate"), mixed.get("LaunchTemplateSpecification")]
        specs.extend(row.get("LaunchTemplateSpecification") for row in mixed.get("Overrides", []))
        for spec in filter(None, specs):
            key = spec.get("LaunchTemplateId") or spec.get("LaunchTemplateName")
            references.setdefault((key, spec.get("Version", "$Default")), set()).add(group["AutoScalingGroupName"])

    for template in items("describe_launch_templates", "LaunchTemplates", client=ec2):
        identifier, name = template["LaunchTemplateId"], template["LaunchTemplateName"]
        for version in items("describe_launch_template_versions", "LaunchTemplateVersions", client=ec2,
                             LaunchTemplateId=identifier):
            profile = version["LaunchTemplateData"].get("IamInstanceProfile", {})
            arn = profiles.get(profile.get("Arn")) or profiles_by_name.get(profile.get("Name"))
            if arn is None:
                continue
            number = version["VersionNumber"]
            labels = {str(number)}
            if number == template.get("DefaultVersionNumber"):
                labels.add("$Default")
            if number == template.get("LatestVersionNumber"):
                labels.add("$Latest")
            groups_using = {group for key in (identifier, name) for label in labels
                            for group in references.get((key, label), ())}
            roles[arn].setdefault("ec2_launch_templates", []).append({
                "id": f"{identifier}/{number}", "name": f"{name} v{number}", "live": bool(groups_using),
                "auto_scaling_groups": sorted(groups_using), "source": "ec2:DescribeLaunchTemplateVersions",
            })
