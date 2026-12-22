"""Read-only binding collection for ECS tasks/services and EC2 instance profiles.

Coverage semantics (shared by every binding source in discovery):

- ``collected``: the source listing and its follow-up reads finished
  with no recorded errors.
- ``partial``: some data was collected, but at least one read failed;
  the failures are in the snapshot ``errors`` list and echoed in the
  coverage ``errors`` slice. Absence of a binding is *not* proven.
- ``unavailable``: the source listing failed and nothing usable was
  collected from it. Absence of a binding is *not* proven.
- ``not_collected``: no client was supplied for the source.
- ``not_applicable``: the source ran but had nothing to attach to
  (used by schedule-target coverage only).

Overall source status is the worst of its sub-sources, except that
``unavailable`` overall requires every attempted sub-source to be
unavailable; a mix of collected and unavailable is ``partial``.
"""


def source_status(errors_before, errors_after, items_seen):
    """Status for one listing phase from its error delta and yield."""
    if errors_after == errors_before:
        return "collected"
    return "partial" if items_seen else "unavailable"


def overall_status(statuses):
    """Combine sub-source statuses without overclaiming completeness."""
    attempted = [status for status in statuses if status != "not_collected"]
    if not attempted:
        return "not_collected"
    if all(status == "not_applicable" for status in attempted):
        return "not_applicable"
    attempted = [status for status in attempted if status != "not_applicable"]
    if all(status == "collected" for status in attempted):
        return "collected"
    if all(status == "unavailable" for status in attempted):
        return "unavailable"
    return "partial"


def _source(errors, mark, items_seen, **extra):
    return {"status": source_status(mark, len(errors), items_seen),
            "items_seen": items_seen, "errors": errors[mark:], **extra}


def collect_ecs(roles, ecs, items, attempt, errors, *, include_revisions=False):
    """Bind ECS running tasks, services and task definitions to roles.

    Clusters, services and running tasks are always enumerated.
    Task definitions referenced by an ACTIVE service deployment are
    always described; enumerating *every* ACTIVE/INACTIVE revision
    (including undeployed ones) stays behind ``include_revisions``
    because it can be large, and ``revisions_collected`` says which
    scope ran so lifecycle completeness is never overclaimed.
    """
    before = len(errors)
    bindings_before = sum(len(role.get(field, [])) for role in roles.values()
                          for field in ("ecs_workloads", "ecs_definitions", "ecs_services"))
    definitions, deployments = {}, {}
    sources = {}

    def definition_details(arn):
        if arn not in definitions:
            definitions[arn] = attempt("describe_task_definition", arn,
                                       lambda: ecs.describe_task_definition(taskDefinition=arn))
        return (definitions[arn] or {}).get("taskDefinition", {})

    mark = len(errors)
    clusters = items("list_clusters", "clusterArns", client=ecs)
    sources["clusters"] = _source(errors, mark, len(clusters))

    mark = len(errors)
    services_seen = 0
    for cluster in clusters:
        services = items("list_services", "serviceArns", client=ecs, cluster=cluster)
        for offset in range(0, len(services), 10):
            batch = services[offset:offset + 10]
            response = attempt("describe_services", cluster,
                               lambda: ecs.describe_services(cluster=cluster, services=batch)) or {}
            for failure in response.get("failures", []):
                errors.append({"operation": "describe_services", "subject": failure.get("arn", cluster),
                               "code": failure.get("reason", "Unknown")})
            for service in response.get("services", []):
                services_seen += 1
                role_arn = service.get("roleArn")
                if role_arn in roles:
                    roles[role_arn].setdefault("ecs_services", []).append({
                        "arn": service["serviceArn"], "name": service.get("serviceName"),
                        "cluster_arn": cluster, "task_definition_arn": service.get("taskDefinition"),
                        "role_field": "roleArn", "state": service.get("status"),
                        "live": service.get("status") == "ACTIVE",
                        "source": "ecs:DescribeServices",
                    })
                if service.get("status") != "ACTIVE":
                    continue
                revisions = {service.get("taskDefinition")} | {row.get("taskDefinition")
                                                                for row in service.get("deployments", [])}
                for arn in revisions - {None}:
                    deployments.setdefault(arn, set()).add(service["serviceArn"])
    sources["services"] = (_source(errors, mark, services_seen) if clusters
                           else {"status": "unavailable", "items_seen": 0, "errors": [],
                                 "blocked_by": "clusters"} if sources["clusters"]["status"] == "unavailable"
                           else _source(errors, mark, services_seen))

    mark = len(errors)
    tasks_seen = 0
    for cluster in clusters:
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
                tasks_seen += 1
                definition = task["taskDefinitionArn"]
                declared = definition_details(definition)
                for key in ("taskRoleArn", "executionRoleArn"):
                    role_arn = task.get("overrides", {}).get(key) or declared.get(key)
                    if role_arn in roles:
                        roles[role_arn].setdefault("ecs_workloads", []).append({
                            "arn": task["taskArn"], "cluster_arn": cluster, "task_definition_arn": definition,
                            "role_field": key, "state": task["lastStatus"], "source": "ecs:DescribeTasks",
                        })
    sources["tasks"] = (_source(errors, mark, tasks_seen) if clusters
                        else {"status": "unavailable", "items_seen": 0, "errors": [],
                              "blocked_by": "clusters"} if sources["clusters"]["status"] == "unavailable"
                        else _source(errors, mark, tasks_seen))

    mark = len(errors)
    revisions = set(deployments)
    if include_revisions:
        revisions.update(definitions)
        for status in ("ACTIVE", "INACTIVE"):
            revisions.update(items("list_task_definitions", "taskDefinitionArns", client=ecs, status=status))
    definitions_seen = 0
    for arn in sorted(revisions):
        declared = definition_details(arn)
        if not declared:
            continue
        definitions_seen += 1
        for field in ("taskRoleArn", "executionRoleArn"):
            role = roles.get(declared.get(field))
            if role is not None:
                role.setdefault("ecs_definitions", []).append({
                    "arn": arn, "role_field": field, "state": declared.get("status"),
                    "service_arns": sorted(deployments.get(arn, [])), "live": arn in deployments,
                    "source": "ecs:DescribeTaskDefinition",
                })
    sources["task_definitions"] = _source(
        errors, mark, definitions_seen,
        scope="all ACTIVE/INACTIVE revisions" if include_revisions
              else "revisions referenced by ACTIVE service deployments only")
    if not include_revisions and sources["clusters"]["status"] == "unavailable":
        # Deployed revisions are discovered via services; without the
        # cluster listing nothing about them is known.
        sources["task_definitions"] = {"status": "unavailable", "items_seen": definitions_seen,
                                       "errors": [], "blocked_by": "clusters"}

    return {"status": overall_status([source["status"] for source in sources.values()]),
            "scope": "Running tasks, services and visible active/inactive ECS revisions" if include_revisions
                     else "Running tasks, services and their deployed task-definition revisions in the selected Region",
            "revisions_collected": include_revisions, "clusters": clusters,
            "clusters_seen": len(clusters), "services_seen": services_seen,
            "tasks_seen": tasks_seen, "task_definitions_seen": definitions_seen,
            "sources": sources, "errors": errors[before:],
            "bindings_seen": sum(len(role.get(field, [])) for role in roles.values()
                                 for field in ("ecs_workloads", "ecs_definitions", "ecs_services")) - bindings_before}


def collect_instance_profiles(roles, items, errors):
    """Collect IAM instance profiles (global) and bind them to roles.

    ``iam:ListInstanceProfiles`` is the primary source; each profile
    names its role(s) directly. If that listing fails, fall back to
    ``iam:ListInstanceProfilesForRole`` for discovered T3 roles and
    report ``partial``/``unavailable`` honestly. A profile alone is
    not a live workload (``live`` is False); an attached instance is
    the workload evidence collected by :func:`collect_ec2`.
    """
    before = len(errors)
    profiles, profiles_by_name, profiles_by_id = {}, {}, {}

    def record(profile, fallback_role_arn=None):
        role_arns = [row["Arn"] for row in profile.get("Roles", []) if row.get("Arn")]
        if fallback_role_arn and fallback_role_arn not in role_arns:
            role_arns.append(fallback_role_arn)
        for role_arn in role_arns:
            profiles[profile["Arn"]] = role_arn
            profiles_by_name[profile.get("InstanceProfileName",
                                          profile["Arn"].rsplit("/", 1)[-1])] = role_arn
            if profile.get("InstanceProfileId"):
                profiles_by_id[profile["InstanceProfileId"]] = role_arn
            role = roles.get(role_arn)
            if role is None:
                continue
            entries = role.setdefault("ec2_instance_profiles", [])
            if any(entry["arn"] == profile["Arn"] for entry in entries):
                continue
            entries.append({
                "arn": profile["Arn"], "name": profile.get("InstanceProfileName"),
                "id": profile.get("InstanceProfileId"), "role_arn": role_arn,
                "live": False, "source": "iam:ListInstanceProfiles",
            })

    listed = items("list_instance_profiles", "InstanceProfiles")
    for profile in listed:
        record(profile)
    listing_failed = len(errors) > before
    if listing_failed:
        for arn, role in roles.items():
            if "T3" in role.get("types", []):
                for profile in items("list_instance_profiles_for_role", "InstanceProfiles",
                                     RoleName=role["name"]):
                    record(profile, fallback_role_arn=arn)
    coverage = {"status": source_status(before, len(errors), len(profiles)),
                "scope": "IAM instance profiles and the role each profile carries",
                "profiles_seen": len(profiles),
                "profile_bindings_seen": sum(len(role.get("ec2_instance_profiles", []))
                                             for role in roles.values()),
                "fallback_used": listing_failed, "errors": errors[before:]}
    state = {"profiles": profiles, "profiles_by_name": profiles_by_name,
             "profiles_by_id": profiles_by_id, "coverage": coverage}
    return state


def collect_ec2(roles, ec2, items, errors, *, autoscaling=None, profile_state=None):
    """Bind EC2 instances to roles via their IAM instance profile.

    Instances are enumerated by state (pending/running/stopping/
    stopped) and each ``IamInstanceProfile`` is resolved through the
    globally collected profile map, so an instance whose profile
    points at an undiscovered role is reported as unresolved rather
    than silently dropped.
    """
    before = len(errors)
    bindings_before = sum(len(role.get(field, [])) for role in roles.values()
                          for field in ("ec2_workloads", "ec2_launch_templates"))
    if profile_state is None:
        profile_state = collect_instance_profiles(roles, items, errors)
    profiles = profile_state["profiles"]
    profiles_by_name = profile_state["profiles_by_name"]
    profiles_by_id = profile_state["profiles_by_id"]
    groups = items("describe_auto_scaling_groups", "AutoScalingGroups", client=autoscaling) if autoscaling is not None else []
    group_instances = {row["InstanceId"] for group in groups for row in group.get("Instances", [])}

    mark = len(errors)
    instances_seen = 0
    unresolved = []
    filters = [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
    for reservation in items("describe_instances", "Reservations", client=ec2, Filters=filters):
        for instance in reservation.get("Instances", []):
            instances_seen += 1
            profile = instance.get("IamInstanceProfile") or {}
            profile_arn, profile_id = profile.get("Arn"), profile.get("Id")
            if not profile_arn and not profile_id:
                continue
            role_arn = profiles.get(profile_arn) or profiles_by_id.get(profile_id)
            if role_arn is None or role_arn not in roles:
                unresolved.append({"instance_id": instance["InstanceId"],
                                   "profile_arn": profile_arn, "profile_id": profile_id,
                                   "role_arn": role_arn})
                continue
            roles[role_arn].setdefault("ec2_workloads", []).append({
                "instance_id": instance["InstanceId"], "profile_arn": profile_arn,
                "profile_id": profile_id, "state": instance["State"]["Name"],
                "source": "ec2:DescribeInstances",
                **({"live": instance["State"]["Name"] in {"running", "pending"} or
                            instance["InstanceId"] in group_instances} if autoscaling is not None else {}),
            })
    sources = {"instance_profiles": {"status": profile_state["coverage"]["status"],
                                     "items_seen": profile_state["coverage"]["profiles_seen"],
                                     "errors": profile_state["coverage"]["errors"]},
               "instances": _source(errors, mark, instances_seen)}

    if autoscaling is not None:
        mark = len(errors)
        templates_seen = collect_launch_templates(roles, ec2, items, groups, profiles, profiles_by_name)
        sources["launch_templates"] = _source(errors, mark, templates_seen)
    return {"status": overall_status([source["status"] for source in sources.values()]),
            "scope": "EC2 instance profiles, instances, launch-template versions and Auto Scaling references" if autoscaling is not None
                     else "IAM instance profiles and non-terminated EC2 instances carrying them",
            "templates_collected": autoscaling is not None,
            "profiles_seen": profile_state["coverage"]["profiles_seen"],
            "instances_seen": instances_seen,
            "unresolved_profile_instances": unresolved,
            "sources": sources, "errors": errors[before:],
            "bindings_seen": sum(len(role.get(field, [])) for role in roles.values()
                                 for field in ("ec2_workloads", "ec2_launch_templates")) - bindings_before}


def collect_launch_templates(roles, ec2, items, groups, profiles, profiles_by_name):
    references = {}
    for group in groups:
        mixed = group.get("MixedInstancesPolicy", {}).get("LaunchTemplate", {})
        specs = [group.get("LaunchTemplate"), mixed.get("LaunchTemplateSpecification")]
        specs.extend(row.get("LaunchTemplateSpecification") for row in mixed.get("Overrides", []))
        for spec in filter(None, specs):
            key = spec.get("LaunchTemplateId") or spec.get("LaunchTemplateName")
            references.setdefault((key, spec.get("Version", "$Default")), set()).add(group["AutoScalingGroupName"])

    templates_seen = 0
    for template in items("describe_launch_templates", "LaunchTemplates", client=ec2):
        templates_seen += 1
        identifier, name = template["LaunchTemplateId"], template["LaunchTemplateName"]
        for version in items("describe_launch_template_versions", "LaunchTemplateVersions", client=ec2,
                             LaunchTemplateId=identifier):
            profile = version["LaunchTemplateData"].get("IamInstanceProfile", {})
            arn = profiles.get(profile.get("Arn")) or profiles_by_name.get(profile.get("Name"))
            if arn is None or arn not in roles:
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
    return templates_seen
