"""Read-only IAM discovery: global identities, regional workload bindings.

Trust categories are candidates, not workload bindings. Binding
coverage is reported per source as collected / partial / unavailable
(see ``sentinel_nhi.workload_bindings``); a partial or unavailable
source never proves a binding is absent. Single-region scans keep
the original snapshot shape; multi-region scans add ``regions``,
``regional_coverage`` and ``pagination_by_region`` and stamp each
regional binding with its ``region``.
"""

import argparse
import csv
import fnmatch
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import unquote

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.binding_history import HISTORY_NAME, record_snapshot
from sentinel_nhi.config_inventory import collect_config
from sentinel_nhi.engine import wildcard
from sentinel_nhi.policies import collect_role_policies, collect_user_policies
from sentinel_nhi.postgres_inventory import DSN_KEY, archive
from sentinel_nhi.s3_policy_evidence import collect_bucket_policies
from sentinel_nhi.resource_policy_evidence import collect_resource_policies
from sentinel_nhi.schedules import collect_lambda_schedules, collect_schedule_role_bindings
from sentinel_nhi.workload_bindings import (collect_ec2, collect_ecs, collect_instance_profiles,
                                            overall_status, source_status)

from sentinel_nhi import paths as _paths
from sentinel_nhi.aws_session import SessionFactory, redact_external_id, validate_role_arn

SNAPSHOT = _paths.data_dir() / "inventory.json"
SERVICES = {"lambda.amazonaws.com": "T1", "ecs-tasks.amazonaws.com": "T2", "ec2.amazonaws.com": "T3"}
OIDC_ARN = re.compile(r"arn:[a-z0-9-]+:iam::[0-9]{12}:oidc-provider/[^\s]+")


def as_list(value):
    return value if isinstance(value, list) else [value]


def oidc_trust_references(document):
    if isinstance(document, str):
        document = json.loads(unquote(document))
    references = set()
    for statement in as_list(document.get("Statement", [])):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            continue
        actions = as_list(statement.get("Action", []))
        if not any(isinstance(action, str) and wildcard("sts:AssumeRoleWithWebIdentity", action, ignore_case=True)
                   for action in actions):
            continue
        references.update(arn for arn in as_list(principal.get("Federated", []))
                          if isinstance(arn, str) and OIDC_ARN.fullmatch(arn))
    return sorted(references)


def collect_oidc(iam, identities, project_id, attempt):
    listing = attempt("list_open_id_connect_providers", "project", iam.list_open_id_connect_providers)
    listed = {item["Arn"] for item in (listing or {}).get("OpenIDConnectProviderList", [])}
    references = {}
    for identity in identities:
        for arn in identity.get("oidc_provider_arns", []):
            references.setdefault(arn, []).append(identity["arn"])
    rows = []
    for arn in sorted(listed | references.keys()):
        row = {"Arn": arn, "listed": arn in listed, "referenced_by": sorted(references.get(arn, []))}
        owner = arn.split(":")[4]
        if arn in listed or owner == project_id:
            result = attempt("get_open_id_connect_provider", arn,
                             lambda: iam.get_open_id_connect_provider(OpenIDConnectProviderArn=arn))
            if result is None:
                row["metadata_status"] = "unavailable"
            else:
                row.update(metadata_status="collected", issuer=result.get("Url"),
                           audiences=result.get("ClientIDList", []), created_at=result.get("CreateDate"))
        else:
            row["metadata_status"] = "outside_project"
        rows.append(row)
    return rows, {"listing_status": "unavailable" if listing is None else "collected", "listed_count": len(listed),
                  "trust_referenced_count": len(references)}


def classify_role(document):
    if isinstance(document, str):
        document = json.loads(unquote(document))
    types = set()
    for statement in as_list(document.get("Statement", [])):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        if not isinstance(principal, dict):
            continue
        actions = [a.lower() for a in as_list(statement.get("Action", []))]
        if any(fnmatch.fnmatchcase("sts:assumerole", a) for a in actions):
            for service in as_list(principal.get("Service", [])):
                if service in SERVICES:
                    types.add(SERVICES[service])
    if oidc_trust_references(document):
        types.add("T5")
    return sorted(types)


def report_console_status(report, user):
    """Use a recent credential report for this exact user when the direct read fails."""
    if report is None:
        return None
    generated = report["GeneratedTime"]
    if generated < user["CreateDate"] or datetime.now(timezone.utc) - generated > timedelta(hours=4):
        return None
    for row in csv.DictReader(report["Content"].decode("utf-8-sig").splitlines()):
        if row.get("arn") != user["Arn"]:
            continue
        try:
            created_at = datetime.fromisoformat(row["user_creation_time"])
        except (KeyError, TypeError, ValueError):
            return None
        if created_at == user["CreateDate"]:
            return {"true": True, "false": False}.get((row.get("password_enabled") or "").lower())
        break
    return None



BINDING_FIELDS = ("lambda_workloads", "ecs_workloads", "ecs_definitions", "ecs_services",
                  "ec2_workloads", "ec2_launch_templates", "schedule_workloads")
COVERAGE_KEYS = ("lambda_binding_coverage", "ecs_binding_coverage", "ec2_binding_coverage",
                 "schedule_coverage", "eventbridge_binding_coverage")
REGION_NAME = re.compile(r"^[a-z]{2,}(?:-[a-z]+)+-\d+$")


class _Collector:
    """Shared error/pagination bookkeeping for global + regional reads."""

    def __init__(self, iam):
        self.iam = iam
        self.errors = []
        self.pagination = {}
        self.pagination_by_region = {}

    def attempt(self, operation, subject, function):
        # Collection boundary: retain errors and continue other independent reads.
        try:
            return function()
        except (ClientError, BotoCoreError) as exc:
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            self.errors.append({"operation": operation, "subject": subject, "code": code})
            return None

    def items(self, operation, key, *, client=None, region=None, **kwargs):
        client = client if client is not None else self.iam
        found = []
        stats = self.pagination.setdefault(operation, {"requests": 0, "pages": 0, "items": 0, "failed": 0})
        stats["requests"] += 1
        regional = None
        if region is not None:
            regional = self.pagination_by_region.setdefault(region, {}).setdefault(
                operation, {"requests": 0, "pages": 0, "items": 0, "failed": 0})
            regional["requests"] += 1

        def read():
            for page in client.get_paginator(operation).paginate(**kwargs):
                rows = page.get(key, [])
                found.extend(rows)
                stats["pages"] += 1
                stats["items"] += len(rows)
                if regional is not None:
                    regional["pages"] += 1
                    regional["items"] += len(rows)
            return True

        if self.attempt(operation, kwargs, read) is None:
            stats["failed"] += 1
            if regional is not None:
                regional["failed"] += 1
        return found

    def regional_items(self, region):
        def items(operation, key, *, client=None, **kwargs):
            return self.items(operation, key, client=client, region=region, **kwargs)
        return items


def _collect_global(collector, iam, project_id, collect_key_use, collect_profiles):
    """IAM identities, OIDC providers and instance profiles: collected once.

    IAM is global, so multi-region scans run this exactly once and
    merge regional bindings onto these identities by ARN.
    """
    attempt, items, errors = collector.attempt, collector.items, collector.errors
    identities = []
    for role in items("list_roles", "Roles"):
        document = role.get("AssumeRolePolicyDocument", {})
        types = classify_role(document)
        error_count = len(errors)
        policies = collect_role_policies(iam, role["RoleName"], attempt, items) if types else "not_collected"
        if types:
            current_id = policies.pop("stable_role_id", None)
            last_used = policies.pop("role_last_used", None)
            if len(errors) > error_count or current_id != role["RoleId"]:
                policies["status"] = "partial"
                if current_id and current_id != role["RoleId"]:
                    errors.append({"operation": "get_role", "subject": role["RoleName"], "code": "RoleReplaced"})
                    last_used = None
        else:
            last_used = None
        identities.append({
            "arn": role["Arn"], "name": role["RoleName"], "kind": "role",
            "types": types, "classification": "candidate" if types else "unclassified",
            "created_at": role["CreateDate"], "role_id": role["RoleId"], "trust_policy": document,
            "workload_binding": "not_collected", "permission_policies": policies,
            "iam_last_used": last_used,
            "oidc_provider_arns": oidc_trust_references(document) if "T5" in types else [],
        })

    report = None
    report_attempted = False
    for user in items("list_users", "Users"):
        name = user["UserName"]
        keys = items("list_access_keys", "AccessKeyMetadata", UserName=name)
        if not keys:
            continue

        def console_status():
            try:
                iam.get_login_profile(UserName=name)
                return True
            except iam.exceptions.NoSuchEntityException:
                return False

        console = attempt("get_login_profile", name, console_status)
        source = "iam:GetLoginProfile" if console is not None else None
        if console is None:
            if not report_attempted:
                report = attempt("get_credential_report", "project", iam.get_credential_report)
                report_attempted = True
            console = report_console_status(report, user)
            if console is not None:
                source = "iam:GetCredentialReport"
        error_count = len(errors)
        policies = collect_user_policies(iam, user, attempt, items) if console is False else "not_collected"
        if console is False and len(errors) > error_count:
            policies["status"] = "partial"
        key_rows = []
        for index, key in enumerate(keys, start=1):
            row = {"status": key["Status"], "created_at": key["CreateDate"]}
            if collect_key_use and console is False:
                details = attempt("get_access_key_last_used", f"{name}/key-{index}",
                                  lambda: iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]))
                row["iam_last_used"] = details["AccessKeyLastUsed"] if details and details.get("UserName") == name else None
            key_rows.append(row)
        identities.append({
            "arn": user["Arn"], "name": name, "kind": "iam_user",
            "types": ["T4"] if console is False else [],
            "classification": "candidate" if console is False else "mixed_access" if console else "unknown",
            "console_access": console, "console_access_source": source,
            "console_access_observed_at": report["GeneratedTime"] if source == "iam:GetCredentialReport" else None,
            "created_at": user["CreateDate"], "user_id": user["UserId"],
            "access_keys": key_rows,
            "permission_policies": policies,
        })

    mark = len(errors)
    providers, oidc_coverage = collect_oidc(iam, identities, project_id, attempt)
    oidc_coverage["errors"] = errors[mark:]
    if oidc_coverage["listing_status"] == "unavailable" and not providers:
        oidc_coverage["status"] = "unavailable"
    elif len(errors) > mark:
        oidc_coverage["status"] = "partial"
    else:
        oidc_coverage["status"] = "collected"

    roles = {role["arn"]: role for role in identities if role["kind"] == "role"}
    for provider in providers:
        if provider["metadata_status"] == "collected":
            for arn in provider["referenced_by"]:
                roles[arn].setdefault("oidc_workloads", []).append({
                    "arn": provider["Arn"], "name": provider.get("issuer") or provider["Arn"],
                    "source": "iam:GetOpenIDConnectProvider", "live": True,
                })
    profile_state = collect_instance_profiles(roles, items, errors) if collect_profiles else None
    return {"identities": identities, "roles": roles, "providers": providers,
            "oidc_coverage": oidc_coverage, "profile_state": profile_state}


def _not_collected():
    return {"status": "not_collected", "sources": {}, "errors": [], "bindings_seen": 0}


def _collect_regional(collector, roles, clients, *, region, stamp_region,
                      extended_bindings, profile_state):
    """Collect one Region's workload bindings onto the global roles.

    New binding entries are stamped with ``region`` only in
    multi-region scans, keeping single-region snapshots unchanged.
    Errors recorded during the pass are likewise region-tagged only
    in multi-region scans.
    """
    attempt, errors = collector.attempt, collector.errors
    items = collector.regional_items(region)
    error_mark = len(errors)
    before = {(arn, field): len(role.get(field, []))
              for arn, role in roles.items() for field in BINDING_FIELDS}

    def added(field):
        return [entry for arn, role in roles.items()
                for entry in role.get(field, [])[before[(arn, field)]:]]

    try:
        return _collect_regional_sources(collector, roles, clients, items, added,
                                         extended_bindings, profile_state)
    finally:
        if stamp_region:
            for field in BINDING_FIELDS:
                for entry in added(field):
                    entry.setdefault("region", region)
            for error in errors[error_mark:]:
                error.setdefault("region", region)


def _collect_regional_sources(collector, roles, clients, items, added,
                              extended_bindings, profile_state):
    attempt, errors = collector.attempt, collector.errors
    lambda_client = clients.get("lambda")
    if lambda_client is not None:
        mark = len(errors)
        functions = items("list_functions", "Functions", client=lambda_client)
        for role in roles.values():
            if "T1" in role["types"]:
                role.setdefault("lambda_workloads", [])
        for function in functions:
            role = roles.get(function.get("Role"))
            if role is not None:
                role.setdefault("lambda_workloads", []).append({
                    "name": function["FunctionName"], "arn": function["FunctionArn"],
                    "source": "lambda:ListFunctions",
                })
        lambda_coverage = {
            "status": source_status(mark, len(errors), len(functions)),
            "scope": "Current Lambda function configurations in the selected Region",
            "functions_seen": len(functions),
            "sources": {"functions": {"status": source_status(mark, len(errors), len(functions)),
                                      "items_seen": len(functions), "errors": errors[mark:]}},
            "errors": errors[mark:],
            "bindings_seen": len(added("lambda_workloads")),
        }
    else:
        lambda_coverage = _not_collected()

    ecs_client = clients.get("ecs")
    ecs_coverage = collect_ecs(roles, ecs_client, items, attempt, errors,
                               include_revisions=extended_bindings) if (
        ecs_client is not None) else _not_collected()

    events_client, scheduler_client = clients.get("events"), clients.get("scheduler")
    if events_client is not None or scheduler_client is not None:
        target_coverage = collect_lambda_schedules(
            roles, events_client, scheduler_client, items, attempt, errors,
            ecs_clusters=ecs_coverage.get("clusters", []) if extended_bindings else (),
            lambda_workloads=added("lambda_workloads"),
            ecs_definitions=added("ecs_definitions"))
        eventbridge_coverage = collect_schedule_role_bindings(
            roles, events_client, scheduler_client, items, attempt, errors)
        schedule_coverage = {
            **target_coverage,
            "status": overall_status([target_coverage["status"], eventbridge_coverage["status"]]),
            "scope": "Direct Lambda/ECS targets and schedule role bindings "
                     "in EventBridge rules and Scheduler",
            "target_coverage": target_coverage,
            "role_bindings": eventbridge_coverage,
            "bindings_seen": eventbridge_coverage["bindings_seen"],
            "errors": [*target_coverage.get("errors", []), *eventbridge_coverage.get("errors", [])],
        }
    else:
        schedule_coverage = _not_collected()
        eventbridge_coverage = _not_collected()

    ec2_client = clients.get("ec2")
    ec2_coverage = collect_ec2(roles, ec2_client, items, errors,
                               autoscaling=clients.get("autoscaling"),
                               profile_state=profile_state) if (
        ec2_client is not None) else _not_collected()

    return {"lambda_binding_coverage": lambda_coverage,
            "ecs_binding_coverage": ecs_coverage,
            "ec2_binding_coverage": ec2_coverage,
            "schedule_coverage": schedule_coverage,
            "eventbridge_binding_coverage": eventbridge_coverage}


def _merge_status(statuses):
    """Worst status across Regions; a missing Region is never hidden."""
    if all(status == "not_collected" for status in statuses):
        return "not_collected"
    if all(status == "not_applicable" for status in statuses):
        return "not_applicable"
    if all(status == "unavailable" for status in statuses):
        return "unavailable"
    if all(status in {"collected", "not_applicable"} for status in statuses):
        return "collected"
    return "partial"


def _merge_coverage(coverages):
    """Merge per-Region coverage dicts into one summary coverage."""
    merged = {"status": _merge_status([row["status"] for row in coverages]),
              "scope": coverages[0].get("scope", ""), "errors": [], "sources": {}}
    for row in coverages:
        merged["errors"].extend(row.get("errors", []))
        for key, value in row.items():
            if key.endswith("_seen") and isinstance(value, int):
                if key in {"profiles_seen", "profile_bindings_seen"}:
                    merged[key] = max(merged.get(key, 0), value)
                else:
                    merged[key] = merged.get(key, 0) + value
            elif key in {"revisions_collected", "templates_collected"}:
                merged[key] = merged.get(key, True) and bool(value)
            elif key == "clusters":
                merged[key] = sorted({*merged.get(key, []), *value})
            elif key == "unresolved_profile_instances":
                merged[key] = [*merged.get(key, []), *value]
        for name, source in row.get("sources", {}).items():
            current = merged["sources"].setdefault(name, {"status": source["status"],
                                                          "items_seen": 0, "errors": []})
            current["status"] = _merge_status([current["status"], source["status"]])
            current["items_seen"] += source.get("items_seen", 0)
            current["errors"].extend(source.get("errors", []))
    return merged


def _assemble(collector, global_state, regional_coverages, *, multi_region):
    identities, errors = global_state["identities"], collector.errors
    if multi_region:
        coverages = {key: _merge_coverage([regional_coverages[region][key]
                                            for region in regional_coverages])
                     for key in COVERAGE_KEYS}
    else:
        coverages = next(iter(regional_coverages.values()))
    profile_state = global_state["profile_state"]
    required = (collector.pagination["list_roles"], collector.pagination["list_users"])
    inventory_failed = all(stats["failed"] and not stats["items"] for stats in required)
    dependants = {}
    for identity in identities:
        policies = identity["permission_policies"]
        if isinstance(policies, dict):
            for attachment in policies.get("sources", []):
                if attachment["kind"] in {"managed", "group_managed", "boundary"}:
                    dependants.setdefault(attachment["source"], set()).add(identity["arn"])
    partial = bool(errors) or any(
        isinstance(row["permission_policies"], dict)
        and row["permission_policies"]["status"] == "partial" for row in identities) or any(
        coverage["status"] in {"partial", "unavailable"} for coverage in coverages.values())
    result = {"identities": sorted(identities, key=lambda i: i["arn"]),
              "pagination": collector.pagination,
              "policy_dependants": {arn: sorted(rows) for arn, rows in dependants.items()},
              **coverages,
              "instance_profile_coverage": profile_state["coverage"] if profile_state else _not_collected(),
              "binding_coverage": {key.removesuffix("_binding_coverage"): coverages[key]["status"]
                                   for key in COVERAGE_KEYS},
              "oidc_providers": global_state["providers"],
              "oidc_coverage": global_state["oidc_coverage"],
              "errors": errors,
              "collection_status": "failed" if inventory_failed else "partial" if partial else "complete",
              "coverage": "IAM classification, candidate role and legacy machine-user policy evidence; "
                          "Lambda/ECS/EC2/EventBridge workload and schedule-role binding evidence with "
                          "per-source collected/partial/unavailable coverage; session policies and SCPs "
                          "have limited coverage"}
    if multi_region:
        result["regional_coverage"] = regional_coverages
        result["pagination_by_region"] = collector.pagination_by_region
        result["coverage"] += "; IAM collected once globally, regional bindings merged by identity ARN"
    return result


def collect(iam, lambda_client=None, ecs_client=None, ec2_client=None, events_client=None, scheduler_client=None,
            *, project_id=None, collect_key_use=False, autoscaling_client=None, extended_bindings=False):
    """Collect IAM identities plus one Region's workload bindings."""
    collector = _Collector(iam)
    global_state = _collect_global(collector, iam, project_id, collect_key_use,
                                   collect_profiles=ec2_client is not None)
    clients = {"lambda": lambda_client, "ecs": ecs_client, "ec2": ec2_client,
               "events": events_client, "scheduler": scheduler_client,
               "autoscaling": autoscaling_client}
    regional = _collect_regional(collector, global_state["roles"], clients, region=None,
                                 stamp_region=False, extended_bindings=extended_bindings,
                                 profile_state=global_state["profile_state"])
    return _assemble(collector, global_state, {None: regional}, multi_region=False)


def _resolve_regions(region, regions):
    """Return (region list, primary region, multi-region flag)."""
    if regions is None:
        primary = _paths.region(region)
        return [primary], primary, False
    raw = regions.split(",") if isinstance(regions, str) else list(regions)
    names = []
    for entry in raw:
        for name in str(entry).split(","):
            name = name.strip()
            if name and name not in names:
                names.append(name)
    if not names:
        raise ValueError("--regions must name at least one AWS Region")
    invalid = [name for name in names if not REGION_NAME.fullmatch(name)]
    if invalid:
        raise ValueError(f"Invalid AWS Region name(s): {', '.join(invalid)}")
    if region and region not in names:
        raise ValueError("--region must be included in --regions when both are given")
    return names, region or names[0], len(names) > 1


def scan(profile=None, region=None, expected_project=None, *, activity_path=None, regions=None,
         assume_role_arn=None, session_factory=None):
    """Collect a snapshot for one Region (default) or several.

    ``regions`` accepts a comma-separated string or an iterable of
    Region names. With more than one Region, IAM identities and
    instance profiles are collected once globally, regional bindings
    are collected per Region and merged onto identities by ARN, and
    the snapshot gains ``regions``, ``regional_coverage`` and
    ``pagination_by_region``; ``region`` stays the primary Region
    for backward compatibility. A Region that fails is reported
    unavailable/partial in its coverage without aborting the others.
    """
    region_list, primary, multi_region = _resolve_regions(region, regions)
    assume_role_arn = validate_role_arn(assume_role_arn)
    expected_project = _paths.project_id(expected_project)
    started = datetime.now(timezone.utc).isoformat()
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    factory = session_factory or SessionFactory(profile, assume_role_arn, config=config)
    session = factory(primary)
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != expected_project:
        raise ValueError("AWS profile points to a different project; inventory was not collected")
    if not multi_region:
        result = _scan_single(session, config, caller, primary, expected_project)
    else:
        result = _scan_multi(session, config, caller, factory, region_list, primary, expected_project)
    snapshot = {"schema_version": 1, "project_id": caller["Account"], "region": primary,
                "started_at": started, "synthetic": False,
                "data_origin": "live_scan", **result}
    if regions is not None:
        snapshot["regions"] = region_list
    evidence = activity_path if activity_path is not None else SNAPSHOT.with_name("activity.sqlite3")
    from sentinel_nhi.effective_permissions import observed_resources, permission_sets

    observed = set()
    for name in region_list:
        regional_started = False
        try:
            observed.update(observed_resources(evidence, expected_project, name))
        except (OSError, sqlite3.Error) as exc:
            snapshot["errors"].append({"operation": "observed_resources", "subject": name,
                                       "code": type(exc).__name__,
                                       **({"region": name} if multi_region else {})})
            if snapshot["collection_status"] == "complete":
                snapshot["collection_status"] = "partial"
    snapshot["observed_resource_arns"] = sorted(observed)
    snapshot["effective_permissions"] = permission_sets(snapshot)
    snapshot["collected_at"] = datetime.now(timezone.utc).isoformat()
    return snapshot


def _scan_single(session, config, caller, region, expected_project):
    lambda_client = session.client("lambda", config=config)
    result = collect(session.client("iam", config=config), lambda_client,
                     session.client("ecs", config=config), session.client("ec2", config=config),
                     session.client("events", config=config), session.client("scheduler", config=config),
                     project_id=caller["Account"], collect_key_use=True,
                     autoscaling_client=session.client("autoscaling", config=config), extended_bindings=True)
    result["config_inventory"] = collect_config(session.client("config", config=config), result["identities"])
    bucket_policies, bucket_errors = collect_bucket_policies(session.client("s3", config=config), expected_project, region)
    result["bucket_policies"] = bucket_policies
    resource_policies, resource_errors = collect_resource_policies(
        lambda_client, session.client("kms", config=config), result["identities"])
    result["resource_policies"] = resource_policies
    result["errors"].extend([*bucket_errors, *resource_errors])
    if (bucket_errors or resource_errors) and result["collection_status"] == "complete":
        result["collection_status"] = "partial"
    return result


def _scan_multi(primary_session, config, caller, factory, region_list, primary, expected_project):
    iam = primary_session.client("iam", config=config)
    collector = _Collector(iam)
    global_state = _collect_global(collector, iam, caller["Account"], collect_key_use=True,
                                   collect_profiles=True)
    regional_coverages, config_by_region = {}, {}
    bucket_policies, resource_policies = {}, {}
    extra_errors = []
    for name in region_list:
        regional_started = False
        try:
            session = primary_session if name == primary else factory(name)
            clients = {key: session.client(service, config=config) for key, service in (
                ("lambda", "lambda"), ("ecs", "ecs"), ("ec2", "ec2"), ("events", "events"),
                ("scheduler", "scheduler"), ("autoscaling", "autoscaling"))}
            config_client = session.client("config", config=config)
            s3_client = session.client("s3", config=config)
            kms_client = session.client("kms", config=config)
            regional_started = True
            regional_coverages[name] = _collect_regional(
                collector, global_state["roles"], clients, region=name, stamp_region=True,
                extended_bindings=True, profile_state=global_state["profile_state"])
        except Exception as exc:  # per-Region isolation: record, never abort other Regions
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            error = {"operation": "regional_collection", "subject": name, "code": code, "region": name}
            collector.errors.append(error)
            regional_coverages[name] = {
                key: {"status": "partial" if regional_started else "unavailable",
                      "sources": {}, "errors": [error], "bindings_seen": 0}
                for key in COVERAGE_KEYS}
            config_by_region[name] = {"status": "unavailable", "code": code}
            continue
        config_by_region[name] = collect_config(config_client, global_state["identities"])
        buckets, bucket_errors = collect_bucket_policies(s3_client, expected_project, name)
        bucket_policies.update(buckets)
        resources, resource_errors = collect_resource_policies(
            clients["lambda"], kms_client, global_state["identities"], region=name)
        resource_policies.update(resources)
        for error in [*bucket_errors, *resource_errors]:
            error.setdefault("region", name)
        extra_errors.extend([*bucket_errors, *resource_errors])
    result = _assemble(collector, global_state, regional_coverages, multi_region=True)
    result["config_inventory"] = config_by_region[primary]
    result["config_inventory_by_region"] = config_by_region
    result["bucket_policies"] = bucket_policies
    result["resource_policies"] = resource_policies
    result["errors"].extend(extra_errors)
    if extra_errors and result["collection_status"] == "complete":
        result["collection_status"] = "partial"
    return result


def save_inventory(path, result):
    if result["collection_status"] == "failed":
        raise ValueError("IAM inventory could not be collected. Existing evidence was preserved.")
    path.parent.mkdir(parents=True, exist_ok=True)
    history = path.with_name(HISTORY_NAME)
    if path.is_file():
        previous = json.loads(path.read_text(encoding="utf-8-sig"))
        if (previous["project_id"], previous["region"]) != (result["project_id"], result["region"]):
            raise ValueError("The inventory belongs to a different project or Region.")
        if datetime.fromisoformat(previous["collected_at"]) > datetime.fromisoformat(result["collected_at"]):
            raise ValueError("A newer inventory snapshot is already saved.")
        record_snapshot(history, previous)
    dsn = os.environ.get(DSN_KEY)
    if dsn:
        archive(dsn, [result])
    record_snapshot(history, result)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".tmp", dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(result, handle, default=str, indent=2)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Collect a read-only IAM inventory snapshot")
    parser.add_argument("--profile", default=None,
                        help="AWS profile, or none for ambient credentials e.g. CloudShell/assumed role (default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    region_group = parser.add_mutually_exclusive_group()
    region_group.add_argument("--region", default=None,
                              help="AWS region (default: SENTINEL_NHI_REGION or ap-southeast-2)")
    region_group.add_argument("--regions", default=None,
                              help="Comma-separated AWS regions for a multi-region scan; IAM is "
                                   "collected once globally and regional bindings are merged by ARN")
    parser.add_argument("--project-id", default=None,
                        help="Expected 12-digit account ID (default: SENTINEL_NHI_PROJECT_ID)")
    parser.add_argument("--assume-role-arn", default=None,
                        help="Cross-account read-only audit role to assume first; "
                             "External ID comes only from SENTINEL_NHI_EXTERNAL_ID "
                             "(env, never printed or stored)")
    parser.add_argument("--output", type=Path, default=SNAPSHOT)
    parser.add_argument("--activity", type=Path)
    args = parser.parse_args(argv)
    try:
        result = scan(profile=args.profile, region=args.region, regions=args.regions,
                      expected_project=args.project_id, activity_path=args.activity,
                      assume_role_arn=args.assume_role_arn)
        save_inventory(args.output, result)
        print(json.dumps({"identities": len(result["identities"]), "status": result["collection_status"],
                          "region": result["region"],
                          **({"regions": result["regions"]} if "regions" in result else {}),
                          "errors": result["errors"], "snapshot": str(args.output)}, indent=2))
        return 0 if result["collection_status"] == "complete" else 2
    except (OSError, sqlite3.Error, BotoCoreError, ClientError, ValueError) as exc:
        print(f"Discovery failed: {redact_external_id(str(exc))}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
