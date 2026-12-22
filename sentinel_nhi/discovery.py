"""Read-only IAM discovery. Trust categories are candidates, not workload bindings."""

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
from sentinel_nhi.schedules import collect_lambda_schedules
from sentinel_nhi.workload_bindings import collect_ec2, collect_ecs

from sentinel_nhi import paths as _paths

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


def collect(iam, lambda_client=None, ecs_client=None, ec2_client=None, events_client=None, scheduler_client=None,
            *, project_id=None, collect_key_use=False, autoscaling_client=None, extended_bindings=False):
    errors = []
    pagination = {}

    def attempt(operation, subject, function):
        # Collection boundary: retain errors and continue other independent reads.
        try:
            return function()
        except (ClientError, BotoCoreError) as exc:
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            errors.append({"operation": operation, "subject": subject, "code": code})
            return None

    def items(operation, key, *, client=iam, **kwargs):
        found = []
        stats = pagination.setdefault(operation, {"requests": 0, "pages": 0, "items": 0, "failed": 0})
        stats["requests"] += 1

        def read():
            for page in client.get_paginator(operation).paginate(**kwargs):
                rows = page.get(key, [])
                found.extend(rows)
                stats["pages"] += 1
                stats["items"] += len(rows)
            return True

        if attempt(operation, kwargs, read) is None:
            stats["failed"] += 1
        return found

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
    providers, oidc_coverage = collect_oidc(iam, identities, project_id, attempt)
    roles = {role["arn"]: role for role in identities if role["kind"] == "role"}
    lambda_coverage = {"status": "not_collected"}
    if lambda_client is not None:
        error_count = len(errors)
        functions = items("list_functions", "Functions", client=lambda_client)
        lambda_coverage = {
            "status": "partial" if len(errors) > error_count else "collected",
            "scope": "Current Lambda function configurations in the selected Region",
            "functions_seen": len(functions),
        }
        for role in roles.values():
            if "T1" in role["types"]:
                role["lambda_workloads"] = []
        for function in functions:
            role = roles.get(function.get("Role"))
            if role is not None:
                role.setdefault("lambda_workloads", []).append({
                    "name": function["FunctionName"], "arn": function["FunctionArn"],
                    "source": "lambda:ListFunctions",
                })
        lambda_coverage["bindings_seen"] = sum(len(role.get("lambda_workloads", [])) for role in roles.values())

    for provider in providers:
        if provider["metadata_status"] == "collected":
            for arn in provider["referenced_by"]:
                roles[arn].setdefault("oidc_workloads", []).append({
                    "arn": provider["Arn"], "name": provider.get("issuer") or provider["Arn"],
                    "source": "iam:GetOpenIDConnectProvider", "live": True,
                })
    ecs_coverage = collect_ecs(roles, ecs_client, items, attempt, errors, include_revisions=extended_bindings) if (
        ecs_client is not None) else {"status": "not_collected"}
    schedule_coverage = collect_lambda_schedules(roles, events_client, scheduler_client, items, attempt, errors,
                                                 ecs_clusters=ecs_coverage.get("clusters", []) if extended_bindings else ()) if (
        events_client is not None or scheduler_client is not None) else {"status": "not_collected"}
    ec2_coverage = collect_ec2(roles, ec2_client, items, errors, autoscaling=autoscaling_client) if (
        ec2_client is not None) else {"status": "not_collected"}
    required = (pagination["list_roles"], pagination["list_users"])
    inventory_failed = all(stats["failed"] and not stats["items"] for stats in required)
    dependants = {}
    for identity in identities:
        policies = identity["permission_policies"]
        if isinstance(policies, dict):
            for attachment in policies.get("sources", []):
                if attachment["kind"] in {"managed", "group_managed", "boundary"}:
                    dependants.setdefault(attachment["source"], set()).add(identity["arn"])
    partial = bool(errors) or any(isinstance(row["permission_policies"], dict)
                                  and row["permission_policies"]["status"] == "partial" for row in identities)
    return {"identities": sorted(identities, key=lambda i: i["arn"]),
            "pagination": pagination, "policy_dependants": {arn: sorted(rows) for arn, rows in dependants.items()},
            "ecs_binding_coverage": ecs_coverage, "ec2_binding_coverage": ec2_coverage,
            "lambda_binding_coverage": lambda_coverage, "schedule_coverage": schedule_coverage,
            "oidc_providers": providers, "oidc_coverage": oidc_coverage,
            "errors": errors, "collection_status": "failed" if inventory_failed else "partial" if partial else "complete",
            "coverage": "IAM classification, candidate role and legacy machine-user policy evidence; workload and schedule evidence with separate source coverage; session policies and SCPs have limited coverage"}


def scan(profile=None, region=None, expected_project=None, *, activity_path=None):
    profile = _paths.profile(profile)
    region = _paths.region(region)
    expected_project = _paths.project_id(expected_project)
    started = datetime.now(timezone.utc).isoformat()
    session = boto3.Session(profile_name=profile, region_name=region)
    config = Config(retries={"mode": "standard", "total_max_attempts": 3}, connect_timeout=5, read_timeout=20)
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != expected_project:
        raise ValueError("AWS profile points to a different project; inventory was not collected")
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
    from sentinel_nhi.effective_permissions import observed_resources, permission_sets

    # Origin markers are stamped only here, after the STS account-match
    # gate above, so report exports can label live vs synthetic vs
    # unknown from metadata instead of guessing.
    snapshot = {"schema_version": 1, "project_id": caller["Account"], "region": region,
                "started_at": started, "synthetic": False,
                "data_origin": "live_scan", **result}
    evidence = activity_path if activity_path is not None else SNAPSHOT.with_name("activity.sqlite3")
    try:
        snapshot["observed_resource_arns"] = observed_resources(evidence, expected_project, region)
    except (OSError, sqlite3.Error) as exc:
        snapshot["errors"].append({"operation": "observed_resources", "subject": region, "code": type(exc).__name__})
        if snapshot["collection_status"] == "complete":
            snapshot["collection_status"] = "partial"
    snapshot["effective_permissions"] = permission_sets(snapshot)
    snapshot["collected_at"] = datetime.now(timezone.utc).isoformat()
    return snapshot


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


def main():
    parser = argparse.ArgumentParser(description="Collect a read-only IAM inventory snapshot")
    parser.add_argument("--profile", default=None,
                        help="AWS profile, or none for ambient credentials e.g. CloudShell/assumed role (default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    parser.add_argument("--region", default=None,
                        help="AWS region (default: SENTINEL_NHI_REGION or ap-southeast-2)")
    parser.add_argument("--project-id", default=None,
                        help="Expected 12-digit account ID (default: SENTINEL_NHI_PROJECT_ID)")
    parser.add_argument("--output", type=Path, default=SNAPSHOT)
    parser.add_argument("--activity", type=Path)
    args = parser.parse_args()
    try:
        result = scan(profile=args.profile, region=args.region,
                      expected_project=args.project_id, activity_path=args.activity)
        save_inventory(args.output, result)
        print(json.dumps({"identities": len(result["identities"]), "status": result["collection_status"],
                          "errors": result["errors"], "snapshot": str(args.output)}, indent=2))
        return 0 if result["collection_status"] == "complete" else 2
    except (OSError, sqlite3.Error, BotoCoreError, ClientError, ValueError) as exc:
        print(f"Discovery failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
