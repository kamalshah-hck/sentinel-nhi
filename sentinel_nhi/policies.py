"""Read role policy sources, preserving version and attachment provenance."""

import hashlib
import json
from urllib.parse import unquote


def policy_record(document, **source):
    if isinstance(document, str):
        document = json.loads(unquote(document))
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {**source, "document": document, "sha256": hashlib.sha256(canonical.encode()).hexdigest()}


def managed_versions(iam, arn, attempt, items, cache):
    if arn not in cache:
        documents = []
        for version in items("list_policy_versions", "Versions", PolicyArn=arn):
            version_id = version["VersionId"]
            response = attempt("get_policy_version", f"{arn}/{version_id}",
                               lambda: iam.get_policy_version(PolicyArn=arn, VersionId=version_id))
            if response:
                documents.append(policy_record(response["PolicyVersion"]["Document"], source=arn,
                                               version_id=version_id, is_default=version["IsDefaultVersion"]))
        cache[arn] = documents
    return cache[arn]


def collect_user_policies(iam, user, attempt, items):
    name = user["UserName"]
    records, groups, sources = [], [], []
    details = attempt("get_user", name, lambda: iam.get_user(UserName=name))
    metadata = details["User"] if details else None
    if metadata is not None and metadata["UserId"] != user["UserId"]:
        return {"status": "partial", "documents": records, "sources": sources, "groups": groups,
                "boundary": "unknown", "reason": "The user identity changed during collection."}
    for policy_name in items("list_user_policies", "PolicyNames", UserName=name):
        sources.append({"kind": "inline", "source": policy_name})
        response = attempt("get_user_policy", f"{name}/{policy_name}",
                           lambda: iam.get_user_policy(UserName=name, PolicyName=policy_name))
        if response:
            records.append(policy_record(response["PolicyDocument"], kind="inline", source=policy_name))
    for policy in items("list_attached_user_policies", "AttachedPolicies", UserName=name):
        sources.append({"kind": "managed", "source": policy["PolicyArn"]})
    for group in items("list_groups_for_user", "Groups", UserName=name):
        group_name, group_arn = group["GroupName"], group["Arn"]
        groups.append({"name": group_name, "arn": group_arn, "id": group["GroupId"]})
        for policy_name in items("list_group_policies", "PolicyNames", GroupName=group_name):
            sources.append({"kind": "group_inline", "source": policy_name, "group_arn": group_arn})
            response = attempt("get_group_policy", f"{group_name}/{policy_name}",
                               lambda: iam.get_group_policy(GroupName=group_name, PolicyName=policy_name))
            if response:
                records.append(policy_record(response["PolicyDocument"], **sources[-1]))
        for policy in items("list_attached_group_policies", "AttachedPolicies", GroupName=group_name):
            sources.append({"kind": "group_managed", "source": policy["PolicyArn"], "group_arn": group_arn})
    boundary = metadata.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn") if metadata else "unknown"
    if boundary and boundary != "unknown":
        sources.append({"kind": "boundary", "source": boundary})
    cache = {}
    for attachment in sources:
        if attachment["kind"] in {"managed", "group_managed", "boundary"}:
            versions = managed_versions(iam, attachment["source"], attempt, items, cache)
            records.extend({**version, **attachment} for version in versions)
    return {"status": "collected" if metadata else "partial", "documents": records,
            "sources": sources, "groups": groups, "boundary": boundary,
            "excluded_sources": ["resource-based", "session", "supplied SCP"]}


def collect_role_policies(iam, name, attempt, items):
    records = []
    role = attempt("get_role", name, lambda: iam.get_role(RoleName=name))
    if role is None:
        return {"status": "partial", "documents": records, "boundary": "unknown"}
    metadata = role["Role"]
    records.append(policy_record(metadata["AssumeRolePolicyDocument"], kind="trust", source=metadata["Arn"]))
    for policy_name in items("list_role_policies", "PolicyNames", RoleName=name):
        response = attempt("get_role_policy", f"{name}/{policy_name}",
                           lambda: iam.get_role_policy(RoleName=name, PolicyName=policy_name))
        if response:
            records.append(policy_record(response["PolicyDocument"], kind="inline", source=policy_name))
    attached = items("list_attached_role_policies", "AttachedPolicies", RoleName=name)
    sources = [(p["PolicyArn"], "managed") for p in attached]
    boundary = metadata.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
    if boundary:
        sources.append((boundary, "boundary"))
    cache = {}
    for arn, kind in sources:
        records.extend({**version, "kind": kind} for version in managed_versions(iam, arn, attempt, items, cache))
    return {"status": "collected", "documents": records, "boundary": boundary,
            "stable_role_id": metadata.get("RoleId"),
            "role_last_used": metadata.get("RoleLastUsed") or {},
            "sources": [{"kind": kind, "source": arn} for arn, kind in sources],
            "excluded_sources": ["resource-based", "session", "supplied SCP"]}
