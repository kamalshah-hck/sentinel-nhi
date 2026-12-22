"""Compare supported IAM decisions for explicit requests and saved snapshots."""

import argparse
import json
from datetime import datetime
from pathlib import Path

from sentinel_nhi.engine import ENGINE_VERSION, evaluate, evaluate_role_trust
from sentinel_nhi.s3_policy_evidence import bucket_name
from sentinel_nhi.drift_evidence import changes_between

SAME_BOUNDARY = object()


def compare(policies_before, policies_after, requests, boundary=None, *, boundary_after=SAME_BOUNDARY,
            snapshots=None, role_arn=None, trust=None):
    if boundary_after is SAME_BOUNDARY:
        boundary_after = boundary

    rows = []
    for request in requests:
        arguments = (request["action"], request["resource"], request.get("context", {}))
        scope = "identity"
        if request.get("trust_caller_arn") is not None:
            if request.get("include_bucket_policy"):
                raise ValueError("A trust probe cannot also use an S3 bucket policy.")
            if trust is None or arguments[0].lower() != "sts:assumerole" or arguments[1] != role_arn:
                raise ValueError("A trust probe must target the reviewed role with sts:AssumeRole.")
            scope = "role_trust"
            before, after = (evaluate_role_trust(doc, request["trust_caller_arn"], role_arn, arguments[2])
                             for doc in trust)
        else:
            left_policy = right_policy = None
            if request.get("include_bucket_policy"):
                scope = "s3_bucket_policy"
                if snapshots is None or not bucket_name(arguments[1]):
                    raise ValueError("A bucket-policy probe requires an S3 ARN and saved bucket evidence.")
                name = bucket_name(arguments[1])
                left_policy, right_policy = (item.get("bucket_policies", {}).get(name, {"status": "unavailable"})
                                             for item in snapshots)
            before = evaluate(policies_before, *arguments, boundary, bucket_policy=left_policy, principal_arn=role_arn)
            after = evaluate(policies_after, *arguments, boundary_after, bucket_policy=right_policy, principal_arn=role_arn)
        left, right = before["decision"], after["decision"]
        if "Conditional" in (left, right):
            change = "needs_review"
        elif left == right:
            change = "unchanged"
        elif right == "Allow":
            change = "access_added"
        else:
            change = "access_removed"
        rows.append({"label": request.get("label", request["action"]), "action": request["action"],
                     "resource": request["resource"], "context": request.get("context", {}),
                     "before": before, "after": after, "change": change, "evaluation_scope": scope,
                     **({"trust_caller_arn": request["trust_caller_arn"]} if scope == "role_trust" else {})})
    return {"engine_version": ENGINE_VERSION, "request_count": len(rows),
            "added": sum(row["change"] == "access_added" for row in rows),
            "removed": sum(row["change"] == "access_removed" for row in rows),
            "needs_review": sum(row["change"] == "needs_review" for row in rows),
            "rows": rows,
            "scope": "Only the supplied requests and supported policy rules were compared. No approved baseline or exhaustive permission set is established."}


def snapshot_identity(snapshot, role_arn):
    roles = [identity for identity in snapshot["identities"] if identity["arn"] == role_arn
             and (identity["kind"] == "role" or
                  (identity["kind"] == "iam_user" and "T4" in identity.get("types", [])))]
    if len(roles) != 1:
        raise ValueError(f"Expected one occurrence of {role_arn} in each snapshot.")
    role = roles[0]
    collection = role["permission_policies"]
    if not isinstance(collection, dict) or collection.get("status") != "collected":
        raise ValueError(f"Policy collection is incomplete for {role_arn}.")
    return role, collection


def active_records(collection):
    documents = collection["documents"]
    policies = [record for record in documents if record["kind"] in {"inline", "group_inline"}]
    managed_sources = {(record["kind"], record.get("group_arn", ""), record["source"]) for record in documents
                       if record["kind"] in {"managed", "group_managed"}}
    for kind, group, source in sorted(managed_sources):
        defaults = [record for record in documents if record["kind"] == kind and record.get("group_arn", "") == group
                    and record["source"] == source and record["is_default"]]
        if len(defaults) != 1:
            raise ValueError(f"Expected one default version for managed policy {source}.")
        policies.extend(defaults)

    boundary_source = collection["boundary"]
    if boundary_source is None:
        return policies, None

    boundaries = [record for record in documents
                  if record["kind"] == "boundary" and record["source"] == boundary_source
                  and record["is_default"]]
    if len(boundaries) != 1:
        raise ValueError("The active permission boundary was not collected unambiguously.")
    return policies, boundaries[0]


def active_inputs(collection):
    policies, boundary = active_records(collection)
    return [record["document"] for record in policies], boundary["document"] if boundary is not None else None


def trust_statement_set(document):
    if not isinstance(document, dict):
        return document
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not all(isinstance(row, dict) for row in statements):
        return document
    # IAM statement order, duplicate statements and statement identifiers do not affect authorization.
    normalized = {json.dumps({key: value for key, value in row.items() if key != "Sid"}, sort_keys=True)
                  for row in statements}
    return {**document, "Statement": sorted(normalized)}


def effective_delta(snapshots, roles, policy_inputs):
    from sentinel_nhi.effective_permissions import catalogue, evaluate_known_target

    manifests = [item.get("effective_permissions", {}) for item in snapshots]
    role_data = [item.get("identities", {}).get(roles[0]["arn"]) for item in manifests]
    if any(item is None for item in role_data):
        return {"status": "unavailable", "rows": []}
    pinned = catalogue()["version"], ENGINE_VERSION
    if any((item.get("catalogue_version"), item.get("engine_version")) != pinned for item in manifests):
        return {"status": "version_mismatch", "rows": []}
    pairs = {}
    for item in role_data:
        for row in [*item["allow"], *item["conditional"]]:
            pairs[row["action"].lower(), row["resource"]] = row["action"]
    differences, examined = [], 0
    for (_, resource), action in sorted(pairs.items()):
        before, after = [
            evaluate_known_target(snapshot, role, policies, boundary, action, resource)
            for snapshot, role, (policies, boundary) in zip(snapshots, roles, policy_inputs, strict=True)
        ]
        examined += 1
        if before["decision"] == after["decision"]:
            continue
        decisions = {before["decision"], after["decision"]}
        change = ("needs_review" if "Conditional" in decisions else
                  "access_added" if after["decision"] == "Allow" else "access_removed")
        differences.append({"label": action, "action": action, "resource": resource, "context": {},
                            "before": before, "after": after, "change": change, "evaluation_scope": "effective_set"})
    return {"status": "compared", "catalogue_version": pinned[0], "engine_version": pinned[1],
            "compared_pairs": examined, "rows": differences}


def resource_config_changes(snapshots, role_arn, references):
    changes = []
    for field, kind, targets in references:
        for target in sorted(targets):
            old, new = (item.get(field, {}).get(target, {}) for item in snapshots)
            if old.get("status") not in {"absent", "collected"} or new.get("status") not in {"absent", "collected"}:
                continue
            if old.get("sha256") != new.get("sha256"):
                change = "added" if old["status"] == "absent" else "removed" if new["status"] == "absent" else "updated"
                changes.append({"kind": kind, "source": target, "change": change, "before": old.get("sha256"),
                                "after": new.get("sha256"), "affected_identity_arns": [role_arn]})
    return changes


def compare_snapshots(baseline, current, role_arn, requests):
    for field in ("project_id", "region"):
        if not baseline[field] or baseline[field] != current[field]:
            raise ValueError("Both snapshots must be from the same AWS project and Region.")
    if baseline.get("schema_version") != 1 or current.get("schema_version") != 1:
        raise ValueError("Both snapshots must use inventory schema version 1.")
    before_role, before_collection = snapshot_identity(baseline, role_arn)
    after_role, after_collection = snapshot_identity(current, role_arn)
    created_before = datetime.fromisoformat(str(before_role["created_at"]))
    created_after = datetime.fromisoformat(str(after_role["created_at"]))
    id_field = "role_id" if before_role["kind"] == "role" else "user_id"
    old_id, new_id = before_role.get(id_field), after_role.get(id_field)
    if (created_before != created_after or before_role["kind"] != after_role["kind"]
            or (old_id and new_id and old_id != new_id)):
        raise ValueError("The identity creation times or stable IDs differ. Compare snapshots of the same identity.")

    before_policies, before_boundary = active_inputs(before_collection)
    after_policies, after_boundary = active_inputs(after_collection)
    before_trust, after_trust = before_role.get("trust_policy"), after_role.get("trust_policy")
    trust = (before_trust, after_trust) if before_role["kind"] == "role" else None
    result = compare(before_policies, after_policies, requests, before_boundary, boundary_after=after_boundary,
                     snapshots=(baseline, current), role_arn=role_arn, trust=trust)
    configuration = changes_between(baseline, current, role_arn, before_collection, after_collection,
                                    trust_changed=before_trust != after_trust)
    versions = (baseline, current)
    effective = effective_delta(versions, (before_role, after_role),
                               ((before_policies, before_boundary), (after_policies, after_boundary)))
    if not requests and effective["status"] != "compared":
        raise ValueError("Compatible versioned permission sets or a permission probe are required.")
    candidate_buckets = {bucket_name(probe["resource"]) for probe in requests if probe.get("include_bucket_policy")}
    candidate_resources = set()
    for row in effective["rows"]:
        name = bucket_name(row["resource"])
        if name:
            candidate_buckets.add(name)
        else:
            candidate_resources.add(row["resource"])
    configuration.extend(resource_config_changes(versions, role_arn, (
        ("bucket_policies", "bucket_policy", candidate_buckets),
        ("resource_policies", "resource_policy", candidate_resources),
    )))
    probe_changes = {(row["action"].lower(), row["resource"], row["before"]["decision"], row["after"]["decision"])
                     for row in result["rows"] if row["evaluation_scope"] != "role_trust"}
    for row in effective["rows"]:
        key = row["action"].lower(), row["resource"], row["before"]["decision"], row["after"]["decision"]
        if key not in probe_changes and (configuration or row["change"] != "needs_review"):
            result["rows"].append(row)
    for key, label in (("added", "access_added"), ("removed", "access_removed"), ("needs_review", "needs_review")):
        result[key] = sum(row["change"] == label for row in result["rows"])
    result["request_count"] = len(result["rows"])
    trust_changed = before_trust != after_trust
    trust_requires_review = trust_statement_set(before_trust) != trust_statement_set(after_trust)
    return {
        "role_arn": role_arn,
        "identity_kind": before_role["kind"],
        "configuration_changes": configuration,
        "effective_set": effective,
        "baseline_collected_at": baseline["collected_at"],
        "current_collected_at": current["collected_at"],
        "trust_document_changed": trust_changed,
        "trust_requires_review": trust_requires_review,
        **result,
        "scope": "Compares recorded permission probes and versioned decisions for known resource ARNs.",
    }


def main():
    parser = argparse.ArgumentParser(description="Compare one role across two saved inventory snapshots")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--current", type=Path, required=True)
    parser.add_argument("--role-arn", required=True)
    parser.add_argument("--requests", type=Path, required=True, help="JSON array of action/resource/context probes")
    args = parser.parse_args()
    try:
        baseline, current, requests = [
            json.loads(path.read_text(encoding="utf-8-sig"))
            for path in (args.baseline, args.current, args.requests)
        ]
        if not isinstance(requests, list):
            raise ValueError("Permission requests must be a JSON array.")
        result = compare_snapshots(baseline, current, args.role_arn, requests)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(1, f"Snapshot comparison failed: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
