"""Explain active policy declarations, recorded decisions, and potential role hops."""

from sentinel_nhi.drift import active_records
from sentinel_nhi.engine import ENGINE_VERSION, values, wildcard
from sentinel_nhi.policies import policy_record
from sentinel_nhi.s3_policy_evidence import bucket_name


MAX_RELATIONSHIPS = 300
MAX_PATHS = 50


def declaration_rows(record):
    document = record["document"]
    if not isinstance(document, dict):
        return
    fingerprint = record.get("sha256") or policy_record(document)["sha256"]
    statements = document.get("Statement", [])
    for statement in values(statements):
        if not isinstance(statement, dict):
            continue
        yield {
            "source": record["source"], "kind": record["kind"], "policy_sha256": fingerprint,
            "policy_version": record.get("version_id"), "sid": statement.get("Sid"),
            "effect": statement.get("Effect", "Unknown"),
            "action": statement.get("Action", statement.get("NotAction")),
            "action_selector": "NotAction" if "NotAction" in statement else "Action",
            "resource": statement.get("Resource", statement.get("NotResource")),
            "resource_selector": "NotResource" if "NotResource" in statement else "Resource",
            "conditions": statement.get("Condition", {}),
        }


def matched_sources(decision, policies, boundary, bucket_policy, trust):
    hits = []
    for hit in decision["evidence"]:
        if hit["match"] not in (True, "unknown"):
            continue
        policy_type = hit.get("policy_type", "trust")
        records = {"boundary": [boundary], "bucket_policy": [bucket_policy],
                   "trust": [trust], "identity": policies}.get(policy_type, [])
        index = hit.get("policy_index", 0)
        if not 0 <= index < len(records) or records[index] is None:
            continue
        record = records[index]
        hits.append({
            **hit, "source": record["source"], "policy_version": record.get("version_id"),
            "policy_sha256": record.get("sha256") or policy_record(record["document"])["sha256"],
        })
    return hits


def recorded_decisions(baseline, policies, boundary, snapshot, trust):
    check = baseline.get("comparison") or {}
    comparison = check.get("comparison", {})
    for row in comparison.get("rows", []):
        after = row["after"]
        name = bucket_name(row["resource"])
        policy = snapshot.get("bucket_policies", {}).get(name, {})
        bucket_policy = {**policy, "source": name} if policy.get("status") == "collected" else None
        yield {
            "action": row["action"], "resource": row["resource"], "context": row["context"],
            "decision": after["decision"], "reason": after["reason"], "baseline_decision": row["before"]["decision"],
            "change": row["change"], "engine_version": after["engine_version"],
            "matching_evidence": matched_sources(after, policies, boundary, bucket_policy, trust),
        }


def assume_targets(identity, targets, action="sts:AssumeRole"):
    collection = identity.get("permission_policies")
    if not isinstance(collection, dict) or collection.get("status") != "collected":
        return
    try:
        policies, _ = active_records(collection)
    except ValueError:
        return
    for record in policies:
        for row in declaration_rows(record):
            if row["effect"] != "Allow" or row["action_selector"] != "Action" or row["resource_selector"] != "Resource":
                continue
            if not any(isinstance(pattern, str) and wildcard(action, pattern, ignore_case=True)
                       for pattern in values(row["action"])):
                continue
            selectors = [pattern for pattern in values(row["resource"]) if isinstance(pattern, str) and "${" not in pattern]
            if not selectors:
                continue
            for arn in targets:
                if identity["arn"] != arn and any(wildcard(arn, pattern) for pattern in selectors):
                    yield arn, {"source": row["source"], "condition": row["conditions"],
                                "policy_sha256": row["policy_sha256"]}


def assume_paths(identity, roles):
    for first, first_evidence in assume_targets(identity, roles):
        yield [identity["arn"], first], [first_evidence]
        for second, second_evidence in assume_targets(roles[first], roles):
            if second != identity["arn"]:
                yield [identity["arn"], first, second], [first_evidence, second_evidence]


def potential_paths(identity, snapshot):
    roles = {row["arn"]: row for row in snapshot["identities"] if row["kind"] == "role"}
    seen = set()
    paths = []
    for nodes, links in assume_paths(identity, roles):
        key = tuple(nodes)
        if key in seen:
            continue
        if len(paths) == MAX_PATHS:
            return paths, True
        seen.add(key)
        paths.append({"roles": nodes, "allow_declarations": links})
    return paths, False


def permission_graph(identity, snapshot, baseline):
    collection = identity.get("permission_policies")
    result = {
        "coverage": "unavailable", "relationships": [], "decisions": [], "potential_paths": [],
        "engine_version": ENGINE_VERSION, "observed_at": snapshot["collected_at"],
        "scan_version": baseline["current_scan"], "baseline_version": baseline["previous_version"],
    }
    if not isinstance(collection, dict) or collection.get("status") != "collected":
        return {**result, "reason": "Active policy evidence is incomplete or unavailable."}
    try:
        policies, boundary = active_records(collection)
    except ValueError as exc:
        return {**result, "reason": str(exc)}
    records = [*policies, boundary] if boundary is not None else policies
    relationships = [row for record in records for row in declaration_rows(record)]
    paths, truncated_paths = potential_paths(identity, snapshot)
    role_targets = {row["arn"] for row in snapshot["identities"] if row["kind"] == "role"}
    pass_role = []
    for arn, evidence in assume_targets(identity, role_targets, "iam:PassRole"):
        if len(pass_role) == MAX_PATHS:
            break
        pass_role.append({"target_role": arn, "allow_declaration": evidence})
    trust = next((record for record in collection["documents"] if record["kind"] == "trust"), None)
    return {**result, "coverage": "identity policies and current boundary", "reason": None,
            "relationships": relationships[:MAX_RELATIONSHIPS],
            "relationships_truncated": len(relationships) > MAX_RELATIONSHIPS,
            "decisions": list(recorded_decisions(baseline, policies, boundary, snapshot, trust)),
            "potential_paths": paths, "paths_truncated": truncated_paths,
            "potential_pass_role": pass_role,
            "path_prerequisites": ["Confirm each source identity can assume the target role under effective controls.",
                                   "Confirm target trust, required session context and applicable organization controls.",
                                   "Review the target's effective permissions to establish any actual escalation."]}
