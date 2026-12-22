"""Compute versioned permission decisions for concrete observed resources."""

from contextlib import closing
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3

from sentinel_nhi.drift import active_inputs
from sentinel_nhi.engine import ENGINE_VERSION, S3_RESOURCE, evaluate, values, wildcard

CATALOGUE = Path(__file__).with_name("static") / "aws-action-catalogue.json"


@lru_cache(maxsize=1)
def catalogue():
    doc = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    payload = json.dumps(doc["services"], sort_keys=True, separators=(",", ":"))
    if sha256(payload.encode()).hexdigest() != doc["version"]:
        raise ValueError("The saved AWS action catalogue fingerprint does not match.")
    return doc


@lru_cache(maxsize=1024)
def resource_pattern(template):
    fragments = re.split(r"(\$\{[^}]+\})", template)
    # ARN resource variables may contain separators, such as S3 object keys.
    regex = "".join(".+" if fragment.startswith("${") else re.escape(fragment) for fragment in fragments)
    return re.compile(regex)


def observed_resources(path, project, region):
    if not path.is_file():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone():
            return []
        rows = db.execute("""
            SELECT DISTINCT target.value
            FROM events AS event JOIN json_each(event.evidence, '$.resources') AS target
            WHERE event.project=? AND event.region=?
              AND event.origin IN ('s3_trail','event_history')
              AND target.type='text' AND target.value LIKE 'arn:%'
            ORDER BY target.value LIMIT 1000
        """, (project, region))
        return [row[0] for row in rows]


def concrete_resources(snapshot, policies):
    targets = {row["arn"] for row in snapshot["identities"]}
    targets.update(snapshot.get("observed_resource_arns", []))
    targets.update(snapshot.get("resource_policies", {}))
    configs = snapshot.get("config_inventory", {}).get("resources", {})
    targets.update(f"arn:aws:dynamodb:{snapshot['region']}:{snapshot['project_id']}:table/{table['resourceName']}"
                   for table in configs.get("AWS::DynamoDB::Table", []) if table.get("resourceName"))
    for identity in snapshot["identities"]:
        for binding in identity.get("lambda_workloads", []):
            targets.add(binding["arn"])
        for binding in identity.get("ecs_workloads", []):
            if binding.get("arn"):
                targets.add(binding["arn"])
        for binding in identity.get("ec2_workloads", []):
            if binding.get("instance_id"):
                region = binding.get("region") or snapshot["region"]
                targets.add(f"arn:aws:ec2:{region}:{snapshot['project_id']}:instance/{binding['instance_id']}")
    targets.update(f"arn:aws:s3:::{bucket}" for bucket in snapshot.get("bucket_policies", {}))
    for policy in policies:
        for statement in values(policy.get("Statement", [])):
            if isinstance(statement, dict):
                targets.update(item for item in values(statement.get("Resource", []))
                               if isinstance(item, str) and item.startswith("arn:") and not any(
                                   token in item for token in ("*", "?", "${")))
    return sorted(targets)


def action_selectors(policies):
    selectors = []
    for policy in policies:
        for statement in values(policy.get("Statement", [])):
            if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                continue
            if "NotAction" in statement:
                return ("*",)
            selectors.extend(pattern for pattern in values(statement.get("Action", []))
                             if isinstance(pattern, str) and "${" not in pattern)
    return tuple(selectors)


def evaluate_known_target(snapshot, identity, policies, boundary, action, target):
    match = S3_RESOURCE.fullmatch(target)
    bucket_policy = snapshot.get("bucket_policies", {}).get(match[1], {"status": "unavailable"}) if match else None
    resource_policy = None
    if action.lower().split(":", 1)[0] in {"lambda", "kms"} and target != "*":
        resource_policy = snapshot.get("resource_policies", {}).get(target, {"status": "unavailable"})
    return evaluate(policies, action, target, boundary=boundary, bucket_policy=bucket_policy,
                    resource_policy=resource_policy, principal_arn=identity["arn"], catalogue_applicable=True)


def permission_sets(snapshot):
    definition = catalogue()
    rows = {}
    for identity in snapshot["identities"]:
        collection = identity.get("permission_policies")
        if not isinstance(collection, dict) or collection.get("status") != "collected":
            continue
        try:
            policies, boundary = active_inputs(collection)
        except (KeyError, ValueError):
            continue
        selectors = action_selectors(policies)
        targets = concrete_resources(snapshot, policies)
        allowed, conditional, denied = [], [], 0
        for service, model in definition["services"].items():
            for name, resource_types in model["actions"].items():
                action = f"{service}:{name}"
                if not any(wildcard(action, selector, ignore_case=True) for selector in selectors):
                    continue
                patterns = [resource_pattern(template) for kind in resource_types for template in model["resources"].get(kind, [])]
                selected_targets = ("*",) if not resource_types else (
                    target for target in targets if any(pattern.fullmatch(target) for pattern in patterns))
                for target in selected_targets:
                    verdict = evaluate_known_target(snapshot, identity, policies, boundary, action, target)
                    decision = verdict["decision"]
                    if decision == "Deny":
                        denied += 1
                    else:
                        result = allowed if decision == "Allow" else conditional
                        result.append({"action": action, "resource": target, "reason": verdict["reason"]})
        rows[identity["arn"]] = {"allow": allowed, "conditional": conditional, "deny_count": denied}
    return {"catalogue_version": definition["version"], "engine_version": ENGINE_VERSION,
            "scope": "Collected exact resources, up to 1000 activity resource ARNs, and catalogue actions selected by Allow statements. "
                     "Unenumerated resources, session policies and organization controls are outside this set.",
            "identities": rows}
