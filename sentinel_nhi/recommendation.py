"""Evidence gate and subtractive draft for an explicitly bounded policy subset.

Supported families: S3 objects (including object tagging), DynamoDB
tables, SQS queues, SNS topics, Lambda functions, KMS keys and Secrets
Manager secrets — exact resources only, removal only where verified
observation coverage exists. Bucket-level S3 actions (e.g. ListBucket)
are deliberately excluded: their resource is the bucket ARN, not an
exact object, so they cannot ride the exact-object coverage gate.
"""

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sentinel_nhi.drift import active_inputs
from sentinel_nhi.engine import S3_RESOURCE, wildcard
from sentinel_nhi.effective_permissions import catalogue
from sentinel_nhi.lifecycle import MINIMUM_DAYS, successful_use

RULE_VERSION = "br-07-draft-v5"
MAPPING_VERSION = "catalogue-and-exact-data-v3"
# Object-level actions only, exact object resource. Tagging operations
# are S3 data events; if an event ever arrives under another category,
# observed_pairs marks the action unresolved and removal is blocked --
# the gate fails closed, never subtracts on mismatched evidence.
S3_ACTIONS = {name: f"s3:{name.lower()}" for name in
              ("GetObject", "PutObject", "DeleteObject",
               "GetObjectTagging", "PutObjectTagging", "DeleteObjectTagging")}
DYNAMODB_ACTIONS = {name: f"dynamodb:{name.lower()}" for name in
                    ("GetItem", "PutItem", "UpdateItem", "DeleteItem", "Query", "Scan")}
SQS_ACTIONS = {name: f"sqs:{name.lower()}" for name in
               ("SendMessage", "ReceiveMessage", "DeleteMessage", "GetQueueAttributes")}
SNS_ACTIONS = {name: f"sns:{name.lower()}" for name in ("Publish",)}
LAMBDA_ACTIONS = {name: f"lambda:{name.lower()}" for name in ("InvokeFunction",)}
KMS_ACTIONS = {name: f"kms:{name.lower()}" for name in ("Decrypt", "Encrypt", "GenerateDataKey")}
SECRETS_ACTIONS = {name: f"secretsmanager:{name.lower()}" for name in ("GetSecretValue",)}
DATA_ACTIONS = {"s3": S3_ACTIONS, "dynamodb": DYNAMODB_ACTIONS, "sqs": SQS_ACTIONS,
                "sns": SNS_ACTIONS, "lambda": LAMBDA_ACTIONS, "kms": KMS_ACTIONS,
                "secretsmanager": SECRETS_ACTIONS}
SUPPORTED_ACTIONS = {action for actions in DATA_ACTIONS.values() for action in actions.values()}
# CloudTrail records these families as management events; S3/DynamoDB
# object/item operations need data-event coverage.
MANAGEMENT_EVENT_SERVICES = {"sqs", "sns", "lambda", "kms", "secretsmanager"}


@dataclass(frozen=True)
class ObservationCoverage:
    start: datetime | None
    end: datetime | None
    bindings_complete: bool = False
    schedules_complete: bool = False
    activity_complete: bool = False
    policy_sources_complete: bool = False
    data_buckets: frozenset[str] = frozenset()
    data_tables: frozenset[str] = frozenset()
    s3_prefixes: tuple[str, ...] = ()
    data_resources: frozenset[str] = frozenset()  # exact ARNs with verified coverage (SQS/SNS/Lambda/KMS/Secrets)


def blockers(coverage, required_days):
    days = max(MINIMUM_DAYS, required_days)
    reasons = []
    if not coverage.bindings_complete or not coverage.schedules_complete:
        reasons.append("Workload bindings and schedules are not fully confirmed.")
    if (not coverage.activity_complete or coverage.start is None or coverage.end is None
            or coverage.start.tzinfo is None or coverage.end.tzinfo is None
            or coverage.end - coverage.start < timedelta(days=days)):
        reasons.append(f"A complete {days}-day activity window has not been verified.")
    if not coverage.policy_sources_complete:
        reasons.append("All relevant policy sources have not been verified together.")
    if not (coverage.data_buckets or coverage.data_tables or coverage.s3_prefixes
            or coverage.data_resources):
        reasons.append("No resource has verified activity coverage for candidate drafting.")
    return reasons


def exact_object(resource):
    if not isinstance(resource, str) or any(token in resource for token in ("*", "?", "${")):
        return None
    match = S3_RESOURCE.fullmatch(resource)
    return match[1] if match and match[2] else None


def exact_table(resource):
    if isinstance(resource, str) and not any(token in resource for token in ("*", "?", "$", "/index/")):
        parts = resource.split(":", 5)
        if len(parts) == 6 and parts[:3] == ["arn", "aws", "dynamodb"] and parts[3] and parts[4].isdigit():
            if parts[5].startswith("table/") and parts[5].count("/") == 1 and len(parts[5]) > 6:
                return resource
    return None


_EXACT_ARN = {
    "sqs": ("sqs", ""), "sns": ("sns", ""), "lambda": ("lambda", "function:"),
    "kms": ("kms", "key/"), "secretsmanager": ("secretsmanager", "secret:"),
}


def exact_arn(service, resource):
    """Exact (wildcard-free) ARN for a supported non-S3/DynamoDB family."""
    if not isinstance(resource, str) or any(t in resource for t in ("*", "?", "${")):
        return None
    expected_service, prefix = _EXACT_ARN[service]
    parts = resource.split(":", 5)
    if (len(parts) == 6 and parts[:2] == ["arn", "aws"] and parts[2] == expected_service
            and parts[3] and parts[4].isdigit() and parts[5].startswith(prefix)
            and len(parts[5]) > len(prefix)):
        return resource
    return None


def scoped_resource(action, resource):
    service = action.split(":", 1)[0]
    if service == "s3":
        return exact_object(resource)
    if service == "dynamodb":
        return exact_table(resource)
    return exact_arn(service, resource) if service in _EXACT_ARN else None


def covered_data(action, resource, coverage):
    target = scoped_resource(action, resource)
    if action.startswith("s3:"):
        return target is not None and (target in coverage.data_buckets or
                                       any(resource.startswith(prefix) for prefix in coverage.s3_prefixes))
    if action.startswith("dynamodb:"):
        return target in coverage.data_tables
    return target is not None and target in coverage.data_resources


def statement_grants(statement):
    if statement["Effect"] != "Allow" or set(statement) - {"Sid", "Effect", "Action", "Resource"}:
        return ()
    action, resource = statement.get("Action"), statement.get("Resource")
    actions = action if isinstance(action, list) else [action]
    resources = resource if isinstance(resource, list) else [resource]
    if (not actions or not resources or
            any(not isinstance(item, str) or item.lower() not in SUPPORTED_ACTIONS for item in actions) or
            any(not scoped_resource(item.lower(), target) for item in actions for target in resources)):
        return ()
    return tuple(dict.fromkeys((item, target) for item in actions for target in resources))


def observed_pairs(events, coverage):
    pairs = set()
    unresolved_actions = set()
    for event in events:
        service = (event.get("service") or "").removesuffix(".amazonaws.com")
        service_actions = DATA_ACTIONS.get(service)
        if event.get("origin") not in ("s3_trail", "event_history") or not service_actions or event.get("outcome") != "no_error_reported":
            continue
        try:
            at = datetime.fromisoformat(event["event_time"])
            within = coverage.start <= at <= coverage.end
        except (KeyError, ValueError, TypeError):
            unresolved_actions.update(service_actions.values())
            continue
        if not within:
            continue
        category = event.get("event_category")
        action = service_actions.get(event.get("api"))
        expected = "Management" if service in MANAGEMENT_EVENT_SERVICES else "Data"
        if category != expected or action is None:
            unresolved_actions.update(service_actions.values())
            continue
        resources = event.get("resources") or []
        concrete = {resource for resource in resources if scoped_resource(action, resource)}
        companions = {f"arn:aws:s3:::{exact_object(resource)}" for resource in concrete} if service == "s3" else set()
        if not concrete or any(resource not in concrete and resource not in companions for resource in resources):
            unresolved_actions.add(action)
        else:
            pairs.update((action, resource) for resource in concrete)
    return pairs, unresolved_actions


def draft_candidate(policy, events, coverage, required_days, protected_pairs):
    reasons = blockers(coverage, required_days)
    if protected_pairs is None:
        reasons.append("Protected and previously used operations have not been reviewed.")
    if reasons:
        return {"status": "Ineligible", "reasons": reasons}

    protected = set()
    for action, resource in protected_pairs:
        if not isinstance(action, str) or not isinstance(resource, str) or not resource:
            return {"status": "Ineligible", "reasons": ["Protected operations need a valid action and resource."]}
        protected.add((action.lower(), resource))
    statements = policy.get("Statement") if isinstance(policy, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if (not isinstance(statements, list) or not statements or policy.get("Version") != "2012-10-17"
            or any(not isinstance(row, dict) or row.get("Effect") not in {"Allow", "Deny"}
                   or ("Action" in row) == ("NotAction" in row)
                   or ("Resource" in row) == ("NotResource" in row)
                   or "Principal" in row or "NotPrincipal" in row for row in statements)):
        return {"status": "Ineligible", "reasons": ["The input is not a supported identity policy document."]}

    observed, unresolved = observed_pairs(events, coverage)
    kept, removed = [], []
    for statement in statements:
        grants = statement_grants(statement)
        removable = [(action, resource) for action, resource in grants
                     if covered_data(action.lower(), resource, coverage) and (action.lower(), resource) not in protected
                     and not any(target == "*" and wildcard(action, pattern, ignore_case=True)
                                 for pattern, target in protected)
                     and (action.lower(), resource) not in observed and action.lower() not in unresolved]
        if not removable:
            kept.append(statement)
            continue
        removed.extend({"action": action, "resource": resource} for action, resource in removable)
        remaining = {}
        removed_pairs = set(removable)
        for action, resource in grants:
            if (action, resource) not in removed_pairs:
                remaining.setdefault(action, []).append(resource)
        for action, resources in remaining.items():
            # A split statement cannot reuse the original Sid.
            kept.append({"Effect": "Allow", "Action": action,
                         "Resource": resources[0] if len(resources) == 1 else resources})
    if not removed or not kept:
        return {"status": "Ineligible", "reasons": ["The evidence does not support a nonempty reduced replacement."]}

    return {
        "status": "Unverified", "observed_pairs": sorted(observed),
        "unresolved_actions": sorted(unresolved), "policy": deepcopy({**policy, "Statement": kept}),
        "removed": removed, "rule_version": RULE_VERSION, "mapping_version": MAPPING_VERSION,
        "window": {"start": coverage.start.isoformat(), "end": coverage.end.isoformat()},
    }


def analyze_usage(identity, snapshot, lifecycle, activity_path, now=None):
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(days=lifecycle["window_days"])
    grants = snapshot.get("effective_permissions", {}).get("identities", {}).get(identity.get("arn"))
    events = successful_use(identity, snapshot, activity_path, start, now)
    observed, uncertain_services = set(), set()
    for event in events:
        candidates = event.get("action_candidates") or []
        service = event["service"].removesuffix(".amazonaws.com")
        if not candidates:
            candidates = catalogue()["services"].get(service, {}).get("operations", {}).get(event["api"], [])
        if len(candidates) == 1:
            observed.add(candidates[0].lower())
        else:
            uncertain_services.add(service)
    allowed = {row["action"].lower() for row in grants["allow"]} if grants else set()
    unverified = {row["action"].lower() for row in grants["conditional"]} if grants else set()
    coverage = lifecycle["coverage"]["activity_window_complete"]
    certified = snapshot.get("activity_coverage", {})
    data_buckets, data_tables = frozenset(certified.get("data_buckets", [])), frozenset(certified.get("data_tables", []))
    data_prefixes = tuple(value for value in certified.get("s3_prefixes", []) if value.startswith("arn:aws:s3:::") and "/" in value)
    bounds = ObservationCoverage(start, now, lifecycle["coverage"]["bindings_complete"],
                                 lifecycle["coverage"]["schedules_complete"], coverage,
                                 bool(certified.get("policy_sources_complete")),
                                 data_buckets, data_tables, data_prefixes)
    for row in grants["allow"] if grants else ():
        action, target = row["action"].lower(), row["resource"]
        if action.split(":", 1)[0] in uncertain_services or not coverage:
            unverified.add(action)
        elif (action in SUPPORTED_ACTIONS and not covered_data(action, target, bounds)
              or action not in SUPPORTED_ACTIONS and (
                  exact_object(target) is not None or action in {"dynamodb:batchgetitem", "dynamodb:batchwriteitem",
                  "dynamodb:transactgetitems", "dynamodb:transactwriteitems", "dynamodb:executestatement"})):
            unverified.add(action)

    # An action is unused only when all recorded grants are observable and there is no mapped use.
    used = allowed & observed
    unused = allowed - used - unverified
    verified = grants is not None and coverage and not (unverified - used)
    return {"granted_actions": len(allowed) if grants is not None else None, "used_actions": sorted(used),
            "unused_actions": sorted(unused), "unverified_actions": sorted(unverified - used),
            "unmapped_services": sorted(uncertain_services), "required_window_days": lifecycle["window_days"],
            "unused_fraction": len(unused) / len(allowed) if verified and allowed else 0 if verified else None}, bounds, events


def live_readiness(identity, snapshot, lifecycle, activity_path, trail_config, now=None, *, protected_operations=()):
    now = now or datetime.now(timezone.utc)
    days = lifecycle["window_days"]
    gap, coverage, events = analyze_usage(identity, snapshot, lifecycle, activity_path, now)
    reasons = blockers(coverage, days)
    collection = identity.get("permission_policies")
    policy_count = None
    draft = None
    if isinstance(collection, dict) and collection.get("status") == "collected":
        try:
            policies, boundary = active_inputs(collection)
        except (KeyError, ValueError):
            pass
        else:
            policy_count = len(policies)
            if not reasons and policy_count == 1 and boundary is None:
                retained = {(action, "*") for action in protected_operations}
                retained.update((action, "*") for action in snapshot.get("activity_coverage", {}).get(
                    "protected_actions_by_identity", {}).get(identity["arn"], []))
                history_start = datetime.fromisoformat(identity["created_at"])
                prior = successful_use(identity, snapshot, activity_path, history_start, coverage.start)
                legacy, unknown = observed_pairs(prior, ObservationCoverage(history_start, coverage.start))
                retained.update(legacy)
                retained.update((action, "*") for action in unknown)
                draft = draft_candidate(policies[0], events, coverage, days, retained)
    if not reasons and draft is None:
        reasons.append("A supported single-policy replacement could not be established.")
    object_events = {event["event_id"] for event in events
                     if event.get("origin") == "s3_trail" and event.get("event_category") == "Data"
                     and event["service"] == "s3.amazonaws.com"
                     and any(exact_object(resource) for resource in event["resources"])}
    return {"status": draft["status"] if draft else "Ineligible", "reasons": reasons or (draft or {}).get("reasons", []),
            "required_window_days": days, "identity_policy_count": policy_count, "observed_successes": len(events),
            "observed_s3_object_events": len(object_events), "data_events_enabled": trail_config.get("data_events_enabled"),
            "usage_gap": gap, "draft": draft, "rule_version": RULE_VERSION, "mapping_version": MAPPING_VERSION}
