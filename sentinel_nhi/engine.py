"""Initial identity-policy evaluator; not a full AWS authorization decision."""

from decimal import Decimal, InvalidOperation
from ipaddress import ip_address, ip_network
import re

ENGINE_VERSION = "0.8.0"
UNKNOWN_CONTEXT = object()
ARN_KEYS = {"aws:principalarn", "aws:sourcearn"}
# String-typed keys evaluated literally. aws:SourceAccount is the
# confused-deputy account guard (StringEquals in resource/trust
# policies); aws:SourceArn also takes the String* operators in real
# policies, not only ArnEquals/ArnLike. Unlisted keys (aws:SourceOrgID,
# aws:PrincipalOrgID, aws:CurrentTime, ...) stay unknown, so statements
# using them remain Conditional rather than guessed.
STRING_KEYS = {"s3:resourceaccount", "aws:requestedregion", "aws:principalaccount", "aws:sourcevpce",
               "iam:passedtoservice", "sts:externalid", "aws:principalarn",
               "aws:sourceaccount", "aws:sourcearn"}
PRINCIPAL_TAG_PREFIX = "aws:principaltag/"
BOOL_VALUES = {"true", "false"}
NEGATION_ACTIONS = {
    "s3:getobject": "object", "s3:putobject": "object", "s3:deleteobject": "object",
    "s3:listbucket": "bucket", "s3:deletebucket": "bucket",
}
RESOURCE_SERVICES = {"iam", "sts", "dynamodb", "lambda", "ec2", "ecs", "logs", "kms", "secretsmanager", "sqs", "events", "scheduler", "config"}
S3_RESOURCE = re.compile(r"arn:aws:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:/(.+))?", re.DOTALL)


def values(value):
    return value if isinstance(value, list) else [value]


def principal_tag_key(key):
    """aws:PrincipalTag/<tag> with a concrete tag name; tag keys are
    case-sensitive in AWS, and a wildcard/empty tag is not a key."""
    if not key.startswith(PRINCIPAL_TAG_PREFIX):
        return False
    tag = key[len(PRINCIPAL_TAG_PREFIX):]
    return bool(tag) and not any(char in tag for char in "*?${}")


def normalize_condition_key(key):
    """Condition key names are case-insensitive, except the tag name in
    aws:PrincipalTag/<tag>, which AWS treats case-sensitively."""
    lowered = key.lower()
    if lowered.startswith(PRINCIPAL_TAG_PREFIX):
        return PRINCIPAL_TAG_PREFIX + key[len(PRINCIPAL_TAG_PREFIX):]
    return lowered


def wildcard(value, pattern, ignore_case=False):
    """IAM glob subset: only * and ? are special; brackets stay literal."""
    expression = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(expression, value, re.DOTALL | (re.IGNORECASE if ignore_case else 0)) is not None


def conjunction(results):
    if False in results:
        return False
    return None if None in results else True


def pattern_match(value, patterns, action=False):
    patterns = values(patterns)
    if not patterns:
        return None
    results = []
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern or "${" in pattern:
            results.append(None)
        elif not action and pattern != "*" and not pattern.startswith("arn:aws:s3:::"):
            target_parts, pattern_parts = arn_components(value), arn_components(pattern)
            if pattern_parts is None or pattern_parts[2] not in RESOURCE_SERVICES:
                results.append(None)
            elif value == "*":
                results.append(False)
            elif target_parts is None:
                results.append(None)
            else:
                results.append(wildcard(value, pattern))
        elif action and pattern != "*" and ":" not in pattern:
            results.append(None)
        else:
            results.append(wildcard(value, pattern, ignore_case=action))
    return True if True in results else None if None in results else False



def arn_components(value):
    parts = value.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn" and parts[1] and parts[2] and parts[5]:
        return parts
    return None


def condition_value(operator, key, actual, expected):
    candidates = values(expected)
    if actual is UNKNOWN_CONTEXT or (actual is not None and not isinstance(actual, str)) or not candidates:
        return None
    if any(not isinstance(value, str) or "${" in value for value in candidates):
        return None

    if operator == "Null":
        if ":" not in key or "${" in key or len(candidates) != 1 or candidates[0] not in BOOL_VALUES:
            return None
        return (actual is None or actual == "") == (candidates[0] == "true")
    oidc = key.endswith((":aud", ":sub")) and ("." in key or "/" in key)
    if key in STRING_KEYS or principal_tag_key(key) or oidc:
        # A supplied-but-absent key (actual None) makes negated string
        # operators true, matching AWS; a missing context entry is
        # UNKNOWN_CONTEXT above and stays unknown instead.
        if operator in {"StringEquals", "StringNotEquals"}:
            matched = actual in candidates
            return not matched if operator == "StringNotEquals" else matched
        if operator in {"StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"}:
            matched = actual is not None and actual.casefold() in {value.casefold() for value in candidates}
            return not matched if operator == "StringNotEqualsIgnoreCase" else matched
        if operator in {"StringLike", "StringNotLike"}:
            matched = actual is not None and any(wildcard(actual, pattern) for pattern in candidates)
            return not matched if operator == "StringNotLike" else matched

    numeric = {
        "NumericEquals": lambda x, y: x == y,
        "NumericNotEquals": lambda x, y: x != y,
        "NumericLessThan": lambda x, y: x < y,
        "NumericLessThanEquals": lambda x, y: x <= y,
        "NumericGreaterThan": lambda x, y: x > y,
        "NumericGreaterThanEquals": lambda x, y: x >= y,
    }.get(operator)
    # Numeric operators only where the value is numeric-typed; applying
    # them to account/ARN/region strings is not valid AWS typing, so
    # those stay unknown (Conditional) instead of comparing digits.
    if numeric and (key == "aws:multifactorauthage" or principal_tag_key(key) or oidc):
        if actual is None:
            return operator == "NumericNotEquals"
        try:
            operands = [Decimal(value) for value in candidates]
            number = Decimal(actual)
        except InvalidOperation:
            return None
        if not number.is_finite() or any(not value.is_finite() for value in operands):
            return None
        compare = all if operator == "NumericNotEquals" else any
        return compare(numeric(number, value) for value in operands)

    if key in ARN_KEYS and operator in {"ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"}:
        patterns = [arn_components(pattern) for pattern in candidates]
        if any(pattern is None for pattern in patterns):
            return None
        if actual is None:
            # Absent key: positive ARN operators are false, negated true.
            return operator in {"ArnNotEquals", "ArnNotLike"}
        parts = arn_components(actual)
        if parts is None or "*" in actual or "?" in actual:
            return None
        matched = any(all(wildcard(component, selector) for component, selector in zip(parts, pattern, strict=True))
                      for pattern in patterns)
        return not matched if operator in {"ArnNotEquals", "ArnNotLike"} else matched

    if operator == "Bool" and key == "aws:securetransport":
        if any(value not in BOOL_VALUES for value in candidates):
            return None
        return actual in candidates if actual is None or actual in BOOL_VALUES else None
    if operator == "IpAddress" and key == "aws:sourceip":
        try:
            networks = [ip_network(value, strict=False) for value in candidates]
            if actual is None:
                return False
            address = ip_address(actual)
        except ValueError:
            return None
        return any(address in network for network in networks)
    return None


def condition_match(conditions, context):
    normalized = {}
    for key, value in context.items():
        key = normalize_condition_key(key)
        if key in normalized and normalized[key] != value:
            normalized[key] = UNKNOWN_CONTEXT
        else:
            normalized[key] = value
    results = []
    for operator, entries in conditions.items():
        if not isinstance(entries, dict) or not entries:
            results.append(None)
            continue
        for key, expected in entries.items():
            key = normalize_condition_key(key)
            results.append(condition_value(operator, key, normalized.get(key, UNKNOWN_CONTEXT), expected))
    return conjunction(results)


def selector_match(statement, positive, negative, value, *, action=False):
    if (positive in statement) == (negative in statement):
        return None
    if positive in statement:
        return pattern_match(value, statement[positive], action=action)
    excluded = pattern_match(value, statement[negative], action=action)
    return None if excluded is None else not excluded


def negation_applicability(action, resource):
    # This initial catalogue covers concrete general-purpose S3 bucket and object ARNs.
    # An unknown pairing cannot be turned into a grant by complementing a wildcard.
    target = S3_RESOURCE.fullmatch(resource)
    if target is None:
        return None
    kind = "object" if target.group(2) is not None else "bucket"
    return True if NEGATION_ACTIONS.get(action.lower()) == kind else None


def statement_match(statement, action, resource, context, *, principal=None, catalogue_applicable=False):
    if not isinstance(statement, dict):
        return None
    results = [
        selector_match(statement, "Action", "NotAction", action, action=True),
        selector_match(statement, "Resource", "NotResource", resource),
    ]
    if "NotAction" in statement or "NotResource" in statement:
        results.append(True if catalogue_applicable else negation_applicability(action, resource))
    fields = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
    if principal is not None:
        fields |= {"Principal", "NotPrincipal"}
        results.append(principal_match(statement, principal))
    if set(statement) - fields:
        results.append(None)
    conditions = statement.get("Condition", {})
    results.append(condition_match(conditions, context) if isinstance(conditions, dict) else None)
    return conjunction(results)


ROLE_ARN = re.compile(r"arn:aws:iam::([0-9]{12}):role/[^*?\s]+")


def principal_match(statement, role_arn):
    if "NotPrincipal" in statement or "Principal" not in statement:
        return None
    principal = statement["Principal"]
    if principal == "*":
        return True
    if not isinstance(principal, dict) or not principal or set(principal) - {"AWS", "Service", "Federated"}:
        return None
    role = ROLE_ARN.fullmatch(role_arn)
    if not role:
        return None
    account = role.group(1)
    if "AWS" not in principal:
        return False
    matches = []
    for value in values(principal["AWS"]):
        if value in (role_arn, "*", account, f"arn:aws:iam::{account}:root"):
            matches.append(True)
        elif isinstance(value, str) and ROLE_ARN.fullmatch(value):
            matches.append(False)
        else:
            matches.append(None)
    return True if True in matches else None if not matches or None in matches else False


def bucket_policy_result(policy, action, resource, context, principal, *, catalogue_applicable=False):
    if not action.lower().startswith("s3:") or S3_RESOURCE.fullmatch(resource) is None:
        return "unavailable", []
    return _evaluate_resource_policy(policy, action, resource, context, principal, catalogue_applicable=catalogue_applicable)


def _evaluate_resource_policy(policy, action, resource, context, principal, *, catalogue_applicable=False):
    if not isinstance(policy, dict) or policy.get("status") not in {"absent", "collected"}:
        return "unavailable", []
    if policy["status"] == "absent":
        return "no_match", []
    document = policy.get("document")
    if (not isinstance(document, dict) or document.get("Version") != "2012-10-17"
            or "Statement" not in document or set(document) - {"Version", "Id", "Statement"}):
        return "unavailable", []
    role = ROLE_ARN.fullmatch(principal)
    context = dict(context or {})
    if role:
        # The approved role determines these values. A caller cannot spoof them.
        context = {key: value for key, value in context.items()
                   if key.lower() not in {"aws:principalarn", "aws:principalaccount"}}
        context.update({"aws:principalarn": principal, "aws:principalaccount": role.group(1)})
    evidence, possible_deny, possible_grant = [], False, False
    explicit_deny = False
    for statement in values(document["Statement"]):
        match = statement_match(statement, action, resource, context, principal=principal,
                                catalogue_applicable=catalogue_applicable)
        effect = statement.get("Effect") if isinstance(statement, dict) else None
        evidence.append({"policy_index": 0, "sid": statement.get("Sid") if isinstance(statement, dict) else None,
                         "effect": effect, "match": "unknown" if match is None else match})
        if match is False:
            continue
        explicit_deny |= effect == "Deny" and match is True
        possible_deny |= effect != "Allow" and (effect != "Deny" or match is None)
        possible_grant |= effect != "Deny"
    outcome = ("explicit_deny" if explicit_deny else "unknown_deny" if possible_deny
               else "possible_grant" if possible_grant else "no_match")
    return outcome, evidence


def evaluate_identity(policies, action, resource, context=None, *, catalogue_applicable=False):
    """Missing context means unknown, not proof that a key is absent at runtime."""
    evidence = []
    allow = False
    unknown_allow = False
    unknown_deny = False
    explicit_deny = False
    for index, policy in enumerate(policies):
        if not isinstance(policy, dict) or policy.get("Version") != "2012-10-17" or "Statement" not in policy:
            unknown_allow = unknown_deny = True
            continue
        if set(policy) - {"Version", "Id", "Statement"}:
            unknown_allow = unknown_deny = True
        for statement in values(policy["Statement"]):
            match = statement_match(statement, action, resource, context or {}, catalogue_applicable=catalogue_applicable)
            effect = statement.get("Effect") if isinstance(statement, dict) else None
            evidence.append({"policy_index": index, "sid": statement.get("Sid") if isinstance(statement, dict) else None,
                             "effect": effect, "match": "unknown" if match is None else match})
            if match is False:
                continue
            if effect == "Deny":
                explicit_deny |= match is True
                unknown_deny |= match is None
            elif effect == "Allow":
                allow |= match is True
                unknown_allow |= match is None
            else:
                unknown_allow = unknown_deny = True
    if explicit_deny:
        decision, reason = "Deny", "explicit_deny"
    elif not allow and not unknown_allow:
        decision, reason = "Deny", "default_deny"
    elif allow and not unknown_deny:
        decision, reason = "Allow", "matching_allow"
    else:
        decision, reason = "Conditional", "unsupported_rule_or_unknown_context"
    return {"decision": decision, "reason": reason, "engine_version": ENGINE_VERSION,
            "scope": "Supplied identity policies only; boundaries, resource/session policies and SCP/RCP controls are not evaluated",
            "evidence": evidence}


def evaluate(policies, action, resource, context=None, boundary=None, *, bucket_policy=None, principal_arn=None,
             session_policies=None, scp_levels=None, resource_policy=None, catalogue_applicable=False):
    """Intersect supplied identity grants with one optional permissions boundary.

    None means no boundary supplied; an empty document remains an unknown boundary.
    A supplied bucket policy adds scoped S3 deny checks. Possible resource grants remain uncertain.
    """
    identity = evaluate_identity(policies, action, resource, context, catalogue_applicable=catalogue_applicable)
    boundary_result = evaluate_identity([boundary], action, resource, context, catalogue_applicable=catalogue_applicable) if boundary is not None else None
    sources = [("identity", identity)]
    if boundary_result is not None:
        sources.append(("boundary", boundary_result))
    if session_policies is not None:
        sources.append(("session", evaluate_identity(session_policies, action, resource, context, catalogue_applicable=catalogue_applicable)))
    for index, level in enumerate(scp_levels or (), 1):
        sources.append((f"scp_{index}", evaluate_identity(level, action, resource, context, catalogue_applicable=catalogue_applicable)))
    explicit = next((source for source, result in sources if result["reason"] == "explicit_deny"), None)
    denied = next((source for source, result in sources if result["decision"] == "Deny"), None)
    if explicit:
        decision, reason = "Deny", f"{explicit}_explicit_deny"
    elif denied:
        decision, reason = "Deny", f"{denied}_default_deny"
    elif any(result["decision"] == "Conditional" for _, result in sources):
        decision, reason = "Conditional", "unsupported_rule_or_unknown_context"
    else:
        decision, reason = "Allow", "identity_and_boundary_allow" if boundary_result else "matching_allow"
    scope = "Supplied identity policies and optional boundary only; resource/session policies and SCP/RCP controls are not evaluated"
    if session_policies is not None or scp_levels is not None:
        scope = ("Supplied identity, boundary, session and applicable SCP layers. "
                 "Resource policies require separate evidence. RCPs are excluded.")
    if bucket_policy is not None or resource_policy is not None:
        source = "bucket_policy" if bucket_policy is not None else "resource_policy"
        if bucket_policy is not None:
            outcome, evidence = bucket_policy_result(bucket_policy, action, resource, context, principal_arn or "",
                                                     catalogue_applicable=catalogue_applicable)
        else:
            outcome, evidence = _evaluate_resource_policy(resource_policy, action, resource, context, principal_arn or "",
                                                           catalogue_applicable=catalogue_applicable)
        source_decision = {"explicit_deny": "Deny", "no_match": "NoMatch"}.get(outcome, "Conditional")
        sources.append((source, {"decision": source_decision, "reason": outcome, "evidence": evidence}))
        scp_denied = any(name.startswith("scp_") and result["decision"] == "Deny" for name, result in sources)
        if outcome == "explicit_deny":
            decision, reason = "Deny", f"{source}_explicit_deny"
        elif not explicit and not scp_denied and (outcome in {"unavailable", "unknown_deny"} or
                (outcome == "possible_grant" and decision != "Allow") or
                (action.lower().startswith("kms:") and decision == "Allow")):
            decision, reason = "Conditional", f"{source}_coverage_or_semantics"
        scope = ("Supplied policy layers and collected resource denies. "
                 "Unresolved resource grants, key delegation and RCPs are excluded.")
    return {"decision": decision, "reason": reason, "engine_version": ENGINE_VERSION,
            "scope": scope,
            "boundary_supplied": boundary is not None,
            "source_results": {source: {"decision": result["decision"], "reason": result["reason"]} for source, result in sources},
            "evidence": [{**row, "policy_type": source} for source, result in sources for row in result["evidence"]]}


def evaluate_role_trust(document, caller_arn, target_arn, context):
    """Evaluate only the target role's trust gate for an exact same-account role caller."""
    caller, target = ROLE_ARN.fullmatch(caller_arn or ""), ROLE_ARN.fullmatch(target_arn)
    scope = "Target role trust gate only. Caller permissions, session policies and organization controls are excluded."
    if (not caller or not target or caller.group(1) != target.group(1)
            or not isinstance(document, dict) or document.get("Version") != "2012-10-17"
            or "Statement" not in document or set(document) - {"Version", "Id", "Statement"}):
        return {"decision": "Conditional", "reason": "unsupported_trust_probe", "scope": scope,
                "engine_version": ENGINE_VERSION, "evidence": []}
    context = {key: value for key, value in context.items()
               if key.lower() not in {"aws:principalarn", "aws:principalaccount"}}
    context.update({"aws:principalarn": caller_arn, "aws:principalaccount": caller.group(1)})
    matches = []
    for statement in values(document["Statement"]):
        if not isinstance(statement, dict) or set(statement) - {"Effect", "Sid", "Action", "Principal", "Condition"}:
            matches.append((None, None))
            continue
        match = statement_match({**statement, "Resource": "*"}, "sts:AssumeRole", target_arn,
                                context, principal=caller_arn)
        matches.append((statement.get("Effect"), match))
    if ("Deny", True) in matches:
        decision, reason = "Deny", "trust_explicit_deny"
    elif any(match is not False and (effect not in {"Allow", "Deny"} or match is None)
             for effect, match in matches):
        decision, reason = "Conditional", "unsupported_rule_or_unknown_context"
    elif ("Allow", True) in matches:
        decision, reason = "Allow", "matching_trust_allow"
    else:
        decision, reason = "Deny", "trust_default_deny"
    return {"decision": decision, "reason": reason, "scope": scope, "engine_version": ENGINE_VERSION,
            "evidence": [{"effect": effect, "match": match} for effect, match in matches]}
