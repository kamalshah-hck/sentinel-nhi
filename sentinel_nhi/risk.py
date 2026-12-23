"""BR-09 risk model and conservative scoring of saved AWS evidence."""

from datetime import datetime
from fractions import Fraction
import re

from sentinel_nhi.drift import active_inputs
from sentinel_nhi.engine import values, wildcard


MODEL_VERSION = "br-09-v3"
BASE_WEIGHTS = {factor: Fraction(weight, 100) for factor, weight in zip("EPDGCO", (30, 30, 20, 5, 5, 10))}
FACTOR_NAMES = dict(zip("EPDGCO", (
    "Trust exposure", "Privilege", "Open drift", "Usage gap", "Legacy key age", "Orphan state",
)))
LEVELS = {"E": (0, .5, 1), "P": (0, .25, .5, .75, 1), "D": (0, .5, 1), "O": (0, 1)}
BANDS = ((0, "Low"), (30, "Medium"), (50, "High"), (70, "Critical"))


_BAND_NAMES = tuple(name for _, name in BANDS)


def _band_index(score):
    if score >= 70:
        return 3
    if score >= 50:
        return 2
    if score >= 30:
        return 1
    return 0


def _band(score):
    return _BAND_NAMES[_band_index(score)]


def _possible_bands(details, lower):
    """Bands reachable over missing categorical levels + continuous bounds.

    Equivalent to enumerating every level combination, but collapses
    combinations into a deduplicated set of (discrete points, E==1, P==1)
    states first. The E==1 and P==1 state contributes only Critical (the
    override), exactly as in the enumeration. This is the hot path when
    scoring hundreds of identities with sensitivity presentations.
    """
    continuous = sum(details[factor]["upper_points"] for factor in ("G", "C")
                     if details[factor]["value"] is None)
    states = {(Fraction(0), details["E"]["value"] == 1, details["P"]["value"] == 1)}
    for factor in LEVELS:
        if details[factor]["value"] is not None:
            continue
        points = [100 * details[factor]["weight"] * Fraction(level) for level in LEVELS[factor]]
        states = {
            (total + point, e_one or (factor == "E" and level == 1),
             p_one or (factor == "P" and level == 1))
            for total, e_one, p_one in states
            for level, point in zip(LEVELS[factor], points)
        }
    possible = set()
    for total, e_one, p_one in states:
        if e_one and p_one:
            possible.add(3)
        else:
            minimum = lower + total
            possible.update(range(_band_index(minimum), _band_index(minimum + continuous) + 1))
    return [_BAND_NAMES[index] for index in sorted(possible)]


def _as_fraction(value):
    return value if isinstance(value, Fraction) else Fraction(str(value))


def score_risk(factors, weights=BASE_WEIGHTS, *, evidence=None):
    """Return exact scores and bounds. The API serializes fractions for display."""
    if set(factors) != set(BASE_WEIGHTS) or set(weights) != set(BASE_WEIGHTS):
        raise ValueError("All six risk factors and weights are required.")
    weights = {factor: _as_fraction(weights[factor]) for factor in BASE_WEIGHTS}
    if sum(weights.values()) != 1 or any(weight < 0 for weight in weights.values()):
        raise ValueError("Risk weights must be nonnegative and sum to one.")

    details = {}
    for factor, weight in weights.items():
        raw = factors[factor]
        value = _as_fraction(raw) if raw is not None else None
        if value is not None and (not 0 <= value <= 1 or (factor in LEVELS and value not in LEVELS[factor])):
            raise ValueError(f"Invalid value for factor {factor}.")
        points = 100 * weight
        lower, upper = (0, points) if value is None else (value * points, value * points)
        details[factor] = {
            "label": FACTOR_NAMES[factor], "value": value, "weight": weight,
            "lower_points": lower, "upper_points": upper,
            "evidence": (evidence or {}).get(factor),
        }

    missing = [factor for factor, detail in details.items() if detail["value"] is None]
    lower = sum(detail["lower_points"] for detail in details.values())
    upper = sum(detail["upper_points"] for detail in details.values())
    critical_override = all(details[factor]["value"] == 1 for factor in ("E", "P"))
    bands = _possible_bands(details, lower)

    return {
        "model_version": MODEL_VERSION, "score": None if missing else lower, "lower": lower, "upper": upper,
        "band": bands[0] if len(bands) == 1 else None, "possible_bands": bands,
        "critical_override": critical_override, "missing": missing, "factors": details,
    }


def _score_bounds(factors, weights):
    """Lower/upper/possible-bands only; factors already validated by score_risk.

    Sensitivity presentation needs these fields for 12 perturbed weight
    sets per identity; building full evidence details each time dominated
    full-inventory rendering. Semantics match score_risk exactly.
    """
    details = {}
    lower = upper = Fraction(0)
    missing = []
    for factor in BASE_WEIGHTS:
        raw = factors[factor]
        value = _as_fraction(raw) if raw is not None else None
        points = 100 * weights[factor]
        if value is None:
            missing.append(factor)
            lower_points, upper_points = Fraction(0), points
        else:
            lower_points = upper_points = value * points
        lower += lower_points
        upper += upper_points
        details[factor] = {"value": value, "weight": weights[factor],
                           "upper_points": upper_points}
    bands = _possible_bands(details, lower)
    return {"lower": lower, "upper": upper, "possible_bands": bands,
            "band": bands[0] if len(bands) == 1 else None, "missing": missing}


def trust_exposure(identity, project_id, trusted_accounts=()):
    if identity["kind"] == "iam_user":
        return 0, "An IAM access-key identity has no role trust policy."
    if _known_service_trust(identity):
        return 0, "Saved trust grants access only to supported AWS services."
    trust = identity.get("trust_policy")
    if not isinstance(trust, dict):
        return None, "Trust policy evidence was unavailable."
    allowed = set(trusted_accounts) | {project_id}
    potential = []
    for statement in values(trust.get("Statement", [])):
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow" or "NotPrincipal" in statement:
            return None, "Trust contains a deny or another unsupported clause."
        principal = statement.get("Principal")
        condition = statement.get("Condition") or {}
        actions = values(statement.get("Action", []))
        if not isinstance(principal, dict) or not isinstance(condition, dict) or not actions:
            return None, "Trust principal or condition could not be evaluated."
        if set(principal) - {"AWS", "Federated", "Service"} or not any(
                isinstance(action, str) and wildcard("sts:AssumeRole", action, ignore_case=True)
                or isinstance(action, str) and wildcard("sts:AssumeRoleWithWebIdentity", action, ignore_case=True)
                for action in actions):
            return None, "The saved trust uses an unsupported principal or STS action."
        for arn in values(principal.get("AWS", [])):
            if arn == "*":
                potential.append(.5 if condition else 1)
                continue
            if not isinstance(arn, str):
                return None, "The AWS trust principal is unresolved."
            match = re.fullmatch(r"(?:arn:aws:iam::)?([0-9]{12})(?::[^*?]+)?", arn)
            if not match:
                return None, "The AWS account behind a trust principal is unresolved."
            if match[1] not in allowed:
                potential.append(.5 if condition else 1)
        for provider in values(principal.get("Federated", [])):
            if not isinstance(provider, str) or ":oidc-provider/" not in provider:
                return None, "The federation provider is outside supported OIDC trust."
            issuer = provider.split(":oidc-provider/", 1)[1]
            subjects = [v for operator, keys in condition.items() if operator in {"StringEquals", "StringLike"}
                        and isinstance(keys, dict) for v in values(keys.get(issuer + ":sub", []))]
            potential.append(.5 if subjects and all(isinstance(v, str) and v and "*" not in v and "?" not in v
                                                   for v in subjects) else 1)
        if not principal:
            return None, "An empty trust principal is unresolved."
    if not trust.get("Statement"):
        return None, "No usable trust statements were saved."
    value = max(potential, default=0)
    return value, {0: "Trust is limited to listed accounts or service principals.",
                   .5: "The trust policy has an external principal with conditions.",
                   1: "The trust policy lists unrestricted external access or broad OIDC subjects."}[value]


def _known_service_trust(identity):
    collection = identity.get("permission_policies")
    if not isinstance(collection, dict) or collection.get("status") != "collected":
        return False
    trust = [row["document"] for row in collection["documents"]
             if row["kind"] == "trust" and row["source"] == identity["arn"]]
    if len(trust) != 1:
        return False
    statements = trust[0].get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not statements:
        return False
    for statement in statements:
        principal = statement.get("Principal")
        if (set(statement) - {"Sid", "Effect", "Action", "Principal", "Condition"}
                or statement.get("Effect") != "Allow"
                or statement.get("Action") not in ("sts:AssumeRole", ["sts:AssumeRole"])
                or not isinstance(principal, dict) or set(principal) != {"Service"}):
            return False
        services = principal["Service"] if isinstance(principal["Service"], list) else [principal["Service"]]
        if not services or any(service not in ("lambda.amazonaws.com", "ecs-tasks.amazonaws.com",
                                               "ec2.amazonaws.com") for service in services):
            return False
    return True


def _legacy_key_age(identity, snapshot):
    if identity["kind"] == "role":
        return 0, "Role credentials are temporary. No legacy access key belongs to this role."
    keys = identity.get("access_keys")
    failed = any(row["operation"] == "list_access_keys" and row["subject"] == {"UserName": identity["name"]}
                 for row in snapshot.get("errors", []))
    if identity["kind"] != "iam_user" or keys is None or failed:
        return None, "A complete list of legacy keys was unavailable."
    try:
        scanned_at = datetime.fromisoformat(snapshot["collected_at"])
        ages = [scanned_at - datetime.fromisoformat(key["created_at"])
                for key in keys if key["status"] == "Active"]
        age = max((item.total_seconds() for item in ages), default=0)
        if any(item.days < 0 for item in ages):
            raise ValueError("Key creation time exceeds scan time.")
    except (KeyError, TypeError, ValueError):
        return None, "The saved key timestamps could not be verified."
    if not ages:
        return 0, "No active legacy key was present in the saved scan."
    return min(Fraction(str(age)) / (90 * 86400), 1), "Oldest active key age at the scan, capped at 90 days."


def perturbed_weights(factor, delta_percent):
    current = BASE_WEIGHTS[factor]
    changed = current * (1 + Fraction(delta_percent, 100))
    scale = (1 - changed) / (1 - current)
    return {name: changed if name == factor else weight * scale for name, weight in BASE_WEIGHTS.items()}


def sensitivity_cases():
    yield from ((factor, delta, perturbed_weights(factor, delta))
                for factor in BASE_WEIGHTS for delta in (-50, -20, 20, 50))
    yield None, None, dict.fromkeys(BASE_WEIGHTS, Fraction(1, len(BASE_WEIGHTS)))


def band_stability(factors, base):
    outcomes = [score_risk(factors, perturbed_weights(factor, delta))
                for factor in BASE_WEIGHTS for delta in (-20, 20)]
    candidates = [base, *outcomes]
    bands = {band for row in candidates for band in row["possible_bands"]}
    return {"stable": len(bands) == 1, "bands": [name for _, name in BANDS if name in bands],
            "minimum": min(row["lower"] for row in candidates),
            "maximum": max(row["upper"] for row in candidates),
            "includes_missing_evidence": bool(base["missing"])}


def band_presentation(factors, base=None):
    """Bounds-first band label for display, filtering and alerting.

    The point-estimate ``band`` can flip across a fixed threshold when a
    profile sits near it and weights move \u00b120%. Under br-09-v2 that was
    the FR-20 sensitivity defect (worst scenario 25% of ranked profiles
    changed band vs the \u226410% target, a disclosed miss); br-09-v3
    reweights toward directly exploitable factors (trust/privilege 30%
    each, usage-gap/key-age hygiene 5% each; thresholds unchanged) under
    a predeclared protocol, and the original cohort's worst scenario is
    now 0% -- the historical 25% miss stays recorded in the README. The
    presented label is still only confident when the whole \u00b120% sensitivity
    range (plus any missing-evidence bounds) stays inside one band.
    Otherwise it is "Uncertain" with the possible bands and score range,
    so a displayed label never flips directly between two confident
    bands under the acceptance perturbations.
    """
    return band_presentation_for_weights(factors, BASE_WEIGHTS, base=base)


def _perturbed(weights, factor, delta_percent):
    current = weights[factor]
    changed = current * (1 + Fraction(delta_percent, 100))
    scale = (1 - changed) / (1 - current)
    return {name: changed if name == factor else weight * scale
            for name, weight in weights.items()}


_PRESENTATION_CACHE = {}
_PRESENTATION_CACHE_MAX = 4096


def band_presentation_for_weights(factors, weights, *, base=None):
    """band_presentation evaluated around an explicit weight set.

    Pure function of (factors, weights); memoized because inventories
    contain many identities sharing a factor pattern and each evaluation
    scores 13 weight sets. Callers get a copy, so mutation cannot poison
    the cache.
    """
    weights = {factor: _as_fraction(weights[factor]) for factor in BASE_WEIGHTS}
    cache_key = (tuple(repr(factors[factor]) for factor in BASE_WEIGHTS),
                 tuple(weights[factor] for factor in BASE_WEIGHTS))
    cached = _PRESENTATION_CACHE.get(cache_key)
    if cached is not None:
        return {**cached, "possible_bands": list(cached["possible_bands"])}
    base = base if base is not None else score_risk(factors, weights)
    candidates = [base, *(_score_bounds(factors, _perturbed(weights, factor, delta))
                           for factor in BASE_WEIGHTS for delta in (-20, 20))]
    bands = {band for row in candidates for band in row["possible_bands"]}
    ordered = [name for _, name in BANDS if name in bands]
    confident = len(ordered) == 1 and base["band"] is not None
    result = {
        "display_band": base["band"] if confident else "Uncertain",
        "confident": confident,
        "point_band": base["band"],
        "possible_bands": ordered,
        "score_minimum": min(row["lower"] for row in candidates),
        "score_maximum": max(row["upper"] for row in candidates),
        "basis": "\u00b120% single-weight sensitivity" + (" and missing-evidence bounds"
                                                     if base["missing"] else ""),
    }
    if len(_PRESENTATION_CACHE) >= _PRESENTATION_CACHE_MAX:
        _PRESENTATION_CACHE.clear()
    _PRESENTATION_CACHE[cache_key] = {**result, "possible_bands": list(ordered)}
    return result


def privilege_level(identity, snapshot):
    grants = snapshot.get("effective_permissions", {}).get("identities", {}).get(identity.get("arn"))
    collection = identity.get("permission_policies")
    if grants is None or not isinstance(collection, dict) or collection.get("status") != "collected":
        return None, "A versioned permission set with collected identity policies is required."
    try:
        policies, boundary = active_inputs(collection)
    except (KeyError, ValueError):
        return None, "The active policy inputs are incomplete."
    statements = [row for policy in policies for row in values(policy.get("Statement", []))]
    if all(isinstance(row, dict) and row.get("Effect") == "Allow" for row in statements) and boundary is None:
        if any(set(row) <= {"Effect", "Action", "Resource", "Sid"} and "*" in values(row.get("Action"))
               and "*" in values(row.get("Resource")) for row in statements):
            return 1, "An unconditional administrative wildcard is present without an identity-policy deny or boundary."
    allowed = max((impact(row["action"]) for row in grants["allow"]), default=0)
    conditional = max((impact(row["action"]) for row in grants["conditional"]), default=0)
    if conditional > allowed or (statements and not grants["allow"] and not grants["conditional"]):
        return None, "Unresolved or unenumerated permissions could change the privilege level."
    return allowed, "Maximum supported impact in the versioned effective set for recorded resources."


def impact(action):
    name = action.lower()
    service, operation = name.split(":", 1)
    if (name in HIGH_IMPACT_ACTIONS or service in {"iam", "kms", "secretsmanager", "sts"} and
            not operation.startswith(("getaccount", "getcaller", "list", "describe"))):
        return .75
    if operation.startswith(("get", "list", "describe", "head", "lookup", "query", "scan", "select", "read")):
        return .25
    return .5


HIGH_IMPACT_ACTIONS = frozenset({
    "s3:deleteobject", "s3:deletebucket", "iam:passrole", "iam:createpolicyversion",
    "iam:setdefaultpolicyversion", "iam:createaccesskey", "secretsmanager:getsecretvalue",
})


def drift_factor(comparison):
    if comparison is None:
        return None, "No current, approved baseline comparison was available."
    status = comparison["status"]
    if status == "no_change_detected":
        return 0, "The current approved baseline check found no open drift in its recorded probes."
    if status not in {"drift_detected", "needs_review"}:
        return None, "The current baseline comparison could not establish drift."
    rows = comparison["comparison"]["rows"]
    expansion = any(row["change"] == "access_added" for row in rows)
    removal = any(row["change"] == "access_removed" for row in rows)
    if expansion:
        return 1, "The current comparison confirms an unapproved access expansion."
    if removal and status != "needs_review":
        return .5, "The current comparison confirms only unapproved access removals."
    return None, "Drift is under review without a confirmed access expansion or removal."


def live_risk(identity, snapshot, lifecycle, *, comparison=None, include_sensitivity=False, usage=None,
              trusted_accounts=()):
    """Score the supported subset of the saved AWS evidence without assuming missing inputs."""
    exposure, exposure_evidence = trust_exposure(identity, snapshot.get("project_id"), trusted_accounts)
    privilege, privilege_evidence = privilege_level(identity, snapshot)
    gap = (usage or {}).get("unused_fraction")
    key_age, key_evidence = _legacy_key_age(identity, snapshot)
    state = lifecycle.get("state")
    confirmed = lifecycle.get("provisional") is False and state in ("Orphan", "Active", "Dormant", "Unbound-active")
    drift, drift_evidence = drift_factor(comparison)
    factors = {"E": exposure, "P": privilege, "D": drift, "G": gap, "C": key_age,
               "O": int(state == "Orphan") if confirmed else None}
    result = score_risk(
        factors,
        evidence={
            "E": exposure_evidence, "P": privilege_evidence,
            "D": drift_evidence,
            "G": "Unused actions divided by granted actions in the verified observation window." if gap is not None else
                 "A verified unused-action fraction was unavailable.",
            "C": key_evidence,
            "O": f"Confirmed lifecycle state is {state}." if confirmed else
                 "Available lifecycle evidence does not confirm orphan status.",
        },
    )
    result["presentation"] = band_presentation(factors, result)
    result["display_band"] = result["presentation"]["display_band"]
    if include_sensitivity:
        result["band_stability"] = band_stability(factors, result)
        result["sensitivity"] = []
        for factor, delta, weights in sensitivity_cases():
            scenario = score_risk(factors, weights)
            result["sensitivity"].append({"factor": factor, "delta_percent": delta, "weights": weights,
                                          "lower": scenario["lower"], "upper": scenario["upper"],
                                          "possible_bands": scenario["possible_bands"]})
    return result
