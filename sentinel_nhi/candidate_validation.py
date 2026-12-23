"""Determine candidate validation status and prepare labelled analyst exports."""

from collections import Counter
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
from zipfile import ZIP_DEFLATED, ZipFile

LAB_REPORT_NAME = "seeded-candidate-validation.json"
# Per-identity saved live-validation results (dashboard validate
# endpoint writes, report bundle reads). Keyed by exact identity ARN.
VALIDATION_STORE_NAME = "candidate-validations.json"
REQUIRED_REPLAYS = 20
VALIDATION_GATES = ("syntax", "aws_validation", "simulation")


def policy_hash(policy):
    encoded = json.dumps(policy, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def valid_selector(value):
    values = value if isinstance(value, list) else [value]
    return bool(values) and all(isinstance(item, str) and item for item in values)


def syntax_valid(policy):
    if not isinstance(policy, dict) or policy.get("Version") != "2012-10-17":
        return False
    statements = policy.get("Statement")
    if not isinstance(statements, list) or not statements:
        return False
    if any(not isinstance(row, dict) or row.get("Effect") not in {"Allow", "Deny"}
           or ("Action" in row) == ("NotAction" in row)
           or ("Resource" in row) == ("NotResource" in row)
           or not valid_selector(row.get("Action", row.get("NotAction")))
           or not valid_selector(row.get("Resource", row.get("NotResource")))
           or ("Condition" in row and not isinstance(row["Condition"], dict))
           or set(row) - {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
           for row in statements):
        return False
    try:
        policy_hash(policy)
    except (TypeError, ValueError):
        return False
    return True


def check_live_candidate(draft, iam, analyzer):
    policy = draft["policy"]
    digest = policy_hash(policy)
    syntax = {"status": "passed" if syntax_valid(policy) else "failed", "policy_sha256": digest}
    checks = {"syntax": syntax}
    report = {"policy_sha256": digest, "draft": draft, "checks": checks}
    if syntax["status"] == "failed":
        return report
    encoded = json.dumps(policy)
    aws = {"status": "passed", "policy_sha256": digest, "findings": []}
    checks["aws_validation"] = aws
    for page in analyzer.get_paginator("validate_policy").paginate(policyType="IDENTITY_POLICY", policyDocument=encoded):
        aws["findings"].extend({key: row[key] for key in ("findingType", "issueCode", "findingDetails")}
                               for row in page["findings"])
    if any(row["findingType"] in {"ERROR", "SECURITY_WARNING"} for row in aws["findings"]):
        aws["status"] = "failed"
    pairs = draft.get("observed_pairs", [])
    simulation = {"status": "unavailable", "policy_sha256": digest, "cases": []}
    checks["simulation"] = simulation
    if not pairs or len(pairs) > 100 or draft.get("unresolved_actions"):
        simulation["reason"] = "Simulation requires exact observed data requests without ambiguous operations."
        return report
    paginator = iam.get_paginator("simulate_custom_policy")
    for action, resource in pairs:
        pages = paginator.paginate(PolicyInputList=[encoded], ActionNames=[action], ResourceArns=[resource])
        rows = [item for page in pages for item in page["EvaluationResults"]]
        if len(rows) != 1 or rows[0].get("MissingContextValues"):
            simulation["reason"] = "One or more simulator requests lacked exact context."
            return report
        simulation["cases"].append({"action": action, "resource": resource,
                                    "expected": "allowed", "actual": rows[0]["EvalDecision"]})
    simulation["status"] = "passed" if all(row["actual"] == row["expected"]
                                           for row in simulation["cases"]) else "failed"
    return report


def validation_status(report):
    draft = report.get("draft", {})
    if draft.get("status") == "Ineligible":
        return "Ineligible"
    policy = draft.get("policy")
    if not syntax_valid(policy):
        return "Failed"
    digest = policy_hash(policy)
    if report.get("policy_sha256") != digest:
        return "Failed"

    checks = report.get("checks", {})
    for name in (*VALIDATION_GATES, "replay"):
        check = checks.get(name)
        if check is not None and (check.get("status") == "failed" or check.get("policy_sha256") != digest):
            return "Failed"
    findings = checks.get("aws_validation", {}).get("findings", [])
    if any(row.get("findingType") in {"ERROR", "SECURITY_WARNING"} for row in findings):
        return "Failed"

    simulations = checks.get("simulation", {}).get("cases", [])
    if any(row.get("actual") != row.get("expected") for row in simulations):
        return "Failed"


    workloads = set(report.get("eligible_workloads", []))
    replay = checks.get("replay", {})
    pairs = replay.get("pairs", [])
    if any(row.get("baseline_ok") is not True or row.get("candidate_ok") is not True
           or row.get("baseline_error") or row.get("candidate_error") for row in pairs):
        return "Failed"
    if (not simulations or not workloads or replay.get("status") != "passed"
            or any(checks.get(name, {}).get("status") != "passed" for name in VALIDATION_GATES)):
        return "Unverified"
    invocations = [row.get(key) for row in pairs for key in ("baseline_invocation_id", "candidate_invocation_id")]
    pair_keys = {(row.get("workload"), row.get("sequence")) for row in pairs}
    if (not all(invocations) or len(set(invocations)) != len(invocations) or len(pair_keys) != len(pairs)
            or any(row.get("workload") not in workloads or not isinstance(row.get("sequence"), int) for row in pairs)):
        return "Unverified"
    counts = Counter(row["workload"] for row in pairs)
    return "Tested" if all(counts[name] >= REQUIRED_REPLAYS for name in workloads) else "Unverified"


def export_candidate(report, *, analyst, diagnostic=False):
    if not analyst:
        raise PermissionError("Analyst authorization is required.")
    status = validation_status(report)
    if status == "Ineligible":
        raise ValueError("Ineligible candidates cannot be exported.")
    if status != "Tested" and not diagnostic:
        raise ValueError("A diagnostic export must be explicitly requested for this candidate.")
    draft = report["draft"]
    policy = draft.get("policy")
    checks = report.get("checks", {})
    aws_validation = checks.get("aws_validation", {})
    syntax = checks.get("syntax", {})
    aws_findings = aws_validation.get("findings", [])
    if (not syntax_valid(policy) or policy_hash(policy) != report.get("policy_sha256")
            or syntax.get("status") != "passed" or syntax.get("policy_sha256") != report["policy_sha256"]
            or aws_validation.get("status") not in {"passed", "failed"}
            or aws_validation.get("policy_sha256") != report["policy_sha256"]
            or any(row.get("findingType") == "ERROR" for row in aws_findings)):
        raise ValueError("The policy failed syntax or integrity checks.")

    manifest = {
        "status": status, "diagnostic": status != "Tested", "exported_at": datetime.now(timezone.utc).isoformat(),
        "scope": report["scope"], "evidence_kind": report["evidence_kind"],
        "identity_arn": report["identity_arn"], "policy_sha256": report["policy_sha256"],
        "baseline_policy_sha256": report["baseline_policy_sha256"],
        "window": draft["window"], "rule_version": draft["rule_version"],
        "mapping_version": draft["mapping_version"], "engine_version": report.get("engine_version"),
        "removed": draft["removed"], "checks": checks,
    }
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        archive.writestr("candidate-policy.json", json.dumps(policy, indent=2, allow_nan=False))
        archive.writestr("evidence-manifest.json", json.dumps(manifest, indent=2, allow_nan=False))
    return f"sentinel-nhi-{status.lower()}-candidate.zip", output.getvalue()


def load_validation_store(path):
    """Saved validation records keyed by identity ARN ({} if absent/bad)."""
    from pathlib import Path
    path = Path(path)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    records = data.get("validations") if isinstance(data, dict) else None
    if not isinstance(records, dict):
        return {}
    return {arn: record for arn, record in records.items()
            if isinstance(arn, str) and isinstance(record, dict)}


def save_validation_result(path, *, identity_arn, project_id, region, report,
                           now=None):
    """Persist one live validation result for an exact identity.

    Stores the full validation report (draft + gate checks) plus
    scope/timestamp/status, atomically, so the report bundle can
    surface the real status instead of ``Unverified`` when -- and
    only when -- the saved policy hash matches the draft being
    summarised. Returns the stored record.
    """
    from pathlib import Path
    path = Path(path)
    record = {
        "identity_arn": identity_arn,
        "project_id": project_id,
        "region": region,
        "validated_at": (now or datetime.now(timezone.utc)).isoformat()
        if not isinstance(now, str) else now,
        "status": validation_status(report),
        "policy_sha256": report.get("policy_sha256"),
        "report": report,
    }
    records = load_validation_store(path)
    records[identity_arn] = record
    payload = {"schema_version": 1, "validations": records}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(payload, indent=2, default=str),
                         encoding="utf-8")
    temporary.replace(path)
    return record
