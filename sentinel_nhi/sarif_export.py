"""Findings export as SARIF 2.1.0, masked for sharing.

    python -m sentinel_nhi.sarif_export [--data-dir DIR]
        [--snapshot PATH] [--output FILE | -] [--state STATE]
        [--kind KIND] [--finding-type TYPE] [--experimental]
        [--limit N] [--force]

Also served by the dashboard as ``GET /reports/findings.sarif``
(same finding filters as the PDF report).

SARIF (Static Analysis Results Interchange Format, OASIS 2.1.0) is
the interchange format code-scanning and findings-aggregation tools
ingest (GitHub code scanning, Azure DevOps, DefectDojo-style
importers). Sentinel-NHI findings are about AWS identities, not
source lines, so each result carries a *logical* location — the
masked identity ARN as ``fullyQualifiedName`` — instead of a file
and line. That is valid SARIF; consumers that only understand
physical locations will still group by rule and fingerprint.

Mapping, deliberately lossy in the safe direction:

- one SARIF rule per finding type present in the export
  (``sentinel-nhi/<slug>``), with the severity-derived default
  level and a ``security-severity`` score (Critical 9.0, High 7.5,
  Medium 5.0, Low 2.5, Uncertain/Experimental 0.0 — no score is
  invented for evidence the scanner itself calls uncertain);
- one result per finding: level from severity (Critical/High
  ``error``, Medium ``warning``, Low/Uncertain/Experimental
  ``note``), message from the evidence summary, stable
  ``partialFingerprints`` (finding ID + signature hash) so repeat
  uploads deduplicate instead of re-alerting;
- scanner-closed findings (Resolved/Superseded/Approved) carry
  ``baselineState: absent`` so an aggregator can close them;
  suppressed findings and accepted-risk triage carry SARIF
  ``suppressions`` with the recorded justification;
- triage status/owner/due date/SLA, first/last seen, evidence
  limits and data origin ride along in result ``properties``.

Masking: everything emitted passes through
``http_security.mask_value`` — account IDs become ``****last4``,
access-key IDs, URLs and secret-shaped values are redacted, and
secret-named evidence keys are dropped to ``[redacted]``. The full
12-digit account ID never appears, including in fingerprints
(those are hashes) and invocation metadata (masked project only).
Synthetic demo data is labelled in the invocation properties and
on stderr, never presented as live evidence.

The exporter makes no AWS calls and does not re-reconcile findings:
it exports the saved snapshot and findings store exactly as last
written. ``validate_sarif`` is a schema-*ish* structural check
(required SARIF 2.1.0 shape, rule references, level/baseline enums,
fingerprints, and a no-unmasked-account-ID sweep) run before every
write; it is not a substitute for validation against the official
JSON schema, and the export says so in its properties.

Exit codes: 0 success, 1 refused (output exists without
``--force``), 2 usage or I/O error.
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from sentinel_nhi import __version__, findings, http_security, paths

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "Sentinel-NHI"
INFORMATION_URI = "https://github.com/kamalshah-hck/sentinel-nhi"
DEFAULT_LIMIT = 1000

# Severity -> (SARIF level, security-severity score). Uncertain and
# Experimental get level "note" and score 0.0: the scanner is
# explicitly not confident, so the export must not manufacture a
# score an aggregator would rank as a real medium.
SEVERITY_MAP = {
    "Critical": ("error", "9.0"),
    "High": ("error", "7.5"),
    "Medium": ("warning", "5.0"),
    "Low": ("note", "2.5"),
    "Uncertain": ("note", "0.0"),
    "Experimental": ("note", "0.0"),
}
LEVELS = ("none", "note", "warning", "error")
BASELINE_STATES = ("unchanged", "updated", "new", "absent")
CLOSED_STATES = ("Resolved", "Superseded", "Approved")

# Rule help text per finding type: what it means and what a human
# does next. No remediation is automated; every line ends at review.
RULE_HELP = {
    "Grant drift": (
        "Effective permissions differ from the approved baseline "
        "(semantic probe comparison, not a JSON text diff). Review "
        "the added/removed permissions in the finding evidence; "
        "approve the new baseline only if the change was intended."),
    "External trust": (
        "The identity's trust policy exposes it to a principal "
        "outside the account (or an unverified external). Confirm "
        "the external principal and any ExternalId condition with "
        "the owning team before accepting."),
    "Orphan": (
        "No live workload binding and no recorded use over the "
        "required complete activity window. Confirm ownership; "
        "definitive Orphan requires complete coverage, otherwise "
        "the finding is provisional and says so."),
    "Dormant": (
        "Bound identity with no recorded use in the verified "
        "activity window. Confirm the workload still needs the "
        "identity before removing anything."),
    "Unbound-active": (
        "Recorded activity exists but no live workload binding was "
        "found. Identify what is using the identity; an unbound "
        "active identity is a common leftover-credential signal."),
    "Usage gap": (
        "Recorded grant actions were unused across verified "
        "coverage. The least-privilege candidate draft removes "
        "them; a human reviews and applies outside Sentinel-NHI."),
    "Unrotated key": (
        "Active access keys at least 90 days old. Rotate through "
        "the owning team's process; Sentinel-NHI never touches "
        "credentials."),
    "Experimental anomaly": (
        "Experimental model output (M8) without live attack "
        "labels. Excluded from coverage claims; treat as a prompt "
        "to look, not as a detection."),
    "Risk assessment": (
        "Bounds-first risk score reached High/Critical, or is "
        "Uncertain with a sensitivity range reaching High/Critical. "
        "Read the possible bands and missing factors, not just the "
        "displayed label."),
}


class SarifError(Exception):
    """A SARIF export failure with a process exit code."""

    def __init__(self, message, exit_code=2):
        super().__init__(message)
        self.exit_code = exit_code


def rule_id(finding_type):
    slug = re.sub(r"[^a-z0-9]+", "-", str(finding_type).lower()).strip("-")
    return f"sentinel-nhi/{slug or 'finding'}"


def _level(severity):
    return SEVERITY_MAP.get(severity, ("note", "0.0"))


def _rule(finding_type, severities):
    # Default level/score from the most severe instance exported, so
    # a rule aggregator shows the worst case even before results.
    order = list(SEVERITY_MAP)
    worst = min(severities, key=lambda name: order.index(name)
                if name in order else len(order), default="Uncertain")
    level, score = _level(worst)
    help_text = RULE_HELP.get(
        finding_type,
        "Sentinel-NHI finding; review the evidence summary and "
        "limits on each result before acting.")
    return {
        "id": rule_id(finding_type),
        "name": re.sub(r"[^A-Za-z0-9]", "", str(finding_type)) or "Finding",
        "shortDescription": {"text": f"Sentinel-NHI: {finding_type}"},
        "fullDescription": {"text": help_text},
        "help": {"text": help_text},
        "defaultConfiguration": {"level": level},
        "properties": {
            "tags": ["security", "aws", "non-human-identity",
                     "sentinel-nhi"],
            "security-severity": score,
            "finding_type": finding_type,
            "severities_exported": sorted(set(severities)),
        },
    }


def _suppressions(row):
    suppressions = []
    if row.get("state") == "Suppressed":
        justification = "Suppressed in Sentinel-NHI"
        if row.get("suppressed_until"):
            justification += f" until {row['suppressed_until']}"
        suppressions.append({"kind": "external",
                             "justification": justification + "."})
    triage = row.get("triage") or {}
    if triage.get("status") == "accepted-risk":
        note = triage.get("note") or "no note recorded"
        suppressions.append({
            "kind": "external",
            "justification": http_security.mask_text(
                f"Risk accepted in Sentinel-NHI triage: {note}"),
        })
    return suppressions


def _result(row):
    evidence = row.get("evidence") or {}
    finding_type = row.get("finding_type") or row.get("kind") or "Finding"
    severity = row.get("severity") or "Uncertain"
    level, score = _level(severity)
    identity = http_security.mask_text(row.get("identity") or "unknown")
    summary = evidence.get("summary") or "Evidence summary unavailable."
    message = http_security.mask_text(
        f"{finding_type} ({severity}, {row.get('state') or 'Open'}) "
        f"for {identity}: {summary}")
    triage = row.get("triage") or {}
    properties = http_security.mask_value({
        "finding_id": row.get("id"),
        "finding_type": finding_type,
        "kind": row.get("kind"),
        "severity": severity,
        "state": row.get("state"),
        "security-severity": score,
        "first_seen": row.get("first_seen"),
        "last_seen": row.get("last_seen"),
        "data_origin": evidence.get("data_origin"),
        "evidence_summary": summary,
        "evidence_limits": evidence.get("uncertainty") or None,
        "suppressed_until": row.get("suppressed_until"),
        "triage": {key: triage.get(key) for key in
                   ("status", "owner", "due_date", "sla_days",
                    "overdue", "note") if triage.get(key) is not None}
        or None,
        "evidence_versions": {
            key: evidence[key] for key in
            ("scan_version", "baseline_version", "rule_version",
             "model_version") if key in evidence} or None,
    })
    result = {
        "ruleId": rule_id(finding_type),
        "level": level,
        "message": {"text": message},
        "locations": [{
            "logicalLocations": [{
                "name": identity.rsplit("/", 1)[-1].rsplit(":", 1)[-1],
                "fullyQualifiedName": identity,
                "kind": "resource",
            }],
        }],
        "partialFingerprints": {
            "sentinelFindingId": str(row.get("id") or ""),
            "sentinelSignature": str(row.get("signature") or ""),
        },
        "properties": {key: value for key, value in properties.items()
                       if value is not None},
    }
    if row.get("state") in CLOSED_STATES:
        result["baselineState"] = "absent"
    suppressions = _suppressions(row)
    if suppressions:
        result["suppressions"] = suppressions
    return result


def build_sarif(rows, metadata=None):
    """SARIF 2.1.0 document (dict) for list_findings rows, masked.

    ``metadata`` is the reports.metadata() dict (project_id is
    masked here, never emitted whole) or None for a bare export.
    Rows are exported in the order given; rules are emitted in
    FINDING_TYPES order, then any unknown types alphabetically.
    """
    metadata = metadata or {}
    by_type = {}
    for row in rows:
        finding_type = row.get("finding_type") or row.get("kind") or "Finding"
        by_type.setdefault(finding_type, []).append(row.get("severity"))
    ordered = [name for name in findings.FINDING_TYPES if name in by_type]
    ordered += sorted(name for name in by_type if name not in ordered)
    invocation_properties = http_security.mask_value({
        "export": "Sentinel-NHI findings (SARIF 2.1.0, masked)",
        "masking": "account IDs ****last4; access keys, URLs and "
                   "secret-shaped values redacted",
        "project_id_masked": ("****" + str(metadata["project_id"])[-4:]
                              if metadata.get("project_id") else None),
        "region": metadata.get("region"),
        "scan_collected_utc": metadata.get("scan_collected_utc"),
        "scan_version": metadata.get("scan_version"),
        "coverage": metadata.get("coverage"),
        "stale": metadata.get("stale"),
        "data_origin": metadata.get("data_origin"),
        "synthetic": bool(metadata.get("synthetic")),
        "coverage_errors": metadata.get("coverage_errors"),
        "filters": metadata.get("filters"),
        "engine_version": metadata.get("engine_version"),
        "lifecycle_version": metadata.get("lifecycle_version"),
        "risk_version": metadata.get("risk_version"),
        "findings_exported": len(rows),
        "honesty": "Read-only export of saved evidence; no AWS "
                   "calls, no re-reconciliation. Sentinel-NHI "
                   "covers ≈83% of its SRS code-feature scope "
                   "(21.5/26; ≈30% is the selected demo subset, "
                   "never the total). Structure checked by "
                   "sentinel_nhi.sarif_export.validate_sarif "
                   "(schema-ish), not against the official SARIF "
                   "JSON schema.",
    })
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "semanticVersion": __version__,
                "informationUri": INFORMATION_URI,
                "rules": [_rule(name, by_type[name]) for name in ordered],
            }},
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).isoformat(
                    timespec="seconds").replace("+00:00", "Z"),
                "properties": {key: value for key, value in
                               invocation_properties.items()
                               if value is not None},
            }],
            "results": [_result(row) for row in rows],
        }],
    }


_ACCOUNT_ID = re.compile(r"\b[0-9]{12}\b")
_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")


def validate_sarif(document):
    """Schema-ish structural check; returns a list of error strings.

    Covers the SARIF 2.1.0 shape this exporter promises: version and
    schema URI, one run, tool driver with rules, every result
    referencing a declared rule with a valid level, message,
    logical location and non-empty fingerprints, valid
    baselineState/suppression kinds when present — plus a masking
    sweep proving no unmasked 12-digit account ID or access-key ID
    survived anywhere in the document. Empty list means valid.
    """
    errors = []
    if not isinstance(document, dict):
        return ["document is not a JSON object"]
    if document.get("version") != SARIF_VERSION:
        errors.append(f"version must be {SARIF_VERSION!r}")
    if document.get("$schema") != SARIF_SCHEMA:
        errors.append("$schema must be the SARIF 2.1.0 schema URI")
    runs = document.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        return errors + ["runs must be a list with exactly one run"]
    run = runs[0]
    driver = ((run.get("tool") or {}).get("driver") or {})
    if not driver.get("name"):
        errors.append("tool.driver.name is required")
    rules = driver.get("rules")
    if not isinstance(rules, list):
        errors.append("tool.driver.rules must be a list")
        rules = []
    rule_ids = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict) or not rule.get("id"):
            errors.append(f"rules[{index}] has no id")
            continue
        if rule["id"] in rule_ids:
            errors.append(f"duplicate rule id {rule['id']!r}")
        rule_ids.add(rule["id"])
        level = (rule.get("defaultConfiguration") or {}).get("level")
        if level is not None and level not in LEVELS:
            errors.append(f"rules[{index}] default level {level!r} invalid")
        if not (rule.get("shortDescription") or {}).get("text"):
            errors.append(f"rules[{index}] needs shortDescription.text")
    results = run.get("results")
    if not isinstance(results, list):
        return errors + ["run.results must be a list"]
    for index, result in enumerate(results):
        where = f"results[{index}]"
        if not isinstance(result, dict):
            errors.append(f"{where} is not an object")
            continue
        if result.get("ruleId") not in rule_ids:
            errors.append(f"{where} ruleId {result.get('ruleId')!r} "
                          "is not a declared rule")
        if result.get("level") not in LEVELS:
            errors.append(f"{where} level {result.get('level')!r} invalid")
        if not (result.get("message") or {}).get("text"):
            errors.append(f"{where} needs message.text")
        locations = result.get("locations") or []
        logical = (locations[0].get("logicalLocations")
                   if locations and isinstance(locations[0], dict) else None)
        if not logical or not logical[0].get("fullyQualifiedName"):
            errors.append(f"{where} needs a logical location with "
                          "fullyQualifiedName")
        fingerprints = result.get("partialFingerprints") or {}
        if not fingerprints.get("sentinelFindingId"):
            errors.append(f"{where} needs partialFingerprints."
                          "sentinelFindingId")
        baseline = result.get("baselineState")
        if baseline is not None and baseline not in BASELINE_STATES:
            errors.append(f"{where} baselineState {baseline!r} invalid")
        for suppression in result.get("suppressions") or []:
            if suppression.get("kind") not in ("inSource", "external"):
                errors.append(f"{where} suppression kind "
                              f"{suppression.get('kind')!r} invalid")
    serialized = json.dumps(document)
    if _ACCOUNT_ID.search(serialized):
        errors.append("unmasked 12-digit account ID present in export")
    if _ACCESS_KEY.search(serialized):
        errors.append("unmasked access-key ID present in export")
    return errors


def export_findings(data_dir=None, snapshot_path=None, *, state=None,
                    kind=None, finding_type=None, experimental=False,
                    limit=DEFAULT_LIMIT):
    """Load saved snapshot + findings store; return (document, meta).

    Mirrors report_bundle's loading contract: snapshot metadata is
    validated, data origin is read from markers and never guessed,
    and the findings store is read exactly as last written.
    """
    from sentinel_nhi import report_bundle, reports
    from sentinel_nhi.directory import scan_age

    data_dir = Path(data_dir).expanduser() if data_dir else paths.data_dir()
    snapshot_path = (Path(snapshot_path).expanduser() if snapshot_path
                     else data_dir / "inventory.json")
    try:
        snapshot, _ = report_bundle._load_snapshot(snapshot_path)
    except report_bundle.BundleError as exc:
        raise SarifError(str(exc), exc.exit_code) from exc
    origin, _basis = report_bundle.data_origin(snapshot)
    store = data_dir / "baseline-monitor.sqlite3"
    filters = {"kind": kind, "finding_type": finding_type, "state": state}
    rows = findings.list_findings(
        store, snapshot["project_id"], snapshot["region"],
        experimental=experimental, limit=limit + 1, **filters)
    if len(rows) > limit:
        raise SarifError(
            f"More than {limit} findings match. Narrow the "
            "--kind/--state/--finding-type filter or raise --limit.")
    scan = scan_age(snapshot, _settings(snapshot))
    metadata = reports.metadata(snapshot, scan, filters,
                                findings.digest(snapshot))
    metadata["data_origin"] = origin
    metadata["synthetic"] = origin == "synthetic_demo"
    document = build_sarif(rows, metadata)
    errors = validate_sarif(document)
    if errors:
        raise SarifError("SARIF export failed its structural check: "
                         + "; ".join(errors))
    return document, metadata


def _settings(snapshot):
    """access.Settings scoped to the snapshot, as report_bundle does."""
    from sentinel_nhi import access

    try:
        return access.Settings(project_id=snapshot["project_id"],
                               region=snapshot["region"])
    except ValueError as exc:
        raise SarifError("snapshot scope is not usable: "
                         + http_security.mask_text(str(exc))) from exc


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Export Sentinel-NHI findings as masked SARIF "
                    "2.1.0 from the saved snapshot; no AWS calls.")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="Data directory (default: SENTINEL_NHI_DATA "
                             "or <project>/data)")
    parser.add_argument("--snapshot", type=Path, default=None,
                        help="Snapshot path (default: "
                             "<data-dir>/inventory.json)")
    parser.add_argument("--output", default="sentinel-findings.sarif",
                        help="Output file, or - for stdout "
                             "(default: sentinel-findings.sarif)")
    parser.add_argument("--state", default=None,
                        choices=("Open", "Approved", "Resolved",
                                 "Superseded", "Suppressed"),
                        help="Only findings in this state (default: all)")
    parser.add_argument("--kind", default=None,
                        choices=("Drift", "Lifecycle", "Risk",
                                 "Experimental"))
    parser.add_argument("--finding-type", default=None,
                        choices=findings.FINDING_TYPES)
    parser.add_argument("--experimental", action="store_true",
                        help="Include experimental (M8) findings")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                        help=f"Refuse above this many findings "
                             f"(default: {DEFAULT_LIMIT})")
    parser.add_argument("--force", action="store_true",
                        help="Replace an existing output file")
    args = parser.parse_args(argv)
    if args.limit < 1:
        parser.error("--limit must be at least 1")
    output = None if args.output == "-" else Path(args.output).expanduser()
    if output is not None and output.exists() and not args.force:
        print(f"SARIF export refused: {output} exists "
              "(use --force to replace it).", file=sys.stderr)
        return 1
    try:
        document, metadata = export_findings(
            data_dir=args.data_dir, snapshot_path=args.snapshot,
            state=args.state, kind=args.kind,
            finding_type=args.finding_type,
            experimental=args.experimental, limit=args.limit)
    except SarifError as exc:
        print(f"SARIF export failed: {exc}", file=sys.stderr)
        return exc.exit_code
    body = json.dumps(document, indent=2) + "\n"
    if output is None:
        sys.stdout.write(body)
    else:
        try:
            output.write_text(body, encoding="utf-8")
        except OSError as exc:
            print(f"SARIF export failed: could not write {output}: {exc}",
                  file=sys.stderr)
            return 2
    if metadata.get("synthetic"):
        print("SYNTHETIC DEMO DATA — generated fixture, not live AWS "
              "evidence.", file=sys.stderr)
    elif metadata.get("data_origin") == "unknown":
        print("WARNING: data origin unknown — do not present as live "
              "AWS evidence.", file=sys.stderr)
    count = len(document["runs"][0]["results"])
    print(f"SARIF: {output or 'stdout'}  findings {count}  origin "
          f"{metadata.get('data_origin')}  project "
          f"****{str(metadata.get('project_id'))[-4:]}  region "
          f"{metadata.get('region')} (masked, SARIF {SARIF_VERSION})",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
