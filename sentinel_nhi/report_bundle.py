"""Audit report export bundle: one command, reviewable evidence out.

    python -m sentinel_nhi.report_bundle [--data-dir DIR]
        [--snapshot PATH] [--output-dir DIR] [--name NAME]
        [--zip] [--force]

Reads the saved inventory snapshot (default ``<data-dir>/inventory.json``)
plus the findings/activity stores in the data directory and writes a
bundle directory containing:

- ``report.pdf`` — executive summary first page(s) (findings by
  severity, top risks, candidate policy summary, next steps checklist
  and honesty limits) followed by the findings report with an
  inventory summary header (``sentinel_nhi.reports.findings_pdf``);
- ``inventory.csv`` — one row per identity with lifecycle state,
  provisional flag and bounds-first risk presentation
  (``reports.csv_report`` + ``reports.inventory_rows``);
- ``findings.csv`` — one row per stored finding (type, severity,
  state, masked identity, evidence summary and limits, triage
  status/owner/due date and SLA overdue flag); the executive summary
  carries a Triage and SLA section (status counts, overdue findings,
  unassigned actives) mirrored in the manifest;
- ``evidence-manifest.json`` — provenance and integrity record:
  generation time, snapshot collection time/status/region, masked
  account (``****last4``), data origin, identity/finding counts,
  coverage summary (including recorded activity-coverage windows when
  present), engine/lifecycle/risk versions, SHA-256 + size of every
  other bundle file, and the honesty notes that bound what the bundle
  proves.

The exporter makes no AWS calls and does not re-reconcile findings: it
exports the snapshot and stores exactly as last saved, and says so in
the manifest. Candidate policy documents are not part of the bundle
(they are exported per identity from the dashboard after human
review); the executive summary and manifest carry only a read-only
candidate summary (drafts, removed actions, validation status)
recomputed from the saved evidence, so drafts stay ``Unverified``
unless a saved in-scope validation report records a stronger status.

Data origin is derived from snapshot metadata only, never guessed:
``synthetic_demo`` when the snapshot carries the synthetic markers,
``live`` when it carries the ``live_scan`` marker written by
``sentinel_nhi.discovery.scan`` after its STS account-match gate, and
``unknown`` when the markers are absent or conflicting — an unknown
bundle must not be presented as live evidence. The full 12-digit
account ID never appears in the bundle: account IDs in metadata, ARNs
and evidence text are masked to ``****last4`` before rendering.

An existing bundle directory (or zip) is refused unless ``--force``
is given; the replacement is built in a staging directory first, so a
failed export leaves the previous bundle intact. Output inside the
data directory is refused, so a bundle can never pollute (or, with
``--force``, delete) the evidence stores it was built from.

Exit codes: 0 success, 1 refused (existing bundle without ``--force``)
or verification failed, 2 usage or I/O error (missing/invalid
snapshot, unsafe name, output inside the data directory, ...).
Manifest hashes prove the bundle files were not altered after export;
they are not a signature.

Verify a downloaded bundle (directory or ``.zip``) against its
manifest, and optionally against an external ``sha256sum``-format
file that also covers the manifest itself (a manifest cannot carry
its own hash, so consistent tampering of a file *and* its manifest
entry is only caught by that external checksum file, kept or sent
separately from the bundle)::

    python -m sentinel_nhi.report_bundle verify <bundle-dir-or.zip>
        [--sha256sums FILE] [--json]
    python -m sentinel_nhi.report_bundle checksums <bundle-dir-or.zip>
        [--output FILE]   # sha256sum lines for all four bundle files

The legacy create invocation (no subcommand) is unchanged; ``create``
is accepted as an explicit alias.
"""

import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import sys
import tempfile
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sentinel_nhi import access, findings, paths, reports
from sentinel_nhi.activity import coverage_summary
from sentinel_nhi.candidate_validation import (LAB_REPORT_NAME, VALIDATION_STORE_NAME,
    load_validation_store, policy_hash, validation_status)
from sentinel_nhi.directory import directory_rows, scan_age
from sentinel_nhi.engine import ENGINE_VERSION
from sentinel_nhi.lifecycle import RULE_VERSION
from sentinel_nhi.recommendation import live_readiness
from sentinel_nhi.risk import MODEL_VERSION

BUNDLE_FORMAT_VERSION = 1
MANIFEST_NAME = "evidence-manifest.json"
BUNDLE_FILES = ("report.pdf", "inventory.csv", "findings.csv", MANIFEST_NAME)
FINDINGS_LIMIT = 10000
_ACCOUNT_ID = re.compile(r"\b[0-9]{12}\b")
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
FINDING_FIELDS = (
    "id", "finding_type", "kind", "severity", "state", "identity",
    "first_seen", "last_seen", "summary", "uncertainty",
    "delivery_state", "attempts", "suppressed_until",
    "triage_status", "triage_owner", "triage_due_date", "sla_days",
    "sla_overdue", "triage_updated_by", "triage_updated_at",
)


class BundleError(Exception):
    """A report-bundle failure with a process exit code."""

    def __init__(self, message, exit_code=2):
        super().__init__(message)
        self.exit_code = exit_code


def mask_text(value):
    """Mask every standalone 12-digit account ID to ``****last4``."""
    return _ACCOUNT_ID.sub(lambda match: "****" + match.group()[-4:], value)


def mask_value(value):
    """Recursively mask account IDs in strings (keys included)."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {mask_text(key) if isinstance(key, str) else key: mask_value(item)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_value(item) for item in value]
    return value


def masked_project(project_id):
    return "****" + str(project_id)[-4:]


def data_origin(snapshot):
    """(label, basis) for the snapshot origin; never guessed.

    ``live`` requires the explicit marker the discovery scan stamps
    after verifying the account; a snapshot with no markers (for
    example one saved before that stamping existed) is ``unknown``,
    however live it may look.
    """
    origin = snapshot.get("data_origin")
    synthetic = snapshot.get("synthetic")
    if origin == "synthetic_demo" and synthetic is not False:
        return "synthetic_demo", "snapshot metadata data_origin=synthetic_demo"
    if synthetic is True and origin in (None, "synthetic_demo"):
        return "synthetic_demo", "snapshot metadata synthetic=true"
    if origin in ("live", "live_scan") and synthetic is not True:
        return "live", f"snapshot metadata data_origin={origin} (stamped by discovery scan)"
    if origin is None and synthetic is None:
        return "unknown", "snapshot carries no data_origin/synthetic markers"
    return "unknown", (f"conflicting or unrecognized origin markers "
                       f"(data_origin={origin!r}, synthetic={synthetic!r})")


def _counter(values):
    return dict(sorted(Counter(values).items()))


def _load_snapshot(snapshot_path):
    if not snapshot_path.is_file():
        raise BundleError(f"snapshot not found: {snapshot_path} "
                          "(run discovery or seed the demo first)")
    try:
        raw = snapshot_path.read_bytes()
        snapshot = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise BundleError(f"snapshot is not readable JSON: {snapshot_path}: {exc}") from exc
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("identities"), list):
        raise BundleError("snapshot must be a JSON object with an identities list")
    project_id = snapshot.get("project_id")
    if not isinstance(project_id, str) or not re.fullmatch(r"[0-9]{12}", project_id):
        raise BundleError("snapshot project_id is not a 12-digit account ID; refusing to export")
    if not isinstance(snapshot.get("region"), str) or not snapshot["region"]:
        raise BundleError("snapshot region is missing; refusing to export")
    try:
        datetime.fromisoformat(str(snapshot["collected_at"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise BundleError("snapshot collected_at is missing or not an ISO timestamp") from exc
    if not isinstance(snapshot.get("collection_status"), str):
        raise BundleError("snapshot collection_status is missing; refusing to export")
    return snapshot, hashlib.sha256(raw).hexdigest()


def _identity_counts(snapshot, rows):
    by_type = Counter()
    for identity in snapshot["identities"]:
        types = identity.get("types") or []
        if types:
            by_type.update(types)
        else:
            by_type["unclassified"] += 1
    lifecycle_states, risk_bands = [], []
    provisional = 0
    for row in rows:
        lifecycle = row.get("lifecycle") or {}
        lifecycle_states.append(lifecycle.get("state") or "not_assessed")
        provisional += bool(lifecycle.get("provisional"))
        risk = row.get("risk") or {}
        risk_bands.append((risk.get("display_band") or risk.get("band") or "Uncertain")
                          if risk else "Unavailable")
    return {
        "total": len(snapshot["identities"]),
        "by_kind": _counter(str(identity.get("kind") or "unknown")
                            for identity in snapshot["identities"]),
        "by_type": dict(sorted(by_type.items())),
        "by_classification": _counter(str(identity.get("classification") or "unknown")
                                      for identity in snapshot["identities"]),
        "by_lifecycle_state": _counter(lifecycle_states),
        "provisional": provisional,
        "by_risk_band": _counter(risk_bands),
    }


def _finding_counts(rows):
    return {
        "total": len(rows),
        "by_type": _counter(str(row.get("finding_type") or row.get("kind") or "unknown")
                            for row in rows),
        "by_kind": _counter(str(row.get("kind") or "unknown") for row in rows),
        "by_severity": _counter(str(row.get("severity") or "unknown") for row in rows),
        "by_state": _counter(str(row.get("state") or "unknown") for row in rows),
    }


def _coverage(snapshot, activity_path):
    coverage = {
        "collection_status": snapshot["collection_status"],
        "errors": mask_value(snapshot.get("errors") or []),
        "error_count": len(snapshot.get("errors") or []),
        "coverage_statement": mask_text(str(snapshot.get("coverage") or "")) or None,
        "binding_coverage": {
            key: ((snapshot.get(key) or {}).get("status")
                  or (snapshot.get(key) or {}).get("listing_status"))
            for key in ("lambda_binding_coverage", "ecs_binding_coverage",
                        "ec2_binding_coverage", "schedule_coverage", "oidc_coverage")
            if isinstance(snapshot.get(key), dict)
        },
        "config_inventory_status": (snapshot.get("config_inventory") or {}).get("status")
        if isinstance(snapshot.get("config_inventory"), dict) else None,
        "declared_activity_coverage": mask_value(snapshot.get("activity_coverage"))
        if isinstance(snapshot.get("activity_coverage"), dict) else None,
    }
    if activity_path.is_file():
        try:
            coverage["activity_coverage_windows"] = coverage_summary(
                activity_path, scope=(snapshot["project_id"], snapshot["region"]))
        except (OSError, sqlite3.Error) as exc:
            coverage["activity_coverage_windows"] = {
                "status": "unavailable",
                "note": mask_text(f"activity store could not be read: {exc}"),
            }
    else:
        coverage["activity_coverage_windows"] = {
            "status": "absent",
            "note": "No activity evidence store exists in the data directory.",
        }
    return coverage


def _honesty_notes(origin, snapshot, scan, identity_counts, findings_store_present,
                   findings_truncated):
    notes = [
        "Read-only export of the saved snapshot and stores exactly as last "
        "written; the exporter made no AWS calls and did not re-reconcile "
        "findings, so findings reflect the last dashboard/scheduler refresh.",
        "Account IDs are masked to ****last4 throughout the bundle; the "
        "full account ID is deliberately not recorded.",
        "Sentinel-NHI covers ≈83% of its SRS code-feature scope "
        "(21.5/26, recomputed 2026-12-22; the stable "
        "demonstration scope is ≈30%, a selected subset, not the total); "
        "it is not a production or auto-remediation claim. SCPs/RCPs and "
        "session policies are outside the effective-permission set unless "
        "supplied to the evaluator.",
        "Candidate least-privilege policy documents are not included; "
        "only the executive-summary/manifest candidate summary (drafts, "
        "removed actions, validation status) is, and drafts remain "
        "human-reviewed, exported per identity.",
        "Manifest SHA-256 hashes prove the bundle files were not altered "
        "after export; they are not a signature.",
    ]
    if origin == "synthetic_demo":
        notes.insert(0, "SYNTHETIC DEMO DATA — generated fixture, not live "
                        "AWS evidence. Do not present this bundle as an audit "
                        "of a real account.")
    elif origin == "unknown":
        notes.insert(0, "Data origin is UNKNOWN: the snapshot carries no "
                        "(or conflicting) origin markers, so this bundle "
                        "must not be presented as live AWS evidence. Re-run "
                        "discovery (which stamps live_scan) and export again "
                        "for a live-labelled bundle.")
    else:
        notes.insert(0, "Live snapshot: origin marker was stamped by the "
                        "discovery scan after its STS account-match gate.")
    if snapshot["collection_status"] != "complete":
        notes.append(f"Collection status is {snapshot['collection_status']!r}, "
                     "not 'complete': the inventory may be incomplete and "
                     "absence of a finding is not evidence of absence.")
    if scan["stale"]:
        notes.append(f"The snapshot was already stale at export time "
                     f"(collected {snapshot['collected_at']}, age "
                     f"{scan['age_seconds']}s); re-scan before relying on it.")
    if identity_counts["provisional"]:
        notes.append(
            f"{identity_counts['provisional']} identit"
            f"{'y is' if identity_counts['provisional'] == 1 else 'ies are'} "
            "provisional (incomplete binding/schedule/activity evidence; "
            "see coverage_notes in inventory.csv). In particular a "
            "definitive Orphan requires complete recorded activity "
            "coverage union-covering the full required window, so "
            "provisional orphan candidates (Insufficient evidence) must "
            "not be reported as confirmed orphans.")
    if any(band != "Unavailable" for band in identity_counts["by_risk_band"]):
        notes.append(
            "Risk bands are bounds-first (possible bands and lower/upper "
            "bounds in inventory.csv) because point bands flip near "
            "thresholds under ±20% weight sensitivity. FR-20 history: "
            "br-09-v2 missed the point-band stability target (≤10% "
            "changing band; 25% worst scenario on the original cohort); "
            "br-09-v3 (predeclared reweighting, thresholds unchanged) "
            "measures 0% worst scenario on that cohort, while a wider "
            "64-profile cohort measures 12.5% worst scenario — both "
            "numbers are reported in the README.")
    if not findings_store_present:
        notes.append("No findings store (baseline-monitor.sqlite3) existed "
                     "in the data directory, so findings.csv/report.pdf "
                     "contain no findings; that is an absence of stored "
                     "findings, not a clean bill of health.")
    if findings_truncated:
        notes.append(f"Findings export hit the {FINDINGS_LIMIT}-row limit; "
                     "older findings may be missing from this bundle.")
    return notes


def _finding_rows(rows):
    for row in rows:
        evidence = row.get("evidence") or {}
        yield mask_value({
            "id": row.get("id"),
            "finding_type": row.get("finding_type") or row.get("kind"),
            "kind": row.get("kind"),
            "severity": row.get("severity"),
            "state": row.get("state"),
            "identity": row.get("identity"),
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
            "summary": evidence.get("summary"),
            "uncertainty": evidence.get("uncertainty"),
            "delivery_state": row.get("delivery_state"),
            "attempts": row.get("attempts") or 0,
            "suppressed_until": row.get("suppressed_until"),
            "triage_status": (row.get("triage") or {}).get("status"),
            "triage_owner": (row.get("triage") or {}).get("owner"),
            "triage_due_date": (row.get("triage") or {}).get("due_date"),
            "sla_days": (row.get("triage") or {}).get("sla_days"),
            "sla_overdue": (row.get("triage") or {}).get("overdue"),
            "triage_updated_by": (row.get("triage") or {}).get("updated_by"),
            "triage_updated_at": (row.get("triage") or {}).get("updated_at"),
        })


SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Uncertain", "Experimental")
_SEVERITY_RANK = {name: len(SEVERITY_ORDER) - index
                  for index, name in enumerate(SEVERITY_ORDER)}
_BAND_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Uncertain": 2,
              "Low": 1, "Unavailable": 0}
TOP_RISKS_LIMIT = 5
CANDIDATE_LIST_LIMIT = 10


def _ordered_severity_counts(rows):
    counts = Counter(str(row.get("severity") or "unknown") for row in rows)
    ordered = {name: counts.pop(name, 0) for name in SEVERITY_ORDER}
    ordered.update(sorted(counts.items()))
    return ordered


def _fmt_bound(value):
    return f"{value:.1f}" if isinstance(value, (int, float)) else "unavailable"


def _risk_band(row):
    risk = row.get("risk") or {}
    if not risk:
        return "Unavailable"
    return ((risk.get("presentation") or {}).get("display_band")
            or risk.get("display_band") or risk.get("band") or "Uncertain")


def _top_risks(rows, finding_rows):
    """Highest-severity/risk identities, deterministically ordered.

    Ranking: worst open-finding severity, then bounds-first risk band,
    then risk upper bound, then name/ARN. Resolved/superseded findings
    do not rank an identity; they remain in the severity counts.
    """
    open_by_identity = {}
    for row in finding_rows:
        if row.get("state") == "Open":
            open_by_identity.setdefault(row.get("identity"), []).append(row)
    ranked = []
    for row in rows:
        open_findings = sorted(
            open_by_identity.get(row.get("arn"), []),
            key=lambda item: (-_SEVERITY_RANK.get(str(item.get("severity")), 0),
                              str(item.get("finding_type") or item.get("kind") or ""),
                              str(item.get("id") or "")))
        band = _risk_band(row)
        possible = ((row.get("risk") or {}).get("presentation") or {}).get(
            "possible_bands") or (row.get("risk") or {}).get("possible_bands") or []
        if not open_findings and band not in ("Medium", "High", "Critical") \
                and not (band == "Uncertain" and {"High", "Critical"} & set(possible)):
            continue
        lifecycle = row.get("lifecycle") or {}
        risk = row.get("risk") or {}
        top = open_findings[0] if open_findings else None
        if top is not None:
            summary = str((top.get("evidence") or {}).get("summary") or "")
            finding_type = str(top.get("finding_type") or top.get("kind") or "Finding")
            if not summary or summary == finding_type:
                summary = str(lifecycle.get("reason") or summary or finding_type)
            reason = f"{top.get('severity')} {finding_type}: {summary}"
        else:
            reason = (f"No open finding; ranked on risk band {band} "
                      f"(possible bands {', '.join(possible) or band}).")
        ranked.append({
            "name": row.get("name"), "identity": row.get("arn"),
            "severity": top.get("severity") if top else None,
            "finding_type": (top.get("finding_type") or top.get("kind")) if top else None,
            "open_findings": len(open_findings),
            "risk_band": band,
            "risk_bounds": [risk.get("lower"), risk.get("upper")],
            "lifecycle": lifecycle.get("state"),
            "provisional": bool(lifecycle.get("provisional")),
            "reason": reason,
            "_sort": (-(_SEVERITY_RANK.get(str(top.get("severity")), 0) if top else 0),
                      -_BAND_RANK.get(band, 0),
                      -(risk.get("upper") if isinstance(risk.get("upper"), (int, float)) else -1),
                      str(row.get("name") or "").casefold(), str(row.get("arn") or "")),
        })
    ranked.sort(key=lambda item: item["_sort"])
    for item in ranked:
        del item["_sort"]
    return ranked


def _scoped_json(path, snapshot):
    """Saved JSON report only when its recorded scope matches the snapshot."""
    if not path.is_file():
        return None
    try:
        report = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(report, dict):
        return None
    project = report.get("project_id") or report.get("project")
    arn = report.get("role_arn") or report.get("identity_arn")
    if project is None and isinstance(arn, str) and len(arn.split(":")) > 4:
        project = arn.split(":")[4]
    if project not in (None, snapshot["project_id"]):
        return None
    if report.get("region") not in (None, snapshot["region"]):
        return None
    return report


def _candidate_summary(snapshot, rows, data_dir, activity_path):
    """Per-identity candidate draft summary from the saved evidence.

    Drafts are recomputed read-only from the snapshot/activity store
    exactly as the dashboard readiness view does (``live_readiness``,
    anchored at the snapshot collection time for determinism); no AWS
    calls are made, so a draft's validation status is ``Unverified``
    unless a saved, in-scope candidate-validation report for that same
    identity records a stronger status.
    """
    trail_config = _scoped_json(data_dir / "trail-monitor-config.json", snapshot) or {}
    seeded = _scoped_json(data_dir / LAB_REPORT_NAME, snapshot)
    saved_validations = load_validation_store(data_dir / VALIDATION_STORE_NAME)
    collected = datetime.fromisoformat(str(snapshot["collected_at"]))
    if collected.tzinfo is None:
        collected = collected.replace(tzinfo=timezone.utc)
    identities = {row.get("arn"): row for row in snapshot["identities"]}
    items = []
    for row in sorted(rows, key=lambda item: (str(item.get("name") or "").casefold(),
                                              str(item.get("arn") or ""))):
        identity = identities.get(row.get("arn"))
        item = {"name": row.get("name"), "identity": row.get("arn"),
                "status": "Not assessed", "validation_status": "Not assessed",
                "removed": [], "reasons": []}
        if identity is None or not identity.get("types") or not row.get("lifecycle"):
            item["reasons"] = ["No lifecycle assessment in the saved snapshot."]
            items.append(item)
            continue
        try:
            readiness = live_readiness(identity, snapshot, row["lifecycle"],
                                       activity_path, trail_config, now=collected)
        except (KeyError, TypeError, ValueError) as exc:
            item.update(status="Unavailable", validation_status="Unavailable",
                        reasons=[f"Candidate readiness could not be assessed: {exc}"])
            items.append(item)
            continue
        draft = readiness.get("draft") or {}
        removed = sorted({(str(entry.get("action")), str(entry.get("resource")))
                          for entry in draft.get("removed") or []
                          if isinstance(entry, dict)})
        item["removed"] = [{"action": action, "resource": resource}
                           for action, resource in removed]
        item["reasons"] = [str(reason) for reason in readiness.get("reasons") or []]
        item["status"] = str(readiness.get("status") or "Unavailable")
        item["validation_status"] = item["status"]
        if draft:
            # Surface a saved validation only for the exact identity
            # AND the exact draft policy (hash match): a result for a
            # different candidate must never upgrade this draft.
            try:
                draft_hash = policy_hash(draft.get("policy"))
            except (TypeError, ValueError):
                draft_hash = None
            if draft_hash:
                item["policy_sha256"] = draft_hash
            saved = saved_validations.get(row.get("arn"))
            candidates_saved = []
            if saved is not None:
                candidates_saved.append(
                    (saved.get("report") or {}, saved,
                     f"saved {VALIDATION_STORE_NAME}"))
            if seeded is not None and seeded.get("identity_arn") == row.get("arn"):
                candidates_saved.append(
                    (seeded, seeded, f"saved {LAB_REPORT_NAME} (in scope)"))
            for saved_report, record, source in candidates_saved:
                if record.get("project_id") not in (None, snapshot["project_id"]) \
                        or record.get("region") not in (None, snapshot["region"]):
                    continue
                if draft_hash is None \
                        or saved_report.get("policy_sha256") != draft_hash:
                    continue
                try:
                    item["validation_status"] = validation_status(saved_report)
                except (KeyError, TypeError, ValueError):
                    continue  # keep the honest Unverified draft status
                item["validation_source"] = source
                if record.get("validated_at"):
                    item["validated_at"] = record["validated_at"]
                break
        items.append(item)
    drafts = [item for item in items if item["removed"]]
    return {
        "drafts": len(drafts),
        "ineligible": sum(item["status"] == "Ineligible" for item in items),
        "unavailable_or_not_assessed": sum(
            item["status"] in ("Unavailable", "Not assessed") for item in items),
        "removed_action_pairs": sum(len(item["removed"]) for item in drafts),
        "removed_actions": _counter(entry["action"] for item in drafts
                                    for entry in item["removed"]),
        "validation_statuses": _counter(item["validation_status"] for item in items),
        "items": items,
    }


def _next_steps(origin, snapshot, scan, identity_counts, finding_counts,
                top_risks, candidates, triage=None):
    steps = []
    by_type = finding_counts["by_type"]
    severe = sum(finding_counts["by_severity"].get(name, 0)
                 for name in ("Critical", "High"))
    if triage and triage["overdue"]:
        steps.append(f"[ ] Clear the {triage['overdue']} SLA-overdue finding(s) "
                     "first (Triage and SLA above; owners/due dates in findings.csv).")
    if triage and triage["unassigned_active"]:
        steps.append(f"[ ] Assign an owner to the {triage['unassigned_active']} "
                     "active finding(s) with no triage owner.")
    if severe:
        steps.append(f"[ ] Review the {severe} Critical/High stored finding(s) "
                     "first (Top risks above; detail in findings.csv).")
    if by_type.get("Grant drift"):
        steps.append("[ ] Confirm each Grant drift against the approved baseline: "
                     "re-approve intended grants or remove unintended ones.")
    if by_type.get("Orphan") or by_type.get("Unbound-active"):
        steps.append("[ ] Verify bindings and recent use for Orphan/Unbound-active "
                     "identities with their owners before any deprovisioning.")
    if identity_counts["provisional"]:
        steps.append(f"[ ] Close the coverage gaps behind the "
                     f"{identity_counts['provisional']} provisional identit"
                     f"{'y' if identity_counts['provisional'] == 1 else 'ies'} "
                     "before treating any provisional orphan as confirmed.")
    if by_type.get("Unrotated key"):
        steps.append("[ ] Rotate or deactivate access keys flagged Unrotated key "
                     "(active keys at least 90 days old).")
    if candidates["drafts"]:
        steps.append(f"[ ] Human-review the {candidates['drafts']} candidate "
                     "policy draft(s) and validate (syntax, AWS validation, "
                     "simulation, replay) before applying any of them; this "
                     "export applied nothing.")
    if snapshot["collection_status"] != "complete" or scan["stale"]:
        steps.append("[ ] Re-scan: the saved snapshot is "
                     + ("stale" if scan["stale"] else "not a complete collection")
                     + ", so absence of a finding is not evidence of absence.")
    if origin == "synthetic_demo":
        steps.append("[ ] Do not present this synthetic demo bundle as a real "
                     "account audit; re-run discovery on the target account "
                     "for live evidence.")
    elif origin == "unknown":
        steps.append("[ ] Re-run discovery (which stamps live_scan) and export "
                     "again before presenting this as live evidence.")
    if not steps:
        steps.append("[ ] No open action is implied by the saved findings; "
                     "confirm coverage is complete before treating that as "
                     "a clean result.")
    steps.append("[ ] After remediation, re-scan, refresh findings and export "
                 "a new bundle; compare severity counts and hashes.")
    return steps


def _honesty_limits(origin, origin_basis, snapshot, scan, identity_counts):
    if origin == "synthetic_demo":
        origin_line = ("Origin: SYNTHETIC DEMO DATA (synthetic_demo) - generated "
                       "fixture, not live AWS evidence. Do not present this "
                       "bundle as an audit of a real account.")
    elif origin == "live":
        origin_line = ("Origin: live - the snapshot carries the live_scan stamp "
                       "written by the discovery scan after its STS "
                       "account-match gate.")
    else:
        origin_line = ("Origin: UNKNOWN - the snapshot carries no (or "
                       "conflicting) origin markers, so this bundle must not "
                       "be presented as live AWS evidence.")
    lines = [
        origin_line,
        f"Origin basis: {origin_basis}. Origin is read from snapshot metadata "
        "only and is never guessed.",
        f"Coverage scope: collection status {snapshot['collection_status']!r}, "
        f"{identity_counts['total']} identities, "
        f"{len(snapshot.get('errors') or [])} recorded collection error(s)"
        + ("; snapshot was stale at export." if scan["stale"] else "."),
    ]
    coverage = mask_text(str(snapshot.get("coverage") or "")).strip()
    if coverage:
        lines.append(f"Recorded coverage statement: {coverage}")
    lines += [
        "Sentinel-NHI covers ~83% of its SRS code-feature scope (21.5/26, "
        "recomputed 2026-12-22); the stable demonstration scope is ~30%, a "
        "selected subset, not the total. It is not a production or "
        "auto-remediation claim.",
        "FR-20 history disclosed: under br-09-v2 the point-band risk "
        "stability target (at most 10% of profiles changing band under "
        "+/-20% weight sensitivity) was missed (25% worst scenario on the "
        "original cohort). br-09-v3 reweights toward exploitable factors "
        "under a predeclared protocol (thresholds unchanged) and measures "
        "0% worst scenario on that cohort; a wider 64-profile cohort "
        "measures 12.5% worst scenario. Risk is still presented "
        "bounds-first (possible bands and lower/upper bounds).",
        "Provisional orphans are not confirmed orphans: a definitive Orphan "
        "requires complete recorded activity coverage union-covering the "
        "full required window; provisional candidates (Insufficient "
        f"evidence) must not be reported as confirmed. Provisional "
        f"identities in this snapshot: {identity_counts['provisional']}.",
        "SCPs/RCPs and session policies are outside the "
        "effective-permission set unless supplied to the evaluator, so "
        "grants they would deny can still appear as allowed here.",
        "Read-only export of the saved snapshot and stores exactly as last "
        "written: the exporter made no AWS calls, applied no candidate "
        "policy and did not re-reconcile findings. Candidate policy "
        "documents are not in the bundle; only the summary above is.",
        "Account IDs are masked to ****last4 throughout the bundle; the "
        "full account ID is deliberately not recorded.",
    ]
    return lines


def _executive_summary(origin, origin_basis, snapshot, scan, identity_counts,
                       finding_counts, rows, finding_rows, candidates):
    """(sections, manifest record) for the report.pdf first page(s)."""
    severity = _ordered_severity_counts(finding_rows)
    open_total = finding_counts["by_state"].get("Open", 0)
    top_risks = _top_risks(rows, finding_rows)
    triage = findings.triage_summary(finding_rows)
    steps = _next_steps(origin, snapshot, scan, identity_counts,
                        finding_counts, top_risks, candidates, triage)
    origin_label = {"synthetic_demo": "SYNTHETIC DEMO DATA - synthetic_demo",
                    "live": "live (live_scan stamp)",
                    "unknown": "UNKNOWN - not live evidence"}[origin]
    header = [
        f"AWS project {masked_project(snapshot['project_id'])} / {snapshot['region']}",
        f"Data origin / {origin_label}",
        f"Saved scan {snapshot['collected_at']} / "
        f"{snapshot['collection_status']} coverage"
        + (" / Stale at export" if scan["stale"] else ""),
        f"Identities / {identity_counts['total']}   "
        f"Stored findings / {finding_counts['total']} (Open {open_total})",
    ]
    severity_lines = [
        "; ".join(f"{name}: {count}" for name, count in severity.items()),
        "Counts cover all stored findings in the bundle (every state); "
        "by state: " + (", ".join(f"{key} {value}" for key, value in
                                  finding_counts["by_state"].items()) or "none")
        + "; by type: " + (", ".join(f"{key} {value}" for key, value in
                                     finding_counts["by_type"].items()) or "none")
        + ".",
    ]
    if finding_counts["total"] == 0:
        severity_lines.append(
            "No stored findings were exported. That is an absence of stored "
            "findings, not a clean bill of health (see Honesty limits).")
    if top_risks:
        risk_lines = []
        for index, item in enumerate(top_risks[:TOP_RISKS_LIMIT], 1):
            lower, upper = item["risk_bounds"]
            risk_lines.append(
                f"{index}. {item['name']} ({item['identity']}) - "
                f"risk {item['risk_band']} (bounds {_fmt_bound(lower)} to "
                f"{_fmt_bound(upper)}), lifecycle {item['lifecycle'] or 'not assessed'}"
                + (", provisional" if item["provisional"] else "")
                + f", {item['open_findings']} open finding(s). "
                f"Reason: {item['reason']}")
        if len(top_risks) > TOP_RISKS_LIMIT:
            risk_lines.append(
                f"+{len(top_risks) - TOP_RISKS_LIMIT} more ranked identities in evidence-manifest.json (executive_summary.top_risks).")
    else:
        risk_lines = ["No open findings and no identity at Medium or higher "
                      "risk band in the saved evidence."]
    drafts = sorted((item for item in candidates["items"] if item["removed"]),
                    key=lambda item: (-len(item["removed"]),
                                      str(item["name"] or "").casefold(),
                                      str(item["identity"] or "")))
    candidate_lines = [
        f"Candidate drafts: {candidates['drafts']} of {len(candidates['items'])} "
        f"identities; removed action/resource pairs: "
        f"{candidates['removed_action_pairs']}; ineligible: "
        f"{candidates['ineligible']}; unavailable/not assessed: "
        f"{candidates['unavailable_or_not_assessed']}.",
        "Removed actions: " + (", ".join(
            f"{action} x{count}" for action, count in
            candidates["removed_actions"].items()) or "none") + ".",
        "Validation statuses: " + ", ".join(
            f"{status} {count}" for status, count in
            candidates["validation_statuses"].items()) + ". Drafts are "
        "Unverified unless a saved in-scope validation report says "
        "otherwise; the exporter ran no AWS validation.",
    ]
    for item in drafts[:CANDIDATE_LIST_LIMIT]:
        removed = "; ".join(f"{entry['action']} on {entry['resource']}"
                            for entry in item["removed"])
        source_note = ""
        if item.get("validation_source"):
            source_note = f" ({item['validation_source']}" + (
                f", {item['validated_at']}" if item.get("validated_at") else "") + ")"
        candidate_lines.append(
            f"- {item['name']} ({item['identity']}): draft removes {removed}; "
            f"validation status: {item['validation_status']}{source_note}.")
    if len(drafts) > CANDIDATE_LIST_LIMIT:
        candidate_lines.append(
            f"+{len(drafts) - CANDIDATE_LIST_LIMIT} more draft(s) in "
            "evidence-manifest.json (executive_summary.candidates).")
    if not drafts:
        candidate_lines.append(
            "No candidate draft is supported by the saved evidence; see "
            "per-identity reasons in evidence-manifest.json "
            "(executive_summary.candidates).")
    triage_lines = [
        "By triage status (open/suppressed findings only): "
        + ", ".join(f"{status} {count}" for status, count in triage["by_status"].items())
        + f". Active {triage['active']}; SLA overdue {triage['overdue']}; "
        f"due within 7 days {triage['due_within_7_days']}; "
        f"active with no owner {triage['unassigned_active']}.",
        "SLA defaults from first observed: "
        + ", ".join(f"{name} {days}d" for name, days
                    in triage["sla_days_by_severity"].items())
        + "; an explicit owner/due date set in triage wins. Triage "
        "tracks the human response only — a resolved/accepted-risk "
        "triage status does not prove the condition is gone; the "
        "scanner state in findings.csv decides that.",
    ]
    for item in triage["overdue_findings"][:TOP_RISKS_LIMIT]:
        triage_lines.append(
            f"- OVERDUE {item['days_overdue']}d: {item['finding_type']} / "
            f"{item['severity']} / {item['identity']} - status {item['status']}, "
            f"owner {item['owner'] or 'unassigned'}, due {item['due_date']}.")
    if triage["overdue"] > TOP_RISKS_LIMIT:
        triage_lines.append(
            f"+{triage['overdue'] - TOP_RISKS_LIMIT} more overdue finding(s) in "
            "evidence-manifest.json (executive_summary.triage.overdue_findings).")
    sections = [
        ("", header),
        ("Findings by severity", severity_lines),
        ("Triage and SLA", triage_lines),
        ("Top risks", risk_lines),
        ("Candidate policies", candidate_lines),
        ("Next steps checklist", steps),
        ("Honesty limits", _honesty_limits(origin, origin_basis, snapshot,
                                           scan, identity_counts)),
    ]
    record = {
        "findings_by_severity": severity,
        "open_findings": open_total,
        "triage": triage,
        "top_risks": top_risks,
        "candidates": candidates,
        "next_steps": steps,
    }
    return mask_value(sections), mask_value(record)



def _summary_lines(origin, identity_counts, finding_counts):
    def render(counts):
        return ", ".join(f"{key} {value}" for key, value in counts.items()) or "none"

    lines = [
        f"Data origin  /  {origin}",
        f"Identities  /  {identity_counts['total']} "
        f"({render(identity_counts['by_type'])})",
        f"Lifecycle  /  {render(identity_counts['by_lifecycle_state'])}"
        + (f"  /  {identity_counts['provisional']} provisional"
           if identity_counts["provisional"] else ""),
        f"Risk bands (bounds-first)  /  {render(identity_counts['by_risk_band'])}",
        f"Findings by severity  /  {render(finding_counts['by_severity'])}",
    ]
    if origin == "synthetic_demo":
        lines.append("SYNTHETIC DEMO DATA — generated fixture, not live AWS evidence.")
    elif origin == "unknown":
        lines.append("Origin unknown — do not present as live AWS evidence.")
    lines.append("Full counts, coverage and honesty notes: evidence-manifest.json")
    return lines


def default_name(snapshot, origin, now):
    return (f"sentinel-nhi-audit-{origin}-{snapshot['project_id'][-4:]}-"
            f"{now:%Y-%m-%d}")


def create_bundle(data_dir=None, snapshot_path=None, output_dir=None, name=None,
                  force=False, make_zip=False, now=None):
    """Build the bundle; return {bundle_dir, zip_path, manifest}."""
    data_dir = Path(data_dir).expanduser() if data_dir else paths.data_dir()
    snapshot_path = (Path(snapshot_path).expanduser() if snapshot_path
                     else data_dir / "inventory.json")
    output_dir = Path(output_dir).expanduser() if output_dir else Path.cwd()
    now = now or datetime.now(timezone.utc)

    snapshot, snapshot_sha256 = _load_snapshot(snapshot_path)
    origin, origin_basis = data_origin(snapshot)
    name = name or default_name(snapshot, origin, now)
    if not _SAFE_NAME.fullmatch(name) or name in (".", ".."):
        raise BundleError(f"unsafe bundle name {name!r}: use letters, digits, "
                          "'.', '_' or '-' as a single directory name")
    bundle_dir = output_dir / name
    zip_path = output_dir / f"{name}.zip" if make_zip else None

    resolved_data = data_dir.resolve()
    resolved_bundle = bundle_dir.resolve()
    if resolved_bundle == resolved_data or resolved_data in resolved_bundle.parents:
        raise BundleError("refusing to write the bundle inside the data "
                          f"directory ({data_dir}); choose --output-dir elsewhere")
    if resolved_bundle in resolved_data.parents:
        raise BundleError("refusing a bundle directory that contains the "
                          "data directory; --force would delete the evidence stores")
    if snapshot_path.resolve().is_relative_to(resolved_bundle):
        raise BundleError("refusing a bundle directory that contains the "
                          "snapshot file; --force would delete it")
    for target in (bundle_dir, zip_path):
        if target is not None and target.exists() and not force:
            raise BundleError(f"{target} already exists; pass --force to replace it",
                              exit_code=1)

    try:
        settings = access.Settings(project_id=snapshot["project_id"],
                                   region=snapshot["region"])
    except ValueError as exc:
        raise BundleError(f"snapshot scope is not usable: {mask_text(str(exc))}") from exc
    activity_path = data_dir / "activity.sqlite3"
    findings_store = data_dir / "baseline-monitor.sqlite3"
    try:
        _, rows = directory_rows(snapshot, settings, data_dir, activity_path)
        finding_rows = findings.list_findings(
            findings_store, snapshot["project_id"], snapshot["region"],
            limit=FINDINGS_LIMIT)
    except (KeyError, TypeError, ValueError, sqlite3.Error) as exc:
        raise BundleError(f"could not build report rows from the saved "
                          f"evidence: {mask_text(str(exc))}") from exc
    scan = scan_age(snapshot, settings)
    identity_counts = _identity_counts(snapshot, rows)
    finding_counts = _finding_counts(finding_rows)
    try:
        candidates = _candidate_summary(snapshot, rows, data_dir, activity_path)
    except (KeyError, TypeError, ValueError) as exc:
        raise BundleError(f"could not summarise candidate policies from the "
                          f"saved evidence: {mask_text(str(exc))}") from exc
    executive_sections, executive_record = _executive_summary(
        origin, origin_basis, snapshot, scan, identity_counts,
        finding_counts, rows, finding_rows, candidates)

    meta = reports.metadata(snapshot, scan, {"export": "audit report bundle"},
                            findings.digest(snapshot))
    meta["data_origin"] = origin
    meta["synthetic"] = origin == "synthetic_demo"
    meta = mask_value(meta)
    masked_findings = [mask_value(row) for row in finding_rows]

    inventory_csv = reports.csv_report(
        "inventory.csv", meta, reports.INVENTORY_FIELDS,
        (mask_value(row) for row in reports.inventory_rows(rows))).body
    findings_csv = reports.csv_report(
        "findings.csv", meta, FINDING_FIELDS, _finding_rows(finding_rows)).body
    report_pdf = reports.findings_pdf(
        meta, masked_findings,
        summary=_summary_lines(origin, identity_counts, finding_counts),
        executive=executive_sections).body

    manifest = {
        "bundle_format_version": BUNDLE_FORMAT_VERSION,
        "bundle_name": name,
        "generated_at": now.astimezone(timezone.utc).isoformat(),
        "data_origin": origin,
        "data_origin_basis": origin_basis,
        "synthetic": origin == "synthetic_demo",
        "project_id_masked": masked_project(snapshot["project_id"]),
        "region": snapshot["region"],
        "snapshot": {
            "file": snapshot_path.name,
            "sha256": snapshot_sha256,
            "scan_version": findings.digest(snapshot),
            "collected_at": snapshot["collected_at"],
            "collection_status": snapshot["collection_status"],
            "stale_at_export": scan["stale"],
            "age_seconds_at_export": scan["age_seconds"],
        },
        "engine_version": ENGINE_VERSION,
        "lifecycle_version": RULE_VERSION,
        "risk_version": MODEL_VERSION,
        "identities": identity_counts,
        "findings": {
            **finding_counts,
            "store_present": findings_store.is_file(),
            "truncated": len(finding_rows) >= FINDINGS_LIMIT,
        },
        "executive_summary": executive_record,
        "coverage": _coverage(snapshot, activity_path),
        "honesty_notes": _honesty_notes(
            origin, snapshot, scan, identity_counts,
            findings_store.is_file(), len(finding_rows) >= FINDINGS_LIMIT),
        "files": {},  # filled below, once the other files are staged
        "manifest_note": "evidence-manifest.json is not listed in files: "
                         "a file cannot carry its own hash.",
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{name}.tmp-", dir=output_dir))
    zip_staging = None
    try:
        contents = {"report.pdf": report_pdf, "inventory.csv": inventory_csv,
                    "findings.csv": findings_csv}
        for filename, body in contents.items():
            (staging / filename).write_bytes(body)
            manifest["files"][filename] = {
                "sha256": hashlib.sha256(body).hexdigest(), "size_bytes": len(body)}
        (staging / MANIFEST_NAME).write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        if make_zip:
            fd, zip_staging = tempfile.mkstemp(prefix=f".{name}.tmp-",
                                               suffix=".zip", dir=output_dir)
            with open(fd, "wb") as handle, \
                    zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as archive:
                for filename in BUNDLE_FILES:
                    archive.write(staging / filename, f"{name}/{filename}")
        # Everything built; only now replace any previous bundle.
        if bundle_dir.is_dir() and not bundle_dir.is_symlink():
            shutil.rmtree(bundle_dir)
        elif bundle_dir.exists() or bundle_dir.is_symlink():
            bundle_dir.unlink()
        staging.replace(bundle_dir)
        staging = None
        if make_zip:
            Path(zip_staging).replace(zip_path)
            zip_staging = None
    except OSError as exc:
        raise BundleError(f"could not write the bundle: {exc}") from exc
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
        if zip_staging is not None:
            Path(zip_staging).unlink(missing_ok=True)
    return {"bundle_dir": bundle_dir, "zip_path": zip_path, "manifest": manifest}


# ---------------------------------------------------------------- verify

_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_MASKED_PROJECT = re.compile(r"\*\*\*\*[0-9]{4}")
_CHECKSUM_LINE = re.compile(r"([0-9a-fA-F]{64})[ \t]+\*?(.+?)\s*$")
_TEXT_MEMBERS = (MANIFEST_NAME, "inventory.csv", "findings.csv")


def _read_bundle_members(path):
    """``({name: bytes}, [problems])`` for a bundle directory or zip.

    Only the four flat bundle files are members; anything else (extra,
    nested, duplicated or unsafe entries) is reported as a problem and
    never extracted to disk. Raises BundleError (exit 2) only when the
    input itself is missing or is neither a directory nor a readable
    zip -- content problems are returned, not raised.
    """
    path = Path(path).expanduser()
    if not path.exists():
        raise BundleError(f"bundle not found: {path}")
    members, problems = {}, []
    if path.is_dir():
        for entry in sorted(path.iterdir()):
            if entry.is_dir() or entry.is_symlink():
                problems.append(f"unexpected entry in bundle: {entry.name}")
            elif entry.name in BUNDLE_FILES:
                try:
                    members[entry.name] = entry.read_bytes()
                except OSError as exc:
                    problems.append(f"unreadable bundle file {entry.name}: {exc}")
            else:
                problems.append(f"unexpected file in bundle: {entry.name}")
        return members, problems
    if not zipfile.is_zipfile(path):
        raise BundleError(f"not a bundle directory or zip file: {path}")
    try:
        with zipfile.ZipFile(path) as archive:
            names = [info.filename for info in archive.infolist()
                     if not info.is_dir()]
            # Accept a flat zip or one wrapping folder (create_bundle
            # writes "<name>/<file>"); the manifest locates the prefix.
            prefixes = {name[: -len(MANIFEST_NAME)] for name in names
                        if name.endswith(MANIFEST_NAME)
                        and "/" not in name[: -len(MANIFEST_NAME)].rstrip("/")}
            prefix = prefixes.pop() if len(prefixes) == 1 else ""
            seen = set()
            for name in names:
                if name in seen:
                    problems.append(f"duplicate zip entry: {name}")
                    continue
                seen.add(name)
                leaf = name[len(prefix):] if name.startswith(prefix) else name
                if leaf in BUNDLE_FILES and "/" not in leaf:
                    members[leaf] = archive.read(name)
                else:
                    problems.append(f"unexpected file in bundle: {name}")
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise BundleError(f"cannot read bundle zip {path}: {exc}") from exc
    return members, problems


def _parse_checksums(text):
    """``({leaf_name: sha256}, [problems])`` from sha256sum-format text."""
    entries, problems = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _CHECKSUM_LINE.fullmatch(line.strip())
        if not match:
            problems.append(f"sha256sums line {number} is malformed")
            continue
        leaf = match.group(2).replace("\\", "/").rstrip("/").split("/")[-1]
        if leaf in entries:
            problems.append(f"sha256sums lists {leaf} more than once")
        entries[leaf] = match.group(1).lower()
    return entries, problems


def verify_bundle(path, sha256sums_path=None):
    """Verify a bundle directory/zip against its evidence manifest.

    Returns ``{ok, problems, checked, manifest}`` where ``checked`` is
    a per-file list (name/sha256/size) and ``manifest`` is a masked
    summary (origin, masked project, region, generated_at) or None.
    ``ok`` is False -- never an exception -- for tampered, missing,
    extra or malformed content, so callers can report every problem
    at once. With ``sha256sums_path`` every bundle file, the manifest
    included, must also match that external checksum file; keep or
    transmit it separately from the bundle or it proves nothing.
    Problem strings never echo file contents or account IDs.
    """
    members, problems = _read_bundle_members(path)
    for name in BUNDLE_FILES:
        if name not in members:
            problems.append(f"missing bundle file: {name}")
    checked = [{"name": name,
                "sha256": hashlib.sha256(members[name]).hexdigest(),
                "size_bytes": len(members[name])}
               for name in BUNDLE_FILES if name in members]
    actual = {entry["name"]: entry for entry in checked}

    summary = None
    manifest = None
    if MANIFEST_NAME in members:
        try:
            manifest = json.loads(members[MANIFEST_NAME].decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError):
            problems.append(f"{MANIFEST_NAME} is not valid JSON")
            manifest = None
    if manifest is not None and not isinstance(manifest, dict):
        problems.append(f"{MANIFEST_NAME} is not a JSON object")
        manifest = None
    if isinstance(manifest, dict):
        if manifest.get("bundle_format_version") != BUNDLE_FORMAT_VERSION:
            problems.append("unsupported bundle_format_version: "
                            f"{manifest.get('bundle_format_version')!r}")
        origin = manifest.get("data_origin")
        if origin not in ("live", "synthetic_demo", "unknown"):
            problems.append(f"unrecognized data_origin: {origin!r}")
        if manifest.get("synthetic") is not (origin == "synthetic_demo"):
            problems.append("synthetic flag disagrees with data_origin")
        masked = manifest.get("project_id_masked")
        if not isinstance(masked, str) or not _MASKED_PROJECT.fullmatch(masked):
            problems.append("project_id_masked is not in ****last4 form")
            masked = None
        summary = {"data_origin": origin, "project_id_masked": masked,
                   "region": manifest.get("region")
                   if isinstance(manifest.get("region"), str) else None,
                   "generated_at": manifest.get("generated_at")
                   if isinstance(manifest.get("generated_at"), str) else None}
        files = manifest.get("files")
        if not isinstance(files, dict):
            problems.append("manifest has no files hash table")
        else:
            expected = set(BUNDLE_FILES) - {MANIFEST_NAME}
            for name in sorted(expected - set(files)):
                problems.append(f"manifest does not list {name}")
            for name in sorted(set(files) - expected):
                problems.append(f"manifest lists unexpected file {name}")
            for name in sorted(expected & set(files)):
                entry = files[name]
                if not isinstance(entry, dict) \
                        or not isinstance(entry.get("sha256"), str) \
                        or not _SHA256_HEX.fullmatch(entry["sha256"]) \
                        or not isinstance(entry.get("size_bytes"), int) \
                        or entry["size_bytes"] < 0:
                    problems.append(f"manifest entry for {name} is malformed")
                elif name in actual:
                    if entry["sha256"] != actual[name]["sha256"]:
                        problems.append(f"sha256 mismatch: {name} "
                                        "(tampered or corrupted)")
                    if entry["size_bytes"] != actual[name]["size_bytes"]:
                        problems.append(f"size mismatch: {name}")
    for name in _TEXT_MEMBERS:
        if name in members and _ACCOUNT_ID.search(
                members[name].decode("utf-8", errors="ignore")):
            problems.append(f"unmasked 12-digit account ID in {name}")

    if sha256sums_path is not None:
        sums_path = Path(sha256sums_path).expanduser()
        if not sums_path.is_file():
            raise BundleError(f"sha256sums file not found: {sums_path}")
        try:
            entries, parse_problems = _parse_checksums(
                sums_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError) as exc:
            raise BundleError(f"cannot read sha256sums file: {exc}") from exc
        problems.extend(parse_problems)
        for name in BUNDLE_FILES:
            if name not in entries:
                problems.append(f"sha256sums does not list {name}")
            elif name in actual and entries[name] != actual[name]["sha256"]:
                problems.append(f"external sha256 mismatch: {name} "
                                "(tampered or corrupted)")
        for name in sorted(set(entries) - set(BUNDLE_FILES)):
            problems.append(f"sha256sums lists unexpected file {name}")
    return {"ok": not problems, "problems": problems,
            "checked": checked, "manifest": summary}


def bundle_checksums(path):
    """sha256sum-format lines for all four bundle files (manifest too).

    Write the result *outside* the bundle (a sidecar kept or sent
    separately); inside the bundle it would be an unexpected file and
    could be altered together with the bundle it is meant to check.
    """
    members, problems = _read_bundle_members(path)
    missing = [name for name in BUNDLE_FILES if name not in members]
    if missing or problems:
        raise BundleError("cannot checksum an incomplete bundle: "
                          + "; ".join(problems
                                      + [f"missing {name}" for name in missing]))
    return "".join(f"{hashlib.sha256(members[name]).hexdigest()}  {name}\n"
                   for name in BUNDLE_FILES)


def _verify_main(argv):
    parser = argparse.ArgumentParser(
        prog="python -m sentinel_nhi.report_bundle verify",
        description="Verify a bundle directory or zip against its "
                    "evidence manifest (and optional external sha256sums).")
    parser.add_argument("bundle", type=Path,
                        help="bundle directory or .zip file")
    parser.add_argument("--sha256sums", type=Path, default=None,
                        help="external sha256sum-format file covering all "
                             "four bundle files, manifest included")
    parser.add_argument("--json", action="store_true",
                        help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        result = verify_bundle(args.bundle, sha256sums_path=args.sha256sums)
    except BundleError as exc:
        print(f"Bundle verification failed: {exc}", file=sys.stderr)
        return exc.exit_code
    if args.json:
        print(json.dumps(result, indent=2))
    elif result["ok"]:
        summary = result["manifest"] or {}
        print(f"OK {args.bundle}: {len(result['checked'])} files verified "
              f"(origin {summary.get('data_origin')}, project "
              f"{summary.get('project_id_masked')}, region "
              f"{summary.get('region')}, generated "
              f"{summary.get('generated_at')})")
        if summary.get("data_origin") == "synthetic_demo":
            print("SYNTHETIC DEMO DATA — generated fixture, not live AWS evidence.")
        elif summary.get("data_origin") == "unknown":
            print("WARNING: data origin unknown — do not present as live AWS evidence.")
    else:
        print(f"FAILED {args.bundle}: {len(result['problems'])} problem(s)",
              file=sys.stderr)
        for problem in result["problems"]:
            print(f"  - {problem}", file=sys.stderr)
    return 0 if result["ok"] else 1


def _checksums_main(argv):
    parser = argparse.ArgumentParser(
        prog="python -m sentinel_nhi.report_bundle checksums",
        description="Print sha256sum lines for all four bundle files "
                    "(manifest included) for a separately kept sidecar.")
    parser.add_argument("bundle", type=Path,
                        help="bundle directory or .zip file")
    parser.add_argument("--output", type=Path, default=None,
                        help="write to this file instead of stdout "
                             "(must be outside the bundle; never overwrites)")
    args = parser.parse_args(argv)
    try:
        text = bundle_checksums(args.bundle)
        if args.output is None:
            print(text, end="")
        else:
            bundle = args.bundle.expanduser().resolve()
            output = args.output.expanduser().resolve()
            if bundle.is_dir() and output.is_relative_to(bundle):
                raise BundleError("refusing to write checksums inside the "
                                  "bundle; keep the sidecar separate")
            if output.exists():
                raise BundleError(f"{args.output} already exists; "
                                  "refusing to overwrite", exit_code=1)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            print(f"Checksums: {args.output} (keep/send separately from the bundle)")
    except (BundleError, OSError) as exc:
        code = exc.exit_code if isinstance(exc, BundleError) else 2
        print(f"Bundle checksums failed: {exc}", file=sys.stderr)
        return code
    return 0



def _create_main(argv):
    parser = argparse.ArgumentParser(
        description="Export an audit report bundle (PDF + CSVs + evidence "
                    "manifest) from the saved snapshot; no AWS calls.")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="Data directory (default: SENTINEL_NHI_DATA or <project>/data)")
    parser.add_argument("--snapshot", type=Path, default=None,
                        help="Snapshot path (default: <data-dir>/inventory.json)")
    parser.add_argument("--output-dir", type=Path, default=None,
                        help="Where to create the bundle directory (default: current directory)")
    parser.add_argument("--name", default=None,
                        help="Bundle directory name (default: sentinel-nhi-audit-"
                             "<origin>-<last4>-<UTC date>)")
    parser.add_argument("--zip", action="store_true",
                        help="Also write <name>.zip beside the bundle directory")
    parser.add_argument("--force", action="store_true",
                        help="Replace an existing bundle directory/zip of the same name")
    args = parser.parse_args(argv)
    try:
        result = create_bundle(data_dir=args.data_dir, snapshot_path=args.snapshot,
                               output_dir=args.output_dir, name=args.name,
                               force=args.force, make_zip=args.zip)
    except BundleError as exc:
        print(f"Report bundle failed: {exc}", file=sys.stderr)
        return exc.exit_code
    manifest = result["manifest"]
    if manifest["data_origin"] == "synthetic_demo":
        print("SYNTHETIC DEMO DATA — generated fixture, not live AWS evidence.")
    elif manifest["data_origin"] == "unknown":
        print("WARNING: data origin unknown — do not present as live AWS evidence.")
    print(f"Bundle: {result['bundle_dir']}")
    if result["zip_path"]:
        print(f"Zip:    {result['zip_path']}")
    print(f"  origin {manifest['data_origin']}  project "
          f"{manifest['project_id_masked']}  region {manifest['region']}  "
          f"collected {manifest['snapshot']['collected_at']} "
          f"({manifest['snapshot']['collection_status']})")
    print(f"  identities {manifest['identities']['total']}  "
          f"findings {manifest['findings']['total']} "
          f"{manifest['findings']['by_severity']}")
    print(f"  files: {', '.join(BUNDLE_FILES)} (hashes in {MANIFEST_NAME})")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "verify":
        return _verify_main(argv[1:])
    if argv and argv[0] == "checksums":
        return _checksums_main(argv[1:])
    if argv and argv[0] == "create":
        return _create_main(argv[1:])
    if argv and argv[0] in ("-h", "--help"):
        print("usage: python -m sentinel_nhi.report_bundle "
              "[create] [--data-dir DIR] [--snapshot PATH] "
              "[--output-dir DIR] [--name NAME] [--zip] [--force]\n"
              "       python -m sentinel_nhi.report_bundle verify "
              "<bundle-dir-or.zip> [--sha256sums FILE] [--json]\n"
              "       python -m sentinel_nhi.report_bundle checksums "
              "<bundle-dir-or.zip> [--output FILE]")
        return 0
    return _create_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
