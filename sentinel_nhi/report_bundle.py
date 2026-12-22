"""Audit report export bundle: one command, reviewable evidence out.

    python -m sentinel_nhi.report_bundle [--data-dir DIR]
        [--snapshot PATH] [--output-dir DIR] [--name NAME]
        [--zip] [--force]

Reads the saved inventory snapshot (default ``<data-dir>/inventory.json``)
plus the findings/activity stores in the data directory and writes a
bundle directory containing:

- ``report.pdf`` — findings report with an inventory summary header
  (rendered by ``sentinel_nhi.reports.findings_pdf``);
- ``inventory.csv`` — one row per identity with lifecycle state,
  provisional flag and bounds-first risk presentation
  (``reports.csv_report`` + ``reports.inventory_rows``);
- ``findings.csv`` — one row per stored finding (type, severity,
  state, masked identity, evidence summary and limits);
- ``evidence-manifest.json`` — provenance and integrity record:
  generation time, snapshot collection time/status/region, masked
  account (``****last4``), data origin, identity/finding counts,
  coverage summary (including recorded activity-coverage windows when
  present), engine/lifecycle/risk versions, SHA-256 + size of every
  other bundle file, and the honesty notes that bound what the bundle
  proves.

The exporter makes no AWS calls and does not re-reconcile findings: it
exports the snapshot and stores exactly as last saved, and says so in
the manifest. Candidate policy drafts are not part of the bundle (they
are exported per identity from the dashboard after human review).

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

Exit codes: 0 success, 1 refused (existing bundle without ``--force``),
2 usage or I/O error (missing/invalid snapshot, unsafe name, output
inside the data directory, ...). Manifest hashes prove the bundle
files were not altered after export; they are not a signature.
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
from sentinel_nhi.directory import directory_rows, scan_age
from sentinel_nhi.engine import ENGINE_VERSION
from sentinel_nhi.lifecycle import RULE_VERSION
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
        "Candidate least-privilege policy drafts are not included; they "
        "remain human-reviewed drafts exported per identity.",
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
            "thresholds under ±20% weight sensitivity; the FR-20 "
            "point-band stability target (≤10% changing band) is "
            "currently missed (25% worst scenario) and reported as such.")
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
        })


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
        summary=_summary_lines(origin, identity_counts, finding_counts)).body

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


def main(argv=None):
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


if __name__ == "__main__":
    raise SystemExit(main())
