"""Live multi-Region discovery check: primary complete, secondary honest.

Read-only: runs one ``discovery.scan(regions=[...])`` over the primary
Region (ap-southeast-2) plus a secondary Region (us-east-1) and verifies
the merge-by-ARN invariants of the returned snapshot -- no duplicate
identity ARNs, per-Region coverage recorded for every Region, binding
region stamps inside the scanned set. Nothing is created, modified or
deleted in AWS; the only write is the masked JSON report in the data
directory.

Verdict honesty: ``verified`` requires the merge invariants to hold
*and* the primary Region's binding coverage to be complete. A
secondary Region that is partial or unavailable (for example an SCP
denying us-east-1) is recorded as such and does not fail the run when
the primary Region is complete -- but it is never reported as
collected. If the invariants hold but the primary Region is not
complete the status is ``partial``; broken invariants (or a scan that
raises) are ``failed``. Exit codes mirror discovery/scheduler:
0 verified, 2 partial, 1 failed.

The AWS account ID is masked everywhere in the report and stdout.
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path

from sentinel_nhi import paths
from sentinel_nhi.discovery import BINDING_FIELDS, COVERAGE_KEYS, scan
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import _masked
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import project

PRIMARY_REGION = "ap-southeast-2"
SECONDARY_REGION = "us-east-1"
REGIONS = (PRIMARY_REGION, SECONDARY_REGION)
REPORT_NAME = "multiregion-lab-test.json"
EXIT_CODES = {"verified": 0, "partial": 2, "failed": 1}
_COMPLETE = {"collected", "not_applicable"}


def region_status(coverage):
    """Complete / partial / unavailable for one Region's coverage dict.

    Complete only when every binding source was collected (or is not
    applicable); a missing source, ``not_collected`` or any partial
    source makes the Region partial, never complete.
    """
    coverage = coverage if isinstance(coverage, dict) else {}
    statuses = [(coverage.get(key) or {}).get("status", "missing")
                for key in COVERAGE_KEYS]
    if all(status in _COMPLETE for status in statuses):
        return "complete"
    if all(status == "unavailable" for status in statuses):
        return "unavailable"
    return "partial"


def duplicate_arns(identities):
    """Sorted identity ARNs that appear more than once (merge break)."""
    counts = Counter(row.get("arn") for row in identities if row.get("arn"))
    return sorted(arn for arn, count in counts.items() if count > 1)


def _region_summary(coverage):
    coverage = coverage if isinstance(coverage, dict) else {}
    sources = {}
    errors = []
    for key in COVERAGE_KEYS:
        row = coverage.get(key) or {}
        sources[key] = {"status": row.get("status", "missing"),
                        "bindings_seen": row.get("bindings_seen")}
        errors.extend(row.get("errors") or [])
    return {"status": region_status(coverage), "coverage": sources,
            "errors": errors}


def verify_snapshot(snapshot, regions=REGIONS):
    """Merge invariants + per-Region verdicts for one multi-Region snapshot.

    Returns ``(problems, per_region, duplicates)``. ``problems`` lists
    broken merge invariants only; a partial/unavailable secondary
    Region is a recorded verdict in ``per_region``, not a problem.
    """
    regions = list(regions)
    problems = []
    identities = snapshot.get("identities") or []
    duplicates = duplicate_arns(identities)
    if snapshot.get("regions") != regions:
        problems.append(
            f"snapshot regions {snapshot.get('regions')!r} != scanned {regions!r}")
    if snapshot.get("region") != regions[0]:
        problems.append(
            f"snapshot primary region {snapshot.get('region')!r} != {regions[0]!r}")
    if not identities:
        problems.append("snapshot contains no identities")
    if any(not row.get("arn") for row in identities):
        problems.append("snapshot contains an identity without an ARN")
    if duplicates:
        problems.append(f"duplicate identity ARNs after merge: {len(duplicates)}")
    regional = snapshot.get("regional_coverage") or {}
    if set(regional) != set(regions):
        problems.append(
            f"regional_coverage regions {sorted(regional)!r} != scanned {regions!r}")
    per_region = {name: _region_summary(regional.get(name)) for name in regions}
    pagination = snapshot.get("pagination_by_region") or {}
    if not set(pagination) <= set(regions):
        problems.append(
            f"pagination_by_region has unscanned Regions: {sorted(pagination)!r}")
    for identity in identities:
        for field in BINDING_FIELDS:
            for entry in identity.get(field) or []:
                stamp = entry.get("region") if isinstance(entry, dict) else None
                if stamp is not None and stamp not in regions:
                    problems.append(
                        f"binding in {field} stamped with unscanned Region {stamp!r}")
                    return problems, per_region, duplicates
    return problems, per_region, duplicates


def run_multiregion_lab(*, scan_fn, project_id, regions=REGIONS, report_path=None):
    """Scan, verify the merge, write the masked report, return it.

    ``scan_fn`` is injected so unit tests drive this with fake
    snapshots; ``main()`` wires ``discovery.scan``. A scan that raises
    is a ``failed`` report, never a verified one.
    """
    regions = list(regions)
    report = {
        "kind": "multiregion-discovery",
        "project": mask_account(project_id),
        "regions": regions,
        "primary_region": regions[0],
        "status": "failed",
        "scope": ("Read-only multi-Region discovery scan; IAM collected once "
                  "globally, regional bindings merged by identity ARN. No AWS "
                  "resources created, modified or deleted. A partial or "
                  "unavailable secondary Region (e.g. SCP-denied) is recorded "
                  "honestly and does not fail the run when the primary Region "
                  "is complete; verified requires the merge invariants plus a "
                  "complete primary Region."),
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        snapshot = scan_fn(region=regions[0], regions=regions,
                           expected_project=project_id)
    except Exception as exc:  # noqa: BLE001 - recorded, never verified
        report["error"] = _masked(f"{type(exc).__name__}: {exc}", project_id)
        report["problems"] = ["multi-Region scan raised; no snapshot to verify"]
    else:
        problems, per_region, duplicates = verify_snapshot(snapshot, regions)
        if snapshot.get("project_id") not in (None, project_id):
            problems.append("snapshot project does not match the expected account")
        report.update(
            collection_status=snapshot.get("collection_status"),
            identity_count=len(snapshot.get("identities") or []),
            duplicate_identity_arns=[mask_account(arn) for arn in duplicates],
            per_region=_masked(per_region, project_id),
            snapshot_errors=_masked(snapshot.get("errors") or [], project_id),
            problems=problems,
        )
        if problems:
            report["status"] = "failed"
        elif per_region[regions[0]]["status"] == "complete":
            report["status"] = "verified"
        else:
            report["status"] = "partial"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    if report_path is not None:
        report_path = Path(report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        save_json(report_path, report)
    return report


def main(argv=None):
    require_live_confirmation(argv, mutating=False,
                              module="sentinel_nhi.lab.check_multiregion_lab")
    parser = argparse.ArgumentParser(description=__doc__)
    add_confirmation_argument(parser)
    parser.add_argument("--profile", default=None,
                        help="AWS profile, or 'none' for ambient credentials "
                             "(default: SENTINEL_NHI_PROFILE or sentinel-nhi)")
    parser.add_argument("--output", type=Path, default=None,
                        help=f"report path (default: <data dir>/{REPORT_NAME})")
    args = parser.parse_args(argv)
    project_id = project()
    report_path = args.output or paths.data_dir() / REPORT_NAME
    report = run_multiregion_lab(
        scan_fn=lambda **kwargs: scan(profile=args.profile, **kwargs),
        project_id=project_id, report_path=report_path)
    print(json.dumps({**report, "report": str(report_path)}, indent=2))
    return EXIT_CODES[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
