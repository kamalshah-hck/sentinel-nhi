"""Synthetic demo fixture: the full dashboard with zero AWS calls.

``python -m sentinel_nhi.demo`` seeds a data directory with a clearly
labelled synthetic inventory (fake account 111111111111), synthetic
CloudTrail-shaped activity, an approved baseline plus a drifted current
snapshot, reconciled findings and the risk sensitivity report. Nothing
here touches AWS; every artifact carries ``data_origin:
synthetic_demo`` so it can never be mistaken for live evidence.

Story told by the fixture:
- T1 ``Demo-Lambda-Role`` (bound to a Lambda): baseline allowed only
  ``s3:GetObject`` on one object; the current snapshot also allows
  Put/Delete (grant drift), activity shows only GetObject was used, so
  the least-privilege candidate removes Put/Delete (unverified draft).
- T2 ``Demo-ECS-Role`` (bound to an ECS service): DynamoDB Get/Put on
  one table, only GetItem observed.
- T3 ``Demo-EC2-Role`` (bound to an EC2 instance): read-only S3.
- T1 ``Demo-Orphan-Role``: no binding, no use in the verified window.
- T4 ``demo-legacy-uploader``: IAM user, no console, active key older
  than 90 days.
"""

import argparse
import json
import os
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel_nhi import access, baseline, findings
from sentinel_nhi.activity import ingest
from sentinel_nhi.effective_permissions import permission_sets
from sentinel_nhi.paths import data_dir
from sentinel_nhi.policies import policy_record
from sentinel_nhi.risk_lab import REPORT_NAME as RISK_REPORT_NAME, build_report

PROJECT_ID = "111111111111"  # obviously fake; never a real account
REGION = "ap-southeast-2"
BUCKET = "sentinel-demo-data"
OBJECT_ARN = f"arn:aws:s3:::{BUCKET}/examples/report.csv"
TABLE_ARN = f"arn:aws:dynamodb:{REGION}:{PROJECT_ID}:table/demo-orders"
DATA_ORIGIN = "synthetic_demo"
DEMO_FILES = ("inventory.json", "activity.sqlite3", "baseline-monitor.sqlite3",
              "dashboard.sqlite3", "binding-history.sqlite3", RISK_REPORT_NAME,
              "demo-manifest.json", "inventory-monitor-status.json",
              "trail-monitor-config.json", "trail-monitor-status.json")


def _arn(kind, name):
    return f"arn:aws:iam::{PROJECT_ID}:{kind}/demo/{name}"


def _trust(service):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}


def _policy(actions, resource):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}]}


def _role(name, types, service, policy, created, *, bindings=None, last_used=None):
    arn = _arn("role", name)
    trust = _trust(service)
    identity = {
        "arn": arn, "name": name, "kind": "role", "types": types,
        "classification": "candidate", "created_at": created, "role_id": f"AROA{name.replace('-', '').upper()}",
        "trust_policy": trust, "workload_binding": "collected",
        "permission_policies": {
            "status": "collected", "boundary": None, "sources": [],
            "excluded_sources": ["resource-based", "session", "supplied SCP"],
            "documents": [
                policy_record(trust, kind="trust", source=arn),
                policy_record(policy, kind="inline", source="DemoInlinePolicy"),
            ],
        },
        "iam_last_used": last_used or {}, "oidc_provider_arns": [],
        "lambda_workloads": [], "ecs_workloads": [], "ec2_workloads": [],
    }
    identity.update(bindings or {})
    return identity


def _snapshot(now, collected, *, drifted):
    created = (now - timedelta(days=200)).isoformat()
    recent = (now - timedelta(days=1)).isoformat()
    lambda_actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"] if drifted else ["s3:GetObject"]
    identities = [
        _role("Demo-Lambda-Role", ["T1"], "lambda.amazonaws.com",
              _policy(lambda_actions, OBJECT_ARN), created,
              bindings={"lambda_workloads": [{
                  "name": "demo-orders-api",
                  "arn": f"arn:aws:lambda:{REGION}:{PROJECT_ID}:function:demo-orders-api",
                  "source": "synthetic-demo-fixture"}]},
              last_used={"LastUsedDate": recent, "Region": REGION}),
        _role("Demo-ECS-Role", ["T2"], "ecs-tasks.amazonaws.com",
              _policy(["dynamodb:GetItem", "dynamodb:PutItem"], TABLE_ARN), created,
              bindings={"ecs_workloads": [{
                  "name": "demo-orders-service",
                  "arn": f"arn:aws:ecs:{REGION}:{PROJECT_ID}:service/demo/demo-orders-service",
                  "source": "synthetic-demo-fixture"}]},
              last_used={"LastUsedDate": recent, "Region": REGION}),
        _role("Demo-EC2-Role", ["T3"], "ec2.amazonaws.com",
              _policy(["s3:GetObject"], OBJECT_ARN), created,
              bindings={"ec2_workloads": [{
                  "name": "demo-worker", "instance_id": "i-0demo00000000001",
                  "source": "synthetic-demo-fixture"}]},
              last_used={"LastUsedDate": recent, "Region": REGION}),
        _role("Demo-Orphan-Role", ["T1"], "lambda.amazonaws.com",
              _policy(["s3:GetObject"], OBJECT_ARN), created),
        {
            "arn": _arn("user", "demo-legacy-uploader"), "name": "demo-legacy-uploader",
            "kind": "iam_user", "types": ["T4"], "classification": "candidate",
            "console_access": False, "console_access_source": "synthetic-demo-fixture",
            "console_access_observed_at": None, "created_at": created,
            "user_id": "AIDODEMOLEGACYUPLOADER",
            "access_keys": [{
                "status": "Active",
                "created_at": (now - timedelta(days=180)).isoformat(),
                "iam_last_used": {"LastUsedDate": recent, "Region": REGION,
                                  "ServiceName": "s3"},
            }],
            "permission_policies": {
                "status": "collected", "boundary": None, "sources": [], "groups": [],
                "excluded_sources": ["resource-based", "session", "supplied SCP"],
                "documents": [policy_record(_policy(["s3:PutObject"], OBJECT_ARN),
                                            kind="inline", source="DemoInlinePolicy")],
            },
        },
    ]
    snapshot = {
        "schema_version": 1, "project_id": PROJECT_ID, "region": REGION,
        "started_at": collected, "collected_at": collected,
        "collection_status": "complete", "errors": [], "pagination": {},
        "synthetic": True, "data_origin": DATA_ORIGIN,
        "coverage": "SYNTHETIC DEMO fixture (generated locally, zero AWS calls): "
                    "5 identities across T1/T2/T3/T4 with labelled synthetic activity.",
        "identities": identities, "policy_dependants": {},
        "lambda_binding_coverage": {"status": "collected", "bindings_seen": 1},
        "ecs_binding_coverage": {"status": "collected", "revisions_collected": True,
                                 "bindings_seen": 1, "clusters": []},
        "ec2_binding_coverage": {"status": "collected", "templates_collected": True,
                                 "bindings_seen": 1},
        "schedule_coverage": {"status": "collected"},
        "oidc_providers": [], "oidc_coverage": {"listing_status": "collected",
                                                "listed_count": 0, "trust_referenced_count": 0},
        "config_inventory": {"status": "not_collected"},
        "bucket_policies": {BUCKET: {"status": "absent"}},
        "resource_policies": {},
        "observed_resource_arns": [OBJECT_ARN, TABLE_ARN],
        "activity_coverage": {
            "status": "verified",
            "start": (now - timedelta(days=120)).isoformat(),
            "end": (now + timedelta(days=30)).isoformat(),
            "policy_sources_complete": True,
            "data_buckets": [BUCKET], "data_tables": [TABLE_ARN], "s3_prefixes": [],
            "source": "synthetic-demo-fixture (declared, not observed in AWS)",
        },
    }
    snapshot["effective_permissions"] = permission_sets(snapshot)
    return snapshot


def _event(event_id, when, service, api, identity, *, role=None, resources=(), category="Data"):
    user_identity = {"type": "IAMUser", "accountId": PROJECT_ID,
                     "principalId": identity["user_id"], "arn": identity["arn"]} \
        if identity["kind"] == "iam_user" else {
            "type": "AssumedRole", "accountId": PROJECT_ID,
            "principalId": f"{identity['role_id']}:demo-session",
            "arn": f"arn:aws:sts::{PROJECT_ID}:assumed-role/{identity['name']}/demo-session",
            "sessionContext": {"sessionIssuer": {
                "type": "Role", "accountId": PROJECT_ID,
                "principalId": identity["role_id"], "arn": identity["arn"]}}}
    return {
        "eventID": event_id, "eventTime": when.isoformat(), "eventSource": service,
        "eventName": api, "awsRegion": REGION, "recipientAccountId": PROJECT_ID,
        "eventCategory": category, "userIdentity": user_identity,
        "resources": [{"ARN": resource} for resource in resources],
        "requestID": f"synthetic-{event_id}",
    }


def build_fixture(now=None):
    """Return (baseline_snapshot, current_snapshot, activity_records)."""
    now = now or datetime.now(timezone.utc)
    baseline_snapshot = _snapshot(now, (now - timedelta(days=7)).isoformat(), drifted=False)
    current_snapshot = _snapshot(now, now.isoformat(), drifted=True)
    by_name = {row["name"]: row for row in current_snapshot["identities"]}
    records = []
    for index, days in enumerate((30, 14, 3, 1)):
        records.append(_event(f"synthetic-demo-get-{index}", now - timedelta(days=days),
                              "s3.amazonaws.com", "GetObject", by_name["Demo-Lambda-Role"],
                              resources=[OBJECT_ARN, f"arn:aws:s3:::{BUCKET}"]))
    records.append(_event("synthetic-demo-ecs-get", now - timedelta(days=2),
                          "dynamodb.amazonaws.com", "GetItem", by_name["Demo-ECS-Role"],
                          resources=[TABLE_ARN]))
    records.append(_event("synthetic-demo-ec2-get", now - timedelta(days=1),
                          "s3.amazonaws.com", "GetObject", by_name["Demo-EC2-Role"],
                          resources=[OBJECT_ARN, f"arn:aws:s3:::{BUCKET}"]))
    records.append(_event("synthetic-demo-legacy-put", now - timedelta(days=1),
                          "s3.amazonaws.com", "PutObject", by_name["demo-legacy-uploader"],
                          resources=[OBJECT_ARN, f"arn:aws:s3:::{BUCKET}"]))
    return baseline_snapshot, current_snapshot, records


def seed(directory, *, force=False, admin_password=None, now=None):
    """Seed ``directory`` with the synthetic demo. Refuses to overwrite
    non-demo data unless ``force`` (which removes only known demo files).
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    inventory_path = directory / "inventory.json"
    if inventory_path.is_file() and not force:
        try:
            existing = json.loads(inventory_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            existing = {}
        if existing.get("data_origin") != DATA_ORIGIN:
            raise ValueError(
                f"{inventory_path} holds non-demo data; refusing to overwrite. "
                "Use a fresh --data-dir, or --force to replace known demo files only.")
    if force:
        for name in DEMO_FILES:
            (directory / name).unlink(missing_ok=True)
    elif inventory_path.is_file():
        for name in DEMO_FILES:  # re-seeding a demo dir: start clean
            (directory / name).unlink(missing_ok=True)

    baseline_snapshot, current_snapshot, records = build_fixture(now)
    activity_path = directory / "activity.sqlite3"
    declared = current_snapshot["activity_coverage"]
    activity = ingest(
        activity_path, records, current_snapshot,
        origin="s3_trail", source="synthetic-demo-fixture-v1",
        coverage={
            "window_start": declared["start"], "window_end": declared["end"],
            "status": "complete", "scope": "synthetic_demo_declared",
            "reason": "SYNTHETIC DEMO fixture: declared complete coverage, "
                      "generated locally, not observed in AWS.",
        })
    store = directory / "baseline-monitor.sqlite3"
    recorded = baseline.record_scan(store, baseline_snapshot, activity_path=activity_path,
                                    trigger="synthetic_demo_baseline")
    lambda_arn = _arn("role", "Demo-Lambda-Role")
    probes = [{"label": f"Synthetic drift probe {action}", "action": action,
               "resource": OBJECT_ARN, "context": {}, "include_bucket_policy": False,
               "trust_caller_arn": None}
              for action in ("s3:PutObject", "s3:DeleteObject")]
    approval = baseline.approve(store, lambda_arn, recorded["scan_version"], 0,
                                "Synthetic demo baseline (generated fixture, not AWS evidence)",
                                "demo-seed", probes)
    # Approve the remaining identities unchanged so drift/risk factors
    # are complete in the demo (only Demo-Lambda-Role drifts).
    for identity in baseline_snapshot["identities"]:
        if identity["arn"] != lambda_arn:
            baseline.approve(store, identity["arn"], recorded["scan_version"], 0,
                             "Synthetic demo baseline (generated fixture, not AWS evidence)",
                             "demo-seed", [])
    inventory_path.write_text(json.dumps(current_snapshot, indent=2) + "\n", encoding="utf-8")

    settings = access.Settings(project_id=PROJECT_ID, region=REGION)
    from sentinel_nhi.directory import identity_evidence

    def details(checks):
        return (identity_evidence(identity, current_snapshot, directory, activity_path,
                                  settings, risk_checks=checks, include_governance=True)
                for identity in current_snapshot["identities"] if identity.get("types"))

    findings.reconcile(store, current_snapshot, details, None, "",
                       activity_path=activity_path)
    open_findings = findings.list_findings(store, PROJECT_ID, REGION, limit=100)
    (directory / RISK_REPORT_NAME).write_text(
        json.dumps(build_report(), indent=2) + "\n", encoding="utf-8")

    admin_created = False
    if admin_password:
        admin_created = access.bootstrap(directory / "dashboard.sqlite3",
                                         current_snapshot, "admin", admin_password,
                                         analyst=True)
    manifest = {
        "synthetic": True, "data_origin": DATA_ORIGIN,
        "label": "SYNTHETIC DEMO DATA — generated fixture, not live AWS evidence.",
        "project_id": PROJECT_ID, "region": REGION,
        "identities": [{"name": row["name"], "kind": row["kind"], "types": row["types"]}
                       for row in current_snapshot["identities"]],
        "activity": activity, "baseline_version": approval["baseline_version"],
        "drift_identity": lambda_arn,
        "open_findings": len(open_findings),
        "finding_types": sorted({row.get("finding_type") or row["kind"]
                                 for row in open_findings}),
        "admin_created": admin_created,
    }
    (directory / "demo-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Seed the labelled synthetic Sentinel-NHI demo (zero AWS calls).")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="Data directory (default: SENTINEL_NHI_DATA or <project>/data)")
    parser.add_argument("--force", action="store_true",
                        help="Replace known demo files even if non-demo data is present")
    parser.add_argument("--serve", action="store_true",
                        help="Start the dashboard after seeding (127.0.0.1:8791)")
    parser.add_argument("--port", type=int, default=8791)
    args = parser.parse_args(argv)
    directory = args.data_dir or data_dir()
    try:
        manifest = seed(directory, force=args.force,
                        admin_password=os.environ.get("SENTINEL_NHI_DEMO_ADMIN_PASSWORD"))
    except ValueError as exc:
        parser.exit(1, f"Demo seed failed: {exc}\n")
    print("SYNTHETIC DEMO DATA seeded (generated fixture, not live AWS evidence).")
    print(f"  data dir: {directory}")
    print(f"  identities: {len(manifest['identities'])} "
          f"({', '.join(row['name'] for row in manifest['identities'])})")
    print(f"  activity events accepted: {manifest['activity']['accepted']}, "
          f"open findings: {manifest['open_findings']} {manifest['finding_types']}")
    print("Run it:")
    print(f"  export SENTINEL_NHI_DATA={directory}")
    if manifest["admin_created"]:
        print("  admin user 'admin' created from SENTINEL_NHI_DEMO_ADMIN_PASSWORD")
    else:
        print("  python -m sentinel_nhi.access   # create the first Administrator (analyst: yes)")
    print(f"  python -m sentinel_nhi --port {args.port}   # http://127.0.0.1:{args.port}")
    if args.serve:
        os.environ["SENTINEL_NHI_DATA"] = str(directory)
        import uvicorn

        uvicorn.run("sentinel_nhi.main:app", host="127.0.0.1", port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
