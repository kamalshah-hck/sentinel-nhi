"""Local application entry point."""

import json
import os
from fnmatch import fnmatchcase
from statistics import median
from typing import Annotated, Literal
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from sentinel_nhi import __version__, baseline, findings, http_security, paths, reports, sarif_export
from sentinel_nhi.dashboard_api import analyst_mutation, guard, read_inventory, require, router
from sentinel_nhi.directory import baseline_evidence, directory_rows, identity_evidence, risk_baseline_checks, scan_age

from sentinel_nhi.activity import DATABASE as ACTIVITY_DB, aws_session, summary as activity_summary
from sentinel_nhi.anomaly import live_eligibility
from sentinel_nhi.anomaly_eval import LIVE_REPORT_NAME as ANOMALY_LIVE_REPORT, REPORT_NAME as ANOMALY_LAB_REPORT, read_scoped_live_report
from sentinel_nhi.candidate_validation import (LAB_REPORT_NAME, VALIDATION_STORE_NAME,
    check_live_candidate, export_candidate, save_validation_result, validation_status)
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.engine import evaluate
from sentinel_nhi.drift import compare
from sentinel_nhi.lifecycle import lifecycle_for
from sentinel_nhi.inventory_monitor import monitor_status, sync_workspace_findings
from sentinel_nhi.permission_graph import permission_graph
from sentinel_nhi.lab.trace_lambda_probe import REPORT as LAMBDA_TRACE_REPORT
from sentinel_nhi.recommendation import live_readiness
from sentinel_nhi.risk import live_risk
from sentinel_nhi.risk_lab import REPORT_NAME as RISK_REPORT_NAME, json_ready
from sentinel_nhi.trail_monitor import CONFIG as TRAIL_CONFIG, current_status, read_json
from sentinel_nhi.workspace_pages import PAGES, render_page

API_DESCRIPTION = (
    "Effective permission drift analysis and least-privilege governance "
    "for non-human identities (NHIs) in AWS: Lambda/ECS/EC2 execution "
    "roles, legacy IAM access-key users, and OIDC-federated roles.\n\n"
    "The monitored AWS account is only ever read — Sentinel-NHI does not "
    "remediate or change monitored permissions; candidate policies are "
    "drafts for human review. Reading this API never calls AWS: it "
    "serves the saved local snapshot, findings, risk scores (presented "
    "bounds-first) and reports. Synthetic demo data is always labelled "
    "`synthetic_demo` and is never live evidence.\n\n"
    "All endpoints except `/health` and the login flow require a local "
    "dashboard session. The interactive docs and OpenAPI HTTP routes "
    "are intentionally disabled; this metadata populates the generated "
    "schema (`app.openapi()`) for tooling and any future opt-in."
)

app = FastAPI(
    title="Sentinel-NHI",
    summary="Read-only NHI permission-drift analysis and least-privilege governance for AWS",
    description=API_DESCRIPTION,
    version=__version__,
    contact={"name": "Sentinel-NHI maintainers"},
    license_info={"name": "All rights reserved — see LICENSE"},
    docs_url=None, redoc_url=None, openapi_url=None,
)
app.include_router(router)
app.middleware("http")(guard)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=paths.allowed_hosts())
# Outermost user middleware: security headers even on TrustedHost
# rejections, plus the request-body cap (see http_security).
app.add_middleware(http_security.HttpHardeningMiddleware)


def workspace_page(request: Request):
    return HTMLResponse(render_page(request.url.path))


for workspace_path in PAGES:
    app.add_api_route(workspace_path, workspace_page, methods=["GET"], include_in_schema=False)


@app.get("/assets/governance.js", include_in_schema=False)
def governance_script():
    return FileResponse(Path(__file__).parent / "static" / "governance.js", media_type="text/javascript")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "sentinel-nhi"}


@app.get("/inventory")
def inventory(request: Request):
    """Return the authorized local snapshot. Reading this endpoint never calls AWS."""
    return request.state.snapshot


@app.get("/lifecycle")
def lifecycle(identity_arn: str, request: Request):
    """Show the saved lifecycle evidence for one monitored identity."""
    snapshot, settings = request.state.snapshot, request.state.settings
    identity = next((row for row in snapshot["identities"] if row["arn"] == identity_arn and row["types"]), None)
    if identity is None:
        raise HTTPException(status_code=404, detail="Monitored identity not found in the saved scan.")
    activity_db = ACTIVITY_DB if settings.activity_enabled else ACTIVITY_DB.with_name("activity-disabled")
    result = lifecycle_for(identity, snapshot, SNAPSHOT.parent, activity_db)
    config = read_json(TRAIL_CONFIG, {})
    result["recommendation_readiness"] = live_readiness(
        identity, snapshot, result, activity_db, config if settings.activity_enabled and report_in_scope(config, settings) else {},
        protected_operations=settings.protected_operations,
    )
    checks = risk_baseline_checks(SNAPSHOT.parent, snapshot)
    result["risk"] = json_ready(live_risk(identity, snapshot, result, comparison=checks.get(identity_arn), include_sensitivity=True,
                                        usage=result["recommendation_readiness"]["usage_gap"], trusted_accounts=settings.trusted_accounts))
    evidence = SNAPSHOT.with_name("lambda-schedule-lab-test.json")
    if evidence.is_file():
        report = json.loads(evidence.read_text(encoding="utf-8"))
        if report.get("role_arn") == identity_arn and report.get("cleanup_verified"):
            result["schedule_lab_test"] = report["schedule"]
    return result


class LiveCandidateRequest(BaseModel):
    identity_arn: str = Field(max_length=600)


@app.post("/recommendations/validate")
def validate_live_recommendation(payload: LiveCandidateRequest, request: Request):
    require(request, "Analyst")
    snapshot, settings = request.state.snapshot, request.state.settings
    readiness = lifecycle(payload.identity_arn, request)["recommendation_readiness"]
    if readiness["status"] != "Unverified":
        raise HTTPException(409, "This identity does not have a draft with adequate evidence.")
    config = read_json(TRAIL_CONFIG, {})
    if not settings.activity_enabled or not report_in_scope(config, settings) or not config.get("profile"):
        raise HTTPException(409, "No AWS profile is configured for the authorized project.")
    try:
        session, sdk = aws_session(config["profile"], snapshot)
        report = check_live_candidate(readiness["draft"], session.client("iam", config=sdk),
                                      session.client("accessanalyzer", config=sdk))
    except (ClientError, BotoCoreError, ValueError) as exc:
        raise HTTPException(503, "AWS candidate validation is unavailable with the current session.") from exc
    try:
        # Persist per exact identity so report exports surface this
        # result instead of Unverified (policy-hash matched there).
        save_validation_result(
            SNAPSHOT.with_name(VALIDATION_STORE_NAME),
            identity_arn=payload.identity_arn,
            project_id=settings.project_id, region=settings.region,
            report=report)
    except OSError as exc:
        raise HTTPException(
            503, "Candidate validation ran but the result could not be saved.") from exc
    return {"status": validation_status(report), "policy_sha256": report["policy_sha256"],
            "checks": report["checks"], "replay": "pending", "saved": True}


@app.get("/risk-lab")
def risk_lab():
    path = SNAPSHOT.with_name(RISK_REPORT_NAME)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="No seeded risk sensitivity report is saved.")
    return FileResponse(path, media_type="application/json")


def anomaly_enabled():
    return os.environ.get("SENTINEL_NHI_ENABLE_M8") == "1"


def scoped_experiment(snapshot):
    return read_scoped_live_report(SNAPSHOT.with_name(ANOMALY_LIVE_REPORT), snapshot)


def report_in_scope(report, settings):
    project = report.get("project_id") or report.get("project")
    region = report.get("region")
    arn = report.get("role_arn") or report.get("identity_arn")
    if project is None and arn:
        project = arn.split(":")[4] if len(arn.split(":")) > 4 else None
    return project == settings.project_id and (region is None or region == settings.region)


@app.get("/anomaly")
def anomaly(request: Request = None):
    settings = request.state.settings if request is not None else None
    if not (settings.experimental_enabled if settings else anomaly_enabled()):
        return {"enabled": False, "label": "Experimental"}
    snapshot = request.state.snapshot
    activity_db = ACTIVITY_DB if settings.activity_enabled else ACTIVITY_DB.with_name("activity-disabled")
    live = live_eligibility(activity_db, snapshot)
    report = read_json(SNAPSHOT.with_name(ANOMALY_LAB_REPORT), None)
    saved_live = scoped_experiment(snapshot) if settings.activity_enabled else None
    return {"enabled": True, "label": "Experimental", "live_eligibility": live,
            "synthetic": report, "saved_live": saved_live}


def saved_candidate_report(settings):
    path = SNAPSHOT.with_name(LAB_REPORT_NAME)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="No seeded candidate validation is saved.")
    report = json.loads(path.read_text(encoding="utf-8"))
    if not report_in_scope(report, settings):
        raise HTTPException(404, "No candidate evidence in the authorized workspace.")
    return report


def saved_reduction_benchmark(settings):
    report = read_json(SNAPSHOT.with_name("live-least-privilege-reduction.json"), {})
    if not report_in_scope(report, settings) or not report.get("cleanup_verification", {}).get("verified"):
        return None
    cases = report["workloads"]
    reductions, replay_count = [], 0
    for case in cases:
        if validation_status(case) != "Tested":
            return None
        checks = case["checks"]
        allowed = {label: {row["action"].lower() for row in checks["simulation"]["cases"]
                           if row["policy"] == label and row["actual"] == "allowed"}
                   for label in ("baseline", "candidate")}
        if not allowed["baseline"] or not allowed["candidate"] <= allowed["baseline"]:
            return None
        reductions.append(1 - len(allowed["candidate"]) / len(allowed["baseline"]))
        replay_count += len(checks["replay"]["pairs"])
    if not reductions:
        return None
    return {"workloads": len(cases), "paired_replays": replay_count,
            "median_action_reduction": median(reductions), "observation_history": "seeded"}


@app.get("/recommendation-lab")
def recommendation_lab(request: Request):
    report = saved_candidate_report(request.state.settings)
    checks = report["checks"]
    pairs = checks.get("replay", {}).get("pairs", [])
    return {
        "scope": report["scope"], "status": validation_status(report),
        "checks": {name: gate["status"] for name, gate in checks.items()},
        "paired_replays": len(pairs), "candidate_successes": sum(row["candidate_ok"] for row in pairs),
        "candidate_access_denied": sum(row.get("candidate_error") == "AccessDenied" for row in pairs),
        "removed": report["draft"]["removed"], "cleanup_completed": report["cleanup_completed"],
        "reduction_benchmark": saved_reduction_benchmark(request.state.settings),
    }


class CandidateExportRequest(BaseModel):
    diagnostic: bool = False
    output: Literal["zip", "json"] = "zip"


@app.post("/recommendation-lab/export")
def recommendation_lab_export(payload: CandidateExportRequest, request: Request):
    require(request, "Analyst")
    settings = request.state.settings
    report = saved_candidate_report(settings)
    removed = report["draft"]["removed"]
    if any(fnmatchcase(item["action"].lower(), pattern.lower())
           for item in removed for pattern in settings.protected_operations):
        raise HTTPException(409, "The candidate removes a protected operation.")
    try:
        filename, content = export_candidate(report, analyst=True, diagnostic=payload.diagnostic)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if payload.output == "json":
        if validation_status(report) != "Tested":
            raise HTTPException(409, "Only a Tested candidate can be exported as standalone policy JSON.")
        return reports.attachment(json.dumps(report["draft"]["policy"], indent=2) + "\n",
                                  "sentinel-tested-candidate.json", "application/json")
    return Response(content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store",
    })


@app.get("/activity")
def activity(request: Request):
    """Show saved management history and replayed events in separate groups."""
    settings = request.state.settings
    if not settings.activity_enabled:
        return {"counts": {}, "events": [], "last_imports": {}, "trail_monitor": {"state": "disabled"}}
    config = read_json(TRAIL_CONFIG, {})
    monitor = current_status() if report_in_scope(config, settings) else {"state": "unconfigured"}
    return {**activity_summary(ACTIVITY_DB, scope=(settings.project_id, settings.region)), "trail_monitor": monitor}


@app.get("/lambda-trace")
def lambda_trace(request: Request):
    """Return the saved correlation between the lab workload and live CloudTrail."""
    if not LAMBDA_TRACE_REPORT.is_file():
        raise HTTPException(status_code=404, detail="No verified Lambda trace was saved.")
    report = json.loads(LAMBDA_TRACE_REPORT.read_text(encoding="utf-8"))
    if not report_in_scope(report, request.state.settings):
        raise HTTPException(404, "No Lambda trace in the authorized workspace.")
    return report


@app.get("/shared-lambda-role")
def shared_lambda_role(request: Request):
    """Show saved evidence from the two-function shared-role test."""
    path = SNAPSHOT.with_name("lambda-shared-role-test.json")
    if not path.is_file():
        raise HTTPException(status_code=404, detail="No shared-role Lambda test was saved.")
    report = json.loads(path.read_text(encoding="utf-8"))
    if report["status"] != "verified" or not report_in_scope(report, request.state.settings):
        raise HTTPException(status_code=404, detail="The shared-role test is still in progress.")
    return {key: report[key] for key in ("role_arn", "before", "after", "cloudtrail_matches") if key in report}


@app.get("/compute-lab")
def compute_lab(request: Request):
    """Return saved ECS, EC2 and legacy identity test evidence."""
    reports = []
    for kind in ("ecs", "ec2", "legacy"):
        path = SNAPSHOT.with_name(f"{kind}-lab-test.json")
        if path.is_file():
            report = json.loads(path.read_text(encoding="utf-8"))
            if not report_in_scope(report, request.state.settings):
                continue
            reports.append({key: report[key] for key in (
                "kind", "status", "role_arn", "identity_arn", "workload_id", "binding", "cloudtrail", "cleanup_completed"
            ) if key in report})
    return reports


@app.get("/lab-drift")
def lab_drift(request: Request):
    """Show the latest saved, verified sandbox drift test."""
    reports = sorted(SNAPSHOT.parent.glob("drift-*-report.json"), key=lambda path: path.stat().st_mtime,
                     reverse=True)
    for report in reports:
        evidence = json.loads(report.read_text(encoding="utf-8"))
        if evidence.get("cleanup_verified") and "drift" in evidence and "restored" in evidence:
            result, restored = evidence["drift"], evidence["restored"]
            if not report_in_scope(result, request.state.settings):
                continue
            return {"role_arn": result["role_arn"], "checked_at": result["current_collected_at"],
                    "cleanup_verified": True, "checks": [
                        {"label": row["label"], "before": row["before"]["decision"],
                         "during": row["after"]["decision"], "restored": final["after"]["decision"]}
                        for row, final in zip(result["rows"], restored["rows"], strict=True)
                    ]}
    raise HTTPException(status_code=404, detail="No verified sandbox drift test was saved.")


class EvaluationRequest(BaseModel):
    policies: list[dict] = Field(max_length=20)
    action: str = Field(min_length=3, max_length=256)
    resource: str = Field(min_length=1, max_length=2048)
    context: dict[str, str | None] = Field(default_factory=dict)
    boundary: dict | None = None
    bucket_policy: dict | None = None
    resource_policy: dict | None = None
    session_policies: list[dict] | None = Field(default=None, min_length=1, max_length=20)
    scp_levels: list[list[dict]] | None = Field(default=None, min_length=1, max_length=8)
    principal_arn: str | None = Field(default=None, max_length=2048)


@app.post("/evaluate-policy")
def evaluate_policy(request: EvaluationRequest):
    """Local supplied-policy analysis; does not call AWS or establish live access."""
    if request.bucket_policy is not None and request.resource_policy is not None:
        raise HTTPException(422, "Supply one applicable resource policy for this request.")
    return evaluate(request.policies, request.action, request.resource, request.context, request.boundary,
                    bucket_policy={"status": "collected", "document": request.bucket_policy}
                    if request.bucket_policy is not None else None, principal_arn=request.principal_arn,
                    resource_policy={"status": "collected", "document": request.resource_policy}
                    if request.resource_policy is not None else None,
                    session_policies=request.session_policies, scp_levels=request.scp_levels)


class ComparisonProbe(BaseModel):
    label: str = Field(default="Permission question", max_length=120)
    action: str = Field(min_length=3, max_length=256)
    resource: str = Field(min_length=1, max_length=2048)
    context: dict[str, str | None] = Field(default_factory=dict)
    include_bucket_policy: bool = False
    trust_caller_arn: str | None = Field(default=None, min_length=1, max_length=2048)


class ComparisonRequest(BaseModel):
    policies_before: list[dict] = Field(max_length=20)
    policies_after: list[dict] = Field(max_length=20)
    requests: list[ComparisonProbe] = Field(min_length=1, max_length=100)
    boundary: dict | None = None


@app.post("/compare-policies")
def compare_policies(request: ComparisonRequest):
    """Local proposed-change preview. Does not persist baselines or change AWS."""
    if any(probe.include_bucket_policy or probe.trust_caller_arn is not None for probe in request.requests):
        raise HTTPException(422, "Bucket and trust probes require saved role snapshots.")
    return compare(request.policies_before, request.policies_after,
                   [probe.model_dump() for probe in request.requests], request.boundary)


class InventoryFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    q: str = Field(default="", max_length=150)
    kind: Literal["", "T1", "T2", "T3", "T4", "T5", "Unclassified"] = ""
    state: Literal["", "Active", "Unbound-active", "Dormant", "Orphan", "Insufficient evidence"] = ""
    band: Literal["", "Low", "Medium", "High", "Critical", "Uncertain"] = ""


class InventoryPage(InventoryFilters):
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=20, ge=1, le=100)


@app.get("/identity-directory")
def identity_directory(request: Request, filters: Annotated[InventoryPage, Query()]):
    snapshot, settings = request.state.snapshot, request.state.settings
    total, rows = directory_rows(snapshot, settings, SNAPSHOT.parent, ACTIVITY_DB, **filters.model_dump())
    status = monitor_status(SNAPSHOT.with_name("inventory-monitor-status.json"), snapshot)
    return {"scan": scan_age(snapshot, settings), "total": total, "rows": rows,
            "oidc_coverage": snapshot.get("oidc_coverage"), "monitor": status}


@app.get("/identity-detail")
def identity_detail(request: Request, arn: str = Query(max_length=600)):
    snapshot, settings = request.state.snapshot, request.state.settings
    identity = next((row for row in snapshot["identities"] if row["arn"] == arn), None)
    if identity is None:
        raise HTTPException(404, "Identity not present in the authorized scan.")
    activity_path = ACTIVITY_DB if settings.activity_enabled else None
    review = baseline_evidence(baseline.DATABASE, snapshot, arn, activity_path)
    return {**identity_evidence(identity, snapshot, SNAPSHOT.parent, ACTIVITY_DB, settings,
                                risk_checks={arn: review["comparison"]}, include_sensitivity=True),
            "scan": scan_age(snapshot, settings), "policies": identity.get("permission_policies"),
            "oidc_providers": [provider for provider in snapshot.get("oidc_providers", [])
                               if arn in provider.get("referenced_by", [])],
            "iam_last_used": identity.get("iam_last_used"),
            "legacy_key_usage": identity.get("access_keys", []),
            "effective_permissions": effective_permission_evidence(snapshot, arn),
            "baseline": review, "permission_graph": permission_graph(identity, snapshot, review)}


def effective_permission_evidence(snapshot, arn):
    evidence = snapshot.get("effective_permissions", {})
    result = evidence.get("identities", {}).get(arn)
    if result is None:
        return None
    return {"catalogue_version": evidence["catalogue_version"], "engine_version": evidence["engine_version"],
            "scope": evidence["scope"], "result": result}


def check_saved_version(snapshot, settings):
    try:
        current = read_inventory(SNAPSHOT, settings)
    except (OSError, ValueError) as exc:
        raise HTTPException(409, "The saved inventory could not be rechecked.") from exc
    if findings.digest(current) != findings.digest(snapshot):
        raise HTTPException(409, "The inventory changed. Reload the saved evidence.")


class FirstBaselineRequest(BaseModel):
    arn: str = Field(max_length=600)
    scan_version: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(min_length=1, max_length=500)
    probes: list[ComparisonProbe] = Field(default_factory=list, max_length=100)


@app.post("/baseline/initial")
def initial_baseline(payload: FirstBaselineRequest, request: Request):
    snapshot = request.state.snapshot
    if findings.digest(snapshot) != payload.scan_version:
        raise HTTPException(409, "The inventory changed. Review the current scan.")
    try:
        with analyst_mutation(request) as actor:
            check_saved_version(snapshot, request.state.settings)
            baseline.record_scan(baseline.DATABASE, snapshot)
            return baseline.approve(baseline.DATABASE, payload.arn, payload.scan_version, 0,
                                    payload.reason, actor.username, [probe.model_dump() for probe in payload.probes])
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


class FindingFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["Drift", "Lifecycle", "Risk", "Experimental"] | None = None
    finding_type: Literal[*findings.FINDING_TYPES] | None = None
    state: Literal["Open", "Approved", "Resolved", "Superseded", "Suppressed"] | None = None
    triage_status: Literal[*findings.TRIAGE_STATUSES] | None = None
    owner: str | None = Field(default=None, max_length=80)
    overdue: bool | None = None


def visible_findings(request, filters, *, limit=250):
    settings = request.state.settings
    return findings.list_findings(baseline.DATABASE, settings.project_id, settings.region, **filters.model_dump(),
                                 experimental=settings.experimental_enabled and settings.activity_enabled, limit=limit)


@app.get("/findings")
def list_findings(request: Request, filters: Annotated[FindingFilters, Query()]):
    return visible_findings(request, filters)


@app.get("/findings/triage-summary")
def findings_triage_summary(request: Request):
    """Triage/SLA rollup over stored findings (no AWS call)."""
    rows = visible_findings(request, FindingFilters(), limit=10000)
    return findings.triage_summary(rows)


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal[*findings.TRIAGE_STATUSES] | None = None
    owner: str | None = Field(default=None, max_length=80)
    due_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    sla_days: int | None = Field(default=None, ge=1, le=365)
    note: str | None = Field(default=None, max_length=500)


@app.post("/findings/{finding_id}/triage")
def triage_finding(finding_id: str, payload: TriageRequest, request: Request):
    """Partial triage update (Analyst); omitted fields stay unchanged,
    an explicit null clears owner/due_date/sla_days/note."""
    updates = {name: getattr(payload, name) for name in payload.model_fields_set}
    if not updates:
        raise HTTPException(422, "Provide at least one triage field to update.")
    snapshot, settings = request.state.snapshot, request.state.settings
    try:
        with analyst_mutation(request) as actor:
            check_saved_version(snapshot, settings)
            return findings.set_triage(
                baseline.DATABASE, snapshot, finding_id, updates, actor.username,
                experimental=settings.experimental_enabled and settings.activity_enabled)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/findings/refresh")
def refresh_findings(request: Request):
    require(request, "Analyst")
    snapshot, settings = request.state.snapshot, request.state.settings
    try:
        with analyst_mutation(request):
            check_saved_version(snapshot, request.state.settings)
            queue_status = sync_workspace_findings(baseline.DATABASE, SNAPSHOT, snapshot, settings, ACTIVITY_DB)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"refreshed": True, "scan_version": findings.digest(snapshot), "reevaluation_status": queue_status}


class DriftReviewRequest(BaseModel):
    scan_version: str = Field(pattern=r"^[a-f0-9]{64}$")
    baseline_version: int = Field(ge=1)
    decision: Literal["Approve", "Keep open"]
    reason: str = Field(min_length=1, max_length=500)


@app.post("/findings/{finding_id}/review")
def review_finding(finding_id: str, payload: DriftReviewRequest, request: Request):
    try:
        with analyst_mutation(request) as actor:
            check_saved_version(request.state.snapshot, request.state.settings)
            return findings.review_drift(baseline.DATABASE, request.state.snapshot, finding_id, payload.scan_version,
                                         payload.baseline_version, payload.decision, payload.reason, actor.username)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/reports/inventory.csv")
def inventory_report(request: Request, filters: Annotated[InventoryFilters, Query()]):
    snapshot, settings = request.state.snapshot, request.state.settings
    selected = filters.model_dump()
    _, rows = directory_rows(snapshot, settings, SNAPSHOT.parent, ACTIVITY_DB, **selected)
    return reports.csv_report("sentinel-inventory.csv", report_metadata(request, selected),
                              reports.INVENTORY_FIELDS, reports.inventory_rows(rows))


@app.get("/reports/findings.pdf")
def finding_report(request: Request, filters: Annotated[FindingFilters, Query()]):
    selected = filters.model_dump()
    rows = visible_findings(request, filters, limit=1001)
    if len(rows) > 1000:
        raise HTTPException(422, "More than 1,000 findings match. Narrow the category or state filter.")
    return reports.findings_pdf(report_metadata(request, selected), rows)


@app.get("/reports/findings.sarif")
def finding_sarif_report(request: Request, filters: Annotated[FindingFilters, Query()]):
    """Findings as masked SARIF 2.1.0 for code-scanning aggregators.

    Same filters and 1,000-finding cap as the PDF report; account
    IDs masked to ****last4 and secret-shaped evidence redacted
    (sentinel_nhi.sarif_export), so the file can leave the dashboard.
    """
    selected = filters.model_dump()
    rows = visible_findings(request, filters, limit=1001)
    if len(rows) > 1000:
        raise HTTPException(422, "More than 1,000 findings match. Narrow the category or state filter.")
    document = sarif_export.build_sarif(rows, report_metadata(request, selected))
    errors = sarif_export.validate_sarif(document)
    if errors:
        raise HTTPException(500, "SARIF export failed its structural check.")
    return reports.attachment(json.dumps(document, indent=2) + "\n",
                              "sentinel-findings.sarif", "application/sarif+json")


@app.get("/reports/baseline-audit.csv")
def audit_report(request: Request):
    settings = request.state.settings
    rows = findings.audit_rows(baseline.DATABASE, settings.project_id, settings.region)
    return reports.csv_report("sentinel-baseline-audit.csv", report_metadata(request, {}),
                              reports.AUDIT_FIELDS, rows)


@app.get("/reports/weekly-baseline-audit.csv")
def weekly_audit_report(request: Request):
    settings = request.state.settings
    rows = findings.weekly_audit_rows(baseline.DATABASE, settings.project_id, settings.region)
    return reports.csv_report("sentinel-weekly-baseline-audit.csv",
                              report_metadata(request, {"window_days": 7, "operations": ["Auto-accept", "Suppress"]}),
                              reports.AUDIT_FIELDS, rows)


def report_metadata(request, filters):
    snapshot = request.state.snapshot
    return reports.metadata(snapshot, scan_age(snapshot, request.state.settings), filters, findings.digest(snapshot))



class SuppressionRequest(BaseModel):
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    days: int = Field(ge=1, le=30)
    reason: str = Field(min_length=1, max_length=500)


@app.post("/findings/{finding_id}/suppress")
def suppress_finding(finding_id: str, payload: SuppressionRequest, request: Request):
    snapshot, settings = request.state.snapshot, request.state.settings
    try:
        with analyst_mutation(request) as actor:
            check_saved_version(snapshot, request.state.settings)
            return findings.suppress(baseline.DATABASE, snapshot, finding_id, payload.revision, payload.days,
                                     payload.reason, actor.username,
                                     experimental=settings.experimental_enabled and settings.activity_enabled)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc

