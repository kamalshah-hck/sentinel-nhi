"""Cross-account audit-role harness (live, guarded).

Deploys a SECOND, disposable audit stack (``sentinel-nhi-audit-test2``)
from the client-onboarding CloudFormation template, proves the
External ID gate and the built-in assume-role path end to end, then
deletes the stack and verifies it absent:

- the template's ``AuditRoleName`` parameter (default
  ``SentinelNHI-Audit-ReadOnly``, unchanged for clients) is set to
  ``SentinelNHI-Audit-ReadOnly-Test2`` so this stack never collides
  with the retained first audit-test stack/role, which is not touched;
- a fresh External ID is generated per run, written to a 0600 file
  and placed in ``SENTINEL_NHI_EXTERNAL_ID`` for the cycle, and is
  never printed, logged, or written to the report (error text is
  scrubbed of it and of the deliberately wrong ID). The file is
  removed once the stack is verified absent; if stack deletion
  fails it is kept and its path (only) is reported;
- correct-ID assumption goes through ``sentinel_nhi.aws_session``
  (``SessionFactory``), retrying only bounded IAM propagation lag,
  and the assumed identity is checked;
- wrong-ID and missing-ID assumption are then both required to be
  denied -- after the correct ID has worked, so a denial cannot be
  explained away as propagation lag;
- one scheduler ``--once``-equivalent cycle runs under the assumed
  role in a throwaway data directory. A full cycle (discovery +
  activity import + baseline) is used rather than discovery alone
  because the scheduler's assume-role wiring -- including the
  activity import's own assumption -- is exactly what this proves;
  it is one read-only scan, the same cost as any scheduled cycle.
  ``complete`` or ``partial`` passes (partial honestly records any
  audit-policy scope gaps in the cycle summary); ``failed`` or zero
  discovered identities does not.

Honesty boundary: auditor and client are the same account here (the
trust principal is this account's root), so this proves the template,
the External ID gate, and the assume-role/scheduler wiring -- not a
literal two-account deployment.

Cleanup always runs in ``finally``: delete the stack this run
created and poll until it is absent (``DELETE_COMPLETE`` or
does-not-exist). If the stack or the Test2 role already exists the
harness refuses before creating anything and deletes nothing. The
AWS account ID is masked everywhere in the report.

Live run (parent/operator, CloudShell):
``python -m sentinel_nhi.lab.check_cross_account_lab --i-understand-live-aws``
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
from tempfile import mkdtemp
from time import sleep

from sentinel_nhi import paths
from sentinel_nhi.aws_session import EXTERNAL_ID_ENV, SessionFactory
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import _masked
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session

STACK_NAME = "sentinel-nhi-audit-test2"
ROLE_NAME = "SentinelNHI-Audit-ReadOnly-Test2"
PERMISSION_MODE = "CustomScoped"
LAB_TAG = "cross-account-v1"
TEMPLATE_NAME = "sentinel-nhi-audit-role.cloudformation.yaml"
TEMPLATE_ENV = "SENTINEL_NHI_AUDIT_TEMPLATE"
WRONG_EXTERNAL_ID = "snhi-wrong-external-id-0000"
CREATE_TERMINAL_OK = "CREATE_COMPLETE"
CREATE_TERMINAL_BAD = {"CREATE_FAILED", "ROLLBACK_IN_PROGRESS",
                       "ROLLBACK_FAILED", "ROLLBACK_COMPLETE",
                       "DELETE_IN_PROGRESS", "DELETE_FAILED",
                       "DELETE_COMPLETE"}


def template_path(explicit=None, environ=None):
    """Locate the client-onboarding template in either tree layout.

    Publish tree: ``<repo>/client-onboarding/`` beside the package.
    Code tree: ``client-onboarding/`` sits beside ``code/``, one level
    higher. ``SENTINEL_NHI_AUDIT_TEMPLATE`` overrides both.
    """
    env = os.environ if environ is None else environ
    override = explicit or env.get(TEMPLATE_ENV, "").strip()
    if override:
        path = Path(override).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"{TEMPLATE_ENV} points at a missing file.")
        return path
    here = Path(__file__).resolve()
    candidates = [parent / "client-onboarding" / TEMPLATE_NAME
                  for parent in (here.parents[2], here.parents[3])]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f"Could not find client-onboarding/{TEMPLATE_NAME} beside the "
        f"package; set {TEMPLATE_ENV} to its path.")


def _scrub(value, secrets_to_hide, project_id):
    """Mask the account ID and remove every secret from a report value."""
    value = _masked(value, project_id)
    if isinstance(value, dict):
        return {key: _scrub(item, secrets_to_hide, project_id)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(item, secrets_to_hide, project_id) for item in value]
    if isinstance(value, str):
        for secret in secrets_to_hide:
            if secret:
                value = value.replace(secret, "[external-id-redacted]")
    return value


def _error_code(exc):
    response = getattr(exc, "response", None) or {}
    return (response.get("Error") or {}).get("Code") or type(exc).__name__


def _describe_stack(cfn):
    """The fixture stack dict, or None when CloudFormation says absent."""
    try:
        stacks = cfn.describe_stacks(StackName=STACK_NAME).get("Stacks", [])
    except Exception as exc:
        if "does not exist" in str(exc):
            return None
        raise
    return stacks[0] if stacks else None


def _refuse_pre_existing(cfn, iam):
    """Refuse (creating/deleting nothing) if the fixture names exist."""
    stack = _describe_stack(cfn)
    if stack is not None and stack.get("StackStatus") != "DELETE_COMPLETE":
        raise RuntimeError(
            f"Stack {STACK_NAME} already exists "
            f"({stack.get('StackStatus')}); refusing to touch it.")
    try:
        iam.get_role(RoleName=ROLE_NAME)
    except iam.exceptions.NoSuchEntityException:
        pass
    else:
        raise RuntimeError(f"Role {ROLE_NAME} already exists; refusing to touch it.")


def _write_external_id_file(path, external_id):
    """Write the External ID to a 0600 file (never printed or logged)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(handle, 0o600)  # in case the file already existed wider
        os.write(handle, (external_id + "\n").encode("utf-8"))
    finally:
        os.close(handle)
    return path


def _assume_denied(sts, role_arn, external_id):
    """One assumption that must be denied; returns its verdict record."""
    request = {"RoleArn": role_arn, "RoleSessionName": "sentinel-nhi-lab-denied",
               "DurationSeconds": 900}
    if external_id is not None:
        request["ExternalId"] = external_id
    try:
        sts.assume_role(**request)
    except Exception as exc:
        return {"denied": True, "error_code": _error_code(exc)}
    return {"denied": False, "error_code": None}


def _scheduler_cycle(role_arn, region, project_id, data_dir):
    """The real scheduler --once cycle under the assumed audit role."""
    from sentinel_nhi.scheduler import SchedulerConfig, run_once

    config = SchedulerConfig(profile=paths.profile(), region=region,
                             assume_role_arn=role_arn, project_id=project_id,
                             data_dir=Path(data_dir))
    return run_once(config)


def _default_assume(role_arn, external_id, region):
    factory = SessionFactory(paths.profile(), role_arn,
                             environ={EXTERNAL_ID_ENV: external_id})
    return factory(region)


def run_cross_account_lab(cfn, iam, sts, *, template_body, project_id,
                          external_id_path, region=REGION,
                          assume_fn=None, cycle_fn=None, environ=None,
                          sleep_fn=sleep, poll_seconds=5,
                          create_attempts=60, delete_attempts=60,
                          assume_attempts=10):
    """Deploy, verify, and always delete the second audit stack.

    Clients, ``assume_fn`` and ``cycle_fn`` are injected so unit tests
    can drive the whole lifecycle with fakes; ``main()`` wires the
    live ones. The report never contains the full account ID or
    either External ID.
    """
    assume_fn = assume_fn or _default_assume
    cycle_fn = cycle_fn or _scheduler_cycle
    env = os.environ if environ is None else environ
    external_id = "snhi-test2-" + secrets.token_urlsafe(32)
    hide = (external_id, WRONG_EXTERNAL_ID)
    report = {"kind": "cross-account-audit-role",
              "project": mask_account(project_id), "region": region,
              "status": "started",
              "same_account_simulation": True,
              "fixtures": {"stack": STACK_NAME, "role": ROLE_NAME,
                           "permission_mode": PERMISSION_MODE,
                           "template": TEMPLATE_NAME},
              "external_id": "generated per run; 0600 file + "
                             f"{EXTERNAL_ID_ENV} during the run; "
                             "never printed or reported",
              "external_id_file": str(external_id_path),
              "started_at": datetime.now(timezone.utc).isoformat(),
              "checks": {},
              "cleanup": {"stack_delete_requested": False,
                          "stack_absent_verified": False,
                          "external_id_file_removed": False, "errors": []}}
    created = False
    create_attempted = False
    previous_env = env.get(EXTERNAL_ID_ENV)
    data_dir = None
    try:
        if "AuditRoleName" not in template_body or "NoEcho: true" not in template_body:
            raise RuntimeError(
                "Template lacks the AuditRoleName parameter or NoEcho "
                "ExternalId; refusing to deploy a stale template.")
        _refuse_pre_existing(cfn, iam)
        _write_external_id_file(external_id_path, external_id)
        env[EXTERNAL_ID_ENV] = external_id

        create_attempted = True
        cfn.create_stack(
            StackName=STACK_NAME, TemplateBody=template_body,
            Capabilities=["CAPABILITY_NAMED_IAM"],
            TimeoutInMinutes=10,
            Parameters=[
                {"ParameterKey": "AuditorAccountId",
                 "ParameterValue": str(project_id)},
                {"ParameterKey": "ExternalId", "ParameterValue": external_id},
                {"ParameterKey": "PermissionMode",
                 "ParameterValue": PERMISSION_MODE},
                {"ParameterKey": "AuditRoleName", "ParameterValue": ROLE_NAME},
            ],
            Tags=[{"Key": "Project", "Value": "Sentinel-NHI"},
                  {"Key": "SentinelNHILab", "Value": LAB_TAG}])
        created = True

        stack = None
        for attempt in range(create_attempts):
            stack = _describe_stack(cfn)
            status = (stack or {}).get("StackStatus")
            if status == CREATE_TERMINAL_OK:
                break
            if status in CREATE_TERMINAL_BAD or stack is None:
                reason = (stack or {}).get("StackStatusReason", "")
                raise RuntimeError(
                    f"Stack creation ended {status}: {reason}".strip())
            if attempt < create_attempts - 1:
                sleep_fn(poll_seconds)
        else:
            raise RuntimeError("Stack creation did not complete in time.")
        outputs = {row["OutputKey"]: row["OutputValue"]
                   for row in stack.get("Outputs", [])}
        role_arn = outputs.get("AuditRoleArn", "")
        expected_arn = f"arn:aws:iam::{project_id}:role/{ROLE_NAME}"
        if role_arn != expected_arn:
            raise RuntimeError("Stack AuditRoleArn output does not match "
                               "the expected Test2 role.")
        role = iam.get_role(RoleName=ROLE_NAME)["Role"]
        tags = {tag["Key"]: tag["Value"] for tag in role.get("Tags", [])}
        if tags.get("Purpose") != "SentinelNHI-Audit" \
                or tags.get("AccessLevel") != "ReadOnly":
            raise RuntimeError("Test2 role tags do not match the audit template.")
        report["checks"]["stack_created"] = {
            "verified": True, "role_arn": _scrub(role_arn, hide, project_id)}

        identity = None
        assume_error = None
        for attempt in range(1, assume_attempts + 1):
            try:
                session = assume_fn(role_arn, external_id, region)
                identity = session.client("sts").get_caller_identity()
                break
            except Exception as exc:  # bounded IAM propagation retry
                assume_error = exc
                if attempt < assume_attempts:
                    sleep_fn(3)
        if identity is None:
            raise RuntimeError(
                f"Correct External ID assumption failed after "
                f"{assume_attempts} attempts: {assume_error}")
        assumed_ok = (identity.get("Account") == str(project_id)
                      and f"assumed-role/{ROLE_NAME}/" in identity.get("Arn", ""))
        report["checks"]["correct_external_id_assume"] = {
            "verified": bool(assumed_ok), "attempts": attempt,
            "assumed_identity": _scrub(identity.get("Arn", ""), hide, project_id)}
        if not assumed_ok:
            raise RuntimeError("Assumed identity is not the Test2 audit role.")

        wrong = _assume_denied(sts, role_arn, WRONG_EXTERNAL_ID)
        missing = _assume_denied(sts, role_arn, None)
        report["checks"]["wrong_external_id_denied"] = wrong
        report["checks"]["missing_external_id_denied"] = missing
        if not wrong["denied"] or not missing["denied"]:
            raise RuntimeError(
                "External ID gate failed: wrong/missing ID assumption "
                "was not denied.")

        data_dir = mkdtemp(prefix="sentinel-nhi-cross-account-lab-")
        record = cycle_fn(role_arn, region, project_id, data_dir)
        discovery = (record.get("steps") or {}).get("discovery") or {}
        cycle = {"status": record.get("status"),
                 "discovery_status": discovery.get("status"),
                 "identities": discovery.get("identities"),
                 "discovery_errors": discovery.get("errors"),
                 "steps": {name: step.get("status")
                           for name, step in (record.get("steps") or {}).items()},
                 "errors": record.get("errors", [])}
        report["checks"]["scheduler_cycle"] = _scrub(cycle, hide, project_id)
        if record.get("status") not in ("complete", "partial") \
                or not discovery.get("identities"):
            raise RuntimeError(
                f"Scheduler cycle under the assumed role did not complete "
                f"a discovery: status={record.get('status')!r} "
                f"identities={discovery.get('identities')!r}")
        report["status"] = "workload_verified"
    except Exception as exc:  # cleanup below runs regardless; error is reported
        report.update(status="incomplete",
                      error=str(_scrub(str(exc), hide, project_id)))
    finally:
        cleanup = report["cleanup"]
        if not created and create_attempted:
            # create_stack may have been accepted server-side before a
            # client-side failure; only delete a stack carrying our tag.
            try:
                stack = _describe_stack(cfn)
                tags = {tag["Key"]: tag["Value"]
                        for tag in (stack or {}).get("Tags", [])}
                created = bool(stack) and tags.get("SentinelNHILab") == LAB_TAG \
                    and stack.get("StackStatus") != "DELETE_COMPLETE"
            except Exception as exc:
                cleanup["errors"].append(
                    f"verify_stack_after_create_error: "
                    f"{_scrub(str(exc), hide, project_id)}")
        if created:
            try:
                cfn.delete_stack(StackName=STACK_NAME)
                cleanup["stack_delete_requested"] = True
            except Exception as exc:
                cleanup["errors"].append(
                    f"delete_stack: {_scrub(str(exc), hide, project_id)}")
            if cleanup["stack_delete_requested"]:
                for attempt in range(delete_attempts):
                    try:
                        stack = _describe_stack(cfn)
                    except Exception as exc:
                        cleanup["errors"].append(
                            f"verify_stack_absent: "
                            f"{_scrub(str(exc), hide, project_id)}")
                        break
                    status = (stack or {}).get("StackStatus")
                    if stack is None or status == "DELETE_COMPLETE":
                        cleanup["stack_absent_verified"] = True
                        break
                    if status == "DELETE_FAILED":
                        cleanup["errors"].append(
                            "stack deletion failed: "
                            + str(_scrub((stack or {}).get(
                                "StackStatusReason", ""), hide, project_id)))
                        break
                    if attempt < delete_attempts - 1:
                        sleep_fn(poll_seconds)
                else:
                    cleanup["errors"].append(
                        "stack still present after delete polling")
        else:
            cleanup["stack_absent_verified"] = True
        if cleanup["stack_absent_verified"]:
            try:
                Path(external_id_path).unlink(missing_ok=True)
                cleanup["external_id_file_removed"] = True
            except OSError as exc:
                cleanup["errors"].append(f"remove_external_id_file: {exc}")
        if previous_env is None:
            env.pop(EXTERNAL_ID_ENV, None)
        else:
            env[EXTERNAL_ID_ENV] = previous_env
        if data_dir:
            if report["status"] == "workload_verified" \
                    and cleanup["stack_absent_verified"] and not cleanup["errors"]:
                shutil.rmtree(data_dir, ignore_errors=True)
            else:
                report["scheduler_data_dir_kept"] = data_dir

    cleanup = report["cleanup"]
    report["cleanup_completed"] = bool(
        cleanup["stack_absent_verified"] and not cleanup["errors"])
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "checks verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return _scrub(report, hide, project_id)


def main():
    require_live_confirmation(mutating=True,
                              module="sentinel_nhi.lab.check_cross_account_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    path = SNAPSHOT.with_name("cross-account-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_cross_account_lab(
        session.client("cloudformation", config=config),
        session.client("iam", config=config),
        session.client("sts", config=config),
        template_body=template_path().read_text(encoding="utf-8"),
        project_id=PROJECT,
        external_id_path=SNAPSHOT.with_name("cross-account-lab-external-id.txt"))
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
