"""T4 legacy fixture harness: temporary IAM user + access key, no console.

Creates exactly one user, ``SentinelNHI-Lab-Legacy`` (path
``/sentinel-nhi-lab/``, lab tags), one access key, and the ReadExample-like
inline policy used by the role fixtures -- then runs read-only discovery
and checks the identity classifies as T4 (legacy machine user: access key,
no console password) with the inline policy collected, plus the
findings-input expectations for a fresh key. Cleanup deletes the access
key, inline policy, and user by design, even when a check fails, and the
cleanup outcome is part of the report.

The secret access key is discarded immediately after creation: it is
never printed, saved, or used (no STS call with it). Only the access key
ID's last four characters appear in the report. The AWS account ID is
masked in the report. If a user with the fixture name already exists the
harness refuses and touches nothing -- it never deletes a pre-existing
identity it did not create.
"""

from datetime import datetime, timezone
import json
from time import sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import lab_session
from sentinel_nhi.lab.seed_policies import POLICY_NAME, fixture_policy

USER_NAME = "SentinelNHI-Lab-Legacy"
USER_PATH = "/sentinel-nhi-lab/"
TAGS = [{"Key": "Project", "Value": "Sentinel-NHI"},
        {"Key": "SentinelNHILab", "Value": "legacy-t4-v1"},
        {"Key": "Name", "Value": USER_NAME}]


def mask_account(value):
    """Mask a 12-digit account ID (or an ARN containing one) to last 4."""
    text = str(value)
    if len(text) == 12 and text.isdigit():
        return "****" + text[-4:]
    parts = text.split(":")
    if len(parts) > 4 and len(parts[4]) == 12 and parts[4].isdigit():
        parts[4] = "****" + parts[4][-4:]
        return ":".join(parts)
    return text


def findings_check(identity):
    """Findings-input expectations for the fresh T4 fixture (no DB write).

    Mirrors sentinel_nhi.findings.reconcile_identity_findings rules that
    apply to a just-created legacy user: the key is minutes old, so no
    "Unrotated key" finding is expected (that needs an active key at
    least 90 days old); an IAM user has no role trust, so no "External
    trust" finding; console access is absent, which is what makes the
    identity T4 rather than mixed-access.
    """
    keys = identity.get("access_keys") or []
    active = [key for key in keys if key.get("status") == "Active"]
    return {
        "basis": "findings inputs from the discovery snapshot; no findings DB write",
        "console_access": identity.get("console_access"),
        "active_access_keys": len(active),
        "unrotated_key_finding_expected": False,
        "unrotated_key_reason": "fresh key, far below the 90-day overdue threshold",
        "external_trust_finding_expected": False,
        "external_trust_reason": "IAM user has no role trust policy (risk factor E=0)",
    }


def _classify(snapshot, arn):
    candidates = [row for row in snapshot.get("identities", []) if row.get("arn") == arn]
    if len(candidates) != 1:
        return None, f"expected exactly one discovery identity for the fixture, found {len(candidates)}"
    identity = candidates[0]
    if identity.get("types") != ["T4"] or identity.get("classification") != "candidate":
        return identity, (f"expected T4 candidate, got types={identity.get('types')} "
                          f"classification={identity.get('classification')}")
    if identity.get("console_access") is not False:
        return identity, f"expected no console access, got {identity.get('console_access')!r}"
    policies = identity.get("permission_policies") or {}
    inline = [doc for doc in policies.get("documents", [])
              if doc.get("kind") == "inline" and doc.get("source") == POLICY_NAME]
    if policies.get("status") != "collected" or not inline:
        return identity, (f"inline policy {POLICY_NAME} not collected "
                          f"(status={policies.get('status')})")
    return identity, None


def run_legacy_lab(iam, *, scan_fn, policy_document, project_id, region=REGION,
                   sleep_fn=sleep, attempts=3):
    """Create, verify, and always clean up the T4 fixture. Returns report.

    ``iam`` and ``scan_fn`` are injected so unit tests can drive the whole
    lifecycle with fake clients; ``main()`` wires the live ones. The
    report never contains the secret access key or the full account ID.
    """
    report = {"kind": "legacy-t4", "project": mask_account(project_id), "region": region,
              "status": "started", "workload_id": USER_NAME, "path": USER_PATH,
              "policy_name": POLICY_NAME,
              "started_at": datetime.now(timezone.utc).isoformat(),
              "cleanup": {"access_key_deleted": False, "inline_policy_deleted": False,
                          "user_deleted": False, "errors": []}}
    created_user = created_key_id = created_policy = False
    try:
        try:
            iam.get_user(UserName=USER_NAME)
        except iam.exceptions.NoSuchEntityException:
            pass
        else:
            raise RuntimeError(
                f"{USER_NAME} already exists; refusing to touch a pre-existing identity.")
        user = iam.create_user(UserName=USER_NAME, Path=USER_PATH, Tags=TAGS)["User"]
        created_user = True
        arn = user["Arn"]
        report["identity_arn"] = mask_account(arn)
        key = iam.create_access_key(UserName=USER_NAME)["AccessKey"]
        created_key_id = key["AccessKeyId"]
        # Discard the secret immediately: never printed, saved, or used.
        key.pop("SecretAccessKey", None)
        del key
        report["access_key_id_last4"] = created_key_id[-4:]
        report["console_password_created"] = False
        iam.put_user_policy(UserName=USER_NAME, PolicyName=POLICY_NAME,
                            PolicyDocument=json.dumps(policy_document))
        created_policy = True
        for _ in range(12):
            if iam.generate_credential_report()["State"] == "COMPLETE":
                break
            sleep_fn(2)
        else:
            raise RuntimeError("IAM did not generate the credential report in time.")
        identity = problem = None
        for attempt in range(attempts):
            snapshot = scan_fn()
            identity, problem = _classify(snapshot, arn)
            if problem is None:
                break
            if attempt < attempts - 1:
                sleep_fn(3)
        if problem is not None:
            relevant = [error for error in snapshot.get("errors", [])
                        if USER_NAME in json.dumps(error.get("subject"))]
            report["discovery_errors"] = relevant
            report["observed_types"] = identity.get("types") if identity else None
            report["observed_classification"] = (
                identity.get("classification") if identity else "missing")
            raise RuntimeError(f"T4 discovery check failed: {problem}")
        report["observed_types"] = identity["types"]
        report["observed_classification"] = identity["classification"]
        report["console_access_source"] = identity.get("console_access_source")
        report["inline_policy_collected"] = True
        report["findings_check"] = findings_check(identity)
        report["status"] = "workload_verified"
    except Exception as exc:  # cleanup below runs regardless; error is reported
        report.update(status="incomplete", error=str(exc))
    finally:
        cleanup = report["cleanup"]
        if created_key_id:
            try:
                iam.delete_access_key(UserName=USER_NAME, AccessKeyId=created_key_id)
                cleanup["access_key_deleted"] = True
            except Exception as exc:
                cleanup["errors"].append(f"delete_access_key: {exc}")
        if created_policy:
            try:
                iam.delete_user_policy(UserName=USER_NAME, PolicyName=POLICY_NAME)
                cleanup["inline_policy_deleted"] = True
            except Exception as exc:
                cleanup["errors"].append(f"delete_user_policy: {exc}")
        if created_user:
            try:
                iam.delete_user(UserName=USER_NAME)
                cleanup["user_deleted"] = True
            except Exception as exc:
                cleanup["errors"].append(f"delete_user: {exc}")
            if cleanup["user_deleted"]:
                try:
                    iam.get_user(UserName=USER_NAME)
                except iam.exceptions.NoSuchEntityException:
                    cleanup["user_absent_verified"] = True
                except Exception as exc:
                    cleanup["errors"].append(f"verify_user_absent: {exc}")
                else:
                    cleanup["user_absent_verified"] = False
                    cleanup["errors"].append("temporary user still visible after cleanup")
    cleanup_done = (not created_user or (
        cleanup["user_deleted"] and cleanup.get("user_absent_verified") is True
        and (not created_key_id or cleanup["access_key_deleted"])
        and (not created_policy or cleanup["inline_policy_deleted"])))
    report["cleanup_completed"] = bool(cleanup_done and not cleanup["errors"])
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "fixture verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return report


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.check_legacy_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    iam = session.client("iam", config=config)
    path = SNAPSHOT.with_name("legacy-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_legacy_lab(iam, scan_fn=scan, policy_document=fixture_policy(),
                            project_id=PROJECT)
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
