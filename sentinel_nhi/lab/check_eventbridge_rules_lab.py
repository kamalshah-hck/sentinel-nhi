"""EventBridge rule/target binding-fixture harness (live, guarded).

Creates only disposable, non-firing fixtures -- a DISABLED EventBridge
rule on the default bus (``rate(1 day)``, never fires while disabled)
whose rule ``RoleArn`` and single target ``RoleArn`` both point at a
disposable IAM role with no permission policies, targeting the
retained ActivityProbe Lambda -- then runs read-only discovery and
checks both role bindings appear on that role:

- ``schedule_workloads`` entry ``role_field=Rule.RoleArn``
  (``target_arn`` None, source ``events:ListRules``);
- ``schedule_workloads`` entry ``role_field=Target.RoleArn``
  (target = ActivityProbe, source ``events:ListTargetsByRule``);
- both DISABLED, ``live`` False, expression preserved, and the
  ``events_rules`` source in ``eventbridge_binding_coverage``
  reported collected.

This complements ``check_schedule_lab`` (rule -> Lambda workload
schedule) and ``check_binding_fixtures_lab`` (Scheduler schedule
role binding): the EventBridge rule/target *role* bindings were
previously fake-tested only.

Cleanup always runs in reverse creation order (remove target,
delete rule, delete role; absent-verified), even when a check
fails, and the cleanup outcome is part of the report. If the rule
or role name already exists the harness refuses before creating
anything and touches nothing -- it never deletes a pre-existing
resource it did not create. The ActivityProbe function is an input
only and is never modified or invoked. The AWS account ID is
masked everywhere in the report.

Live run (parent/operator, CloudShell):
``python -m sentinel_nhi.lab.check_eventbridge_rules_lab --i-understand-live-aws``
"""

from datetime import datetime, timezone
import json
from time import sleep

from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab import require_live_confirmation
from sentinel_nhi.lab.check_binding_fixtures_lab import _coverage, _identity, _masked
from sentinel_nhi.lab.check_legacy_lab import mask_account
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import FUNCTION as PROBE_FUNCTION, lab_session

RULE_NAME = "sentinelnhi-lab-rule"
EVENT_BUS = "default"
TARGET_ID = "probe"
ROLE_NAME = "SentinelNHI-Lab-EventBridge"
EXPRESSION = "rate(1 day)"
LAB_TAG = "eventbridge-rules-v1"
TAGS = [{"Key": "Project", "Value": "Sentinel-NHI"},
        {"Key": "SentinelNHILab", "Value": LAB_TAG}]


def verify_bindings(snapshot, expected):
    """Rule/target role-binding verdicts from one discovery snapshot."""
    role = _identity(snapshot, expected["role_arn"])
    entries = (role or {}).get("schedule_workloads") or []
    coverage = _coverage(snapshot, "eventbridge_binding_coverage")
    sources = ((snapshot.get("eventbridge_binding_coverage") or {})
               .get("role_bindings") or {}).get("sources") or {}
    events_source = sources.get("events_rules") or {}

    def verdict(role_field, source, target_arn):
        match = next((row for row in entries
                      if row.get("arn") == expected["rule_arn"]
                      and row.get("role_field") == role_field), None)
        problems = []
        if role is None:
            problems.append("disposable EventBridge role identity missing or ambiguous")
        if match is None:
            problems.append(f"no schedule_workloads entry with role_field={role_field}")
        else:
            if match.get("name") != RULE_NAME:
                problems.append(f"name={match.get('name')!r}, expected {RULE_NAME!r}")
            if match.get("event_bus") != EVENT_BUS:
                problems.append(f"event_bus={match.get('event_bus')!r}, expected {EVENT_BUS!r}")
            if match.get("target_arn") != target_arn:
                problems.append("target_arn does not match the fixture target")
            if match.get("state") != "DISABLED":
                problems.append(f"state={match.get('state')!r}, expected 'DISABLED'")
            if match.get("expression") != EXPRESSION:
                problems.append(
                    f"expression={match.get('expression')!r}, expected {EXPRESSION!r}")
            if match.get("live") is not False:
                problems.append("disabled rule reported live")
            if match.get("source") != source:
                problems.append(f"source={match.get('source')!r}, expected {source!r}")
        return {"verified": not problems, "problems": problems,
                "field": "schedule_workloads", "role": ROLE_NAME,
                "role_field": role_field, "binding": match, "coverage": coverage,
                "events_rules_source": {
                    "status": events_source.get("status", "missing"),
                    "items_seen": events_source.get("items_seen"),
                    "targets_seen": events_source.get("targets_seen"),
                    "errors": events_source.get("errors", [])}}

    return {
        "eventbridge_rule_role": verdict("Rule.RoleArn", "events:ListRules", None),
        "eventbridge_target_role": verdict(
            "Target.RoleArn", "events:ListTargetsByRule", expected["probe_arn"]),
    }


def _refuse_pre_existing(iam, events):
    """Refuse (creating nothing) if either fixture name exists."""
    try:
        iam.get_role(RoleName=ROLE_NAME)
    except iam.exceptions.NoSuchEntityException:
        pass
    else:
        raise RuntimeError(f"Role {ROLE_NAME} already exists; refusing to touch it.")
    try:
        events.describe_rule(Name=RULE_NAME, EventBusName=EVENT_BUS)
    except events.exceptions.ResourceNotFoundException:
        pass
    else:
        raise RuntimeError(f"Rule {RULE_NAME} already exists; refusing to touch it.")


def _put_rule(events, role_arn, sleep_fn):
    """Create the DISABLED rule, tolerating IAM role propagation lag.

    The trust policy already names events.amazonaws.com with an
    aws:SourceAccount condition, but a just-created role is not
    immediately assumable everywhere: live on 2026-12-23 PutRule
    failed at once with ValidationException "role cannot be assumed
    by events.amazonaws.com" while _put_target (which already
    retried) never got the chance. PutRule is idempotent for the
    same name/parameters, so retry only that propagation-shaped
    validation error, bounded (~30s); any other error raises at once.
    Returns (rule_arn, attempts_used).
    """
    for attempt in range(1, 11):
        try:
            result = events.put_rule(
                Name=RULE_NAME, EventBusName=EVENT_BUS,
                ScheduleExpression=EXPRESSION, State="DISABLED",
                RoleArn=role_arn,
                Description="Temporary disabled Sentinel NHI EventBridge binding "
                            "fixture; never fires.",
                Tags=[*TAGS, {"Key": "Name", "Value": RULE_NAME}])
            return result["RuleArn"], attempt
        except Exception as exc:
            text = str(exc).lower()
            propagation = ("validationexception" in text
                           and "cannot be assumed" in text
                           and "events.amazonaws.com" in text)
            if attempt == 10 or not propagation:
                raise
            sleep_fn(3)


def _put_target(events, probe_arn, role_arn, sleep_fn):
    """Attach the target, tolerating IAM role propagation lag."""
    trust_hint = ("role", "assum", "not authorized", "accessdenied")
    for attempt in range(8):
        try:
            result = events.put_targets(
                Rule=RULE_NAME, EventBusName=EVENT_BUS,
                Targets=[{"Id": TARGET_ID, "Arn": probe_arn, "RoleArn": role_arn}])
        except Exception as exc:
            if attempt == 7 or not any(hint in str(exc).lower() for hint in trust_hint):
                raise
            sleep_fn(3)
            continue
        if result.get("FailedEntryCount"):
            raise RuntimeError(
                f"put_targets failed entries: {result.get('FailedEntries')}")
        return


def run_eventbridge_rules_lab(iam, events, lambda_client, *, scan_fn,
                              project_id, region=REGION, sleep_fn=sleep, attempts=3):
    """Create, verify, and always clean up the rule/target fixtures.

    Clients and ``scan_fn`` are injected so unit tests can drive the
    whole lifecycle with fakes; ``main()`` wires the live ones. The
    report never contains the full account ID.
    """
    report = {"kind": "eventbridge-rules-fixtures",
              "project": mask_account(project_id), "region": region,
              "status": "started",
              "fixtures": {"rule": RULE_NAME, "event_bus": EVENT_BUS,
                           "target_id": TARGET_ID, "role": ROLE_NAME,
                           "expression": EXPRESSION, "rule_state": "DISABLED"},
              "inputs": {"probe_function": PROBE_FUNCTION},
              "started_at": datetime.now(timezone.utc).isoformat(),
              "bindings": {},
              "cleanup": {"target_removed": False, "rule_deleted": False,
                          "role_deleted": False, "errors": []}}
    created = {"role": False, "rule": False, "target": False}
    try:
        probe_arn = lambda_client.get_function(
            FunctionName=PROBE_FUNCTION)["Configuration"]["FunctionArn"]
        _refuse_pre_existing(iam, events)

        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": str(project_id)}}}]}
        role = iam.create_role(
            RoleName=ROLE_NAME, Path="/sentinel-nhi-lab/",
            AssumeRolePolicyDocument=json.dumps(trust),
            Description="Temporary Sentinel NHI EventBridge binding fixture; "
                        "no permissions.",
            Tags=[*TAGS, {"Key": "Name", "Value": ROLE_NAME}])["Role"]
        created["role"] = True
        rule_arn, put_rule_attempts = _put_rule(events, role["Arn"], sleep_fn)
        report["put_rule_attempts"] = put_rule_attempts
        created["rule"] = True
        _put_target(events, probe_arn, role["Arn"], sleep_fn)
        created["target"] = True

        report["created"] = _masked(
            {"role_arn": role["Arn"], "rule_arn": rule_arn}, project_id)
        expected = {"role_arn": role["Arn"], "rule_arn": rule_arn,
                    "probe_arn": probe_arn}
        verdicts = {}
        for attempt in range(attempts):
            verdicts = verify_bindings(scan_fn(), expected)
            if all(verdict["verified"] for verdict in verdicts.values()):
                break
            if attempt < attempts - 1:
                sleep_fn(3)
        report["bindings"] = _masked(verdicts, project_id)
        failed = [name for name, verdict in verdicts.items() if not verdict["verified"]]
        if failed:
            raise RuntimeError(
                "Binding verification failed for: " + ", ".join(sorted(failed)))
        report["status"] = "workload_verified"
    except Exception as exc:  # cleanup below runs regardless; error is reported
        report.update(status="incomplete", error=str(_masked(str(exc), project_id)))
    finally:
        cleanup = report["cleanup"]

        def step(key, action, label):
            try:
                action()
                cleanup[key] = True
            except Exception as exc:
                cleanup["errors"].append(f"{label}: {_masked(str(exc), project_id)}")

        if created["target"]:
            def remove_target():
                result = events.remove_targets(
                    Rule=RULE_NAME, EventBusName=EVENT_BUS, Ids=[TARGET_ID])
                if result.get("FailedEntryCount"):
                    raise RuntimeError(
                        f"remove_targets failed entries: {result.get('FailedEntries')}")
            step("target_removed", remove_target, "remove_targets")
        if created["rule"]:
            step("rule_deleted", lambda: events.delete_rule(
                Name=RULE_NAME, EventBusName=EVENT_BUS), "delete_rule")
            if cleanup["rule_deleted"]:
                try:
                    events.describe_rule(Name=RULE_NAME, EventBusName=EVENT_BUS)
                except events.exceptions.ResourceNotFoundException:
                    cleanup["rule_absent_verified"] = True
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_rule_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["rule_absent_verified"] = False
                    cleanup["errors"].append("temporary rule still visible after cleanup")
        if created["role"]:
            step("role_deleted", lambda: iam.delete_role(RoleName=ROLE_NAME),
                 "delete_role")
            if cleanup["role_deleted"]:
                try:
                    iam.get_role(RoleName=ROLE_NAME)
                except iam.exceptions.NoSuchEntityException:
                    cleanup["role_absent_verified"] = True
                except Exception as exc:
                    cleanup["errors"].append(
                        f"verify_role_absent: {_masked(str(exc), project_id)}")
                else:
                    cleanup["role_absent_verified"] = False
                    cleanup["errors"].append("temporary role still visible after cleanup")

    cleanup = report["cleanup"]
    report["cleanup_completed"] = bool(
        not cleanup["errors"] and all(
            not created[key] or cleanup[flag] for key, flag in (
                ("target", "target_removed"), ("rule", "rule_deleted"),
                ("role", "role_deleted"))))
    if report["status"] == "workload_verified" and report["cleanup_completed"]:
        report["status"] = "verified"
    elif report["status"] == "workload_verified":
        report["status"] = "incomplete"
        report["error"] = "fixtures verified but cleanup did not complete cleanly"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    return report


def main():
    require_live_confirmation(
        mutating=True, module="sentinel_nhi.lab.check_eventbridge_rules_lab")
    PROJECT = project()
    session, config, _ = lab_session()
    caller = session.client("sts", config=config).get_caller_identity()
    if caller["Account"] != PROJECT:
        raise RuntimeError("Wrong AWS project; no resources created")
    path = SNAPSHOT.with_name("eventbridge-rules-lab-test.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    report = run_eventbridge_rules_lab(
        session.client("iam", config=config),
        session.client("events", config=config),
        session.client("lambda", config=config),
        scan_fn=scan, project_id=PROJECT)
    save_json(path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
