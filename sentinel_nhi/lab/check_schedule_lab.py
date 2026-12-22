"""Verify discovery of a disabled 90-day rule targeting the retained Lambda fixture."""

import json
from uuid import uuid4

from sentinel_nhi.lab.check_shared_lambda_role import PRIMARY, save_json
from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab.seed_lambda_probe import lab_session
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

EXPRESSION = "rate(90 days)"


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.check_schedule_lab")
    session, config, role_arn = lab_session()
    function = session.client("lambda", config=config).get_function_configuration(FunctionName=PRIMARY)
    if function["Role"] != role_arn:
        raise RuntimeError("The retained Lambda does not use the expected lab role.")
    arn = function["FunctionArn"]
    client = session.client("events", config=config)
    name = f"SentinelNHI-Lab-Disabled-{uuid4().hex[:10]}"
    client.put_rule(Name=name, ScheduleExpression=EXPRESSION, State="DISABLED",
                    Description="Temporary disabled Sentinel NHI schedule discovery fixture",
                    Tags=[{"Key": "SentinelNHILab", "Value": "schedule-probe-v1"}])
    try:
        if client.describe_rule(Name=name)["State"] != "DISABLED":
            raise RuntimeError("The test rule is not disabled.")
        added = client.put_targets(Rule=name, Targets=[{"Id": "probe", "Arn": arn}])
        if added["FailedEntryCount"]:
            raise RuntimeError(f"The disabled test target could not be attached: {added['FailedEntries']}.")
        snapshot = scan()
        identity = next(row for row in snapshot["identities"] if row["arn"] == role_arn)
        workload = next(row for row in identity["lambda_workloads"] if row["arn"] == arn)
        evidence = next(row for row in workload["schedules"] if row["name"] == name)
        if evidence["enabled"] or evidence["period_days"] != 90:
            raise RuntimeError("The scan did not preserve the disabled 90-day schedule.")
        report = {"role_arn": role_arn, "function": PRIMARY, "observed_at": snapshot["collected_at"],
                  "schedule": evidence, "coverage": snapshot["schedule_coverage"]}
    finally:
        targets = client.list_targets_by_rule(Rule=name)["Targets"]
        if targets:
            removed = client.remove_targets(Rule=name, Ids=[target["Id"] for target in targets])
            if removed["FailedEntryCount"]:
                raise RuntimeError("The disabled rule target could not be removed.")
        client.delete_rule(Name=name)
    try:
        client.describe_rule(Name=name)
    except client.exceptions.ResourceNotFoundException:
        report.update(status="verified", cleanup_verified=True)
    else:
        raise RuntimeError("The temporary schedule still exists after cleanup.")
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    save_json(SNAPSHOT.with_name("lambda-schedule-lab-test.json"), report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
