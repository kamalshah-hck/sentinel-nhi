"""Run the controlled AWS test for a role shared by two Lambda workloads."""

import argparse
import json

from sentinel_nhi.activity import DATABASE, import_history
from sentinel_nhi.discovery import SNAPSHOT, scan
from sentinel_nhi.lab.seed_lambda_probe import ensure_function, invoke_probe, lab_session

from sentinel_nhi.lab.trace_lambda_probe import correlate
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

PRIMARY = "SentinelNHI-Lab-Shared-Primary"
SECONDARY = "SentinelNHI-Lab-Shared-Secondary"
TAGS = {"Project": "Sentinel-NHI", "SentinelNHILab": "shared-role-v1"}
REPORT = SNAPSHOT.with_name("lambda-shared-role-test.json")


def observed_bindings(snapshot, role_arn):
    if snapshot["lambda_binding_coverage"]["status"] != "collected":
        raise RuntimeError("Lambda binding collection is incomplete.")
    roles = [role for role in snapshot["identities"] if role["arn"] == role_arn]
    if len(roles) != 1:
        raise RuntimeError("The shared lab role is missing or ambiguous in discovery.")
    return sorted(roles[0].get("lambda_workloads", []), key=lambda binding: binding["name"])


def save_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, default=str, indent=2), encoding="utf-8")
    temporary.replace(path)


def run_binding_test():
    session, config, role_arn = lab_session()
    client = session.client("lambda", config=config)
    for name in (PRIMARY, SECONDARY):
        ensure_function(client, name, role_arn, TAGS)
    invocations = [invoke_probe(client, name, role_arn) for name in (PRIMARY, SECONDARY)]
    print("Both Lambda workloads ran under the shared role.", flush=True)

    before = scan()
    before_bindings = observed_bindings(before, role_arn)
    if not {PRIMARY, SECONDARY}.issubset(binding["name"] for binding in before_bindings):
        raise RuntimeError("Both function bindings must be observed before removing the secondary.")
    report = {
        "status": "before_removal_verified", "role_arn": role_arn, "primary": PRIMARY,
        "secondary": SECONDARY, "invocations": invocations,
        "before": {"collected_at": before["collected_at"], "bindings": before_bindings},
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    save_json(SNAPSHOT.with_name("lambda-shared-role-before.json"), before)
    save_json(REPORT, report)
    print("Discovery found both bindings. Removing the secondary test function.", flush=True)

    secondary = client.get_function(FunctionName=SECONDARY)
    settings = secondary["Configuration"]
    if (settings["Role"] != role_arn
            or any(secondary.get("Tags", {}).get(key) != value for key, value in TAGS.items())):
        raise RuntimeError("The secondary function no longer matches the expected fixture.")
    client.delete_function(FunctionName=SECONDARY)
    after = scan()
    after_bindings = observed_bindings(after, role_arn)
    expected = [binding for binding in before_bindings if binding["name"] != SECONDARY]
    if after_bindings != expected:
        raise RuntimeError("The scan did not preserve exactly the surviving bindings.")
    report.update(status="verified", after={"collected_at": after["collected_at"], "bindings": after_bindings})
    save_json(SNAPSHOT, after)
    save_json(REPORT, report)
    print(json.dumps({"status": report["status"], "before": len(before_bindings), "after": len(after_bindings),
                      "primary": PRIMARY, "removed": SECONDARY}, indent=2))


def verify_events():
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    if report["status"] != "verified":
        raise RuntimeError("Complete the binding test before checking its activity.")
    before = json.loads(SNAPSHOT.with_name("lambda-shared-role-before.json").read_text(encoding="utf-8"))
    import_history("sentinel-nhi", 1, 100, before, DATABASE, "GetCallerIdentity")
    report["cloudtrail_matches"] = [
        match for invocation in report["invocations"] if (match := correlate(invocation, before, DATABASE))
    ]
    save_json(REPORT, report)
    count = len(report["cloudtrail_matches"])
    print(json.dumps({"cloudtrail_matched": count, "expected": len(report["invocations"])}))
    return 0 if count == len(report["invocations"]) else 2


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.check_shared_lambda_role")
    parser = argparse.ArgumentParser(description="Exercise the tagged Lambda shared-role fixtures")
    add_confirmation_argument(parser)
    parser.add_argument("--verify-events", action="store_true", help="Read CloudTrail for the saved run")
    if parser.parse_args().verify_events:
        return verify_events()
    run_binding_test()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
