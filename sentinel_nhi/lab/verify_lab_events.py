"""Match saved ECS, EC2 and T4 fixture sessions to live CloudTrail management events."""

from contextlib import closing
import json
import sqlite3

from sentinel_nhi import paths
from sentinel_nhi.activity import DATABASE, import_history
from sentinel_nhi.lab.check_shared_lambda_role import save_json
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation


def main():
    require_live_confirmation(mutating=False, module="sentinel_nhi.lab.verify_lab_events")
    reports = [(path, json.loads(path.read_text(encoding="utf-8")))
               for kind in ("ecs", "ec2", "legacy") if (path := SNAPSHOT.with_name(f"{kind}-lab-test.json")).is_file()]
    verified = [(path, report) for path, report in reports if report["status"] == "verified"]
    if not verified:
        raise RuntimeError("Run the compute fixture before checking CloudTrail.")
    kind = verified[-1][1]["kind"]
    inventory = json.loads(SNAPSHOT.with_name(f"{kind}-lab-inventory.json").read_text(encoding="utf-8"))
    import_history(paths.profile() or paths.AMBIENT_PROFILE, 1, 100, inventory, DATABASE, "GetCallerIdentity")
    matched = 0
    with closing(sqlite3.connect(f"{DATABASE.resolve().as_uri()}?mode=ro", uri=True)) as db:
        for path, report in verified:
            if report["kind"] == "legacy":
                expected = report["identity_arn"]
                selector = "json_extract(evidence, '$.identity_arn') = ? AND json_extract(evidence, '$.request_id') = ?"
                identifiers = (expected, report["request_id"])
            else:
                role = report["role_arn"]
                expected = f"arn:aws:sts::{report['project']}:assumed-role/{role.rsplit('/', 1)[-1]}/{report['workload_id']}"
                selector = "role_arn = ? AND json_extract(evidence, '$.principal_arn') = ?"
                identifiers = (role, expected)
            rows = db.execute(f"""
                SELECT evidence FROM events
                WHERE origin = 'event_history' AND project = ? AND region = ? AND {selector}
                  AND json_extract(evidence, '$.service') = 'sts.amazonaws.com'
                  AND json_extract(evidence, '$.api') = 'GetCallerIdentity'
                  AND json_extract(evidence, '$.outcome') = 'no_error_reported'
                ORDER BY event_time
            """, (report["project"], report["region"], *identifiers))
            events = [json.loads(evidence) for (evidence,) in rows]
            if events:
                report["cloudtrail"] = {key: events[0][key] for key in
                                        ("event_id", "event_time", "request_id", "source", "api")}
                save_json(path, report)
                matched += 1
    print(json.dumps({"verified_workloads": len(verified), "cloudtrail_matches": matched}))
    return 0 if matched == len(verified) else 2


if __name__ == "__main__":
    raise SystemExit(main())
