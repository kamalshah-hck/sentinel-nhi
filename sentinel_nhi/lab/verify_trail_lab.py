"""Verify one live Lambda request arrived through the CloudTrail S3 delivery path."""

import argparse
from contextlib import closing
import json
import sqlite3
from time import monotonic, sleep

from sentinel_nhi.activity import DATABASE
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.trail_monitor import CONFIG, read_json, run_once, save_status
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

PROBE = SNAPSHOT.with_name("trail-lab-probe.json")
REPORT = SNAPSHOT.with_name("trail-lab-test.json")


def matching_event(probe, settings):
    if not DATABASE.is_file():
        return None
    with closing(sqlite3.connect(f"{DATABASE.as_uri()}?mode=ro", uri=True)) as db:
        rows = db.execute("""
            SELECT evidence FROM events
            WHERE origin = 's3_trail' AND project = ? AND region = ? AND role_arn = ?
              AND json_extract(evidence, '$.request_id') = ?
              AND json_extract(evidence, '$.principal_arn') = ?
              AND json_extract(evidence, '$.api') = 'GetCallerIdentity'
              AND json_extract(evidence, '$.service') = 'sts.amazonaws.com'
              AND json_extract(evidence, '$.outcome') = 'no_error_reported'
        """, (settings["project_id"], settings["region"], probe["role_arn"],
              probe["sts_request_id"], probe["session_arn"]))
        matches = [json.loads(row[0]) for row in rows]
    if len(matches) > 1:
        raise RuntimeError("More than one stored event matches the test request.")
    return matches[0] if matches else None


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.verify_trail_lab")
    parser = argparse.ArgumentParser(description="Check the live S3-delivered CloudTrail proof")
    add_confirmation_argument(parser)
    parser.add_argument("--wait-seconds", type=int, default=0, choices=range(601), metavar="0-600")
    wait = parser.parse_args().wait_seconds
    probe, config = read_json(PROBE), read_json(CONFIG)
    if not probe or not config:
        raise RuntimeError("The saved lab trail and invocation are required.")
    deadline = monotonic() + wait
    while True:
        first = run_once()
        print(json.dumps({"state": first["state"], "import": first.get("import", {})}), flush=True)
        event = matching_event(probe, config)
        if event:
            repeat = run_once()
            counts = repeat.get("import", {})
            if (repeat["state"] != "ok" or counts.get("skipped_objects", 0) < 1
                    or matching_event(probe, config) != event):
                raise RuntimeError("The repeat poll did not preserve the single stored event.")
            report = {"status": "verified", "function": probe["function"], "role_arn": probe["role_arn"],
                      "event": {key: event[key] for key in ("event_id", "event_time", "request_id", "source")},
                      "probe_poll": first, "repeat_poll": repeat}
            save_status(REPORT, report)
            print(json.dumps(report, indent=2))
            return 0
        if first["state"] in {"poll_failed", "delivery_error", "trail_stopped"}:
            return 1
        remaining = deadline - monotonic()
        if remaining <= 0:
            return 2
        sleep(min(45, remaining))


if __name__ == "__main__":
    raise SystemExit(main())
