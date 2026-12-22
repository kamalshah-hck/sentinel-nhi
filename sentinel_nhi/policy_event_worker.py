"""Consume scoped IAM CloudTrail messages from an EventBridge SQS target."""

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.activity import DATABASE, aws_session, ingest
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.drift_evidence import TARGET_FIELDS, event_target
from sentinel_nhi.inventory_monitor import STATUS, run_once as refresh_inventory
from sentinel_nhi.trail_monitor import CONFIG, read_json


def decode_message(body, project):
    envelope = json.loads(body)
    if not isinstance(envelope, dict):
        return None
    event = envelope.get("detail")
    if (envelope.get("source") != "aws.iam" or envelope.get("detail-type") != "AWS API Call via CloudTrail"
            or envelope.get("account") != project or not isinstance(event, dict)
            or event.get("eventSource") != "iam.amazonaws.com" or event.get("recipientAccountId") != project
            or not isinstance(event.get("eventID"), str) or not isinstance(event.get("eventTime"), str)
            or event_target(event) is None):
        return None
    if event.get("awsRegion") != envelope.get("region"):
        return None
    return event


def run_once(config_path=CONFIG, snapshot_path=SNAPSHOT, activity_path=DATABASE, status_path=STATUS):
    config = read_json(config_path, {})
    snapshot = read_json(snapshot_path)
    queue = config.get("iam_change_queue_url")
    if not queue:
        return {"status": "unconfigured"}
    if not snapshot or (snapshot.get("project_id"), snapshot.get("region")) != (config["project_id"], config["region"]):
        raise ValueError("Queue configuration and inventory are outside the same project or Region.")
    project, region = config["project_id"], config["region"]
    url = urlsplit(queue)
    parts = url.path.lstrip("/").split("/")
    if url.scheme != "https" or url.netloc != f"sqs.{region}.amazonaws.com" or len(parts) != 2 or parts[0] != project:
        raise ValueError("Use a queue owned by this project in the selected Region.")
    if url.query or url.fragment:
        raise ValueError("The queue URL must identify only the SQS queue.")
    session, sdk = aws_session(config["profile"], snapshot)
    sqs = session.client("sqs", config=sdk)
    arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    if arn != f"arn:aws:sqs:{region}:{project}:{parts[1]}":
        raise ValueError("The SQS queue ARN does not match the configured project and Region.")

    messages = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   VisibilityTimeout=240).get("Messages", [])
    records, receipts, ignored = [], [], 0
    allowed_regions = {region, "us-east-1"}  # IAM global service events report us-east-1.
    for message in messages:
        try:
            event = decode_message(message["Body"], project)
        except (KeyError, ValueError, TypeError):
            event = None
        if event is None or event.get("awsRegion") not in allowed_regions:
            ignored += 1
            # Leave malformed envelopes to the queue's redrive policy.
            continue
        records.append({**event, "sourceEventRegion": event["awsRegion"], "awsRegion": region})
        receipts.append({"Id": str(len(receipts)), "ReceiptHandle": message["ReceiptHandle"]})

    if not records:
        return {"status": "awaiting_events", "received": len(messages), "ignored": ignored}
    imported = ingest(activity_path, records, snapshot, origin="event_queue", source=arn)
    if imported["quarantined"] or imported["outside_scope"]:
        return {"status": "invalid_event", "import": imported, "ignored": ignored}
    result = refresh_inventory(config_path, snapshot_path, status_path, activity_path=activity_path)
    if result["status"] == "failed" or result.get("drift_status") == "failed":
        return {"status": "refresh_failed", "import": imported, "ignored": ignored}
    acknowledgement = sqs.delete_message_batch(QueueUrl=queue, Entries=receipts)
    failed = acknowledgement.get("Failed", [])
    return {"status": "acknowledgement_partial" if failed else "recomputed",
            "import": imported, "ignored": ignored, "acknowledged": len(receipts) - len(failed),
            "inventory_status": result["status"], "drift_status": result.get("drift_status")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--print-pattern", action="store_true", help="Print the scoped EventBridge rule pattern.")
    args = parser.parse_args()
    if args.print_pattern:
        config = read_json(args.config, {})
        event_pattern = {"account": [config["project_id"]], "source": ["aws.iam"],
                         "detail-type": ["AWS API Call via CloudTrail"],
                         "detail": {"eventSource": ["iam.amazonaws.com"], "eventName": sorted(TARGET_FIELDS)}}
        print(json.dumps(event_pattern, indent=2))
        return 0
    try:
        result = run_once(args.config)
    except (BotoCoreError, ClientError, KeyError, OSError, ValueError) as exc:
        parser.exit(1, f"Policy event queue failed ({type(exc).__name__}).\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in {"recomputed", "awaiting_events", "unconfigured"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
