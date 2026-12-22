"""Provision the dedicated Sentinel NHI management-event trail in the lab project."""

import argparse
import json

from botocore.exceptions import ClientError

from sentinel_nhi import paths
from sentinel_nhi.lab.check_shared_lambda_role import PRIMARY, save_json
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.lab.seed_lab import REGION, project
from sentinel_nhi.lab.seed_lambda_probe import invoke_probe, lab_session
from sentinel_nhi.lab import add_confirmation_argument, require_live_confirmation

TRAIL = "SentinelNHI-Lab-Management"
ROOT = "sentinel-nhi"


def scope():
    """Account-specific lab names, resolved from the environment at use."""
    PROJECT = project()
    return {
        "PROJECT": PROJECT,
        "BUCKET": f"sentinelnhi-cloudtrail-{PROJECT}-{REGION}",
        "TRAIL_ARN": f"arn:aws:cloudtrail:{REGION}:{PROJECT}:trail/{TRAIL}",
        "LOG_ROOT": f"{ROOT}/AWSLogs/{PROJECT}/",
        "LOG_PREFIX": f"{ROOT}/AWSLogs/{PROJECT}/CloudTrail/{REGION}/",
    }
TAGS = {"Project": "Sentinel-NHI", "SentinelNHILab": "trail-lab-v1"}
RETENTION_DAYS = 120
CONFIG = SNAPSHOT.with_name("trail-monitor-config.json")
PROBE = SNAPSHOT.with_name("trail-lab-probe.json")
SELECTORS = [{"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": []}]


def delivery_policy():
    BUCKET, TRAIL_ARN, LOG_ROOT = (scope()[k] for k in ("BUCKET", "TRAIL_ARN", "LOG_ROOT"))
    service = {"Service": "cloudtrail.amazonaws.com"}
    scope = {"aws:SourceArn": TRAIL_ARN}
    arn = f"arn:aws:s3:::{BUCKET}"
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "CloudTrailReadBucketAcl", "Effect": "Allow", "Principal": service,
         "Action": "s3:GetBucketAcl", "Resource": arn, "Condition": {"StringEquals": scope}},
        {"Sid": "CloudTrailDeliverLogs", "Effect": "Allow", "Principal": service,
         "Action": "s3:PutObject", "Resource": f"{arn}/{LOG_ROOT}*",
         "Condition": {"StringEquals": {**scope, "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}


def configure_bucket(s3):
    _s = scope(); BUCKET, PROJECT, LOG_ROOT = _s["BUCKET"], _s["PROJECT"], _s["LOG_ROOT"]
    target = {"Bucket": BUCKET, "ExpectedBucketOwner": PROJECT}
    tags = [{"Key": key, "Value": value} for key, value in TAGS.items()]
    try:
        s3.head_bucket(**target)
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise
        s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
        s3.put_bucket_tagging(**target, Tagging={"TagSet": tags})
    else:
        observed = {tag["Key"]: tag["Value"] for tag in s3.get_bucket_tagging(**target)["TagSet"]}
        if any(observed.get(key) != value for key, value in TAGS.items()):
            raise RuntimeError("The bucket exists without the expected lab ownership tags.")
    s3.put_public_access_block(**target, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    })
    s3.put_bucket_ownership_controls(**target, OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
    s3.put_bucket_encryption(**target, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}},
    ]})
    s3.put_bucket_lifecycle_configuration(**target, LifecycleConfiguration={"Rules": [
        {"ID": "ExpireSentinelTrailLogs", "Status": "Enabled", "Filter": {"Prefix": LOG_ROOT},
         "Expiration": {"Days": RETENTION_DAYS}},
    ]})
    s3.put_bucket_policy(**target, Policy=json.dumps(delivery_policy()))


def configure_trail(cloudtrail):
    _s = scope(); BUCKET, TRAIL_ARN = _s["BUCKET"], _s["TRAIL_ARN"]
    tags = [{"Key": key, "Value": value} for key, value in TAGS.items()]
    try:
        current = cloudtrail.get_trail(Name=TRAIL_ARN)["Trail"]
    except cloudtrail.exceptions.TrailNotFoundException:
        cloudtrail.create_trail(
            Name=TRAIL, S3BucketName=BUCKET, S3KeyPrefix=ROOT, IncludeGlobalServiceEvents=False,
            IsMultiRegionTrail=False, EnableLogFileValidation=True, TagsList=tags,
        )
    else:
        listed = cloudtrail.list_tags(ResourceIdList=[TRAIL_ARN])["ResourceTagList"]
        observed = {tag["Key"]: tag["Value"] for entry in listed for tag in entry.get("TagsList", [])}
        if any(observed.get(key) != value for key, value in TAGS.items()):
            raise RuntimeError("The trail exists without the expected lab ownership tags.")
        expected = {"S3BucketName": BUCKET, "S3KeyPrefix": ROOT, "HomeRegion": REGION,
                    "IsMultiRegionTrail": False, "IncludeGlobalServiceEvents": False,
                    "LogFileValidationEnabled": True, "IsOrganizationTrail": False}
        if any(current.get(key) != value for key, value in expected.items()):
            raise RuntimeError("The existing lab trail configuration differs from the expected scope.")
    cloudtrail.put_event_selectors(TrailName=TRAIL_ARN, EventSelectors=SELECTORS)
    cloudtrail.start_logging(Name=TRAIL_ARN)
    if not cloudtrail.get_trail_status(Name=TRAIL_ARN)["IsLogging"]:
        raise RuntimeError("CloudTrail did not report that the trail was logging.")


def main():
    require_live_confirmation(mutating=True, module="sentinel_nhi.lab.setup_trail_lab")
    parser = argparse.ArgumentParser(description="Configure the lab trail or generate a probe after delivery starts")
    add_confirmation_argument(parser)
    parser.add_argument("--probe-only", action="store_true")
    probe_only = parser.parse_args().probe_only
    _s = scope()
    PROJECT, BUCKET, TRAIL_ARN, LOG_PREFIX = _s["PROJECT"], _s["BUCKET"], _s["TRAIL_ARN"], _s["LOG_PREFIX"]
    session, config, role_arn = lab_session()
    s3 = session.client("s3", config=config)
    cloudtrail = session.client("cloudtrail", config=config)
    if probe_only:
        if not CONFIG.is_file():
            raise RuntimeError("Configure the lab trail before running a probe.")
        status = cloudtrail.get_trail_status(Name=TRAIL_ARN)
        if not status["IsLogging"] or not status.get("LatestDeliveryTime"):
            raise RuntimeError("Wait for the first successful CloudTrail delivery before running a probe.")
    else:
        configure_bucket(s3)
        configure_trail(cloudtrail)
        state = {"project_id": PROJECT, "region": REGION, "profile": paths.profile() or paths.AMBIENT_PROFILE, "bucket": BUCKET,
                 "trail_arn": TRAIL_ARN, "prefix": LOG_PREFIX, "retention_days": RETENTION_DAYS,
                 "interval_minutes": 15, "coverage": "Selected-Region management events",
                 "data_events_enabled": False}
        CONFIG.parent.mkdir(parents=True, exist_ok=True)
        save_json(CONFIG, state)
        print(json.dumps(state, indent=2), flush=True)
    function = session.client("lambda", config=config)
    probe = invoke_probe(function, PRIMARY, role_arn)
    save_json(PROBE, probe)
    print(f"Invoked {PRIMARY} once for the delivery test.", flush=True)


if __name__ == "__main__":
    main()
