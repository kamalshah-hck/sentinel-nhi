"""Create a CloudTrail selector for a single S3 bucket and DynamoDB table."""

import re

from sentinel_nhi.engine import S3_RESOURCE

TABLE_NAME = re.compile(r"[A-Za-z0-9_.-]{3,255}")


def data_event_selector(project, region, bucket, table, *, object_prefix=""):
    bucket_arn = f"arn:aws:s3:::{bucket}"
    if not S3_RESOURCE.fullmatch(bucket_arn) or "/" in bucket:
        raise ValueError("An exact general-purpose S3 bucket name is required.")
    if not TABLE_NAME.fullmatch(table):
        raise ValueError("An exact DynamoDB table name is required.")
    if any(character in object_prefix for character in "*?") or object_prefix.startswith("/"):
        raise ValueError("An exact relative S3 object prefix is required.")
    table_arn = f"arn:aws:dynamodb:{region}:{project}:table/{table}"
    return {
        "ReadWriteType": "All", "IncludeManagementEvents": False,
        "DataResources": [
            {"Type": "AWS::S3::Object", "Values": [f"{bucket_arn}/{object_prefix}"]},
            {"Type": "AWS::DynamoDB::Table", "Values": [table_arn]},
        ],
    }


def coverage_from_selectors(selectors):
    """Expose the configured prefixes separately from observed event activity."""
    if selectors.get("AdvancedEventSelectors"):
        return {"status": "advanced_selectors", "s3_object_prefixes": [], "dynamodb_tables": []}
    resources = [resource for selector in selectors.get("EventSelectors", [])
                 for resource in selector.get("DataResources", [])]
    return {"status": "read", "s3_object_prefixes": sorted({arn for item in resources
            if item["Type"] == "AWS::S3::Object" for arn in item["Values"]}),
            "dynamodb_tables": sorted({arn for item in resources
            if item["Type"] == "AWS::DynamoDB::Table" for arn in item["Values"]})}
