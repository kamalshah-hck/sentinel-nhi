"""Collect the S3 bucket policies owned by the project in the selected Region."""

import json

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.engine import S3_RESOURCE
from sentinel_nhi.policies import policy_record


def bucket_name(resource):
    match = S3_RESOURCE.fullmatch(resource)
    return match.group(1) if match else None


def error_code(exc):
    return exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__


def collect_bucket_policies(s3, project, region):
    records, errors = {}, []
    try:
        pages = s3.get_paginator("list_buckets").paginate(BucketRegion=region)
        for page in pages:
            for bucket in page["Buckets"]:
                name = bucket["Name"]
                try:
                    response = s3.get_bucket_policy(Bucket=name, ExpectedBucketOwner=project)
                    record = policy_record(json.loads(response["Policy"]))
                    if not isinstance(record["document"], dict):
                        raise ValueError("The policy is not an object.")
                    records[name] = {"status": "collected", **record}
                except (BotoCoreError, ClientError) as exc:
                    code = error_code(exc)
                    if code == "NoSuchBucketPolicy":
                        records[name] = {"status": "absent"}
                    else:
                        records[name] = {"status": "unavailable", "code": code}
                        errors.append({"operation": "get_bucket_policy", "subject": name, "code": code})
                except (ValueError, KeyError, TypeError):
                    records[name] = {"status": "unavailable", "code": "InvalidPolicyDocument"}
                    errors.append({"operation": "get_bucket_policy", "subject": name, "code": "InvalidPolicyDocument"})
    except (BotoCoreError, ClientError) as exc:
        errors.append({"operation": "list_buckets", "subject": region, "code": error_code(exc)})
    return records, errors
