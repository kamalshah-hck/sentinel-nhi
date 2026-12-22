"""Collect Lambda and KMS resource-policy evidence with explicit availability."""

import json

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi.config_inventory import error_code
from sentinel_nhi.policies import policy_record


def read_policy(read, *, absent=()):
    try:
        document = json.loads(read()["Policy"])
        if not isinstance(document, dict):
            raise ValueError("The policy is not an object.")
        return {"status": "collected", **policy_record(document)}
    except (BotoCoreError, ClientError) as exc:
        code = error_code(exc)
        return {"status": "absent"} if code in absent else {"status": "unavailable", "code": code}
    except (ValueError, KeyError, TypeError):
        return {"status": "unavailable", "code": "InvalidPolicyDocument"}


def collect_resource_policies(lambda_client, kms, identities, *, region=None):
    records, errors = {}, []
    # In multi-region scans each Region's Lambda client must only be
    # asked about that Region's functions (bindings carry ``region``).
    functions = {item["arn"] for identity in identities for item in identity.get("lambda_workloads", [])
                 if region is None or item.get("region", region) == region}
    for arn in sorted(functions):
        records[arn] = read_policy(lambda: lambda_client.get_policy(FunctionName=arn),
                                   absent=("ResourceNotFoundException",))
        if records[arn]["status"] == "unavailable":
            errors.append({"operation": "lambda_get_policy", "subject": arn, "code": records[arn]["code"]})
    try:
        for page in kms.get_paginator("list_keys").paginate():
            for key in page.get("Keys", []):
                arn = key["KeyArn"]
                records[arn] = read_policy(lambda: kms.get_key_policy(KeyId=arn, PolicyName="default"))
                if records[arn]["status"] == "unavailable":
                    errors.append({"operation": "kms_get_key_policy", "subject": arn, "code": records[arn]["code"]})
    except (BotoCoreError, ClientError) as exc:
        errors.append({"operation": "kms_list_keys", "subject": "project", "code": error_code(exc)})
    return records, errors
