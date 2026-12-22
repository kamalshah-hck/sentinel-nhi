"""AWS Lambda handler for the manually invoked Sentinel NHI lab workload.

The STS client is built lazily on first invocation so importing this module
never requires AWS_REGION (or any AWS configuration) — e.g. in local tests.
Inside Lambda, AWS_REGION is provided by the runtime.
"""

import os

import boto3
from botocore.config import Config

_STS = None


def _sts():
    global _STS
    if _STS is None:
        _STS = boto3.client(
            "sts",
            region_name=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
            config=Config(connect_timeout=3, read_timeout=5),
        )
    return _STS


def handler(event, context):
    identity = _sts().get_caller_identity()
    return {
        "account": identity["Account"],
        "session_arn": identity["Arn"],
        "sts_request_id": identity["ResponseMetadata"]["RequestId"],
        "invocation_id": context.aws_request_id,
    }
