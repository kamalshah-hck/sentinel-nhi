"""One isolated S3 read used by both halves of the candidate replay.

The S3 client is built lazily on first invocation so importing this module
never triggers AWS credential/region resolution (e.g. in local tests).
"""

import hashlib
import os

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

_S3 = None


def _s3():
    global _S3
    if _S3 is None:
        _S3 = boto3.client("s3", config=Config(connect_timeout=3, read_timeout=5))
    return _S3


def handler(event, context):
    try:
        response = _s3().get_object(Bucket=os.environ["REPLAY_BUCKET"], Key="reports/probe.txt")
        with response["Body"] as stream:
            digest = hashlib.sha256(stream.read()).hexdigest()
    except ClientError as exc:
        return {"invocation_id": context.aws_request_id, "error": exc.response["Error"]["Code"]}
    return {"invocation_id": context.aws_request_id, "sha256": digest}
