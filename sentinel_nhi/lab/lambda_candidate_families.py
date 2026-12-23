"""Shadow-workload handler for candidate replay across policy families.

Deployed by ``check_candidate_families_lab`` as both the baseline and the
candidate workload. The environment names the family and the kept/removed
targets; the invocation payload selects the case (``kept`` or ``removed``).
Returns only ok/error-code — never secret values or plaintext.
Clients are built lazily so importing this module needs no AWS config.
"""

import base64
import os

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

_CLIENTS = {}


def _client(service):
    if service not in _CLIENTS:
        _CLIENTS[service] = boto3.client(
            service, config=Config(connect_timeout=3, read_timeout=8,
                                   retries={"mode": "standard", "total_max_attempts": 2}))
    return _CLIENTS[service]


def _run(family, case, target):
    if family == "sqs":
        if case == "kept":
            _client("sqs").send_message(QueueUrl=target, MessageBody="sentinel-nhi replay probe")
        else:
            _client("sqs").receive_message(QueueUrl=target, MaxNumberOfMessages=1, WaitTimeSeconds=0)
    elif family == "sns":
        _client("sns").publish(TopicArn=target, Message="sentinel-nhi replay probe")
    elif family == "kms":
        if case == "kept":
            _client("kms").encrypt(KeyId=target, Plaintext=b"sentinel-nhi replay probe")
        else:
            _client("kms").decrypt(
                CiphertextBlob=base64.b64decode(os.environ["CIPHERTEXT_B64"]))
    elif family == "secretsmanager":
        _client("secretsmanager").get_secret_value(SecretId=target)
    elif family == "dynamodb":
        if case == "kept":
            _client("dynamodb").get_item(
                TableName=target, Key={"pk": {"S": "probe"}})
        else:
            _client("dynamodb").put_item(
                TableName=target,
                Item={"pk": {"S": "probe"}, "marker": {"S": "replay"}})
    elif family == "s3":
        bucket, key = target.split("/", 1)
        if case == "kept":
            _client("s3").get_object_tagging(Bucket=bucket, Key=key)
        else:
            _client("s3").put_object_tagging(
                Bucket=bucket, Key=key,
                Tagging={"TagSet": [{"Key": "SentinelNHILab",
                                     "Value": "candidate-families-v1"}]})
    elif family == "lambda":
        response = _client("lambda").invoke(FunctionName=target, InvocationType="RequestResponse",
                                            Payload=b"{}")
        if response.get("FunctionError") or response["StatusCode"] != 200:
            raise RuntimeError("target invocation failed")
    else:
        raise ValueError(f"unknown family {family!r}")


def handler(event, context):
    family = os.environ["FAMILY"]
    case = (event or {}).get("case", "kept")
    target = os.environ["TARGET_KEPT"] if case == "kept" else os.environ["TARGET_REMOVED"]
    try:
        _run(family, case, target)
    except ClientError as exc:
        return {"invocation_id": context.aws_request_id, "family": family, "case": case,
                "ok": False, "error_code": exc.response["Error"]["Code"]}
    except Exception as exc:  # noqa: BLE001 - report type only, never payloads
        return {"invocation_id": context.aws_request_id, "family": family, "case": case,
                "ok": False, "error_code": type(exc).__name__}
    return {"invocation_id": context.aws_request_id, "family": family, "case": case, "ok": True}
