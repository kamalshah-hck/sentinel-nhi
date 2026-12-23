"""Candidate-families replay harness: logic tests with fakes, no AWS."""

import io
import json

import boto3
import pytest
from botocore.exceptions import ClientError, ParamValidationError
from botocore.stub import Stubber

from sentinel_nhi.lab import check_candidate_families_lab as harness
from sentinel_nhi.lab import lambda_candidate_families as handler

ACCOUNT = "111111111111"
ARNS = {
    "sqs": (f"arn:aws:sqs:ap-southeast-2:{ACCOUNT}:q",) * 2,
    "sns": (f"arn:aws:sns:ap-southeast-2:{ACCOUNT}:kept",
            f"arn:aws:sns:ap-southeast-2:{ACCOUNT}:removed"),
    "kms": (f"arn:aws:kms:ap-southeast-2:{ACCOUNT}:key/abc",) * 2,
    "secretsmanager": (f"arn:aws:secretsmanager:ap-southeast-2:{ACCOUNT}:secret:kept",
                       f"arn:aws:secretsmanager:ap-southeast-2:{ACCOUNT}:secret:removed"),
    "lambda": (f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:kept",
               f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:removed"),
    "dynamodb": (f"arn:aws:dynamodb:ap-southeast-2:{ACCOUNT}:table/demo",) * 2,
    "s3": ("arn:aws:s3:::demo-bucket/probe.txt",) * 2,
}


@pytest.mark.parametrize("family", sorted(ARNS))
def test_seed_draft_removes_only_unobserved_grant(family):
    kept, removed = ARNS[family]
    baseline, draft = harness.seed_family_draft(family, kept, removed)
    _service, _ka, _ra, kept_action, removed_action = harness.FAMILIES[family]
    assert {(r["action"].lower(), r["resource"]) for r in draft["removed"]} == {
        (removed_action, removed)}
    kept_grants = {(s["Action"], s["Resource"]) for s in draft["policy"]["Statement"]}
    assert (kept_action, kept) in kept_grants
    assert len(baseline["Statement"]) == len({(kept_action, kept), (removed_action, removed)})


def test_aggregate_and_classify():
    rows = [{"status": "passed", "pairs_passed": 5, "pairs_total": 5},
            {"status": "blocked", "pairs_passed": 0, "pairs_total": 5},
            {"status": "failed", "pairs_passed": 3, "pairs_total": 5}]
    assert harness.aggregate(rows) == {"families": 3, "passed": 1, "failed": 1,
                                       "blocked": 1, "pairs_passed": 8, "pairs_total": 15}
    denied = ClientError({"Error": {"Code": "AccessDenied"}}, "CreateQueue")
    other = ClientError({"Error": {"Code": "QueueDeletedRecently"}}, "CreateQueue")
    assert harness.classify_setup_error(denied) == "blocked"
    assert harness.classify_setup_error(other) == "failed"


def test_cleanup_reverse_order_and_error_capture():
    cleanup = harness.Cleanup()
    order = []
    cleanup.callback("first-registered", order.append, "a")

    def boom():
        raise RuntimeError("nope")

    cleanup.callback("boom", boom)
    cleanup.callback("last-registered", order.append, "c")
    result = cleanup.run()
    assert order == ["c", "a"]
    assert result["completed"] is False
    assert result["errors"] == [{"step": "boom", "error": "RuntimeError",
                                 "message": "nope"}]


class _Waiter:
    def wait(self, **_kwargs):
        pass


class _FakeLambda:
    class exceptions:
        class InvalidParameterValueException(Exception):
            pass

    def __init__(self, log):
        self.log = log

    def create_function(self, **kwargs):
        self.log.append(("create_function", kwargs["FunctionName"]))
        return {"FunctionArn": f"arn:aws:lambda:ap-southeast-2:{ACCOUNT}:function:x"}

    def get_waiter(self, _name):
        return _Waiter()

    def delete_function(self, FunctionName):
        self.log.append(("delete_function", FunctionName))

    def invoke(self, FunctionName, Payload, **_kwargs):
        case = json.loads(Payload)["case"]
        denied = "cand" in FunctionName and case == "removed"
        body = {"ok": not denied, "error_code": "AccessDenied" if denied else None,
                "invocation_id": "fake-id"}
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(body).encode())}


class _FakeIAM:
    def __init__(self, log):
        self.log = log
        self.policies = {}

    def create_role(self, RoleName, **_kwargs):
        return {"Role": {"Arn": f"arn:aws:iam::{ACCOUNT}:role/{RoleName}"}}

    def put_role_policy(self, RoleName, PolicyDocument, **_kwargs):
        self.policies[RoleName] = json.loads(PolicyDocument)

    def get_role_policy(self, RoleName, **_kwargs):
        return {"PolicyDocument": self.policies[RoleName]}

    def delete_role_policy(self, RoleName, **_kwargs):
        self.log.append(("delete_role_policy", RoleName))

    def delete_role(self, RoleName):
        self.log.append(("delete_role", RoleName))


class _FakeSQS:
    def __init__(self, log, deny=False):
        self.log, self.deny = log, deny

    def create_queue(self, QueueName, **_kwargs):
        if self.deny:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "CreateQueue")
        return {"QueueUrl": f"https://sqs/{QueueName}"}

    def get_queue_attributes(self, **_kwargs):
        return {"Attributes": {"QueueArn": ARNS["sqs"][0]}}

    def delete_queue(self, QueueUrl):
        self.log.append(("delete_queue", QueueUrl))


class _FakeSession:
    def __init__(self, deny_sqs=False):
        self.log = []
        self.clients = {"sqs": _FakeSQS(self.log, deny_sqs),
                        "iam": _FakeIAM(self.log), "lambda": _FakeLambda(self.log)}

    def client(self, name, config=None):
        return self.clients[name]


def test_run_family_sqs_end_to_end_with_fakes():
    session = _FakeSession()
    result = harness.run_family(session, None, "run1234567", "sqs", 2,
                                f"arn:aws:iam::{ACCOUNT}:role/lab")
    assert result["status"] == "passed"
    assert result["pairs_passed"] == result["pairs_total"] == 2
    assert result["cleanup"]["completed"] is True
    deleted = [name for kind, name in session.log if kind.startswith("delete")]
    assert any("sentinelnhi-replay-sqs" in name for name in deleted)
    assert sum(kind == "delete_function" for kind, _ in session.log) == 2
    assert sum(kind == "delete_role" for kind, _ in session.log) == 2


def test_run_family_setup_denial_is_blocked_not_passed():
    result = harness.run_family(_FakeSession(deny_sqs=True), None, "run1234567",
                                "sqs", 5, f"arn:aws:iam::{ACCOUNT}:role/lab")
    assert result["status"] == "blocked"
    assert result["setup_error"] == "AccessDenied"
    assert result["pairs_passed"] == 0


def test_kms_setup_params_pass_botocore_validation():
    """Regression: KMS Tags need TagKey/TagValue (live ParamValidationError)."""
    kms = boto3.client("kms", region_name="ap-southeast-2",
                       aws_access_key_id="test", aws_secret_access_key="test")

    class Session:
        def client(self, name, config=None):
            assert name == "kms"
            return kms

    arn = ARNS["kms"][0]
    with Stubber(kms) as stub:
        stub.add_response("create_key", {"KeyMetadata": {"KeyId": "abc", "Arn": arn}},
                          {"Description": "Sentinel-NHI candidate replay fixture (disposable)",
                           "KeyUsage": "ENCRYPT_DECRYPT",
                           "Tags": [{"TagKey": k, "TagValue": v}
                                    for k, v in harness.TAGS.items()]})
        stub.add_response("create_alias", {},
                          {"AliasName": "alias/sentinelnhi-replay-run1234567",
                           "TargetKeyId": "abc"})
        stub.add_response("encrypt", {"CiphertextBlob": b"cipher"},
                          {"KeyId": "abc", "Plaintext": b"sentinel-nhi replay probe"})
        cleanup = harness.Cleanup()
        result = harness._setup_kms(Session(), None, cleanup, "run1234567")
        stub.assert_no_pending_responses()
    assert result[:4] == (arn, arn, arn, arn)
    assert result[4]  # base64 ciphertext for the Decrypt replay case
    assert [label for label, *_ in cleanup.steps] == [
        "kms:disable+schedule_deletion", "kms:delete_alias"]


def test_error_message_scrubs_account_ids():
    exc = ParamValidationError(report="bad arn:aws:kms:ap-southeast-2:123456789012:key/x")
    message = harness._error_message(exc)
    assert "123456789012" not in message
    assert "****9012" in message
    denied = ClientError({"Error": {"Code": "AccessDenied",
                                    "Message": "denied for 123456789012"}}, "CreateKey")
    assert harness._error_message(denied) == "denied for ****9012"


def test_dynamodb_and_s3_setups_params_pass_botocore_validation():
    """New family setups: exact create params, cleanup registered first."""
    dynamodb = boto3.client("dynamodb", region_name="ap-southeast-2",
                            aws_access_key_id="test", aws_secret_access_key="test")
    s3 = boto3.client("s3", region_name="ap-southeast-2",
                      aws_access_key_id="test", aws_secret_access_key="test")

    class Session:
        region_name = "ap-southeast-2"

        def client(self, name, config=None):
            return {"dynamodb": dynamodb, "s3": s3}[name]

    table_arn = ARNS["dynamodb"][0]
    with Stubber(dynamodb) as stub:
        stub.add_response("create_table",
                          {"TableDescription": {"TableArn": table_arn,
                                                "TableStatus": "CREATING"}},
                          {"TableName": "sentinelnhi-replay-ddb-run1234567",
                           "BillingMode": "PAY_PER_REQUEST",
                           "AttributeDefinitions": [
                               {"AttributeName": "pk", "AttributeType": "S"}],
                           "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
                           "Tags": [{"Key": k, "Value": v}
                                    for k, v in harness.TAGS.items()]})
        stub.add_response("describe_table",
                          {"Table": {"TableStatus": "ACTIVE"}})
        stub.add_response("put_item", {},
                          {"TableName": "sentinelnhi-replay-ddb-run1234567",
                           "Item": {"pk": {"S": "probe"}}})
        cleanup = harness.Cleanup()
        result = harness._setup_dynamodb(Session(), None, cleanup, "run1234567")
        stub.assert_no_pending_responses()
    assert result == (table_arn, table_arn, "sentinelnhi-replay-ddb-run1234567",
                      "sentinelnhi-replay-ddb-run1234567", "")
    assert [label for label, *_ in cleanup.steps] == ["dynamodb:delete_table"]

    bucket = "sentinelnhi-replay-s3-run1234567"
    with Stubber(s3) as stub:
        stub.add_response("create_bucket", {"Location": "/x"},
                          {"Bucket": bucket,
                           "CreateBucketConfiguration":
                               {"LocationConstraint": "ap-southeast-2"}})
        stub.add_response("put_bucket_tagging", {},
                          {"Bucket": bucket,
                           "Tagging": {"TagSet": [{"Key": k, "Value": v}
                                                  for k, v in harness.TAGS.items()]}})
        stub.add_response("put_object", {},
                          {"Bucket": bucket, "Key": "replay-probe.txt",
                           "Body": b"sentinel-nhi replay probe"})
        cleanup = harness.Cleanup()
        result = harness._setup_s3(Session(), None, cleanup, "run1234567")
        stub.assert_no_pending_responses()
    arn = f"arn:aws:s3:::{bucket}/replay-probe.txt"
    assert result == (arn, arn, f"{bucket}/replay-probe.txt",
                      f"{bucket}/replay-probe.txt", "")
    # Reverse-order cleanup deletes the object before the bucket.
    assert [label for label, *_ in cleanup.steps] == [
        "s3:delete_bucket", "s3:delete_object"]


def test_main_refuses_without_confirmation(monkeypatch):
    monkeypatch.delenv("SENTINEL_NHI_LIVE_AWS", raising=False)
    with pytest.raises(SystemExit, match="Refusing to run"):
        harness.main([])


class _Ctx:
    aws_request_id = "req-1"


def test_handler_cases_and_no_secret_leak(monkeypatch):
    calls = []

    class FakeSecrets:
        def get_secret_value(self, SecretId):
            calls.append(SecretId)
            return {"SecretString": "must-not-leak"}

    monkeypatch.setenv("FAMILY", "secretsmanager")
    monkeypatch.setenv("TARGET_KEPT", ARNS["secretsmanager"][0])
    monkeypatch.setenv("TARGET_REMOVED", ARNS["secretsmanager"][1])
    monkeypatch.setitem(handler._CLIENTS, "secretsmanager", FakeSecrets())
    kept = handler.handler({"case": "kept"}, _Ctx())
    removed = handler.handler({"case": "removed"}, _Ctx())
    assert kept["ok"] and removed["ok"]
    assert calls == list(ARNS["secretsmanager"])
    assert "must-not-leak" not in json.dumps([kept, removed])


def test_handler_sqs_action_split(monkeypatch):
    calls = []

    class FakeSQS:
        def send_message(self, **kwargs):
            calls.append(("send", kwargs["QueueUrl"]))

        def receive_message(self, **kwargs):
            calls.append(("receive", kwargs["QueueUrl"]))
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "ReceiveMessage")

    monkeypatch.setenv("FAMILY", "sqs")
    monkeypatch.setenv("TARGET_KEPT", "https://sqs/q")
    monkeypatch.setenv("TARGET_REMOVED", "https://sqs/q")
    monkeypatch.setitem(handler._CLIENTS, "sqs", FakeSQS())
    assert handler.handler({"case": "kept"}, _Ctx())["ok"] is True
    denied = handler.handler({"case": "removed"}, _Ctx())
    assert denied == {"invocation_id": "req-1", "family": "sqs", "case": "removed",
                      "ok": False, "error_code": "AccessDenied"}
    assert [kind for kind, _ in calls] == ["send", "receive"]


def test_handler_dynamodb_action_split(monkeypatch):
    calls = []

    class FakeDynamoDB:
        def get_item(self, **kwargs):
            calls.append(("get", kwargs["TableName"], kwargs["Key"]))

        def put_item(self, **kwargs):
            calls.append(("put", kwargs["TableName"]))
            raise ClientError({"Error": {"Code": "AccessDeniedException"}},
                              "PutItem")

    monkeypatch.setenv("FAMILY", "dynamodb")
    monkeypatch.setenv("TARGET_KEPT", "demo-table")
    monkeypatch.setenv("TARGET_REMOVED", "demo-table")
    monkeypatch.setitem(handler._CLIENTS, "dynamodb", FakeDynamoDB())
    assert handler.handler({"case": "kept"}, _Ctx())["ok"] is True
    denied = handler.handler({"case": "removed"}, _Ctx())
    assert denied["ok"] is False
    assert denied["error_code"] == "AccessDeniedException"
    assert calls == [("get", "demo-table", {"pk": {"S": "probe"}}),
                     ("put", "demo-table")]


def test_handler_s3_tagging_action_split(monkeypatch):
    calls = []

    class FakeS3:
        def get_object_tagging(self, **kwargs):
            calls.append(("get_tagging", kwargs["Bucket"], kwargs["Key"]))

        def put_object_tagging(self, **kwargs):
            calls.append(("put_tagging", kwargs["Bucket"], kwargs["Key"]))
            raise ClientError({"Error": {"Code": "AccessDenied"}},
                              "PutObjectTagging")

    monkeypatch.setenv("FAMILY", "s3")
    monkeypatch.setenv("TARGET_KEPT", "demo-bucket/probe.txt")
    monkeypatch.setenv("TARGET_REMOVED", "demo-bucket/probe.txt")
    monkeypatch.setitem(handler._CLIENTS, "s3", FakeS3())
    assert handler.handler({"case": "kept"}, _Ctx())["ok"] is True
    denied = handler.handler({"case": "removed"}, _Ctx())
    assert denied["ok"] is False and denied["error_code"] == "AccessDenied"
    assert calls == [("get_tagging", "demo-bucket", "probe.txt"),
                     ("put_tagging", "demo-bucket", "probe.txt")]
