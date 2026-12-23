"""EventBridge rules/targets harness: fake-client lifecycle, no AWS."""

import json

from sentinel_nhi.lab import check_eventbridge_rules_lab as harness

ACCOUNT = "111111111111"
REGION = "ap-southeast-2"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/sentinel-nhi-lab/{harness.ROLE_NAME}"
RULE_ARN = f"arn:aws:events:{REGION}:{ACCOUNT}:rule/{harness.RULE_NAME}"
PROBE_ARN = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{harness.PROBE_FUNCTION}"


class NoSuchEntity(Exception):
    pass


class ResourceNotFound(Exception):
    pass


class FakeIAM:
    class exceptions:
        NoSuchEntityException = NoSuchEntity

    def __init__(self, *, pre_existing_role=False):
        self.calls = []
        self.role_exists = pre_existing_role

    def get_role(self, RoleName):
        self.calls.append(("get_role", RoleName))
        if not self.role_exists:
            raise NoSuchEntity(RoleName)
        return {"Role": {"RoleName": RoleName, "Arn": ROLE_ARN, "Tags": []}}

    def create_role(self, RoleName, Path, AssumeRolePolicyDocument, Description, Tags):
        self.calls.append(("create_role", RoleName, Path,
                           json.loads(AssumeRolePolicyDocument), Tags))
        self.role_exists = True
        return {"Role": {"RoleName": RoleName, "Arn": ROLE_ARN}}

    def delete_role(self, RoleName):
        self.calls.append(("delete_role", RoleName))
        self.role_exists = False
        return {}


class FakeEvents:
    class exceptions:
        ResourceNotFoundException = ResourceNotFound

    def __init__(self, *, pre_existing_rule=False, fail_put_targets=False,
                 put_rule_errors=()):
        self.calls = []
        self.rule_exists = pre_existing_rule
        self.target_exists = False
        self.fail_put_targets = fail_put_targets
        self.put_rule_errors = list(put_rule_errors)

    def describe_rule(self, Name, EventBusName):
        self.calls.append(("describe_rule", Name, EventBusName))
        if not self.rule_exists:
            raise ResourceNotFound(Name)
        return {"Name": Name, "Arn": RULE_ARN, "State": "DISABLED"}

    def put_rule(self, **kwargs):
        self.calls.append(("put_rule", kwargs))
        assert kwargs["State"] == "DISABLED"
        assert kwargs["RoleArn"] == ROLE_ARN
        if self.put_rule_errors:
            raise self.put_rule_errors.pop(0)
        self.rule_exists = True
        return {"RuleArn": RULE_ARN}

    def put_targets(self, Rule, EventBusName, Targets):
        self.calls.append(("put_targets", Rule, Targets))
        if self.fail_put_targets:
            return {"FailedEntryCount": 1,
                    "FailedEntries": [{"TargetId": "probe", "ErrorCode": "X"}]}
        assert Targets[0]["Arn"] == PROBE_ARN
        assert Targets[0]["RoleArn"] == ROLE_ARN
        self.target_exists = True
        return {"FailedEntryCount": 0, "FailedEntries": []}

    def remove_targets(self, Rule, EventBusName, Ids):
        self.calls.append(("remove_targets", Rule, tuple(Ids)))
        self.target_exists = False
        return {"FailedEntryCount": 0, "FailedEntries": []}

    def delete_rule(self, Name, EventBusName):
        self.calls.append(("delete_rule", Name))
        assert not self.target_exists, "rule deleted before target removal"
        self.rule_exists = False
        return {}


class FakeLambda:
    def get_function(self, FunctionName):
        assert FunctionName == harness.PROBE_FUNCTION
        return {"Configuration": {"FunctionArn": PROBE_ARN}}


def snapshot_with_bindings():
    entry = {"arn": RULE_ARN, "name": harness.RULE_NAME, "event_bus": "default",
             "state": "DISABLED", "expression": harness.EXPRESSION, "live": False}
    return {
        "identities": [{"arn": ROLE_ARN, "schedule_workloads": [
            {**entry, "role_field": "Rule.RoleArn", "target_arn": None,
             "source": "events:ListRules"},
            {**entry, "role_field": "Target.RoleArn", "target_arn": PROBE_ARN,
             "target_id": "probe", "source": "events:ListTargetsByRule"},
        ]}],
        "eventbridge_binding_coverage": {
            "status": "collected", "bindings_seen": 2, "errors": [],
            "role_bindings": {"sources": {"events_rules": {
                "status": "collected", "items_seen": 1, "targets_seen": 1,
                "errors": []}}}},
    }


def run(iam=None, events=None, scan_fn=None):
    return harness.run_eventbridge_rules_lab(
        iam or FakeIAM(), events or FakeEvents(), FakeLambda(),
        scan_fn=scan_fn or snapshot_with_bindings,
        project_id=ACCOUNT, sleep_fn=lambda _: None)


def test_happy_path_verified_and_cleaned_up():
    iam, events = FakeIAM(), FakeEvents()
    report = run(iam, events)
    assert report["status"] == "verified"
    assert report["cleanup_completed"] is True
    assert report["cleanup"]["rule_absent_verified"] is True
    assert report["cleanup"]["role_absent_verified"] is True
    assert all(v["verified"] for v in report["bindings"].values())
    assert ACCOUNT not in json.dumps(report)
    # Cleanup order: target, rule, role.
    order = [c[0] for c in events.calls]
    assert order.index("remove_targets") < order.index("delete_rule")
    assert iam.calls[-1][0] == "get_role"  # absent check after delete
    # Trust is events-only with SourceAccount condition, no policies attached.
    trust = [c for c in iam.calls if c[0] == "create_role"][0][3]
    statement = trust["Statement"][0]
    assert statement["Principal"] == {"Service": "events.amazonaws.com"}
    assert statement["Condition"]["StringEquals"]["aws:SourceAccount"] == ACCOUNT


def test_pre_existing_rule_refuses_and_creates_nothing():
    iam, events = FakeIAM(), FakeEvents(pre_existing_rule=True)
    report = run(iam, events)
    assert report["status"] == "incomplete"
    assert "already exists" in report["error"]
    assert not any(c[0] == "create_role" for c in iam.calls)
    assert not any(c[0] in ("put_rule", "put_targets", "delete_rule")
                   for c in events.calls)
    assert events.rule_exists is True  # untouched


def test_pre_existing_role_refuses_and_creates_nothing():
    iam, events = FakeIAM(pre_existing_role=True), FakeEvents()
    report = run(iam, events)
    assert report["status"] == "incomplete"
    assert not any(c[0] == "put_rule" for c in events.calls)
    assert iam.role_exists is True  # untouched


def test_put_targets_failure_still_cleans_up_rule_and_role():
    iam, events = FakeIAM(), FakeEvents(fail_put_targets=True)
    report = run(iam, events)
    assert report["status"] == "incomplete"
    assert report["cleanup_completed"] is True
    assert events.rule_exists is False and iam.role_exists is False


def test_missing_binding_fails_but_cleans_up():
    iam, events = FakeIAM(), FakeEvents()
    empty = {"identities": [{"arn": ROLE_ARN, "schedule_workloads": []}],
             "eventbridge_binding_coverage": {"status": "collected",
                                              "bindings_seen": 0, "errors": []}}
    report = run(iam, events, scan_fn=lambda: empty)
    assert report["status"] == "incomplete"
    assert "eventbridge_rule_role" in report["error"]
    assert report["cleanup_completed"] is True
    assert events.rule_exists is False and iam.role_exists is False


def test_verify_rejects_live_or_enabled_rule():
    snapshot = snapshot_with_bindings()
    for entry in snapshot["identities"][0]["schedule_workloads"]:
        entry["live"] = True
        entry["state"] = "ENABLED"
    verdicts = harness.verify_bindings(
        snapshot, {"role_arn": ROLE_ARN, "rule_arn": RULE_ARN,
                   "probe_arn": PROBE_ARN})
    assert not any(v["verified"] for v in verdicts.values())


PROPAGATION_ERROR = Exception(
    "ValidationException: role cannot be assumed by events.amazonaws.com")


def test_put_rule_retries_iam_propagation_then_succeeds():
    iam = FakeIAM()
    events = FakeEvents(put_rule_errors=[PROPAGATION_ERROR, PROPAGATION_ERROR])
    report = run(iam, events)
    assert report["status"] == "verified"
    assert report["put_rule_attempts"] == 3
    assert sum(1 for c in events.calls if c[0] == "put_rule") == 3
    assert events.rule_exists is False and iam.role_exists is False


def test_put_rule_propagation_retry_is_bounded_and_cleans_up():
    iam = FakeIAM()
    events = FakeEvents(put_rule_errors=[PROPAGATION_ERROR] * 20)
    report = run(iam, events)
    assert report["status"] == "incomplete"
    assert "cannot be assumed" in report["error"]
    assert sum(1 for c in events.calls if c[0] == "put_rule") == 10
    assert not any(c[0] == "put_targets" for c in events.calls)
    assert report["cleanup_completed"] is True
    assert iam.role_exists is False


def test_put_rule_other_validation_error_not_retried():
    iam = FakeIAM()
    events = FakeEvents(put_rule_errors=[
        Exception("ValidationException: ScheduleExpression is not valid")])
    report = run(iam, events)
    assert report["status"] == "incomplete"
    assert sum(1 for c in events.calls if c[0] == "put_rule") == 1
    assert report["cleanup_completed"] is True
    assert iam.role_exists is False
