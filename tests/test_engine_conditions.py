"""Policy condition evaluation: SourceAccount / SourceArn / PrincipalTag.

Oracle-style local tests: each case is a supplied policy + declared
scalar context with the decision AWS IAM Policy Simulator would be
expected to return (allowed / implicitDeny), mapped through the same
``engine_label`` the live operator harness uses. Cases the engine
cannot honestly evaluate must stay Conditional -- never a guessed
Allow or Deny. The live simulator comparison itself is
``sentinel_nhi.lab.check_operators`` (read-only, run separately).
"""

import pytest

from sentinel_nhi.engine import evaluate, evaluate_role_trust
from sentinel_nhi.lab.check_operators import engine_label

ACTION = "s3:GetObject"
RESOURCE = "arn:aws:s3:::sentinel-condition-fixture/examples/file.txt"
ACCOUNT = "111111111111"
OTHER_ACCOUNT = "222222222222"
TRAIL_ARN = f"arn:aws:cloudtrail:ap-southeast-2:{ACCOUNT}:trail/sentinel-trail"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/DeployOne"


def policy(condition, effect="Allow"):
    return [{"Version": "2012-10-17", "Statement": [
        {"Effect": effect, "Action": ACTION, "Resource": RESOURCE,
         "Condition": condition}]}]


def decide(condition, context, effect="Allow"):
    return evaluate(policy(condition, effect), ACTION, RESOURCE, context)


# (condition, context, expected simulator label)
ORACLE_CASES = [
    # aws:SourceAccount -- the confused-deputy account guard.
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": ACCOUNT}, "allowed"),
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": OTHER_ACCOUNT}, "implicitDeny"),
    ({"StringEquals": {"aws:SourceAccount": [OTHER_ACCOUNT, ACCOUNT]}},
     {"aws:SourceAccount": ACCOUNT}, "allowed"),
    ({"StringNotEquals": {"aws:SourceAccount": OTHER_ACCOUNT}},
     {"aws:SourceAccount": ACCOUNT}, "allowed"),
    ({"StringNotEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": ACCOUNT}, "implicitDeny"),
    ({"StringLike": {"aws:SourceAccount": "1111*"}},
     {"aws:SourceAccount": ACCOUNT}, "allowed"),
    ({"StringNotLike": {"aws:SourceAccount": "2222*"}},
     {"aws:SourceAccount": ACCOUNT}, "allowed"),
    # Supplied-but-absent key: negated operators are true in AWS,
    # positive ones false; Null tests presence explicitly.
    ({"StringNotEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": None}, "allowed"),
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": None}, "implicitDeny"),
    ({"Null": {"aws:SourceAccount": "true"}},
     {"aws:SourceAccount": None}, "allowed"),
    ({"Null": {"aws:SourceAccount": "false"}},
     {"aws:SourceAccount": ACCOUNT}, "allowed"),
    # aws:SourceArn -- Arn* and String* operators both occur in
    # real resource/trust policies.
    ({"ArnEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": TRAIL_ARN}, "allowed"),
    ({"ArnLike": {"aws:SourceArn": f"arn:aws:cloudtrail:*:{ACCOUNT}:trail/*"}},
     {"aws:SourceArn": TRAIL_ARN}, "allowed"),
    ({"ArnLike": {"aws:SourceArn": f"arn:aws:cloudtrail:*:{OTHER_ACCOUNT}:trail/*"}},
     {"aws:SourceArn": TRAIL_ARN}, "implicitDeny"),
    ({"ArnNotEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": TRAIL_ARN}, "implicitDeny"),
    ({"ArnNotLike": {"aws:SourceArn": "arn:aws:s3:::*"}},
     {"aws:SourceArn": TRAIL_ARN}, "allowed"),
    ({"ArnNotEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": None}, "allowed"),
    ({"ArnEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": None}, "implicitDeny"),
    ({"StringEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": TRAIL_ARN}, "allowed"),
    ({"StringLike": {"aws:SourceArn": "arn:aws:cloudtrail:*:trail/*"}},
     {"aws:SourceArn": TRAIL_ARN}, "allowed"),
    ({"StringNotEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": TRAIL_ARN}, "implicitDeny"),
    # aws:PrincipalTag/<tag> -- tag name case-sensitive, value
    # comparisons exact unless the IgnoreCase operator is used.
    ({"StringEquals": {"aws:PrincipalTag/Team": "Blue"}},
     {"aws:PrincipalTag/Team": "Blue"}, "allowed"),
    ({"StringEquals": {"aws:PrincipalTag/Team": "Blue"}},
     {"aws:PrincipalTag/Team": "blue"}, "implicitDeny"),
    ({"StringEqualsIgnoreCase": {"aws:PrincipalTag/Team": "blue"}},
     {"aws:PrincipalTag/Team": "Blue"}, "allowed"),
    ({"StringNotEqualsIgnoreCase": {"aws:PrincipalTag/Team": "blue"}},
     {"aws:PrincipalTag/Team": "Blue"}, "implicitDeny"),
    ({"StringLike": {"aws:PrincipalTag/Env": "prod-*"}},
     {"aws:PrincipalTag/Env": "prod-apac"}, "allowed"),
    ({"NumericLessThanEquals": {"aws:PrincipalTag/Clearance": "3"}},
     {"aws:PrincipalTag/Clearance": "2"}, "allowed"),
    ({"NumericGreaterThan": {"aws:PrincipalTag/Clearance": "3"}},
     {"aws:PrincipalTag/Clearance": "2"}, "implicitDeny"),
    # Conjunction across keys/operators: all must hold.
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT,
                       "aws:PrincipalTag/Team": "Blue"}},
     {"aws:SourceAccount": ACCOUNT, "aws:PrincipalTag/Team": "Blue"},
     "allowed"),
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT},
      "ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}},
     {"aws:SourceAccount": ACCOUNT, "aws:SourceArn": TRAIL_ARN},
     "implicitDeny"),
]


@pytest.mark.parametrize("condition,context,expected", ORACLE_CASES)
def test_condition_oracle_cases(condition, context, expected):
    assert engine_label(decide(condition, context)) == expected


# Cases that must remain Conditional: unknown keys/operators, missing
# context (not proof of absence), policy variables, malformed values,
# and operators that do not match the key's AWS type.
CONDITIONAL_CASES = [
    # Missing context entry is unknown, not absent.
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT}}, {}),
    ({"StringNotEquals": {"aws:SourceAccount": ACCOUNT}}, {}),
    ({"ArnLike": {"aws:SourceArn": "arn:aws:cloudtrail:*:trail/*"}}, {}),
    ({"StringEquals": {"aws:PrincipalTag/Team": "Blue"}}, {}),
    # Tag name case differs: a different (missing) tag, not a match.
    ({"StringEquals": {"aws:PrincipalTag/Team": "Blue"}},
     {"aws:PrincipalTag/team": "Blue"}),
    # Unsupported keys stay unknown even with context supplied.
    ({"StringEquals": {"aws:SourceOrgID": "o-exampleorg1"}},
     {"aws:SourceOrgID": "o-exampleorg1"}),
    ({"StringEquals": {"aws:PrincipalOrgID": "o-exampleorg1"}},
     {"aws:PrincipalOrgID": "o-exampleorg1"}),
    ({"DateGreaterThan": {"aws:CurrentTime": "2026-01-01T00:00:00Z"}},
     {"aws:CurrentTime": "2026-12-23T00:00:00Z"}),
    ({"StringEquals": {"aws:RequestTag/Team": "Blue"}},
     {"aws:RequestTag/Team": "Blue"}),
    ({"StringEquals": {"aws:ResourceTag/Team": "Blue"}},
     {"aws:ResourceTag/Team": "Blue"}),
    # Set operators and unknown operators are not evaluated.
    ({"ForAnyValue:StringEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": ACCOUNT}),
    ({"ForAllValues:StringEquals": {"aws:PrincipalTag/Team": "Blue"}},
     {"aws:PrincipalTag/Team": "Blue"}),
    ({"StringEqualsIfExists": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": ACCOUNT}),
    # Policy variables are not resolved.
    ({"StringEquals": {"aws:SourceAccount": "${aws:PrincipalAccount}"}},
     {"aws:SourceAccount": ACCOUNT, "aws:PrincipalAccount": ACCOUNT}),
    # Malformed ARN pattern / wildcard actual value.
    ({"ArnLike": {"aws:SourceArn": "not-an-arn"}},
     {"aws:SourceArn": TRAIL_ARN}),
    ({"ArnEquals": {"aws:SourceArn": TRAIL_ARN}},
     {"aws:SourceArn": "arn:aws:cloudtrail:*:*:trail/*"}),
    # Operator/type mismatches.
    ({"NumericEquals": {"aws:SourceAccount": ACCOUNT}},
     {"aws:SourceAccount": ACCOUNT}),
    ({"Bool": {"aws:PrincipalTag/Mfa": "true"}},
     {"aws:PrincipalTag/Mfa": "true"}),
    ({"IpAddress": {"aws:SourceAccount": "192.0.2.0/24"}},
     {"aws:SourceAccount": ACCOUNT}),
    # Degenerate PrincipalTag keys.
    ({"StringEquals": {"aws:PrincipalTag/": "Blue"}},
     {"aws:PrincipalTag/": "Blue"}),
    ({"StringEquals": {"aws:PrincipalTag/*": "Blue"}},
     {"aws:PrincipalTag/Team": "Blue"}),
    ({"StringEquals": {"aws:PrincipalTag": "Blue"}},
     {"aws:PrincipalTag": "Blue"}),
    # One true + one unknown conjunct is still unknown.
    ({"StringEquals": {"aws:SourceAccount": ACCOUNT,
                       "aws:SourceOrgID": "o-exampleorg1"}},
     {"aws:SourceAccount": ACCOUNT, "aws:SourceOrgID": "o-exampleorg1"}),
]


@pytest.mark.parametrize("condition,context", CONDITIONAL_CASES)
def test_unknown_conditions_stay_conditional(condition, context):
    result = decide(condition, context)
    assert result["decision"] == "Conditional"
    assert result["reason"] == "identity_unsupported_rule_or_unknown_context" \
        or "unsupported" in result["reason"]


def test_false_conjunct_decides_despite_unknown():
    # AND semantics: a definitely-false condition makes the statement
    # not match even if another condition is unknown.
    condition = {"StringEquals": {"aws:SourceAccount": OTHER_ACCOUNT,
                                  "aws:SourceOrgID": "o-exampleorg1"}}
    context = {"aws:SourceAccount": ACCOUNT,
               "aws:SourceOrgID": "o-exampleorg1"}
    assert decide(condition, context)["decision"] == "Deny"


def test_conditioned_explicit_deny():
    grant = {"Effect": "Allow", "Action": ACTION, "Resource": RESOURCE}
    deny = {"Effect": "Deny", "Action": ACTION, "Resource": RESOURCE,
            "Condition": {"StringNotEquals": {"aws:SourceAccount": ACCOUNT}}}
    policies = [{"Version": "2012-10-17", "Statement": [grant, deny]}]
    foreign = evaluate(policies, ACTION, RESOURCE,
                       {"aws:SourceAccount": OTHER_ACCOUNT})
    assert engine_label(foreign) == "explicitDeny"
    own = evaluate(policies, ACTION, RESOURCE,
                   {"aws:SourceAccount": ACCOUNT})
    assert engine_label(own) == "allowed"
    # Unknown source account: the deny might apply, so Conditional --
    # never a guessed Allow past a possible explicit deny.
    unknown = evaluate(policies, ACTION, RESOURCE, {})
    assert unknown["decision"] == "Conditional"


def test_source_account_in_permissions_boundary():
    grant = policy({"StringEquals": {"aws:RequestedRegion": "ap-southeast-2"}})
    boundary = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ACTION, "Resource": RESOURCE,
         "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}}}]}
    context = {"aws:RequestedRegion": "ap-southeast-2",
               "aws:SourceAccount": OTHER_ACCOUNT}
    assert evaluate(grant, ACTION, RESOURCE, context,
                    boundary)["decision"] == "Deny"
    context["aws:SourceAccount"] = ACCOUNT
    assert evaluate(grant, ACTION, RESOURCE, context,
                    boundary)["decision"] == "Allow"


def test_source_account_bucket_policy_confused_deputy():
    # Resource-policy deny scoped to foreign source accounts: it must
    # bite for a foreign SourceAccount and not for the owner's.
    grant = [{"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ACTION, "Resource": RESOURCE}]}]
    bucket_policy = {"status": "collected", "document": {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Deny", "Action": ACTION, "Resource": RESOURCE,
             "Principal": "*",
             "Condition": {"StringNotEquals": {
                 "aws:SourceAccount": ACCOUNT}}}]}}
    foreign = evaluate(grant, ACTION, RESOURCE,
                       {"aws:SourceAccount": OTHER_ACCOUNT},
                       bucket_policy=bucket_policy, principal_arn=ROLE_ARN)
    assert foreign["decision"] == "Deny"
    own = evaluate(grant, ACTION, RESOURCE,
                   {"aws:SourceAccount": ACCOUNT},
                   bucket_policy=bucket_policy, principal_arn=ROLE_ARN)
    assert own["decision"] == "Allow"
    unknown = evaluate(grant, ACTION, RESOURCE, {},
                       bucket_policy=bucket_policy, principal_arn=ROLE_ARN)
    assert unknown["decision"] == "Conditional"


def test_source_conditions_in_role_trust():
    target = f"arn:aws:iam::{ACCOUNT}:role/TargetRole"
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"AWS": ROLE_ARN},
         "Condition": {
             "StringEquals": {"aws:SourceAccount": ACCOUNT},
             "ArnLike": {"aws:SourceArn":
                         f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:task/*"}}}]}
    context = {"aws:SourceAccount": ACCOUNT,
               "aws:SourceArn":
                   f"arn:aws:ecs:ap-southeast-2:{ACCOUNT}:task/abc"}
    assert evaluate_role_trust(document, ROLE_ARN, target,
                               context)["decision"] == "Allow"
    foreign = {**context, "aws:SourceAccount": OTHER_ACCOUNT}
    assert evaluate_role_trust(document, ROLE_ARN, target,
                               foreign)["decision"] == "Deny"
    # No source context supplied: trust cannot be proven either way.
    assert evaluate_role_trust(document, ROLE_ARN, target,
                               {})["decision"] == "Conditional"
