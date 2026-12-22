"""Local engine / drift / risk sanity (converted from the audit probe)."""

from fractions import Fraction

from sentinel_nhi.drift import compare
from sentinel_nhi.engine import evaluate
from sentinel_nhi.risk import score_risk


def policy(effect, action, resource="*"):
    return [{"Version": "2012-10-17",
             "Statement": [{"Effect": effect, "Action": action, "Resource": resource}]}]


def test_engine_allow():
    result = evaluate(policy("Allow", "s3:GetObject"), "s3:GetObject", "arn:aws:s3:::b/k")
    assert result["decision"] == "Allow"


def test_engine_implicit_deny():
    result = evaluate(policy("Allow", "s3:GetObject"), "s3:PutObject", "arn:aws:s3:::b/k")
    assert result["decision"] == "Deny"
    assert result["reason"] == "identity_default_deny"


def test_engine_explicit_deny_wins():
    policies = policy("Allow", "s3:*") + policy("Deny", "s3:PutObject")
    result = evaluate(policies, "s3:PutObject", "arn:aws:s3:::b/k")
    assert result["decision"] == "Deny"
    assert result["reason"] == "identity_explicit_deny"


def test_drift_detects_added_permission():
    result = compare(policy("Allow", "s3:GetObject"), policy("Allow", "s3:*"),
                     [{"action": "s3:PutObject", "resource": "arn:aws:s3:::b/k"}])
    assert result["added"] == 1
    assert result["removed"] == 0
    assert result["rows"][0]["change"] == "access_added"


def test_drift_no_change():
    result = compare(policy("Allow", "s3:GetObject"), policy("Allow", "s3:GetObject"),
                     [{"action": "s3:GetObject", "resource": "arn:aws:s3:::b/k"}])
    assert result["added"] == 0 and result["removed"] == 0


def test_risk_score_sanity():
    result = score_risk({"E": .5, "P": .5, "D": .5, "G": .5, "C": .5, "O": 0})
    assert result["score"] == Fraction(45)
    assert result["band"] == "Medium"
    zero = score_risk({"E": 0, "P": 0, "D": 0, "G": 0, "C": 0, "O": 0})
    assert zero["score"] == 0 and zero["band"] == "Low"
