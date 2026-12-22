"""Evaluate conservative, evidence-bound trusted deployment rebaselining."""

import json

from sentinel_nhi import baseline
from sentinel_nhi.drift import snapshot_identity
from sentinel_nhi.engine import values

SAFE_READS = {"s3:getobject", "s3:listbucket", "dynamodb:getitem", "dynamodb:describetable"}


def safe_statement(statement):
    if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
        return False
    if set(statement) - {"Sid", "Effect", "Action", "Resource"}:
        return False
    actions = values(statement.get("Action", []))
    resources = values(statement.get("Resource", []))
    return bool(actions and resources) and all(
        isinstance(action, str) and action.lower() in SAFE_READS for action in actions
    ) and all(isinstance(arn, str) and arn.startswith(("arn:aws:s3:::", "arn:aws:dynamodb:"))
              and not any(token in arn for token in ("*", "?", "${")) for arn in resources)


def inline_statements(snapshot, role, name):
    _, collection = snapshot_identity(snapshot, role)
    documents = [row["document"] for row in collection["documents"]
                 if row["kind"] == "inline" and row["source"] == name]
    if any(not isinstance(document, dict) or document.get("Version") != "2012-10-17"
           or "Statement" not in document or set(document) - {"Version", "Id", "Statement"}
           for document in documents):
        return None
    return [statement for document in documents for statement in values(document["Statement"])]


def approved_actor(evidence, project, trusted):
    issuer = evidence.get("actor_role_arn")
    if (evidence.get("status") != "unique_target_match" or evidence.get("origin") not in {"event_history", "s3_trail"}
            or evidence.get("actor_type") != "AssumedRole" or not issuer or issuer not in trusted
            or not issuer.startswith(f"arn:aws:iam::{project}:role/")):
        return None
    nominal = f"arn:aws:sts::{project}:assumed-role/{issuer.rsplit('/', 1)[-1]}/"
    return issuer if (evidence.get("actor_arn") or "").startswith(nominal) else None


def accept(db, snapshot, scan_version, check, trusted):
    comparison = check.get("comparison")
    if (not trusted or check["status"] != "drift_detected" or not comparison
            or comparison["needs_review"] or comparison["trust_requires_review"]
            or comparison.get("effective_set", {}).get("status") != "compared"
            or comparison["identity_kind"] != "role"):
        return None
    changes = comparison["configuration_changes"]
    if len(changes) != 1 or changes[0]["kind"] != "inline":
        return None
    change, role = changes[0], check["role_arn"]
    evidence = change.get("cloudtrail", {})
    actor = approved_actor(evidence, snapshot["project_id"], trusted)
    if actor is None:
        return None
    if change["change"] == "removed":
        if evidence.get("api") != "DeleteRolePolicy":
            return None
    elif len(change["after"]) != 1 or evidence.get("policy_sha256") != change["after"][0]["sha256"]:
        return None
    if db.execute("""
        SELECT 1 FROM findings f
        WHERE f.identity=? AND f.kind='Drift' AND f.state='Open'
          AND (EXISTS (SELECT 1 FROM reviews r WHERE r.finding=f.id AND r.decision='Keep open')
               OR EXISTS (SELECT 1 FROM suppressions s WHERE s.finding=f.id AND s.expires>unixepoch()))
    """, (role,)).fetchone():
        return None

    prior = db.execute("""
        SELECT o.snapshot FROM approvals a JOIN observations o ON o.version=a.observation WHERE a.version=?
    """, (check["baseline_version"],)).fetchone()
    if prior is None:
        return None
    before = inline_statements(json.loads(prior["snapshot"]), role, change["source"])
    after = inline_statements(snapshot, role, change["source"])
    if before is None or after is None or not all(safe_statement(row) for row in [*before, *after]):
        return None
    if all(row in after for row in before) and all(row in before for row in after):
        return None
    if any(row["change"] != "unchanged" and row["action"].lower() not in SAFE_READS for row in comparison["rows"]):
        return None

    reason = "Trusted deployment role made an attributed, scoped read-only inline policy change."
    approval = baseline.approve_locked(db, role, scan_version, check["baseline_version"], reason, actor)
    db.execute("INSERT INTO automatic_approvals VALUES (?, ?, ?, ?)",
               (approval["baseline_version"], check["baseline_version"], json.dumps([evidence["event_id"]]),
                json.dumps({"configuration": change, "policy_comparison": comparison["effective_set"]})))
    return approval
