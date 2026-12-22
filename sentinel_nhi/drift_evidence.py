"""Compare policy provenance and associate scoped CloudTrail change evidence."""

from contextlib import closing
import json
import sqlite3

from sentinel_nhi.policies import policy_record


TARGET_FIELDS = {
    "PutRolePolicy": ("roleName", "policyName"),
    "DeleteRolePolicy": ("roleName", "policyName"),
    "AttachRolePolicy": ("roleName", "policyArn"),
    "DetachRolePolicy": ("roleName", "policyArn"),
    "PutRolePermissionsBoundary": ("roleName", "permissionsBoundary"),
    "DeleteRolePermissionsBoundary": ("roleName",),
    "UpdateAssumeRolePolicy": ("roleName",),
    "PutUserPolicy": ("userName", "policyName"),
    "DeleteUserPolicy": ("userName", "policyName"),
    "AttachUserPolicy": ("userName", "policyArn"),
    "DetachUserPolicy": ("userName", "policyArn"),
    "PutUserPermissionsBoundary": ("userName", "permissionsBoundary"),
    "DeleteUserPermissionsBoundary": ("userName",),
    "CreatePolicyVersion": ("policyArn",),
    "SetDefaultPolicyVersion": ("policyArn", "versionId"),
    "DeletePolicyVersion": ("policyArn", "versionId"),
}
BUCKET_APIS = {"PutBucketPolicy", "DeleteBucketPolicy"}
VERSION_APIS = {"CreatePolicyVersion", "SetDefaultPolicyVersion", "DeletePolicyVersion"}


def event_target(event):
    if event.get("errorCode"):
        return None
    if event.get("eventCategory") not in {None, "Management"}:
        return None
    service, api = event.get("eventSource"), event.get("eventName")
    if service == "s3.amazonaws.com" and api in BUCKET_APIS:
        fields = ("bucketName",)
    elif service == "iam.amazonaws.com":
        fields = TARGET_FIELDS.get(api, ())
    else:
        return None
    parameters = event.get("requestParameters")
    if not fields or not isinstance(parameters, dict):
        return None
    target = {field: parameters.get(field) for field in fields}
    if not all(isinstance(value, str) and 0 < len(value) <= 2048 for value in target.values()):
        return None
    if api == "PutRolePolicy":
        document = parameters.get("policyDocument")
        if isinstance(document, (dict, str)) and (not isinstance(document, str) or len(document) <= 200_000):
            try:
                record = policy_record(document)
                if isinstance(record["document"], dict) and "Statement" in record["document"]:
                    target["policy_sha256"] = record["sha256"]
            except (ValueError, TypeError):
                pass
    if event["eventName"] == "CreatePolicyVersion":
        response = event.get("responseElements")
        created = response.get("policyVersion") if isinstance(response, dict) else None
        version = created.get("versionId") if isinstance(created, dict) else None
        if isinstance(version, str) and 0 < len(version) <= 32:
            target["versionId"] = version
    return target


def policy_groups(collection):
    groups = {}
    for row in collection["documents"]:
        key = row["kind"], row["source"]
        groups.setdefault(key, []).append({
            "version": row.get("version_id"), "default": row.get("is_default"),
            "sha256": policy_record(row["document"])["sha256"],
        })
    return {key: sorted(rows, key=lambda row: (row["version"] or "", row["sha256"])) for key, rows in groups.items()}


def attached_identities(snapshot, source):
    return {identity["arn"] for identity in snapshot["identities"]
            if isinstance(identity.get("permission_policies"), dict)
            and any(record["kind"] in {"managed", "group_managed", "boundary"} and record["source"] == source
                    for record in identity["permission_policies"].get("documents", []))}


def changes_between(baseline, current, role_arn, before, after, *, trust_changed=False):
    previous, latest = policy_groups(before), policy_groups(after)
    changes = []
    for kind, source in sorted(previous.keys() | latest.keys()):
        old, new = previous.get((kind, source), []), latest.get((kind, source), [])
        if old == new:
            continue
        change = "added" if not old else "removed" if not new else "updated"
        affected = {role_arn}
        if kind in {"managed", "group_managed", "boundary"} and change == "updated":
            affected.update(attached_identities(baseline, source) | attached_identities(current, source))
        changes.append({"kind": kind, "source": source, "change": change, "before": old, "after": new,
                        "affected_identity_arns": sorted(affected)})
    if before["boundary"] != after["boundary"]:
        changes.append({"kind": "boundary_attachment", "source": role_arn, "change": "updated",
                        "before": before["boundary"], "after": after["boundary"], "affected_identity_arns": [role_arn]})
    if trust_changed and not any(change["kind"] == "trust" for change in changes):
        changes.append({"kind": "trust", "source": role_arn, "change": "updated", "before": None, "after": None,
                        "affected_identity_arns": [role_arn]})
    return changes


def target_matches(change, identity_name, event, identity_kind="role"):
    api, target = event["api"], event["policy_change"]
    kind, source = change["kind"], change["source"]
    if kind == "bucket_policy":
        expected = "DeleteBucketPolicy" if change["change"] == "removed" else "PutBucketPolicy"
        return api == expected and target.get("bucketName") == source
    if kind in {"managed", "group_managed", "boundary"} and api in VERSION_APIS and change["change"] == "updated":
        if target.get("policyArn") != source:
            return False
        if api == "CreatePolicyVersion":
            return target.get("versionId") in (
                {row["version"] for row in change["after"]} - {row["version"] for row in change["before"]}
            )
        if api == "SetDefaultPolicyVersion":
            old_defaults = {row["version"] for row in change["before"] if row["default"]}
            new_defaults = {row["version"] for row in change["after"] if row["default"]}
            return target.get("versionId") in new_defaults - old_defaults
        return target.get("versionId") in (
            {row["version"] for row in change["before"]} - {row["version"] for row in change["after"]}
        )
    subject = "User" if identity_kind == "iam_user" else "Role"
    if target.get(f"{subject.lower()}Name") != identity_name:
        return False
    if kind == "inline":
        verb = "Delete" if change["change"] == "removed" else "Put"
        return api == f"{verb}{subject}Policy" and target.get("policyName") == source
    if kind == "managed":
        verb = {"added": "Attach", "removed": "Detach"}.get(change["change"])
        return api == f"{verb}{subject}Policy" and target.get("policyArn") == source
    if kind == "trust":
        return api == "UpdateAssumeRolePolicy"
    if kind == "boundary_attachment":
        if change["after"] is None:
            return api == f"Delete{subject}PermissionsBoundary"
        return api == f"Put{subject}PermissionsBoundary" and target.get("permissionsBoundary") == change["after"]
    return False


def read_policy_events(path, snapshot, *, after=None, through=None):
    if path is None or not path.is_file():
        return []
    from sentinel_nhi.activity import utc_time

    start = utc_time(after) if after else None
    end = utc_time(through) if through else None
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='events'").fetchone():
            return []
        rows = db.execute("""
            SELECT evidence FROM events
            WHERE origin IN ('s3_trail','event_history','event_queue') AND project=? AND region=?
              AND (? IS NULL OR event_time>?) AND (? IS NULL OR event_time<=?)
              AND json_type(evidence,'$.policy_change')='object'
            ORDER BY event_time DESC, CASE origin WHEN 's3_trail' THEN 0 ELSE 1 END
        """, (snapshot["project_id"], snapshot["region"], start, start, end, end))
        return [json.loads(raw) for (raw,) in rows]


def link_cloudtrail(path, snapshot, comparison):
    changes = comparison["configuration_changes"]
    if not changes or path is None:
        return
    events = read_policy_events(path, snapshot, after=comparison["baseline_collected_at"],
                                through=comparison["current_collected_at"])

    role_name = comparison["role_arn"].rsplit("/", 1)[-1]
    for change in changes:
        matches = {}
        for event in events:
            if event.get("outcome") == "no_error_reported" and target_matches(
                    change, role_name, event, comparison.get("identity_kind", "role")):
                matches.setdefault(event["event_id"], event)
        if len(matches) != 1:
            change["cloudtrail"] = {"status": "ambiguous" if matches else "no_match", "candidate_count": len(matches)}
            continue
        event = next(iter(matches.values()))
        change["cloudtrail"] = {"status": "unique_target_match", "event_id": event["event_id"],
                                "event_time": event["event_time"], "api": event["api"], "origin": event["origin"],
                                "actor_arn": event.get("principal_arn"),
                                "actor_role_arn": event.get("session_issuer_arn"),
                                "actor_type": event.get("identity_type"),
                                "policy_sha256": event["policy_change"].get("policy_sha256")}
