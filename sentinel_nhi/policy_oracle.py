"""Freeze and compare a request corpus against AWS IAM Policy Simulator (FR-10)."""

import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

from botocore.exceptions import BotoCoreError, ClientError

from sentinel_nhi import engine
from sentinel_nhi.activity import aws_session
from sentinel_nhi.lab.check_operators import CONTEXT_TYPES, document, engine_label
from sentinel_nhi.discovery import SNAPSHOT
from sentinel_nhi.effective_permissions import catalogue


ACTIONS = ("s3:GetObject", "s3:PutObject", "s3:DeleteObject")
MANIFEST_NAME = f"policy-oracle-manifest-{engine.ENGINE_VERSION}.json"
RESULT_NAME = f"policy-oracle-results-{engine.ENGINE_VERSION}.json"
LOCAL_NAME = f"policy-oracle-local-{engine.ENGINE_VERSION}.json"
TARGETS = {"minimum_requests": 2000, "minimum_configurations": 60, "agreement": .95,
           "maximum_conditional": .10, "explicit_deny_wrong_allow": 0}


def hash_json(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def allow(action, resource, condition=None):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    if condition:
        statement["Condition"] = condition
    return statement


def deny(action, resource, condition=None):
    return {**allow(action, resource, condition), "Effect": "Deny"}


def configurations():
    read, write, delete = ACTIONS
    variants = (
        ("ap-southeast-2", "true", "192.0.2.8", "111111111111", "DeployOne"),
        ("ap-southeast-1", "false", "198.51.100.4", "222222222222", "DeployTwo"),
        ("eu-west-1", "true", "2001:db8::4", "111111111111", "Other"),
        ("us-east-1", "false", "2001:db9::4", "333333333333", "DeployThree"),
    )
    for index, (region, secure, address, project, principal) in enumerate(variants, 1):
        bucket = f"arn:aws:s3:::sentinel-oracle-fixture-{index:02d}"
        scoped = bucket + "/*"
        public = bucket + "/examples/*"
        private = bucket + "/private/*"
        arn = f"arn:aws:iam::{project}:role/{principal}"
        grant = allow(list(ACTIONS), scoped)
        resources = [f"{bucket}/{key}" for key in (
            "examples/read.txt", "examples/write.json", "examples/archive/a.txt", "examples/X.csv",
            "examples/xy.csv", "private/read.txt", "private/secret.json", "private/nested/a.txt",
            "other/read.txt", "other/retained.json", "Examples/read.txt",
        )] + ["arn:aws:s3:::sentinel-oracle-unrelated/other.txt"]
        shapes = [
            ("exact-allow", [allow(read, bucket + "/examples/read.txt")], None, {}),
            ("wildcards", [allow("s3:Get*", bucket + "/examples/?.csv")], None, {}),
            ("explicit-deny", [grant, deny([read, delete], private)], None, {}),
            ("multiple-policies", [document(grant), document(deny(write, private))], None, {}),
            ("not-action-allow", [{"Effect": "Allow", "NotAction": delete, "Resource": scoped}], None, {}),
            ("not-action-deny", [grant, {"Effect": "Deny", "NotAction": read, "Resource": private}], None, {}),
            ("not-resource-allow", [{"Effect": "Allow", "Action": read, "NotResource": private}], None, {}),
            ("not-resource-deny", [grant, {"Effect": "Deny", "Action": delete, "NotResource": public}], None, {}),
            ("string-equals", [allow(read, scoped, {"StringEquals": {"aws:RequestedRegion": "ap-southeast-2"}})],
             None, {"aws:RequestedRegion": region}),
            ("string-like", [allow("s3:Get*", scoped, {"StringLike": {"aws:RequestedRegion": ["ap-southeast-?", "eu-*"]}})],
             None, {"aws:RequestedRegion": region}),
            ("bool-explicit-deny", [grant, deny(write, scoped, {"Bool": {"aws:SecureTransport": "false"}})],
             None, {"aws:SecureTransport": secure}),
            ("ip-address", [allow(read, scoped, {"IpAddress": {"aws:SourceIp": ["192.0.2.0/24", "2001:db8::/32"]}})],
             None, {"aws:SourceIp": address}),
            ("boundary-scope", [grant], document(allow([read, write], public)), {}),
            ("boundary-explicit-deny", [grant], document(allow(list(ACTIONS), scoped), deny(delete, private)), {}),
            ("boundary-context", [grant],
             document(allow(read, scoped, {"StringEquals": {"aws:PrincipalAccount": "111111111111"}})),
             {"aws:PrincipalAccount": project}),
            ("string-not-equals", [allow(write, public, {"StringNotEquals": {"aws:RequestedRegion": "ap-southeast-2"}})],
             None, {"aws:RequestedRegion": region}),
            ("string-not-like", [allow(delete, public, {"StringNotLike": {"aws:RequestedRegion": "ap-*"}})],
             None, {"aws:RequestedRegion": region}),
            ("arn-equals", [allow(write, public, {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::111111111111:role/DeployOne"}})],
             None, {"aws:PrincipalArn": arn}),
            ("arn-like", [allow(delete, public, {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/Deploy*"}})],
             None, {"aws:PrincipalArn": arn}),
            ("null-present", [allow(read, public, {"Null": {"aws:SourceIp": "false"}})],
             None, {"aws:SourceIp": address}),
        ]
        for family, statements, boundary, context in shapes:
            policies = statements if "Version" in statements[0] else [document(*statements)]
            yield {"id": f"{family}-{index:02d}", "family": family, "policies": policies, "boundary": boundary,
                   "actions": list(ACTIONS), "resources": resources, "context": context}


def scoped_service_configurations():
    project, region = "111111111111", "ap-southeast-2"
    examples = (
        ("dynamodb:GetItem", f"arn:aws:dynamodb:{region}:{project}:table/"),
        ("lambda:InvokeFunction", f"arn:aws:lambda:{region}:{project}:function:"),
        ("iam:PassRole", f"arn:aws:iam::{project}:role/"),
        ("sts:AssumeRole", f"arn:aws:iam::{project}:role/"),
        ("secretsmanager:GetSecretValue", f"arn:aws:secretsmanager:{region}:{project}:secret:"),
    )
    for index, (action, prefix) in enumerate(examples):
        allowed, denied, unrelated = (prefix + name for name in ("sample-read", "sample-private", "other"))
        yield {"id": f"scoped-services-{index}", "family": "scoped-services",
               "policies": [document(allow(action, prefix + "sample-*"), deny(action, denied))],
               "boundary": document(allow(action, prefix + "*")), "actions": [action],
               "resources": [allowed, denied, unrelated], "context": {}}


def engine_reference():
    return {"version": engine.ENGINE_VERSION, "sha256": sha256(Path(engine.__file__).read_bytes()).hexdigest()}


def freeze():
    matrix = [*configurations(), *scoped_service_configurations()]
    return {
        "manifest_version": "fr-10-v1", "oracle": "AWS IAM SimulateCustomPolicy",
        "engine": engine_reference(), "catalogue": {"version": catalogue()["version"],
                                                          "actions": sorted({action for row in matrix for action in row["actions"]})},
        "mapping_version": "simulator-labels-v1", "context_version": "typed-scalar-v1",
        "context_types": CONTEXT_TYPES, "targets": TARGETS, "configurations": matrix,
        "comparable_requests": sum(len(row["actions"]) * len(row["resources"]) for row in matrix),
        "coverage_exclusions": [
            {"case": "role-session identity evaluation", "reason": "The corpus simulates supplied policy documents."},
            {"case": "Organizations SCP and session-policy intersection",
             "reason": "Requires an independent test design outside this custom-policy oracle corpus."},
            {"case": "resource-based principal grants",
             "reason": "This corpus covers identity policies and permissions boundaries."},
            {"case": "runtime context that was not captured",
             "reason": "This fixed comparison uses declared scalar context values."},
        ],
    }


def simulate(iam, config, context_types):
    arguments = {
        "PolicyInputList": [json.dumps(policy) for policy in config["policies"]],
        "ActionNames": config["actions"], "ResourceArns": config["resources"],
    }
    if config["context"]:
        arguments["ContextEntries"] = [
            {"ContextKeyName": key, "ContextKeyValues": [value],
             "ContextKeyType": context_types.get(key, "string")} for key, value in config["context"].items()
        ]
    if config["boundary"]:
        arguments["PermissionsBoundaryPolicyInputList"] = [json.dumps(config["boundary"])]
    decisions = {}
    for page in iam.get_paginator("simulate_custom_policy").paginate(**arguments, PaginationConfig={"PageSize": 100}):
        for row in page["EvaluationResults"]:
            resources = row.get("ResourceSpecificResults")
            results = ((item, item["EvalResourceDecision"]) for item in resources) if resources else ((row, row["EvalDecision"]),)
            for item, decision in results:
                resource = item.get("EvalResourceName")
                if resource not in config["resources"]:
                    continue
                key = row["EvalActionName"].lower(), resource
                missing = item.get("MissingContextValues")
                result = (None, "Missing context: " + ", ".join(missing)) if missing else (decision, None)
                if key in decisions and decisions[key] != result:
                    raise ValueError("AWS returned conflicting results for an action and resource pair.")
                decisions[key] = result
    return decisions


def run_matrix(iam, manifest, manifest_sha):
    report = {"manifest_sha256": manifest_sha, "checked_at": datetime.now(timezone.utc).isoformat(),
              "engine": manifest["engine"], "targets": manifest["targets"], "response_format": "per-resource-v2",
              "coverage_exclusions": manifest["coverage_exclusions"], "rows": []}
    confusion = Counter()
    family_counts = {}
    for config in manifest["configurations"]:
        error = None
        try:
            oracle = simulate(iam, config, manifest["context_types"])
        except ClientError as exc:
            error = exc.response["Error"]["Code"]
            if error in {"AccessDenied", "AccessDeniedException", "ExpiredToken", "ExpiredTokenException"}:
                raise
        except (BotoCoreError, ValueError) as exc:
            error = type(exc).__name__
        counts = family_counts.setdefault(config["family"], Counter())
        for action, resource in product(config["actions"], config["resources"]):
            local = engine_label(engine.evaluate(config["policies"], action, resource, config["context"], config["boundary"]))
            aws, detail = (None, error) if error else oracle.get((action.lower(), resource), (None, "Oracle result missing"))
            match = local == aws
            report["rows"].append({"configuration": config["id"], "action": action, "resource": resource,
                                   "engine": local, "aws": aws, "error": detail, "matched": match})
            confusion[(local, aws or "Error")] += 1
            counts["requests"] += 1
            counts["matched"] += match
            counts["conditional"] += local == "Conditional"
            counts["errors"] += detail is not None
    total = len(report["rows"])
    match = sum(row["matched"] for row in report["rows"])
    conditional = sum(row["engine"] == "Conditional" for row in report["rows"])
    wrong_allow = sum(row["engine"] == "allowed" and row["aws"] in {"explicitDeny", "implicitDeny"} for row in report["rows"])
    explicit = confusion["allowed", "explicitDeny"]
    report["summary"] = {
        "requests": total, "configurations": len(manifest["configurations"]), "matched": match,
        "agreement": match / total, "conditional": conditional, "conditional_fraction": conditional / total,
        "wrong_allow": wrong_allow, "explicit_deny_wrong_allow": explicit,
        "oracle_errors": sum(row["error"] is not None for row in report["rows"]),
        "confusion": {f"{local} / {aws}": count for (local, aws), count in sorted(confusion.items())},
        "by_family": family_counts,
    }
    targets = manifest["targets"]
    report["target_met"] = (total >= targets["minimum_requests"]
                            and report["summary"]["configurations"] >= targets["minimum_configurations"]
                            and match / total >= targets["agreement"]
                            and conditional / total <= targets["maximum_conditional"]
                            and explicit <= targets["explicit_deny_wrong_allow"])
    return report


def local_summary(manifest, digest):
    decisions = Counter()
    for config in manifest["configurations"]:
        for action, resource in product(config["actions"], config["resources"]):
            decision = engine_label(engine.evaluate(config["policies"], action, resource,
                                                    config["context"], config["boundary"]))
            decisions[decision] += 1
    return {"scope": "Local engine only", "manifest_sha256": digest, "engine": manifest["engine"],
            "configurations": len(manifest["configurations"]), "requests": sum(decisions.values()),
            "engine_decisions": dict(decisions), "oracle_status": "Awaiting authenticated AWS simulator run",
            "agreement": None, "coverage_exclusions": manifest["coverage_exclusions"]}


def save(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("freeze", "offline", "run"))
    parser.add_argument("--manifest", type=Path, default=SNAPSHOT.with_name(MANIFEST_NAME))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--inventory", type=Path, default=SNAPSHOT)
    parser.add_argument("--profile", default="sentinel-nhi")
    args = parser.parse_args()
    try:
        if args.command == "freeze":
            manifest = freeze()
            digest = hash_json(manifest)
            save(args.manifest, {"sha256": digest, "manifest": manifest})
            print(json.dumps({"manifest_sha256": digest, "configurations": len(manifest["configurations"]),
                              "comparable_requests": manifest["comparable_requests"]}, indent=2))
            return 0
        frozen = json.loads(args.manifest.read_text(encoding="utf-8"))
        manifest, digest = frozen["manifest"], frozen["sha256"]
        if hash_json(manifest) != digest or manifest["engine"] != engine_reference():
            raise ValueError("The manifest or engine has changed since the corpus was frozen.")
        if args.command == "offline":
            report = local_summary(manifest, digest)
            save(args.output or SNAPSHOT.with_name(LOCAL_NAME), report)
            print(json.dumps(report, indent=2))
            return 0
        inventory = json.loads(args.inventory.read_text(encoding="utf-8-sig"))
        session, config = aws_session(args.profile, inventory)
        report = run_matrix(session.client("iam", config=config), manifest, digest)
        save(args.output or SNAPSHOT.with_name(RESULT_NAME), report)
        print(json.dumps({**report["summary"], "target_met": report["target_met"]}, indent=2))
    except (OSError, ValueError, BotoCoreError, ClientError) as exc:
        print(f"Simulator benchmark stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
