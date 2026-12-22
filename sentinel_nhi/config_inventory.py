"""Read AWS Config inventory independently and compare stable IAM identifiers."""

from botocore.exceptions import BotoCoreError, ClientError

RESOURCE_TYPES = ("AWS::IAM::Role", "AWS::IAM::User", "AWS::Lambda::Function",
                  "AWS::ECS::TaskDefinition", "AWS::EC2::Instance", "AWS::S3::Bucket", "AWS::DynamoDB::Table")


def collect_config(client, identities):
    try:
        response = client.describe_configuration_recorder_status()
        recorders = [{"name": item["name"], "recording": item.get("recording", False)}
                     for item in response.get("ConfigurationRecordersStatus", [])]
    except (BotoCoreError, ClientError) as exc:
        return {"status": "unavailable", "code": error_code(exc)}
    if not any(recorder["recording"] for recorder in recorders):
        return {"status": "no_active_recorder", "recorders": recorders}

    resources, errors = {}, {}
    for kind in RESOURCE_TYPES:
        try:
            paginator = client.get_paginator("list_discovered_resources")
            resources[kind] = [item for page in paginator.paginate(resourceType=kind)
                               for item in page.get("resourceIdentifiers", [])]
        except (BotoCoreError, ClientError) as exc:
            errors[kind] = error_code(exc)

    comparisons = {}
    for kind, identity_kind, stable_id in (("AWS::IAM::Role", "role", "role_id"),
                                          ("AWS::IAM::User", "iam_user", "user_id")):
        if kind not in resources:
            continue
        config_ids = {row["resourceId"] for row in resources[kind]}
        discovered = {row[stable_id] for row in identities if row["kind"] == identity_kind and row.get(stable_id)}
        comparisons[kind] = {"matched": len(config_ids & discovered), "iam_only": sorted(discovered - config_ids),
                             "config_only": sorted(config_ids - discovered)}
    return {"status": "partial" if errors else "collected", "recorders": recorders, "resources": resources,
            "iam_comparison": comparisons, "errors": errors}


def error_code(exc):
    return exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
