"""Resolve direct Lambda schedule targets in the selected AWS Region."""

from datetime import datetime, timezone
import re

RATE = re.compile(r"rate\(\s*([1-9][0-9]*)\s+(minutes?|hours?|days?)\s*\)")
UNIT_DAYS = {"minute": 1 / 1440, "hour": 1 / 24, "day": 1}
RARE_PERIOD_DAYS = 30


def cron_cadence(expression):
    if not expression.startswith("cron(") or not expression.endswith(")"):
        return None
    fields = expression[5:-1].split()
    if len(fields) != 6:
        return None
    minute, hour, day, month, weekday, year = fields
    if (not minute.isdigit() or not hour.isdigit() or int(minute) > 59 or int(hour) > 23
            or month != "*" or year != "*"):
        return None
    if day == "*" and weekday == "?":
        return 1
    if day == "?" and weekday in {"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT", "1", "2", "3", "4", "5", "6", "7"}:
        return 7
    if weekday == "?" and day.isdigit() and 1 <= int(day) <= 28:
        return 31
    return None


def schedule_record(details, source):
    expression = details.get("ScheduleExpression")
    rate = RATE.fullmatch(expression or "")
    period = int(rate[1]) * UNIT_DAYS[rate[2].rstrip("s")] if rate else cron_cadence(expression or "")
    end = details.get("EndDate")
    state = details["State"]
    return {
        "name": details["Name"], "arn": details["Arn"], "source": source, "state": state,
        "expression": expression, "timezone": details.get("ScheduleExpressionTimezone", "UTC"),
        "enabled": state.startswith("ENABLED") and (end is None or end > datetime.now(timezone.utc)),
        "period_days": period, "also_event_driven": bool(details.get("EventPattern")),
    }


def summarize_schedules(records, complete):
    enabled = [record for record in records if record["enabled"]]
    periods = [row["period_days"] for row in enabled if row["period_days"] is not None]
    if complete and enabled and len(periods) == len(enabled) and not any(row["also_event_driven"] for row in enabled):
        state = "rare" if min(periods) >= RARE_PERIOD_DAYS else "regular"
    else:
        state = "unknown"
    return state, max(periods, default=None)


def collect_lambda_schedules(roles, events, scheduler, items, attempt, errors, *, ecs_clusters=()):
    targets = {workload["arn"]: workload for role in roles.values() for workload in role.get("lambda_workloads", [])}
    definitions = {}
    for role in roles.values():
        for workload in role.get("ecs_definitions", []):
            definitions.setdefault(workload["arn"], []).append(workload)
            workload["schedules"] = []
    if not targets and not definitions:
        return {"status": "not_applicable", "schedules_seen": 0}
    before = len(errors)
    for arn, workload in targets.items():
        workload["schedules"] = []
        if events is None:
            continue
        for name in items("list_rule_names_by_target", "RuleNames", client=events, TargetArn=arn):
            rule = attempt("describe_rule", name, lambda: events.describe_rule(Name=name))
            if rule is not None:
                workload["schedules"].append(schedule_record(rule, "events:DescribeRule"))

    if events is not None and definitions:
        for cluster in ecs_clusters:
            for name in items("list_rule_names_by_target", "RuleNames", client=events, TargetArn=cluster):
                rule = attempt("describe_rule", name, lambda: events.describe_rule(Name=name))
                if rule is None:
                    continue
                for target in items("list_targets_by_rule", "Targets", client=events, Rule=name):
                    if target["Arn"] == cluster:
                        attach_ecs_schedule(definitions, target, rule, "events:DescribeRule")

    if scheduler is not None:
        for entry in items("list_schedules", "Schedules", client=scheduler):
            arn = entry.get("Target", {}).get("Arn")
            if arn not in targets and (not definitions or arn not in ecs_clusters):
                continue
            name, group = entry["Name"], entry["GroupName"]
            details = attempt("get_schedule", entry["Arn"], lambda: scheduler.get_schedule(Name=name, GroupName=group))
            if details is not None and details["Target"]["Arn"] == arn:
                if arn in targets:
                    targets[arn]["schedules"].append(schedule_record(details, "scheduler:GetSchedule"))
                else:
                    attach_ecs_schedule(definitions, details["Target"], details, "scheduler:GetSchedule")
            elif details is not None:
                errors.append({"operation": "get_schedule", "subject": entry["Arn"], "code": "TargetChanged"})

    complete = events is not None and scheduler is not None and len(errors) == before
    workloads = [*targets.values(), *(row for rows in definitions.values() for row in rows)]
    for workload in workloads:
        workload["schedule_reads_complete"] = complete
    return {"status": "collected" if complete else "partial",
            "scope": "Direct Lambda and ECS templated targets in EventBridge rules and Scheduler",
            "schedules_seen": sum(len(workload["schedules"]) for workload in workloads)}


def attach_ecs_schedule(definitions, target, details, source):
    arn = target.get("EcsParameters", {}).get("TaskDefinitionArn")
    for workload in definitions.get(arn, []):
        record = schedule_record(details, source)
        if record not in workload["schedules"]:
            workload["schedules"].append(record)
        if record["enabled"] and workload["state"] == "ACTIVE":
            workload["live"] = True
