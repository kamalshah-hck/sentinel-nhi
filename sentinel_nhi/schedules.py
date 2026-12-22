"""Resolve Lambda/ECS schedule targets and schedule role bindings.

Two distinct kinds of evidence are collected per Region:

- target schedules: EventBridge rules / Scheduler schedules that
  invoke a discovered Lambda function or ECS task definition,
  attached to that workload as ``schedules``;
- role bindings: the IAM role a schedule itself assumes
  (Scheduler ``Target.RoleArn``, EventBridge target ``RoleArn`` and
  rule ``RoleArn``), attached to that role as ``schedule_workloads``.

Coverage follows the semantics in ``sentinel_nhi.workload_bindings``:
collected / partial / unavailable per source, never claiming a
schedule inventory is complete when a read failed.
"""

from datetime import datetime, timezone
import re

from sentinel_nhi.workload_bindings import overall_status, source_status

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


def collect_lambda_schedules(roles, events, scheduler, items, attempt, errors, *, ecs_clusters=(),
                             lambda_workloads=None, ecs_definitions=None):
    """Attach schedules invoking discovered Lambda/ECS workloads.

    ``lambda_workloads``/``ecs_definitions`` scope the pass to the
    workloads found in one Region (multi-region scans); by default
    every workload currently on the roles is used.
    """
    if lambda_workloads is None:
        lambda_workloads = [workload for role in roles.values()
                            for workload in role.get("lambda_workloads", [])]
    if ecs_definitions is None:
        ecs_definitions = [workload for role in roles.values()
                           for workload in role.get("ecs_definitions", [])]
    targets = {workload["arn"]: workload for workload in lambda_workloads}
    definitions = {}
    for workload in ecs_definitions:
        definitions.setdefault(workload["arn"], []).append(workload)
        workload["schedules"] = []
    if not targets and not definitions:
        return {"status": "not_applicable", "schedules_seen": 0, "sources": {}, "errors": []}
    before = len(errors)
    sources = {}
    mark = len(errors)
    if events is not None:
        for arn, workload in targets.items():
            workload["schedules"] = []
            for name in items("list_rule_names_by_target", "RuleNames", client=events, TargetArn=arn):
                rule = attempt("describe_rule", name, lambda: events.describe_rule(Name=name))
                if rule is not None:
                    workload["schedules"].append(schedule_record(rule, "events:DescribeRule"))
        if definitions:
            for cluster in ecs_clusters:
                for name in items("list_rule_names_by_target", "RuleNames", client=events, TargetArn=cluster):
                    rule = attempt("describe_rule", name, lambda: events.describe_rule(Name=name))
                    if rule is None:
                        continue
                    for target in items("list_targets_by_rule", "Targets", client=events, Rule=name):
                        if target["Arn"] == cluster:
                            attach_ecs_schedule(definitions, target, rule, "events:DescribeRule")
        seen = sum(len(workload.get("schedules", [])) for workload in targets.values())
        sources["events_rules"] = {"status": source_status(mark, len(errors), seen),
                                   "items_seen": seen, "errors": errors[mark:]}
    else:
        for workload in targets.values():
            workload["schedules"] = []
        sources["events_rules"] = {"status": "not_collected", "items_seen": 0, "errors": []}

    mark = len(errors)
    if scheduler is not None:
        listed = items("list_schedules", "Schedules", client=scheduler)
        for entry in listed:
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
        sources["scheduler"] = {"status": source_status(mark, len(errors), len(listed)),
                                "items_seen": len(listed), "errors": errors[mark:]}
    else:
        sources["scheduler"] = {"status": "not_collected", "items_seen": 0, "errors": []}

    complete = events is not None and scheduler is not None and len(errors) == before
    workloads = [*targets.values(), *(row for rows in definitions.values() for row in rows)]
    for workload in workloads:
        workload["schedule_reads_complete"] = complete
    return {"status": "collected" if complete else overall_status(
                [source["status"] for source in sources.values()]),
            "scope": "Direct Lambda and ECS templated targets in EventBridge rules and Scheduler",
            "sources": sources, "errors": errors[before:],
            "schedules_seen": sum(len(workload["schedules"]) for workload in workloads)}


def attach_ecs_schedule(definitions, target, details, source):
    arn = target.get("EcsParameters", {}).get("TaskDefinitionArn")
    for workload in definitions.get(arn, []):
        record = schedule_record(details, source)
        if record not in workload["schedules"]:
            workload["schedules"].append(record)
        if record["enabled"] and workload["state"] == "ACTIVE":
            workload["live"] = True


def collect_schedule_role_bindings(roles, events, scheduler, items, attempt, errors):
    """Bind schedules to the IAM role each schedule assumes.

    Scheduler summaries do not carry ``Target.RoleArn``, so every
    listed schedule is read with ``GetSchedule``. EventBridge rules
    are enumerated on every event bus (falling back to the default
    bus, reported partial, if listing buses fails); both the rule's
    own ``RoleArn`` and each target's ``RoleArn`` are bindings.
    Disabled schedules are recorded with ``live`` False.
    """
    before = len(errors)
    bindings_before = sum(len(role.get("schedule_workloads", [])) for role in roles.values())
    sources = {}

    def bind(role_arn, entry):
        role = roles.get(role_arn)
        if role is None:
            return None
        entries = role.setdefault("schedule_workloads", [])
        key = (entry["arn"], entry["role_field"], entry.get("target_arn"))
        if any((row["arn"], row["role_field"], row.get("target_arn")) == key for row in entries):
            return None
        entries.append(entry)
        return entry

    mark = len(errors)
    added = []
    if scheduler is not None:
        listed = items("list_schedules", "Schedules", client=scheduler)
        read = 0
        for entry in listed:
            name, group = entry["Name"], entry["GroupName"]
            details = attempt("get_schedule", entry["Arn"],
                              lambda: scheduler.get_schedule(Name=name, GroupName=group))
            if details is None:
                continue
            read += 1
            target = details.get("Target", {})
            record = schedule_record(details, "scheduler:GetSchedule")
            bound = bind(target.get("RoleArn"), {
                "arn": details["Arn"], "name": details["Name"],
                "target_arn": target.get("Arn"), "role_field": "Target.RoleArn",
                "state": details["State"], "expression": details.get("ScheduleExpression"),
                "live": record["enabled"], "schedules": [record],
                "source": "scheduler:GetSchedule",
            })
            if bound is not None:
                added.append(bound)
        sources["scheduler"] = {"status": source_status(mark, len(errors), read),
                                "items_seen": len(listed), "schedules_read": read,
                                "errors": errors[mark:]}
    else:
        sources["scheduler"] = {"status": "not_collected", "items_seen": 0, "errors": []}
    complete = sources["scheduler"]["status"] == "collected"
    for entry in added:
        entry["schedule_reads_complete"] = complete

    mark = len(errors)
    added = []
    if events is not None:
        buses = attempt("list_event_buses", "project", events.list_event_buses)
        bus_names = [bus["Name"] for bus in (buses or {}).get("EventBuses", [])] or ["default"]
        rules_seen = targets_seen = buses_read = 0
        for bus in bus_names:
            bus_mark = len(errors)
            bus_rules = items("list_rules", "Rules", client=events, EventBusName=bus)
            if len(errors) == bus_mark:
                buses_read += 1
            for rule in bus_rules:
                rules_seen += 1
                record = schedule_record(rule, "events:ListRules")
                bound = bind(rule.get("RoleArn"), {
                    "arn": rule["Arn"], "name": rule["Name"], "event_bus": bus,
                    "target_arn": None, "role_field": "Rule.RoleArn",
                    "state": rule["State"], "expression": rule.get("ScheduleExpression"),
                    "live": record["enabled"], "schedules": [record],
                    "source": "events:ListRules",
                })
                if bound is not None:
                    added.append(bound)
                for target in items("list_targets_by_rule", "Targets", client=events,
                                    Rule=rule["Name"], EventBusName=bus):
                    targets_seen += 1
                    bound = bind(target.get("RoleArn"), {
                        "arn": rule["Arn"], "name": rule["Name"], "event_bus": bus,
                        "target_arn": target.get("Arn"), "target_id": target.get("Id"),
                        "role_field": "Target.RoleArn",
                        "state": rule["State"], "expression": rule.get("ScheduleExpression"),
                        "live": record["enabled"], "schedules": [record],
                        "source": "events:ListTargetsByRule",
                    })
                    if bound is not None:
                        added.append(bound)
        # A successfully read bus is usable evidence even with zero
        # rules, so bus-listing failure + default-bus fallback is
        # partial, not unavailable.
        status = ("collected" if len(errors) == mark
                  else "partial" if buses_read else "unavailable")
        sources["events_rules"] = {"status": status,
                                   "items_seen": rules_seen, "targets_seen": targets_seen,
                                   "event_buses": bus_names, "event_buses_read": buses_read,
                                   "errors": errors[mark:]}
    else:
        sources["events_rules"] = {"status": "not_collected", "items_seen": 0, "errors": []}
    complete = sources["events_rules"]["status"] == "collected"
    for entry in added:
        entry["schedule_reads_complete"] = complete

    return {"status": overall_status([source["status"] for source in sources.values()]),
            "scope": "IAM roles assumed by EventBridge Scheduler schedules and EventBridge rules/targets",
            "sources": sources, "errors": errors[before:],
            "bindings_seen": sum(len(role.get("schedule_workloads", []))
                                 for role in roles.values()) - bindings_before}
