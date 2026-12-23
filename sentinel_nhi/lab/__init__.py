"""Live-AWS lab harnesses, separated from the read-only product path.

Nothing in this subpackage is imported by the dashboard except the
saved-evidence path constant in ``trace_lambda_probe``. Every entry
point here talks to a real AWS account; several create and delete real
resources. Each ``main()`` therefore refuses to run unless the operator
passes ``--i-understand-live-aws`` (or sets
``SENTINEL_NHI_LIVE_AWS=1``) -- an explicit, per-run confirmation that
this is live AWS, not the synthetic demo and not a unit test.

Old top-level module paths (``sentinel_nhi.seed_lab`` etc.) remain as
compatibility shims that re-export from here.
"""

import os
import sys

CONFIRM_FLAG = "--i-understand-live-aws"
CONFIRM_ENV = "SENTINEL_NHI_LIVE_AWS"

# name -> (mutates_aws, one-line purpose)
LAB_MODULES = {
    "seed_lab": (True, "Create the three discovery-fixture roles (T1/T2/T3)."),
    "seed_policies": (True, "Put the ReadExample inline policy on the fixture roles."),
    "seed_lambda_probe": (True, "Create and invoke the ActivityProbe Lambda."),
    "setup_trail_lab": (True, "Create/configure the lab CloudTrail trail and bucket."),
    "check_boundaries": (False, "Live IAM SimulatePrincipalPolicy boundary cases."),
    "check_engine": (False, "Live simulator agreement for the policy engine."),
    "check_operators": (False, "Live simulator agreement for condition operators."),
    "check_candidate_lab": (True, "Shadow-workload candidate replay; creates/deletes resources."),
    "check_candidate_families_lab": (True, "Candidate replay for SQS/SNS/KMS/Secrets/Lambda/DynamoDB/S3-tagging; creates/deletes."),
    "check_multiregion_lab": (False, "Read-only multi-Region discovery merge check (ap-southeast-2 + us-east-1)."),
    "check_compute_lab": (True, "Temporary ECS/EC2 compute fixtures; creates/deletes resources."),
    "check_legacy_lab": (True, "Temporary IAM user + access key + inline policy T4 fixture; creates/deletes."),
    "check_binding_fixtures_lab": (True, "Temporary ECS definition/EC2 profile/Scheduler binding fixtures; creates/deletes."),
    "check_schedule_lab": (True, "Temporary disabled EventBridge rule; creates/deletes."),
    "check_eventbridge_rules_lab": (True, "Temporary DISABLED EventBridge rule+target role-binding fixtures; creates/deletes."),
    "check_ecs_service_lab": (True, "Temporary ECS service (desiredCount=0) task-role binding fixture; creates/deletes."),
    "check_ec2_instance_lab": (True, "Temporary running EC2 instance + instance-profile association fixture; creates/deletes, billable minutes."),
    "check_ecs_running_task_lab": (True, "Temporary running Fargate task (desiredCount=1) task-role binding fixture; creates/deletes, billable minutes."),
    "check_cross_account_lab": (True, "Second audit stack: External ID gate + assume-role scheduler cycle; creates/deletes stack."),
    "check_shared_lambda_role": (True, "Shared-role Lambda fixtures; creates/invokes/deletes."),
    "verify_lab_events": (False, "Read CloudTrail history for compute-lab evidence."),
    "verify_trail_lab": (True, "Invoke probe and check S3-delivered CloudTrail proof."),
    "trace_lambda_probe": (False, "Correlate saved Lambda probe evidence with CloudTrail."),
    "lambda_probe": (False, "Lambda handler payload deployed by seed_lambda_probe."),
    "lambda_candidate_replay": (False, "Lambda handler payload deployed by check_candidate_lab."),
    "lambda_candidate_families": (False, "Lambda handler payload deployed by check_candidate_families_lab."),
}


def require_live_confirmation(argv=None, *, mutating=True, module="lab script"):
    """Refuse to touch live AWS without an explicit confirmation.

    Accepts the ``--i-understand-live-aws`` flag in ``argv`` (default:
    ``sys.argv[1:]``) or ``SENTINEL_NHI_LIVE_AWS=1`` in the environment.
    Raises SystemExit with an explanatory message otherwise; returns
    True when confirmed. Never opens an AWS session itself.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if CONFIRM_FLAG in args or os.environ.get(CONFIRM_ENV) == "1":
        return True
    kind = ("CREATES AND DELETES real AWS resources" if mutating
            else "reads from a real AWS account")
    raise SystemExit(
        f"Refusing to run {module}: this lab harness {kind} (it is not a "
        f"unit test and not the synthetic demo). Re-run with "
        f"{CONFIRM_FLAG} once you have confirmed the target account "
        f"(SENTINEL_NHI_PROJECT_ID) and profile, or set {CONFIRM_ENV}=1."
    )


def add_confirmation_argument(parser):
    """Add the confirmation flag to an argparse parser (for --help)."""
    parser.add_argument(
        CONFIRM_FLAG, action="store_true",
        help="Confirm this run may touch live AWS (required; see sentinel_nhi.lab).",
    )
    return parser
