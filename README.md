# Sentinel-NHI

Effective permission drift analysis and least-privilege governance for
non-human identities (NHIs) in AWS: Lambda/ECS/EC2 execution roles,
legacy IAM access-key users, and OIDC-federated roles.

Sentinel-NHI discovers machine identities, evaluates their effective
permissions locally, compares them against approved baselines to detect
permission drift, attributes CloudTrail activity, classifies lifecycle
state (active / dormant / orphan / unbound-active), scores risk with
explicit uncertainty bounds, drafts reduced least-privilege candidate
policies from observed use, and produces reviewable findings and
reports. The monitored IAM account is only ever read; Sentinel-NHI does
not remediate or change monitored permissions.

> **Status, honestly:** ≈71% SRS feature coverage; the stable
> demonstration scope is ≈30% (a selected subset, not the total).
> M3/M4/M9 are locally verified; M1/M2/M5 are implemented, with live
> AWS verification in progress (not yet live-verified); M6 candidate replay validation
> requires live AWS and has not been run; M7 risk bands are presented
> bounds-first because point bands flip near thresholds under weight
> sensitivity; M8 anomaly detection is experimental. Synthetic demo
> data is always labelled `synthetic_demo` and is never live evidence.

## Quickstart (synthetic demo, zero AWS)

Requires Python 3.12+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# Seed the labelled synthetic demo (fake account 111111111111):
export SENTINEL_NHI_DATA="$PWD/data"
.venv/bin/python -m sentinel_nhi.demo

# Create the first local Administrator (answer yes to Analyst):
.venv/bin/python -m sentinel_nhi.access

# Run the dashboard:
.venv/bin/python -m sentinel_nhi        # http://127.0.0.1:8791
```

The demo tells one story end to end: a Lambda role whose policy drifted
from `s3:GetObject` to also allow Put/Delete, activity showing only
GetObject was used, a least-privilege candidate draft removing
Put/Delete, an orphan role, and a legacy key user with an unrotated
key — plus ECS/EC2 roles. Every demo artifact is marked synthetic in
the UI, API, findings evidence and report metadata.

To create the demo admin non-interactively, set
`SENTINEL_NHI_DEMO_ADMIN_PASSWORD` before seeding (local demo only).

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q     # local only, no AWS calls
```

## Configuration

| Variable | Meaning | Default |
|---|---|---|
| `SENTINEL_NHI_DATA` | Data directory (inventory, SQLite stores, evidence) | `<project>/data` |
| `SENTINEL_NHI_PROJECT_ID` | Expected 12-digit AWS account ID for live entry points; required before any live run | — (no default) |
| `SENTINEL_NHI_PROFILE` | AWS CLI profile for live discovery; `none` = ambient credentials (CloudShell, EC2/ECS task role, assumed audit role) | `sentinel-nhi` |
| `SENTINEL_NHI_REGION` | AWS region for live discovery | `ap-southeast-2` |
| `SENTINEL_NHI_ENABLE_M8` | Enable experimental anomaly module | off |
| `SENTINEL_NHI_LIVE_AWS` | Lab-harness live-AWS confirmation (`1`) | off |

Ambient mode: in AWS CloudShell, on an EC2/ECS workload role, or after
assuming a cross-account audit role there is no named local profile —
set `SENTINEL_NHI_PROFILE=none` (or pass `--profile none`) and boto3
resolves the ambient credential chain (`profile_name=None`). The STS
account-match check still refuses to run against any account other
than `SENTINEL_NHI_PROJECT_ID`.

No account ID, credential or secret is hardcoded. The dashboard binds
to localhost by default; session cookies are `Secure` only on HTTPS,
which is appropriate for local use — put it behind TLS before any
non-local deployment.

## Architecture (M1–M9)

Modular monolith: FastAPI + Pydantic, HTML/JS workspace pages,
JSON/SQLite stores, optional PostgreSQL inventory archive, boto3 for
read-only AWS collection.

| Module | Responsibility | State |
|---|---|---|
| M1 Discovery | IAM roles/users, OIDC providers, Lambda/ECS/EC2 bindings, schedules, policy collection | Implemented, live-unverified |
| M2 Activity | CloudTrail normalization, attribution, S3 trail + event-history import | Implemented/partial |
| M3 Effective permissions | Local policy evaluation engine (identity + boundary + bucket/resource policy) | Locally verified |
| M4 Drift & baselines | Approved baselines, semantic drift comparison, review workflow | Locally verified |
| M5 Bindings & lifecycle | Workload bindings, binding history, lifecycle classification | Implemented/partial |
| M6 Candidate policies | Subtractive least-privilege drafts gated on observation coverage | Partial; replay needs live AWS |
| M7 Risk scoring | Six-factor model, exact bounds, bounds-first band presentation | Implemented; band-stability defect mitigated by presentation, target still missed |
| M8 Anomaly | Experimental anomaly evaluation, gated off by default | Experimental |
| M9 Review & reports | Findings, suppression, webhook alerts, CSV/PDF reports | Locally verified |

Identity types: T1 Lambda role, T2 ECS task role, T3 EC2 role,
T4 IAM user with access keys and no console access, T5 OIDC-federated
role.

### Scope exclusions (explicit)

- SCPs, RCPs and session policies are outside the effective-permission
  set unless supplied to the evaluator; organization controls are not
  collected.
- Candidate policies are **drafts** (`Unverified`) until replay
  validation runs against live shadow workloads. Nothing here claims
  replay validation.
- Risk scores show bounds and possible bands when evidence is missing
  or the ±20% weight-sensitivity range crosses a band threshold; the
  FR-20 point-band stability target (≤10% changing band) is currently
  **missed** (25% worst scenario) and reported as such.
- Synthetic fixtures prove local behaviour only. They are not AWS
  acceptance evidence.

## Live AWS use (read-only product path)

Discovery is read-only and refuses to run without an explicit expected
account:

```bash
export SENTINEL_NHI_PROJECT_ID=<12-digit account id>
export SENTINEL_NHI_PROFILE=sentinel-nhi   # or =none in CloudShell / assumed-role sessions
.venv/bin/python -m sentinel_nhi.discovery
```

Use a read-only IAM role/profile in the monitored account. Never put
root credentials or access keys in code, chat or this repository.

## Lab harnesses (`sentinel_nhi/lab/`)

`seed_*`, `check_*`, `setup_trail_lab`, `verify_*` and
`trace_lambda_probe` are live-AWS lab fixtures, separated from the
read-only product path. Several create and delete real AWS resources.
Every lab entry point refuses to run without an explicit per-run
confirmation:

```bash
.venv/bin/python -m sentinel_nhi.lab.seed_lab --i-understand-live-aws
```

Old top-level paths (`sentinel_nhi.seed_lab`, …) remain as
compatibility shims. Lab scripts are not unit tests; the local test
suite is `tests/`.

## Attribution

Final-year project, Department of Cybersecurity, COMSATS University
Islamabad. University paper: Sayyed Kamal Shah and Hassan Shakoor,
supervised by Sara Ali. Kamal is the project's sole stakeholder and
builder; Hassan contributed to the report.

## Audit service

Sentinel-NHI is also the engine behind a done-for-you NHI/IAM drift
audit for small AWS teams: a fixed-scope, read-only assessment
($299 launch, then $599) with an evidence-backed findings report and
least-privilege recommendations, plus optional monthly re-scans.
Client access uses a cross-account read-only IAM role with an
External ID — see [`client-onboarding/`](client-onboarding/). A
labelled synthetic sample report is in
[`docs/sample-report/`](docs/sample-report/).

## License

All rights reserved. See [LICENSE](LICENSE). Viewing for evaluation
or portfolio purposes only; no license is granted to use, copy,
modify or distribute this software. Commercial and audit-service use
is reserved to the owner.
