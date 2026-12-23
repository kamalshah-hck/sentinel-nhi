# Sentinel-NHI

[![CI](https://github.com/kamalshah-hck/sentinel-nhi/actions/workflows/ci.yml/badge.svg)](https://github.com/kamalshah-hck/sentinel-nhi/actions/workflows/ci.yml)

Version 0.2.0 (prepared 2026-12-23, not yet tagged or released —
see [CHANGELOG.md](CHANGELOG.md)).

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

> **Status, honestly:** ≈83% SRS code-feature coverage (21.5/26,
> recomputed 2026-12-22 on the same 0–1 per-requirement proxy as the
> original ≈71% estimate; twelve requirements remain capped at 0.75
> because their acceptance gates are unmet, and the anomaly module
> is experimental); the stable demonstration scope is ≈30% (a
> selected subset, not the total). Local test suite: 492/492 pytest at the
> 2026-12-23 sprint-8 audit (no AWS calls; recount at release). Findings carry a triage workflow (status, owner,
> due date, severity-based SLA with overdue tracking) surfaced in the
> UI, API and report bundle; the dashboard API is rate-limited with
> security headers on every response and a masked audit-log CSV
> export.
> M3/M4/M9 are locally verified. On 2026-12-22, M1/M2/M5 were
> live-verified in our own AWS lab account (ap-southeast-2): discovery
> collected 18 identities with status complete and 0 errors, T1/T2/T3
> lab roles classified correctly, CloudTrail history import accepted
> 50/50 records, and a controlled drift demo (baseline approved, then
> `s3:PutObject` added) was detected as `access_added` and reverted
> clean. M6 candidate replay was live-verified the same day: 20/20
> S3 replay pairs passed on disposable shadow workloads, with the
> candidate removing `s3:DeleteObject` and keeping `s3:GetObject`;
> the widened families then passed 25/25 pairs across two runs
> (SQS/SNS/Secrets Manager/Lambda invoke 5/5 each, KMS 5/5 after a
> harness tag-shape fix), with candidate removed-work denied
> (AccessDenied / AccessDeniedException) and cleanup complete —
> except the disposable KMS key, which AWS keeps disabled in
> PendingDeletion for the 7-day minimum.
> The policy engine matched AWS IAM Policy Simulator decisions on
> 2,895/2,895 requests across 85 configurations (0 wrong allows,
> 0 conditional, 0 oracle errors). A T5 OIDC fixture was then
> live-verified the same day (GitHub Actions provider + federated
> role, discovery complete at 20 identities), the scheduled-refresh
> runner completed two live cycles, and the cross-account audit-role
> flow was verified same-account (wrong External ID denied, correct
> one assumed, discovery under the read-only role complete). Live
> scope is one lab account, and this is not a production or
> auto-remediation claim. Still open, plainly: scheduler-host Terraform IaC exists (`deploy/scheduler-host/`, validate-only, not applied) but no scheduler host is
> deployed running the ≤15-minute cycle continuously, the Docker
> image below is compose-built and compose-upped via podman-compose
> on the dev VM with host-networking workarounds (bridge/port
> publishing and Docker on a deployment host still untested), webhook alert delivery
> is locally tested but not yet verified against a live receiver,
> and participant usability testing is owed (accessibility so far
> is a code-side pass plus automated DOM checks (`scripts/a11y_dom_checks.py`, 0 violations on 8 pages; screen-reader/participant testing not done)). M7 risk
> bands are presented bounds-first because point bands can flip near
> thresholds under weight sensitivity (FR-20: br-09-v2 missed its
> target at 25% worst scenario; br-09-v3 measures 0% on the original
> cohort and 12.5% on a wider 64-profile cohort — see Scope exclusions);
> M8 anomaly detection is experimental (expanded seeded eval 2026-12-23: union P/R/FPR 0.822/0.805/0.0203 at shipped threshold, per-technique targets unmet). ECS running-task harness live-verified 2026-12-23 (exit 0, 5 bindings, cleanup absent-verified). EC2 instance-association harness live-verified 2026-12-23 (rerun at `5d727e1` exited 0: binding verified, cleanup complete, instance terminated and absent-verified; an earlier run had exited 1 on cleanup timing with the instance still shutting-down — the harness now polls shutting-down through to terminated for a bounded 300s and records the final state). Backup/restore drill passes 18/18 on synthetic data (`scripts/backup_restore_drill.py`). Synthetic demo data is always
> labelled `synthetic_demo` and is never live evidence.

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

One-command check that the quickstart works on your machine (seeds
the synthetic demo into a throwaway directory, boots the app
in-process, verifies `/health` and the synthetic-labelled
`/inventory`, prints `PASS`; zero AWS calls):

```bash
.venv/bin/python scripts/quickstart_smoke.py
```

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q     # local only, no AWS calls
```

CI (`.github/workflows/ci.yml`, on push and pull request, Python
3.12) runs the same suite plus a compile check, the quickstart smoke
script, and a secret/account-ID scrub that fails on AWS access-key
patterns, private-key headers, or any 12-digit number other than the
allowlisted fakes (`111111111111`, `222222222222`, `333333333333`,
`000000000000`, `123456789012`). CI needs no cloud credentials: tests
and smoke use synthetic data only.

## Configuration

| Variable | Meaning | Default |
|---|---|---|
| `SENTINEL_NHI_DATA` | Data directory (inventory, SQLite stores, evidence) | `<project>/data` |
| `SENTINEL_NHI_PROJECT_ID` | Expected 12-digit AWS account ID for live entry points; required before any live run | — (no default) |
| `SENTINEL_NHI_PROFILE` | AWS CLI profile for live discovery; `none` = ambient credentials (CloudShell, EC2/ECS task role, assumed audit role) | `sentinel-nhi` |
| `SENTINEL_NHI_REGION` | AWS region for live discovery | `ap-southeast-2` |
| `SENTINEL_NHI_ALLOWED_HOSTS` | Extra dashboard Host headers (comma-separated), e.g. a reverse-proxy hostname; loopback always allowed | loopback only |
| `SENTINEL_NHI_ENABLE_M8` | Enable experimental anomaly module | off |
| `SENTINEL_NHI_LIVE_AWS` | Lab-harness live-AWS confirmation (`1`) | off |
| `SENTINEL_NHI_WEBHOOK_SECRET` | Optional HMAC-SHA256 signing secret for webhook alerts (env only, never stored) | unset (unsigned) |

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

## Deployment (Docker)

`Dockerfile` + `docker-compose.yml` package the dashboard and the
scheduled-refresh runner as one image (Python 3.12 slim, non-root
user, read-only root filesystem, `/tmp` tmpfs, all capabilities
dropped). **Honest status: `compose build` and `compose up` were
verified on 2026-12-23 via podman-compose on the development VM**
(app serving `/health` and `/` on 127.0.0.1:8791, demo seed via
`compose run` into the data volume, scheduler fail-fast without an
account ID, clean `compose down -v`). That VM needs workarounds a
normal host does not — vfs storage, cgroups disabled,
`keyring = false` in containers.conf, host networking via an
override file, and the VM egress-proxy CA mounted for pip (the only
build deviation) — because its overlay/bridge networking
(netavark), slirp4netns netns switch, and exec-into-container
(healthcheck reporting) are broken there. So bridge networking with
port publishing, compose-reported `(healthy)` status, and Docker on
a real deployment host are still untested; build and smoke-test
there:

```bash
docker compose build
docker compose up -d            # dashboard: http://127.0.0.1:8791
curl -fsS http://127.0.0.1:8791/health
docker compose ps               # app should report (healthy)
```

First run on an empty data volume has no inventory or admin yet.
Seed the labelled synthetic demo (zero AWS), or run a live discovery
first and then create the Administrator:

```bash
# Synthetic demo admin (local/demo only; choose your own password).
# The -e NAME="$NAME" form works under both docker compose and
# podman-compose (the latter rejects a bare -e NAME):
export SENTINEL_NHI_DEMO_ADMIN_PASSWORD='<choose-one>'
docker compose run --rm \
  -e SENTINEL_NHI_DEMO_ADMIN_PASSWORD="$SENTINEL_NHI_DEMO_ADMIN_PASSWORD" \
  app python -m sentinel_nhi.demo

# Live instead: discovery under ambient credentials, then admin setup
# (interactive prompts; answer yes to Analyst):
export SENTINEL_NHI_PROJECT_ID=<12-digit account id>
docker compose run --rm \
  -e SENTINEL_NHI_PROJECT_ID="$SENTINEL_NHI_PROJECT_ID" \
  app python -m sentinel_nhi.discovery
docker compose run --rm app python -m sentinel_nhi.access
```

Scheduled refresh (read-only discovery + CloudTrail history import +
drift check, every 15 minutes by default, validated 1–15) runs as a
second service behind the `live` profile:

```bash
SENTINEL_NHI_PROJECT_ID=<12-digit account id> \
  docker compose --profile live up -d --build
docker compose logs -f scheduler
```

| Variable | Meaning | Default |
|---|---|---|
| `SENTINEL_NHI_PROJECT_ID` | Expected 12-digit AWS account ID. **Required for the scheduler** — the scheduler fails fast at startup without it, so a scan can never silently target the wrong account. Optional for the dashboard alone (it never calls AWS; demo/local use). | — |
| `SENTINEL_NHI_PROFILE` | `none` = ambient credential chain (EC2/ECS task role or assumed read-only audit role). The scheduler command also pins `--profile none`. No AWS keys belong in the compose file. | `none` |
| `SENTINEL_NHI_REGION` | AWS region for live discovery | `ap-southeast-2` |
| `SENTINEL_NHI_INTERVAL_MINUTES` | Scheduler cadence (FR-03/04/06 bound) | `15` |
| `SENTINEL_NHI_HOST_PORT` | Host port for the dashboard | `8791` |
| `SENTINEL_NHI_ALLOWED_HOSTS` | Extra accepted Host headers (your proxy hostname) | loopback only |

Both services share the `sentinel-data` named volume mounted at
`/data` (inventory, SQLite stores, `scheduler-status.json`, the
single-instance lock). Back it up like any database volume; deleting
it deletes the deployment's state. The scheduler's flock means a
second scheduler instance exits 3 rather than double-scanning, but
run only one. On a laptop without ambient AWS credentials the
scheduler cannot scan — that is expected; use CloudShell/a task role
for live cycles, or the demo for local evaluation.

### Backup and restore

`sentinel_nhi.backup` archives the whole data directory —
`inventory.json`, the SQLite stores, `scheduler-status.json`, evidence
JSON — into one zip with a `manifest.json` recording the creation
time, engine version, a synthetic/live hint from the snapshot
(account ID masked), and the SHA-256 + size of every file
(NFR-REL-05). SQLite databases are snapshotted through the sqlite3
online backup API, so a running scheduler cannot tear a database
image; lock/temp files and WAL sidecars are excluded. For an exact
point-in-time archive across files, stop the writers first — hash
verification proves the archive is unaltered since creation, it is
not a signature.

```bash
python -m sentinel_nhi.backup create                 # ./sentinel-nhi-backup-<UTC>.zip
python -m sentinel_nhi.backup verify backup.zip      # hashes vs manifest
python -m sentinel_nhi.backup restore backup.zip     # refuses a non-empty target
python -m sentinel_nhi.backup restore backup.zip --force
```

`--data-dir` overrides `SENTINEL_NHI_DATA` on create/restore; create
refuses an `--output` inside the data directory, and restore verifies
first, rejects path-traversal entries, and extracts to a temp
directory before swapping in. Exit codes: 0 ok, 1 verification failed
or restore refused, 2 usage/I/O error.

For the Docker volume, run it as a one-off container with a host
directory mounted for the archive (the volume itself stays the
source/target at `/data`):

```bash
mkdir -p backups
docker compose run --rm -v "$PWD/backups:/backups" app \
  python -m sentinel_nhi.backup create --data-dir /data \
  --output /backups/sentinel-nhi-backup.zip
# restore into the volume (stop app+scheduler first):
docker compose down
docker compose run --rm -v "$PWD/backups:/backups" app \
  python -m sentinel_nhi.backup restore /backups/sentinel-nhi-backup.zip \
  --data-dir /data --force
docker compose up -d
```

The dashboard port is published on the host's **127.0.0.1 only**.
For any non-local access, put a TLS reverse proxy in front (NFR-SEC:
session cookies are `Secure` only on HTTPS), set
`SENTINEL_NHI_ALLOWED_HOSTS` to the public hostname, and keep the
container port itself unpublished beyond loopback. Do not change the
bind to `0.0.0.0` on an untrusted network.

App-only compose is zero-config: the scheduler's project-ID
requirement is enforced by the scheduler at startup, not by compose
interpolation (podman-compose interpolates profiled-out services
and would otherwise block the dashboard). Verified 2026-12-23 with
podman-compose on the development VM, using the workarounds that VM
needs (vfs storage in a workspace directory, `--cgroups=disabled`,
`keyring = false` in containers.conf — without it crun fails with
`create keyring ... Operation not permitted` — and a
`network_mode: host` override): `compose build app` succeeds,
`compose up -d app` serves `/health` and `/` (HTTP 200) on
127.0.0.1:8791 as the non-root `sentinel` user with a read-only
root filesystem, `compose run` seeds the synthetic demo into the
shared data volume, and `compose down -v` cleans up. Exact
failures without the workarounds, for the record: default overlay
storage (`fuse-overlayfs: cannot mount`), pod creation (cgroup
subtree_control write rejected), bridge networking
(`netavark: invalid version number`, so port publishing could not
be exercised), slirp4netns (netns switch `operation not permitted`,
container stuck in Created), and healthcheck reporting
(exec into the running container blocked, so status stays
`starting` there even though the healthcheck command itself
passes against the running app). Podman's default OCI image
format also drops the Dockerfile `HEALTHCHECK` — build with
`--format docker` under podman if you need the image-level
healthcheck; compose defines its own. The scheduler without
`SENTINEL_NHI_PROJECT_ID` fails fast and scans nothing (verified
via `compose --profile live up scheduler`). Docker itself has not
been run — smoke-test `docker compose up` on the deployment host.

### Audit report bundle

`sentinel_nhi.report_bundle` exports one reviewable evidence bundle
from the saved snapshot and stores — no AWS calls, no re-reconciling:
`report.pdf` (executive summary first page(s) — findings by
severity, top risks, candidate policy summary, next steps checklist
and honesty limits — then findings with an inventory summary),
`inventory.csv`
(lifecycle, provisional flag, bounds-first risk), `findings.csv`, and
`evidence-manifest.json` (snapshot provenance, identity/finding
counts, coverage including recorded activity-coverage windows,
engine/lifecycle/risk versions, SHA-256 + size of every other bundle
file, and the honesty notes bounding what the bundle proves). The
account ID is masked to `****last4` everywhere in the bundle.
Data origin comes from snapshot metadata only: the demo is labelled
`synthetic_demo`, a discovery scan stamps `live_scan`, and a snapshot
with absent or conflicting markers is exported as `unknown` — never
guessed as live. An existing bundle is refused without `--force`
(the replacement is staged first, so a failed export keeps the old
bundle), and output inside the data directory is refused. Exit
codes: 0 ok, 1 refused (existing bundle), 2 usage/I/O error.

```bash
# Synthetic demo bundle (labelled synthetic_demo, zero AWS):
python -m sentinel_nhi.demo --data-dir ./data
python -m sentinel_nhi.report_bundle --data-dir ./data \
  --output-dir ./exports --zip
# -> exports/sentinel-nhi-audit-synthetic_demo-1111-<UTC date>/ + .zip

# Live bundle: scan first (stamps live_scan after the STS account
# gate; scheduler cycles do the same), refresh findings, then export:
SENTINEL_NHI_PROFILE=none SENTINEL_NHI_PROJECT_ID=<12-digit account id> \
  python -m sentinel_nhi.scheduler --once --profile none
python -m sentinel_nhi.report_bundle --output-dir ./exports --zip
# -> exports/sentinel-nhi-audit-live-<last4>-<UTC date>/ + .zip
```

`--snapshot PATH` exports a snapshot file other than
`<data-dir>/inventory.json` (stores still come from `--data-dir`),
and `--name NAME` overrides the dated default bundle name. Candidate
policy documents are deliberately not in the bundle; only a read-only
summary (drafts, removed actions, validation status) appears in
the executive summary and manifest. Dashboard candidate validation
results are persisted per identity (`candidate-validations.json`);
the summary surfaces a saved status instead of `Unverified` only
when it matches the exact identity, the exact draft policy hash,
and the snapshot project/Region — a validation for a different
candidate never upgrades a draft. Drafts stay
human-reviewed and are exported per identity from the dashboard.

Verify a downloaded bundle before trusting or forwarding it — the
manifest's SHA-256 table catches tampered, missing or extra files,
and an external checksum sidecar (kept or sent separately from the
bundle) also covers the manifest itself, which cannot carry its own
hash. Hashes are integrity evidence, not a signature:

```bash
python -m sentinel_nhi.report_bundle checksums exports/<bundle>.zip \
  --output exports/<bundle>.sha256   # sidecar, outside the bundle
python -m sentinel_nhi.report_bundle verify exports/<bundle>.zip \
  --sha256sums exports/<bundle>.sha256
# exit 0 = verified, 1 = tampered/missing/extra, 2 = usage or I/O error
```

See `docs/evidence-bundle-verification.md` for the full download and
verification flow.

### Findings export (SARIF 2.1.0)

`sentinel_nhi.sarif_export` exports the saved findings as
[SARIF 2.1.0](https://sarifweb.azurewebsites.net/) for
code-scanning / findings-aggregation tools (GitHub code scanning,
DefectDojo-style importers), and the dashboard serves the same
document at `GET /reports/findings.sarif` with the findings
filters. Findings are about AWS identities, not source lines, so
each result carries a logical location (the masked identity ARN)
instead of a file and line: one rule per finding type
(`sentinel-nhi/<slug>`), level from severity (Critical/High
`error`, Medium `warning`, Low/Uncertain/Experimental `note` —
uncertain evidence gets a `security-severity` of 0.0, never an
invented score), stable `partialFingerprints` so repeat uploads
deduplicate, `baselineState: absent` for scanner-closed findings,
and SARIF `suppressions` for suppressed / accepted-risk findings.
Triage status, owner, SLA due date and evidence limits ride in
result properties. Masking is the audit-export standard: account
IDs `****last4`, access-key IDs, URLs and secret-shaped values
redacted — the full account ID never appears. The exporter makes
no AWS calls and does not re-reconcile; synthetic data is labelled
in the invocation properties. A schema-ish structural check
(`validate_sarif`) runs before every write; it is not validation
against the official SARIF JSON schema. Exit codes: 0 ok,
1 refused (output exists without `--force`), 2 usage/I/O error.

```bash
python -m sentinel_nhi.sarif_export --data-dir ./data \
  --output findings.sarif            # all states, masked
python -m sentinel_nhi.sarif_export --state Open --output - \
  > open-findings.sarif              # stdout; summary on stderr
```

## Accessibility (NFR-USE, code-side pass)

The dashboard shell and pages were audited and fixed in code: `lang`
and a per-page `<title>`, header/nav/main/footer landmarks, a
skip-to-content link, exactly one `<h1>` per page with no skipped
heading levels, explicit `label for=` on every static form control
(JS-built fields get a generated id wired to their label), accessible
names on all buttons/links (repeated actions such as "Open evidence"
are disambiguated per identity), `scope="col"` headers plus a
`<caption>` on dynamically built data tables, a visible
`:focus-visible` outline, `prefers-reduced-motion` support,
`aria-live`/`role="status"` on dynamic result and status regions, and
a declared colour palette whose normal-text foreground/background
pairs all meet WCAG AA 4.5:1 (footer and loading text were darkened
to pass). `tests/test_accessibility_static.py` checks these
statically on every rendered page. Honestly: this is a code-side pass
only — participant usability testing and screen-reader testing have
**not** been done and remain owed before any usability claim.

## Architecture (M1–M9)

Modular monolith: FastAPI + Pydantic, HTML/JS workspace pages,
JSON/SQLite stores, optional PostgreSQL inventory archive, boto3 for
read-only AWS collection.

```mermaid
flowchart LR
    subgraph aws["Monitored AWS account (read-only)"]
        IAM["IAM roles / users<br/>OIDC providers"]
        WL["Lambda / ECS / EC2<br/>workload bindings"]
        CT["CloudTrail"]
    end

    SCHED["Scheduler<br/>sentinel_nhi.scheduler<br/>(≤15-min refresh cycle)"]
    DISC["M1 Discovery<br/>sentinel_nhi.discovery"]
    ACT["M2 Activity<br/>sentinel_nhi.activity<br/>attribution + coverage windows"]
    SNAP[("Inventory snapshot<br/>JSON / SQLite stores")]
    ENGINE["M3 Effective permissions<br/>sentinel_nhi.engine"]
    BASE["M4 Baselines & drift<br/>sentinel_nhi.baseline / drift"]
    LIFE["M5 Bindings & lifecycle<br/>sentinel_nhi.lifecycle"]
    CAND["M6 Candidate policies<br/>sentinel_nhi.recommendation<br/>(drafts, human-reviewed)"]
    RISK["M7 Risk scoring<br/>sentinel_nhi.risk<br/>(bounds-first bands)"]
    FIND["M9 Findings<br/>sentinel_nhi.findings"]
    REPORT["Reports & audit bundle<br/>sentinel_nhi.reports / report_bundle<br/>(CSV / PDF + hash manifest)"]
    HOOK["Webhook alerts<br/>sentinel_nhi.webhooks<br/>(queued, signed, retried)"]
    API["Dashboard API + workspace pages<br/>sentinel_nhi.main / dashboard_api<br/>(local session auth)"]

    SCHED -->|"each cycle"| DISC
    SCHED -->|"each cycle"| ACT
    IAM --> DISC
    WL --> DISC
    CT --> ACT
    DISC --> SNAP
    ACT --> SNAP
    SNAP --> ENGINE
    SNAP --> LIFE
    ENGINE --> BASE
    ACT --> BASE
    ACT --> LIFE
    BASE -->|"drift"| FIND
    LIFE --> FIND
    ENGINE --> RISK
    LIFE --> RISK
    ACT -->|"observed use"| CAND
    ENGINE --> CAND
    RISK --> FIND
    FIND --> REPORT
    FIND -->|"High / Critical"| HOOK
    SNAP --> API
    FIND --> API
    RISK --> API
    CAND --> API
```

The monitored account is only ever read; nothing in this flow
remediates or changes monitored permissions. M8 anomaly detection is
experimental and gated off by default, so it is not in the main flow.

| Module | Responsibility | State |
|---|---|---|
| M1 Discovery | IAM roles/users, OIDC providers, Lambda/ECS/EC2/EventBridge bindings with per-source coverage, multi-region scans, schedules, policy collection | Live-verified in lab account (18 identities, complete, 0 errors; T5 OIDC fixture then live-verified, 20 identities complete) |
| M2 Activity | CloudTrail normalization, attribution, S3 trail + event-history import, per-identity activity-coverage windows | Live-verified in lab account (history import 50/50 accepted; shared-role CloudTrail match 2/2); coverage writer locally tested, live accumulation not yet run |
| M3 Effective permissions | Local policy evaluation engine (identity + boundary + bucket/resource policy) | Locally verified |
| M4 Drift & baselines | Approved baselines, semantic drift comparison, review workflow | Locally verified + live drift demo (added `s3:PutObject` detected `access_added`, reverted clean) |
| M5 Bindings & lifecycle | Workload bindings, binding history, lifecycle classification | Live-verified bindings in lab account (shared role: 3 bindings before, 2 after cleanup; 2026-12-23 fixtures, all cleanup absent-verified: ECS task-definition 1, EC2 instance-profile 2, Scheduler schedule 1 DISABLED, EventBridge rule+target role bindings, ECS service→task-definition→task-role (desiredCount=0), ECS running-task 5 bindings, EC2 instance-to-profile association); definitive Orphan now gated on persisted complete activity coverage (locally tested; a fresh scan stays provisional until coverage accumulates) |
| M6 Candidate policies | Subtractive least-privilege drafts gated on observation coverage (S3, DynamoDB, SQS, SNS, Lambda invoke, KMS, Secrets Manager read; exact resources only) | Replay live-verified: S3 20/20 pairs + SQS/SNS/Secrets/Lambda/KMS 25/25 pairs across two runs on shadow workloads (KMS key PendingDeletion 7-day after cleanup), plus DynamoDB+S3 tagging families 10/10 live on 2026-12-23 at `05ceeef` with cleanup complete; drafts still human-reviewed |
| M7 Risk scoring | Six-factor model, exact bounds, bounds-first band presentation | Implemented (br-09-v3); FR-20 target met on original cohort (0% worst), 12.5% worst on wider 64-profile cohort, bounds-first presentation retained |
| M8 Anomaly | Experimental anomaly evaluation, gated off by default | Experimental |
| M9 Review & reports | Findings, suppression, webhook alerts, CSV/PDF reports, audit report bundle export (PDF+CSV+hash manifest) | Locally verified (webhook delivery queue fake-transport tested; live receiver delivery unverified) |

Identity types: T1 Lambda role, T2 ECS task role, T3 EC2 role,
T4 IAM user with access keys and no console access, T5 OIDC-federated
role.

### Scope exclusions (explicit)

- SCPs, RCPs and session policies are outside the effective-permission
  set unless supplied to the evaluator; organization controls are not
  collected.
- Candidate policies are **drafts** for human review. Replay
  validation passed 20/20 S3 pairs plus 25/25 pairs across two runs
  for SQS/SNS/Secrets Manager/Lambda invoke/KMS against live shadow
  workloads in our lab account (2026-12-22; first families run 20/25
  with a KMS harness setup bug, fixed, KMS then 5/5; disposable KMS
  key left disabled PendingDeletion for AWS's 7-day minimum); that
  validates the replay mechanism on seeded fixtures, not every
  future candidate in a client account.
- Risk scores show bounds and possible bands when evidence is missing
  or the ±20% weight-sensitivity range crosses a band threshold.
  FR-20 history, kept visible: model `br-09-v2` (trust 25%, privilege
  25%, drift 20%, usage gap / key age / orphan 10% each) **missed** the
  point-band stability target (≤10% changing band) at **25%** worst
  scenario on the original 8-profile cohort (confident-to-confident
  flips 0, Kendall τ-b 0.982), and 9.38% worst scenario on a wider
  pre-declared 64-profile cohort. `br-09-v3` reweights toward the
  directly exploitable factors (trust 30%, privilege 30%, drift 20%,
  usage gap 5%, legacy key age 5%, orphan 10%; band thresholds
  unchanged), chosen from a variant set declared before evaluation with
  discrimination checks against flattening/inflation. Under v3 the
  original cohort measures **0%** worst scenario (target met there,
  flips 0, τ-b 0.982), but the 64-profile cohort measures **12.5%**
  worst scenario (mean 4.04%, flips 0, worst τ-b 0.884) — worse than
  v2's 9.38% worst case on that cohort, though its mean improved.
  Stability on the acceptance cohort is therefore not claimed as
  stability at scale.
- Synthetic fixtures prove local behaviour only. They are not AWS
  acceptance evidence.
- Initial baseline approval without a curated `--requests` file
  auto-generates drift probes from the role's collected policies, capped
  at 100 with coverage-first selection; truncation (generated vs kept
  counts) is recorded in the approval's probe scope, so a capped
  baseline never claims full probe coverage. Explicit `--requests`
  files over 100 probes are still rejected.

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

Binding evidence is collected per source with explicit coverage:
Lambda functions, ECS clusters/services/running tasks/task
definitions (`taskRoleArn`/`executionRoleArn`, service `roleArn`),
EC2 instances resolved through IAM instance profiles, and
EventBridge Scheduler schedules plus EventBridge rules/targets
bound to the IAM role each schedule assumes (`Target.RoleArn`,
rule `RoleArn`). Every source reports `collected`, `partial`
(some data, errors recorded) or `unavailable` (listing failed,
nothing usable) with per-sub-source detail in the snapshot
(`*_binding_coverage`, `eventbridge_binding_coverage`,
`binding_coverage` summary). A partial/unavailable source never
proves a binding is absent, and lifecycle completeness gates on it.

Multi-region scans collect IAM identities and instance profiles
once globally, then regional bindings per Region, merged onto
identities by ARN; one Region failing is reported in its coverage
without aborting the others:

```bash
.venv/bin/python -m sentinel_nhi.discovery --regions ap-southeast-2,us-east-1
```

The snapshot keeps `region` as the primary Region and adds
`regions`, `regional_coverage` and `pagination_by_region`; each
regional binding is stamped with its `region`. Single-region
snapshots keep their previous shape. Live status, precisely: on
2026-12-23 a guarded lab fixture run live-verified three binding
sources in our own lab account (ap-southeast-2) — ECS task-definition
binding (1 seen), EC2 instance-profile bindings (2 seen) and an
EventBridge Scheduler schedule binding (1 seen, schedule DISABLED) —
with harness cleanup complete and fixtures verified absent
afterwards (exit 0). On 2026-12-23 the guarded EventBridge
rules/targets fixture harness
(`sentinel_nhi.lab.check_eventbridge_rules_lab`: DISABLED rule +
target) was also run live in the lab account at `5253442` and
exited 0 with status verified: both the `Rule.RoleArn`
(`events:ListRules`) and `Target.RoleArn`
(`events:ListTargetsByRule`) role bindings were verified on the
disposable role, and cleanup completed (target removed, rule and
role deleted and verified absent). The ECS service path was then run live
(`sentinel_nhi.lab.check_ecs_service_lab`, desiredCount=0, no task
ran): service -> task-definition -> task-role bindings verified.
That run exited 1 only on cleanup timing -- ECS service deletion is
asynchronous and the service was still ACTIVE at desiredCount 0 when
first re-described; the harness now polls up to 120s for
INACTIVE/not-found and records the final state, and uses unique
per-run fixture names (strict prefix validation, cleanup only its
own names) so a previous run's lingering INACTIVE record cannot
block a rerun. The rerun at `f982812` on 2026-12-23 exited 0
with status verified: binding verified, cleanup complete, service
INACTIVE and absent-verified. Later on 2026-12-23 the ECS running-task harness
(`sentinel_nhi.lab.check_ecs_running_task_lab`) was run live and
exited 0 with status verified: 5 bindings verified and cleanup
absent-verified. The EC2 instance-to-profile association harness
(`sentinel_nhi.lab.check_ec2_instance_lab`) was also run live:
the first run verified the binding but exited 1 on cleanup timing
-- the instance was still shutting-down when the cleanup wait
expired (a later read-only check found it terminated, with the
disposable security group and instance profile absent). The
harness now polls shutting-down through to terminated for a
bounded 300s and records `instance_final_state` + poll attempts;
the rerun at `5d727e1` on 2026-12-23 exited 0 with status
verified: binding verified, cleanup complete, instance
terminated and absent-verified. The multi-region merge harness
(`sentinel_nhi.lab.check_multiregion_lab`) was then run live on
2026-12-23 at `05ceeef` and exited 0 with status verified: the
primary Region (ap-southeast-2) scan was complete with 20
identities and 0 duplicates after the merge, while us-east-1 was
reported partial with 13 errors -- its regional APIs are
SCP-denied in our free-plan lab account, and that partial state
is recorded honestly in the regional coverage rather than hidden.
A full two-Region complete merge therefore still needs an
account/plan where both Regions are allowed.

### Activity coverage and definitive Orphan (FR-15)

Every activity import persists a per-identity coverage window
(source, window start/end, completeness status and reason, events
seen, recorded-at) in `activity.sqlite3`. An identity is a
**definitive** Orphan only when it has no live binding, no successful
use, complete binding/schedule inventories, and complete coverage
windows that union-cover the whole required observation window
(90 days minimum). Short, gapped, incomplete or missing coverage
keeps it provisional (`Insufficient evidence`, flagged as a
provisional orphan candidate with the specific coverage reason).

Completeness is never claimed beyond the source: an unfiltered
CloudTrail Event History query under its limit is complete only for
management events (the scope is stored with the record); a filtered
or limit-truncated query, a replayed log file and a single trail log
object are incomplete. The scheduler's hourly imports accumulate
coverage over time. An operator who has verified out of band that a
trail logged continuously can record that declaration explicitly —
source and reason are stored with it:

```bash
.venv/bin/python -m sentinel_nhi.activity coverage
.venv/bin/python -m sentinel_nhi.activity declare-coverage \
  --start 2026-09-23T00:00:00+00:00 --end 2026-12-22T00:00:00+00:00 \
  --source <trail-name-or-arn> --reason "Trail logging verified continuously"
```

The synthetic demo declares its coverage the same way, labelled
`synthetic_demo_declared` — it is not live evidence. Existing
activity databases migrate additively on the next import.

## Scheduled refresh (FR-03/04/06, ≤15 minutes)

`sentinel_nhi.scheduler` runs the read-only cycle on a timer: discovery
scan, bounded CloudTrail Event History import (default last hour, ≤200
events), then baseline drift recording. A single-instance lock prevents
overlap, every cycle writes `data/scheduler-status.json` (status,
duration, next due, per-step results, errors), and SIGTERM/SIGINT stop
the loop gracefully after the current cycle. Exit codes: 0 complete,
2 partial, 1 failed, 3 another instance is running.

```bash
export SENTINEL_NHI_PROJECT_ID=<12-digit account id>
.venv/bin/python -m sentinel_nhi.scheduler --profile none            # loop, every 15 min
.venv/bin/python -m sentinel_nhi.scheduler --once --profile none     # single cycle
# multi-region cycle (IAM once globally, regional bindings merged):
.venv/bin/python -m sentinel_nhi.scheduler --once --profile none --regions ap-southeast-2,eu-west-1
# cross-account audit role, assumed by the tool itself; the External ID
# is read only from the environment and is never printed/logged/stored:
SENTINEL_NHI_EXTERNAL_ID=<from secrets manager> \
  .venv/bin/python -m sentinel_nhi.scheduler --once --profile none \
  --assume-role-arn arn:aws:iam::<client-account-id>:role/SentinelNHI-Audit-ReadOnly
```

`--regions` and `--assume-role-arn` are also accepted by
`sentinel_nhi.discovery`, and `--assume-role-arn` by
`sentinel_nhi.activity import-history`/`import-s3`, so a one-off
cross-account scan needs no AWS CLI profile that assumes the role
externally. The role is assumed once per process (1-hour session,
temporary credentials in memory only); the STS expected-account gate
still verifies the assumed credentials are the intended account
before anything is collected. The status file records the regions
and the role ARN with the account masked (`****last4`) — never the
External ID. A live same-account simulation cycle was run
2026-12-23 (correct External ID assumed; wrong and missing denied;
stack deleted and verified absent): the first scheduler cycle under
the assumed role completed partial with 21 identities and 2 discovery
errors, traced to two read actions discovery calls that the
CustomScoped policy did not grant (`iam:ListInstanceProfiles`,
`events:ListEventBuses`) -- both added to the CloudFormation and
Terraform templates (53 read actions, parity-tested). The rerun
(Wed 2026-12-23 8:07 PM PKT) completed with 21 identities and
discovery_errors 0, stack absent verified. A cycle against a real
second client account has not been run yet.

The runner needs a host that stays up; it is not serverless-deployed by
itself. Options:

- **systemd** (loop mode):
  ```ini
  # /etc/systemd/system/sentinel-nhi-scheduler.service
  [Unit]
  Description=Sentinel-NHI scheduled refresh
  After=network-online.target
  [Service]
  WorkingDirectory=/opt/sentinel-nhi
  Environment=SENTINEL_NHI_PROJECT_ID=<12-digit account id>
  Environment=SENTINEL_NHI_PROFILE=none
  ExecStart=/opt/sentinel-nhi/.venv/bin/python -m sentinel_nhi.scheduler --interval-minutes 15
  Restart=on-failure
  [Install]
  WantedBy=multi-user.target
  ```
- **cron** (single-cycle mode): `*/15 * * * * cd /opt/sentinel-nhi && SENTINEL_NHI_PROJECT_ID=<12-digit account id> .venv/bin/python -m sentinel_nhi.scheduler --once --profile none`
- **EventBridge Scheduler**: schedule a target that starts a task/host
  running `--once` (e.g. ECS task or SSM Run Command) every 15 minutes;
  the runner still executes on that compute, with the read-only audit
  role as its credentials.

### Webhook alerts (FR-25)

Set the webhook URL in dashboard settings (HTTPS hostname on port 443,
no embedded credentials; IP-literal and private/metadata destinations
are rejected, and at send time the hostname must resolve only to
public addresses, with the validated address pinned). Every new High
or Critical finding enqueues a durable delivery in the findings store
in the same transaction as the finding. Delivery is at-least-once with
a stable `Idempotency-Key`, at most 5 attempts, exponential backoff
from the configured retry base plus deterministic jitter, and a
delivery log (`pending` / `failed` / `delivered` / `dead`, attempts,
next attempt, scrubbed last error). Payloads are masked — account IDs
appear only as `****last4`, including inside identity ARNs — and the
webhook URL itself is never stored, only its hash. With
`SENTINEL_NHI_WEBHOOK_SECRET` set, requests also carry
`X-Sentinel-Signature: sha256=<HMAC-SHA256(secret, body)>` and
`X-Sentinel-Event: finding.created`.

Due deliveries flush on every scheduler cycle and inventory-monitor
run; a failing endpoint degrades that cycle to `partial`, it never
crashes it. Inspect or flush manually:

```bash
.venv/bin/python -m sentinel_nhi.webhooks status
.venv/bin/python -m sentinel_nhi.webhooks flush        # exit 2 if any failed/dead
.venv/bin/python -m sentinel_nhi.webhooks test --dry-run   # validate + print payload, sends nothing
# A real test POST requires both flags, explicitly:
.venv/bin/python -m sentinel_nhi.webhooks test --url https://hooks.example.com/sentinel --send
```

Delivery is verified end-to-end over a real TLS socket against a
local receiver fixture (`tests/test_webhook_transport_integration.py`:
signed masked payload, HTTP 500 → backoff → byte-identical retry →
200). Honest limit: that fixture uses a self-signed certificate on
127.0.0.1, which the production SSRF guard and certificate
verification reject by design, so the test injects a test-only
transport and separately pins the production guard's behaviour.
Delivery to a real external endpoint is still unverified.

A local receiver test kit (`scripts/webhook_receiver.py`, standard
library only) verifies the other half of the contract: it checks the
`X-Sentinel-Signature` HMAC against `SENTINEL_NHI_WEBHOOK_SECRET`
(read from the environment only), deduplicates on `Idempotency-Key`,
and logs masked JSON lines (never the secret, signature or a full
account ID):

```bash
SENTINEL_NHI_WEBHOOK_SECRET=<same secret as the sender> \
  python scripts/webhook_receiver.py --once   # 127.0.0.1:8787/sentinel-webhook
```

The production sender refuses non-HTTPS/IP-literal/private
destinations by design, so it will not POST to the loopback receiver
directly; use the kit to verify payloads forwarded from an HTTPS
endpoint you control, or POST to it locally while developing a
receiver. See `docs/webhook-receiver-test-kit.md`.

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
with an evidence-backed findings report and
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
