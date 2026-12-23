# Changelog

All notable changes to Sentinel-NHI are recorded here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/).
Versions before 0.2.0 were development milestones, not tagged
releases; they are grouped by sprint below so the history stays
honest. Evidence labels matter: **live** = verified in our own AWS
lab account, **local** = pytest/fakes on synthetic data, **synthetic**
= labelled seeded fixtures. Synthetic results are never live
evidence.

## [Unreleased]

Prepared in the sprint 8 documentation/QA pass (2026-12-23). Nothing
in this section is pushed, tagged or released yet.

### Added

- Policy condition evaluation expansion (engine 0.8.0, local):
  `aws:SourceAccount` string operators (the confused-deputy guard),
  `aws:SourceArn` String*/ArnNotEquals/ArnNotLike alongside
  ArnEquals/ArnLike, `aws:PrincipalTag/<tag>` with case-sensitive
  tag names and StringEqualsIgnoreCase/StringNotEqualsIgnoreCase,
  absent-key negated-operator semantics, and numeric operators
  restricted to numeric-typed keys. Unknown keys/operators
  (aws:SourceOrgID, set operators, policy variables, type
  mismatches) stay Conditional. Oracle-style local tests in
  `tests/test_engine_conditions.py`; matching cases added to the
  read-only live operator harness (`check_operators`, live
  simulator rerun pending). The frozen 2,895-request oracle corpus
  is unchanged.
- Compose-up verification on the dev VM via podman-compose with
  documented workarounds (vfs storage, cgroups disabled,
  `keyring = false`, host-network override): build, up serving
  `/health` + `/`, demo seed via `compose run`, scheduler
  fail-fast, clean down. Bridge/port publishing, slirp4netns and
  compose health reporting remain blocked in that VM (exact errors
  in README); Docker on a deployment host still untested. README
  `compose run -e` examples now use the `-e NAME="$NAME"` form
  podman-compose accepts.
- Evidence-bundle checksum manifest tool:
  `python -m sentinel_nhi.report_bundle verify <bundle-dir-or.zip>
  [--sha256sums FILE] [--json]` (tampered/missing/extra/malformed
  content fails with every problem named; exit 1, usage/I/O exit 2)
  and `... checksums <bundle> [--output FILE]`, a sha256sum-format
  sidecar covering all four bundle files including the manifest
  itself, refused inside the bundle or over an existing file. The
  legacy create invocation is unchanged (`create` is an explicit
  alias). Guide: `docs/evidence-bundle-verification.md`.
- Webhook receiver test kit (`scripts/webhook_receiver.py`, standard
  library only): loopback receiver verifying the
  `X-Sentinel-Signature` HMAC (secret from the environment only),
  deduplicating on `Idempotency-Key`, logging masked JSON lines, with
  `--once`/`--timeout`/`--log-file`. It verifies the payload contract
  locally; the production sender still refuses loopback/non-HTTPS
  destinations, and delivery to a real external endpoint remains
  unverified until an approved HTTPS test send is received. Guide:
  `docs/webhook-receiver-test-kit.md`.
- This changelog, and a single-sourced package version
  (`sentinel_nhi.__version__`, also the FastAPI app version).
- Findings export as masked SARIF 2.1.0
  (`python -m sentinel_nhi.sarif_export`, dashboard
  `GET /reports/findings.sarif`): one rule per finding type,
  severity-derived levels (Uncertain/Experimental score 0.0, never
  an invented score), stable fingerprints, `baselineState: absent`
  for scanner-closed findings, suppressions for suppressed /
  accepted-risk findings, triage/SLA in result properties, account
  IDs masked to `****last4` with secrets redacted, schema-ish
  structural validation before every write (local).

### Changed

- README: status audit — M5 binding row updated for the 2026-12-23
  live fixtures (EventBridge rule/target, ECS service and
  running-task, EC2 instance-to-profile association, all cleanup
  absent-verified); audit-service wording no longer carries pricing.
- Client-onboarding checklist: scope-confirmation item no longer
  carries pricing.

### Fixed

- Findings PDF footer now carries the synthetic-demo label on every
  page when the data is synthetic (previously only the first pages
  were labelled, so a detached later page lost the warning).

## [0.2.0] - 2026-12-23

First minor release candidate: the 2026-12-22/23 completion sprints
on top of the 0.1.0 handover codebase. Prepared 2026-12-23; the tag
and GitHub release are still pending approval, so treat this entry
as release preparation, not a published release.

Status, honestly: ≈83% SRS code-feature coverage (21.5/26 on a
0–1 per-requirement proxy, recomputed 2026-12-22; twelve
requirements capped at 0.75 because acceptance gates are unmet, the
anomaly module experimental); the stable demonstration scope is
≈30%, a selected subset, never the total. Local suite: 381/381
pytest at the 0.2.0 preparation point (no AWS calls; sprint-8
additions since then are in Unreleased above). Live scope is one lab account
(ap-southeast-2); this is not a production or auto-remediation
claim. The monitored account is only ever read.

### Added

- Live-verified core paths (2026-12-22): discovery (18 identities,
  complete, 0 errors; T5 OIDC fixture then 20 identities complete),
  CloudTrail history import 50/50, controlled drift demo detected
  and reverted clean, policy engine agreement with the AWS IAM
  Policy Simulator on 2,895/2,895 requests across 85 configurations
  (0 wrong allows), candidate replay 20/20 S3 pairs and 25/25
  widened-family pairs (SQS/SNS/Secrets Manager/Lambda invoke/KMS)
  on disposable shadow workloads, scheduled-refresh runner cycles,
  and the cross-account audit-role flow (wrong/missing External ID
  denied, correct one assumed; same-account simulation — a real
  second client account has not been run).
- Activity-coverage writer with definitive Orphan gated on persisted
  complete windows union-covering ≥90 days; fresh scans stay
  provisional with the specific coverage reason (local).
- Audit report bundle export: executive-summary PDF, inventory and
  findings CSVs, hash-manifest JSON; account masked to `****last4`,
  data origin (`synthetic_demo` / `live_scan` / `unknown`) read from
  snapshot metadata and never guessed (local; synthetic demo
  labelled throughout).
- Durable webhook alerting queue: at-least-once delivery, stable
  idempotency key, backoff, HMAC signing, SSRF guards, masked
  payloads (local, including a real-TLS local-receiver transport
  test; delivery to a live external receiver is still unverified).
- Backup/restore of the data directory with hash manifest and
  tamper refusal, plus a synthetic backup/restore drill (18/18).
- Docker packaging (`Dockerfile` + `docker-compose.yml`, non-root,
  read-only root filesystem); `compose build` verified via
  podman-compose on the development VM and the built image serves
  `/health` — `compose up` under Docker on a deployment host is
  still untested.
- Scheduler `--regions` multi-region cycles and built-in
  `--assume-role-arn` (External ID from the environment only, never
  printed/logged/stored), also on discovery/activity entry points
  (local fake-tested; one live same-account scheduler cycle under
  the assumed role completed with 21 identities, 0 discovery
  errors).
- Findings triage workflow (status, owner, due date, severity-based
  SLA with overdue tracking) in UI, API and report bundle; dashboard
  API rate limiting, security headers on every response, and a
  masked audit-log CSV export (local).
- Candidate validation persistence: dashboard validation results are
  saved per identity and surfaced in the report summary only on an
  exact identity + policy-hash + project/Region match (local).
- Binding coverage for ECS services/running tasks/task definitions,
  EC2 instance-to-profile association, EventBridge Scheduler
  schedules and EventBridge rules/targets, each with per-source
  coverage; guarded lab harnesses for each were live-verified
  2026-12-23 with cleanup absent-verified. The multi-region merge
  itself is fake-client tested only (us-east-1 regional APIs are
  SCP-denied in the free-plan lab account).
- Scheduler-host Terraform IaC (`deploy/scheduler-host/`,
  validate-only, not applied; no scheduler host is deployed — that
  deployment is deferred by the owner's decision for now).
- Accessibility pass: landmarks, skip link, single `h1`, explicit
  labels, table captions, focus-visible and reduced-motion support,
  AA-contrast palette, plus automated DOM checks (0 violations on
  8 pages). Participant and screen-reader testing are still owed.
- CI workflow (local-only: tests, compile check, quickstart smoke,
  secret/account-ID scrub; no cloud credentials) and a one-command
  synthetic quickstart smoke script.

### Changed

- Risk model br-09-v3 (FR-20): reweighted toward directly
  exploitable factors under a protocol declared before evaluation.
  The historical br-09-v2 miss stays disclosed — 25% worst-scenario
  band change vs the ≤10% target on the original cohort. br-09-v3
  measures 0% on that cohort and 12.5% on a wider 64-profile
  cohort, so stability at scale is not claimed; bands remain
  presented bounds-first.
- Login lockout aligned to the SRS wording: five failed logins
  within 15 minutes trigger a 15-minute restriction (local).
- Anomaly module (M8) remains experimental and gated off by
  default; the expanded seeded evaluation (2026-12-23) measured
  union precision/recall/FPR 0.822/0.805/0.0203 with per-technique
  targets unmet (synthetic).

### Fixed

- Initial baseline approval without a curated requests file no
  longer fails on large policies: probes auto-generate
  coverage-first, capped at 100, with truncation recorded.
- KMS candidate-replay harness tag shape (`TagKey`/`TagValue`);
  harness error messages are scrubbed and account IDs masked.
- ECS service and EC2 instance lab harnesses poll asynchronous
  deletion/shutdown through to a terminal state (bounded), record
  the final state, and use unique per-run fixture names so
  lingering records cannot block reruns.
- Compose app-only runs no longer blocked by scheduler project-ID
  interpolation; the scheduler itself fails fast without it.
- Audit-role templates grant the two read actions discovery
  actually calls (`iam:ListInstanceProfiles`,
  `events:ListEventBuses`; 53 read actions, CloudFormation/Terraform
  parity-tested).

## [0.1.0] - handover codebase

The codebase as handed over on 2026-12-22 (version string `0.1.0` in
the FastAPI app; no tag was published): modular monolith (M1–M9)
with discovery, activity attribution, effective-permission engine,
drift/baselines, bindings/lifecycle, candidate drafts, bounds-first
risk scoring, experimental anomaly evaluation, and the local
dashboard, at ≈71% SRS code-feature coverage (18.5/26) with live AWS
acceptance then pending.
