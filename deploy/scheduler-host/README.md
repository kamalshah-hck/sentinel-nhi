# Scheduler host (Terraform)

One small EC2 instance that stays up and runs the Sentinel-NHI
scheduler loop under systemd: read-only discovery, CloudTrail
activity import, and baseline drift check every 15 minutes by
default (FR-03/04/06 bound is 1–15 minutes). This is the standing
host the scheduler needs; the scheduler itself is not serverless.

**Status, plainly:** this module is `terraform fmt`/`validate`-checked
and covered by static tests (`tests/test_scheduler_host_iac.py`). It
has **not** been applied or boot-tested on a live account yet — the
first apply is an operator action that needs explicit approval,
because it creates a billable instance (estimate below).

## What it creates

- EC2 instance, `t3.micro` by default, Amazon Linux 2023 (latest
  x86_64 AMI resolved from the public SSM parameter at apply time;
  later AMI releases do not replace the host — see `lifecycle` in
  `main.tf`).
- Security group with **no inbound rules at all**. Egress is HTTPS
  (443) and DNS (53) only. No SSH key is created.
- IAM instance role with `AmazonSSMManagedInstanceCore`, so operator
  access is **SSM Session Manager** (outbound agent connection).
  Optional: `extra_policy_arns` (read-only policy for same-account
  scans) and `assume_role_arn` (grants `sts:AssumeRole` on exactly
  one cross-account audit role).
- Encrypted gp3 root volume (16 GiB default), IMDSv2 required
  (`http_tokens = "required"`, hop limit 1).
- First-boot user-data that clones this repo at a **pinned ref**
  (`repo_ref`, required — a commit SHA or release tag, never a
  branch), builds a venv, installs
  `sentinel-nhi-scheduler.service`, and writes
  `/etc/sentinel-nhi/scheduler.env` with **placeholders only**.
  The service is intentionally **not** enabled until an operator
  fills the env file in, so it cannot crash-loop against the
  expected-account gate.

Nothing secret and no account ID is a Terraform variable that gets
baked into user-data: the expected account ID, the audit-role ARN
the scheduler assumes, and the External ID are filled in on the
host, in a root-only (`0600`) env file, via SSM.

## Egress prerequisite (read before applying)

With no inbound rules, the host still needs **outbound** HTTPS to
reach AWS APIs, SSM, GitHub, and PyPI. Pick one:

1. Private subnet behind an **existing** NAT gateway, or with the
   needed VPC endpoints (SSM interface endpoints plus a route to
   AWS/GitHub/PyPI — endpoints alone do not cover git/pip).
2. Public subnet with `associate_public_ip_address = true`. The
   security group still allows zero inbound traffic; the public IP
   is egress-only in effect, but it is a public IP and some
   scanners will flag its mere presence.

Default is `associate_public_ip_address = false`. A brand-new NAT
gateway costs far more than this host (see below) — do not create
one just for this.

## Cost estimate (honest, not a quote)

Rough monthly estimate for the default shape in `ap-southeast-2`,
730 hours, on-demand. Rates change and vary by Region — check the
AWS Pricing Calculator before applying.

| Item | Estimate |
| --- | --- |
| `t3.micro` on-demand, always on | ~$9–10/mo |
| gp3 root volume, 16 GiB, encrypted | ~$1.50–2/mo |
| Public IPv4, **only if** `associate_public_ip_address = true` | ~$3.50–4/mo |
| SSM Session Manager (standard tier) | $0 |
| **Total** | **~$11–12/mo private, ~$14–16/mo with public IPv4** |

Not included: a new NAT gateway (~$32+/mo before data processing —
the reason option 2 above exists), VPC interface endpoints
(~$7+/mo each), EBS snapshots/backups, and data transfer (the
scheduler's API traffic is small). Stopping the instance pauses
compute billing but the volume still bills, and a stopped host runs
no cycles — accumulated activity-coverage windows stop growing.

## Usage (operator, after approval)

```bash
cd deploy/scheduler-host
cp terraform.tfvars.example terraform.tfvars   # fill vpc/subnet/repo_ref
terraform init
terraform plan
terraform apply
```

Then finish setup over SSM (no SSH exists):

```bash
aws ssm start-session --target <instance-id-from-outputs> --region ap-southeast-2
# on the host:
sudoedit /etc/sentinel-nhi/scheduler.env   # expected account ID, optional audit role + External ID
sudo systemctl enable --now sentinel-nhi-scheduler
systemctl status sentinel-nhi-scheduler
journalctl -u sentinel-nhi-scheduler -f
cat /var/lib/sentinel-nhi/data/scheduler-status.json
```

Same-account scans: the instance role needs read-only discovery
permissions — attach a scoped read-only policy via
`extra_policy_arns` (the action list in
`client-onboarding/sentinel-nhi-audit-role.tf` is the reference set)
and leave the assume-role env values empty. Cross-account scans:
set `assume_role_arn` in tfvars **and** the same ARN plus the
External ID in the host env file; the expected account ID in the env
file is then the client account, and the scheduler's STS gate
verifies the assumed credentials really are that account.

## Updating / teardown

- **App update:** set `repo_ref` to the new pinned SHA and
  `terraform apply`. User-data changes replace the instance
  (`user_data_replace_on_change`), and the root volume — including
  `/var/lib/sentinel-nhi/data` — is deleted with it. Back the data
  directory up first (`python -m sentinel_nhi.backup`, or copy it
  off via SSM), or update in place over SSM
  (`git -C /opt/sentinel-nhi fetch && git -C /opt/sentinel-nhi checkout --detach <sha>`,
  reinstall requirements, `systemctl restart sentinel-nhi-scheduler`)
  and accept the drift from Terraform until the next replace.
- **Teardown:** back up the data directory if it must be retained,
  then `terraform destroy`. Destroy removes the instance, volume,
  security group, and instance role. It does not touch any client
  account or audit role — revoke those separately per the audit
  runbook.
- **Patching:** `sudo dnf upgrade` over SSM, then reboot in a quiet
  window; the scheduler's single-instance lock and status file make
  a restart safe, and missed cycles just leave a coverage gap that
  the status/coverage records show honestly.

## Security notes

- No inbound rules, no SSH key, IMDSv2 required, encrypted volume,
  unprivileged `sentinel` service user, `ProtectSystem=strict`
  with write access only to `/var/lib/sentinel-nhi`.
- The scheduler is read-only toward AWS: it discovers, imports
  CloudTrail history, and records drift. It never changes monitored
  permissions. Keep `extra_policy_arns` read-only to preserve that.
- Terraform state will contain the instance/role identifiers and,
  if set, the audit-role ARN. Store state somewhere private
  (encrypted backend); `terraform.tfvars` and state files are
  git-ignored here.
