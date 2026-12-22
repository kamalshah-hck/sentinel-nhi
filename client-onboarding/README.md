# Sentinel-NHI Audit — Client Onboarding

You are granting **read-only** access for a non-human identity (NHI) drift
audit. This takes about 5 minutes, and you can revoke it at any moment.

## What we will access (read-only)

- IAM roles, users, access-key metadata (never key secrets), attached/inline
  policies, OIDC providers — to inventory non-human identities.
- Lambda / ECS / EC2 / EventBridge / Scheduler listings — to bind identities
  to the workloads that use them.
- S3 bucket policies and KMS key policies — as permission evidence.
- CloudTrail event history, and optionally your CloudTrail log bucket — to
  see which permissions are actually used.
- AWS Config discovered resources, if enabled.

Every API call is a list/get/describe. The audit tool contains no
create/update/delete calls against your account.

## What we will NEVER ask for

- ❌ Access keys or secret keys
- ❌ Console passwords or root credentials
- ❌ MFA codes, session tokens, or `.aws/credentials` files

If anyone asks for those in our name, refuse and tell us.

## How access works

1. We send you two values: our **auditor account ID** and a per-client
   **External ID** (a shared secret that stops anyone else from using the
   role — the confused-deputy protection).
2. You deploy one template in your account — pick either:
   - **CloudFormation:** `sentinel-nhi-audit-role.cloudformation.yaml`
   - **Terraform:** `sentinel-nhi-audit-role.tf`
   Both create the same role: `SentinelNHI-Audit-ReadOnly`, assumable only by
   our account, only with your External ID, sessions capped at 1 hour.
3. You send us the role ARN from the template output. We assume the role,
   receive temporary credentials, and run the audit. Every assumption is
   logged in your CloudTrail.

## Permission options (your choice in the template)

| Mode | What it grants | Tradeoff |
|---|---|---|
| `CustomScoped` (recommended) | Inline policy listing exactly the read APIs the audit calls | Least privilege; you can review every action in the template |
| `AwsManaged` | AWS managed `SecurityAudit` + `ViewOnlyAccess` | Broader read access, but AWS-maintained and familiar to compliance teams |

Optional: set `CloudTrailBucketName` to allow reading your CloudTrail logs
from that one bucket for activity analysis. Leave it empty and we use event
history only (shorter window, still useful).

## How to revoke (any time, instant)

- CloudFormation: delete the stack.
- Terraform: `terraform destroy`.
- Console: IAM → Roles → `SentinelNHI-Audit-ReadOnly` → Delete.

Revocation needs no cooperation from us and takes effect immediately for new
sessions; any live session expires within the 1-hour cap.

## What you receive

- Inventory of non-human identities (Lambda/ECS/EC2 roles, access-key users,
  OIDC-federated roles) with workload bindings.
- Effective-permission analysis and drift findings vs baseline, each with
  evidence (policy statements, CloudTrail events).
- Risk-ranked findings with honest uncertainty bounds where evidence is
  missing — we label synthetic/example data as such, always.
- Draft least-privilege candidate policies for your review. We never apply
  changes; your team decides and deploys.

## Template validation

The Terraform template was validated on 22 December 2026 with
Terraform 1.17.3 and AWS provider 6.75.0 (pinned in
`.terraform.lock.hcl`): `terraform fmt -check`, `terraform init
-backend=false`, and `terraform validate` all passed with no errors or
warnings. Validation checks syntax and provider schema only —
`terraform plan` and `terraform apply` were **not** run against any AWS
account. Review the plan output in your own account before applying.

## Placeholders Sentinel-NHI must fill before sending this to a client

- [ ] Auditor account ID (the account that will assume client roles)
- [ ] External ID generation process (unique per client, ≥16 chars, stored
      in a secrets manager — never reused across clients)
- [ ] Report delivery channel and data-retention/deletion commitment
- [ ] Audit price/scope confirmation for this client ($299 launch → $599;
      monthly re-scan $99–$149)
