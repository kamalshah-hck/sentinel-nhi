"""Scheduler-host Terraform module: static safety checks.

These parse deploy/scheduler-host/ as text; they do not run
Terraform and make no AWS calls. `terraform fmt -check` and
`terraform validate` (init -backend=false) are run by hand / CI
with a Terraform binary; the module has not been applied live.
The invariants pinned here are the ones that must never regress:
no inbound security-group rules, SSM-only operator access,
IMDSv2, encrypted gp3, a pinned repo ref, and no secrets or
account IDs baked into the module.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "deploy" / "scheduler-host"


def read(rel):
    return (MODULE / rel).read_text(encoding="utf-8")


MAIN = read("main.tf")
VARIABLES = read("variables.tf")
OUTPUTS = read("outputs.tf")
USER_DATA = read("templates/user-data.sh.tftpl")
ENV_TEMPLATE = read("templates/scheduler.env.tftpl")
ENV_EXAMPLE = read("env.example")
UNIT = read("templates/sentinel-nhi-scheduler.service")
WRAPPER = read("templates/run-scheduler.sh")
README = read("README.md")
ALL_FILES = {
    str(p.relative_to(MODULE)): p.read_text(encoding="utf-8")
    for p in sorted(MODULE.rglob("*")) if p.is_file()
}


def variable_block(name):
    match = re.search(
        rf'variable "{name}" \{{(.*?)\n\}}', VARIABLES, re.S)
    assert match, f"variable {name} missing"
    return match.group(1)


def test_module_files_present():
    for rel in ("main.tf", "variables.tf", "outputs.tf", "versions.tf",
                "README.md", "env.example", "terraform.tfvars.example",
                "templates/user-data.sh.tftpl",
                "templates/scheduler.env.tftpl",
                "templates/run-scheduler.sh",
                "templates/sentinel-nhi-scheduler.service"):
        assert (MODULE / rel).is_file(), rel


def test_defaults_region_and_instance_type():
    assert 'default     = "ap-southeast-2"' in variable_block("aws_region")
    assert 'default     = "t3.micro"' in variable_block("instance_type")
    assert 'default     = false' in variable_block(
        "associate_public_ip_address")
    assert "default" in variable_block("scheduler_interval_minutes")
    interval = variable_block("scheduler_interval_minutes")
    assert ">= 1" in interval and "<= 15" in interval


def test_repo_ref_is_required_and_pinned():
    block = variable_block("repo_ref")
    assert "default" not in block, "repo_ref must be required (pinned)"
    assert '"main"' in block and '"master"' in block
    # Bootstrap checks the pinned ref out detached, never a branch pull.
    assert 'checkout --detach "$REPO_REF"' in USER_DATA
    assert "git pull" not in USER_DATA


def test_security_group_has_no_inbound_rules():
    assert not re.search(r"(?m)^\s*ingress\s*\{", MAIN)
    assert "aws_vpc_security_group_ingress_rule" not in MAIN
    # Egress is HTTPS + DNS only.
    egress_ports = re.findall(
        r"egress \{\s+description[^\n]*\n\s+from_port\s+= (\d+)", MAIN)
    assert sorted(egress_ports) == ["443", "53", "53"]


def test_ssm_only_operator_access_no_ssh():
    assert "AmazonSSMManagedInstanceCore" in MAIN
    assert "aws_iam_instance_profile" in MAIN
    assert "key_name" not in MAIN.replace("# No key_name", "")
    assert "start-session" in OUTPUTS
    assert "amazon-ssm-agent" in USER_DATA


def test_imdsv2_and_encrypted_gp3_root():
    assert 'http_tokens                 = "required"' in MAIN
    assert "http_put_response_hop_limit = 1" in MAIN
    assert 'volume_type           = "gp3"' in MAIN
    assert "encrypted             = true" in MAIN


def test_instance_shape_and_ami_source():
    assert "data.aws_ssm_parameter.amazon_linux_2023.value" in MAIN
    assert "al2023-ami-kernel-default-x86_64" in MAIN
    assert "ignore_changes = [ami]" in MAIN
    assert "user_data_replace_on_change = true" in MAIN
    assert "monitoring    = false" in MAIN


def test_assume_role_grant_scoped_to_one_arn():
    assert 'count = var.assume_role_arn == "" ? 0 : 1' in MAIN
    assert "Resource = var.assume_role_arn" in MAIN
    assert '"sts:AssumeRole"' in MAIN
    # No wildcard resource grant anywhere in the module.
    assert 'Resource = "*"' not in MAIN
    assert "AdministratorAccess" not in MAIN


def test_env_placeholders_no_secrets():
    for env in (ENV_TEMPLATE, ENV_EXAMPLE):
        assert "SENTINEL_NHI_PROJECT_ID=REPLACE_WITH_" in env
        assert "SENTINEL_NHI_PROFILE=none" in env
        assert re.search(r"^SENTINEL_NHI_EXTERNAL_ID=$", env, re.M)
        assert re.search(r"^SENTINEL_NHI_ASSUME_ROLE_ARN=$", env, re.M)
        assert re.search(r"^SENTINEL_NHI_WEBHOOK_SECRET=$", env, re.M)
    # Env file lands root-only; service reads it via EnvironmentFile.
    assert "chmod 0600 /etc/sentinel-nhi/scheduler.env" in USER_DATA
    assert "EnvironmentFile=/etc/sentinel-nhi/scheduler.env" in UNIT


def test_no_hardcoded_account_or_secret_anywhere():
    allowlisted = {"111111111111", "222222222222", "333333333333",
                   "000000000000", "123456789012"}
    for rel, text in ALL_FILES.items():
        for token in re.findall(r"\b[0-9]{12}\b", text):
            assert token in allowlisted, f"{rel}: 12-digit {token}"
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), rel
        assert "PRIVATE KEY-----" not in text, rel
        assert not re.search(
            r"(?i)(password|secret|external_id)\s*=\s*\"[^\"]+\"", text), rel


def test_systemd_unit_runs_scheduler_interval():
    assert "ExecStart=/opt/sentinel-nhi/run-scheduler.sh" in UNIT
    assert "User=sentinel" in UNIT
    assert "Restart=on-failure" in UNIT
    assert "WantedBy=multi-user.target" in UNIT
    assert "ProtectSystem=strict" in UNIT
    assert "ReadWritePaths=/var/lib/sentinel-nhi" in UNIT
    # Wrapper: ambient profile, interval from env, optional args only
    # when set (assume-role ARN never baked into the unit).
    assert "--profile none" in WRAPPER
    assert "SENTINEL_NHI_INTERVAL_MINUTES:-15" in WRAPPER
    assert "--assume-role-arn" in WRAPPER
    assert "--regions" in WRAPPER
    assert "sentinel_nhi.scheduler" in WRAPPER


def test_bootstrap_installs_but_does_not_start_with_placeholders():
    assert "systemctl daemon-reload" in USER_DATA
    assert "enable --now sentinel-nhi-scheduler" not in USER_DATA \
        .replace("#   sudo systemctl enable --now sentinel-nhi-scheduler", "") \
        .replace("`sudo systemctl enable --now sentinel-nhi-scheduler`", "") \
        .replace("then enable sentinel-nhi-scheduler", "")
    assert "requirements.txt" in USER_DATA
    assert "-m venv" in USER_DATA


def test_readme_cost_estimate_and_honest_status():
    assert "not" in README and "applied" in README
    assert "t3.micro" in README
    assert "gp3" in README
    assert "NAT" in README
    assert "Pricing Calculator" in README
    # Infra cost estimate only; no service pricing / marketplace copy.
