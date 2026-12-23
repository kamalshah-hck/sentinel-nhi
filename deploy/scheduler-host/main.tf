# Sentinel-NHI scheduler host: one small EC2 instance running the
# read-only scheduler loop (discovery + activity import + drift check)
# under systemd. Operator access is SSM Session Manager only: the
# security group has NO inbound rules and there is no SSH key.
#
# Nothing account-specific or secret is baked in. The expected account
# ID, optional audit-role ARN, and External ID go into
# /etc/sentinel-nhi/scheduler.env on the host after first boot (via
# SSM), and only then is the service enabled. See README.md.

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = merge(
      {
        Project   = "Sentinel-NHI"
        Component = "scheduler-host"
        ManagedBy = "terraform"
      },
      var.tags,
    )
  }
}

locals {
  name = var.name_prefix
}

# Latest Amazon Linux 2023 x86_64 AMI, resolved at apply time from the
# public SSM parameter AWS maintains. The instance ignores later AMI
# changes (see lifecycle below) so a new AMI never silently replaces
# the host and its data directory.
data "aws_ssm_parameter" "amazon_linux_2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_security_group" "scheduler" {
  name        = "${local.name}-sg"
  description = "Sentinel-NHI scheduler host: no inbound, HTTPS/DNS egress only (SSM Session Manager for operator access)"
  vpc_id      = var.vpc_id

  # Deliberately NO ingress blocks. Operator access is SSM Session
  # Manager (outbound agent connection), never SSH or HTTP inbound.

  egress {
    description = "HTTPS to AWS APIs, SSM, git clone, and pip"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "DNS (UDP) to the VPC resolver / public resolvers"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "DNS (TCP fallback) to the VPC resolver / public resolvers"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${local.name}-sg"
  }
}

resource "aws_iam_role" "scheduler" {
  name        = "${local.name}-role"
  description = "Sentinel-NHI scheduler host instance role: SSM Session Manager plus optional read-only scan permissions"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EC2AssumeRole"
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      },
    ]
  })

  tags = {
    Name = "${local.name}-role"
  }
}

# SSM Session Manager / Run Command access (outbound agent only).
resource "aws_iam_role_policy_attachment" "ssm_managed_instance_core" {
  role       = aws_iam_role.scheduler.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Optional same-account read-only scan policy (operator-supplied).
resource "aws_iam_role_policy_attachment" "extra" {
  for_each   = toset(var.extra_policy_arns)
  role       = aws_iam_role.scheduler.name
  policy_arn = each.value
}

# Cross-account scans: allow assuming exactly the one audit role.
# The External ID is never a Terraform variable; it lives only in the
# host env file (root-only, filled in via SSM after boot).
resource "aws_iam_role_policy" "assume_audit_role" {
  count = var.assume_role_arn == "" ? 0 : 1
  name  = "AssumeSentinelNHIAuditRole"
  role  = aws_iam_role.scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AssumeClientAuditRoleOnly"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = var.assume_role_arn
      },
    ]
  })
}

resource "aws_iam_instance_profile" "scheduler" {
  name = "${local.name}-profile"
  role = aws_iam_role.scheduler.name
}

resource "aws_instance" "scheduler" {
  ami                         = data.aws_ssm_parameter.amazon_linux_2023.value
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [aws_security_group.scheduler.id]
  iam_instance_profile        = aws_iam_instance_profile.scheduler.name
  associate_public_ip_address = var.associate_public_ip_address
  # No key_name: there is no SSH. Operator access is SSM only.
  monitoring    = false
  ebs_optimized = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_size_gb
    encrypted             = true
    delete_on_termination = true
  }

  user_data = templatefile("${path.module}/templates/user-data.sh.tftpl", {
    repo_url = var.repo_url
    repo_ref = var.repo_ref
    env_file = templatefile("${path.module}/templates/scheduler.env.tftpl", {
      aws_region                 = var.aws_region
      scheduler_interval_minutes = var.scheduler_interval_minutes
      scheduler_regions          = var.scheduler_regions
    })
    run_script   = file("${path.module}/templates/run-scheduler.sh")
    service_unit = file("${path.module}/templates/sentinel-nhi-scheduler.service")
  })
  # Changing the pinned ref / bootstrap replaces the host on the next
  # apply. Back up /var/lib/sentinel-nhi/data first (README.md).
  user_data_replace_on_change = true

  tags = {
    Name = local.name
  }

  lifecycle {
    # A newer AL2023 AMI must not replace the host (and its scheduler
    # data) by surprise. Refresh deliberately: back up, then taint /
    # replace, or patch in place via SSM.
    ignore_changes = [ami]
  }
}
