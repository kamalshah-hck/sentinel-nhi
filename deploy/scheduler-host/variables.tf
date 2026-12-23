variable "aws_region" {
  type        = string
  default     = "ap-southeast-2"
  description = "AWS Region for the scheduler host (default ap-southeast-2, Sydney)."
  validation {
    condition     = can(regex("^[a-z]{2,}(-[a-z]+)+-[0-9]+$", var.aws_region))
    error_message = "aws_region must be an AWS Region name such as ap-southeast-2."
  }
}

variable "name_prefix" {
  type        = string
  default     = "sentinel-nhi-scheduler"
  description = "Name prefix for the instance, security group, and IAM role/profile."
  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9_-]{0,40}$", var.name_prefix))
    error_message = "name_prefix must be 1-41 letters, digits, hyphens, or underscores."
  }
}

variable "vpc_id" {
  type        = string
  description = "VPC that will hold the scheduler host. The host needs outbound HTTPS (AWS APIs, SSM, git, pip): a NAT gateway, VPC endpoints, or associate_public_ip_address = true in a public subnet. See README.md."
  validation {
    condition     = can(regex("^vpc-[0-9a-f]+$", var.vpc_id))
    error_message = "vpc_id must look like vpc-<hex>."
  }
}

variable "subnet_id" {
  type        = string
  description = "Subnet for the scheduler host, inside vpc_id. No inbound traffic is allowed regardless of subnet type."
  validation {
    condition     = can(regex("^subnet-[0-9a-f]+$", var.subnet_id))
    error_message = "subnet_id must look like subnet-<hex>."
  }
}

variable "instance_type" {
  type        = string
  default     = "t3.micro"
  description = "EC2 instance type. t3.micro (2 vCPU burstable, 1 GiB) is enough for the 15-minute read-only cycle; t3.small if cycles grow."
  validation {
    condition     = contains(["t3.micro", "t3.small"], var.instance_type)
    error_message = "instance_type must be t3.micro or t3.small."
  }
}

variable "root_volume_size_gb" {
  type        = number
  default     = 16
  description = "Encrypted gp3 root volume size in GiB. Holds the app, venv, and scheduler data directory; back the data up before replacing or destroying the host."
  validation {
    condition     = var.root_volume_size_gb >= 8 && var.root_volume_size_gb <= 100
    error_message = "root_volume_size_gb must be between 8 and 100."
  }
}

variable "associate_public_ip_address" {
  type        = bool
  default     = false
  description = "Give the host a public IPv4 address for outbound-only egress when the subnet has no NAT/endpoints. The security group still allows no inbound traffic. Costs extra per hour; see README.md."
}

variable "repo_url" {
  type        = string
  default     = "https://github.com/kamalshah-hck/sentinel-nhi.git"
  description = "HTTPS git URL the host clones at first boot. Public repo, so no credential is needed or accepted."
  validation {
    condition     = can(regex("^https://[^@\\s]+$", var.repo_url))
    error_message = "repo_url must be an https:// URL without embedded credentials."
  }
}

variable "repo_ref" {
  type        = string
  description = "Pinned git ref to check out at first boot: a full commit SHA (recommended) or a release tag. Required on purpose, so the host never silently runs a moving branch."
  validation {
    condition     = length(trimspace(var.repo_ref)) > 0 && !contains(["main", "master", "HEAD"], var.repo_ref)
    error_message = "repo_ref must be a pinned commit SHA or release tag, not a moving branch name."
  }
}

variable "scheduler_interval_minutes" {
  type        = number
  default     = 15
  description = "Scheduler loop cadence in minutes (FR-03/04/06 bound: 1-15)."
  validation {
    condition     = var.scheduler_interval_minutes >= 1 && var.scheduler_interval_minutes <= 15
    error_message = "scheduler_interval_minutes must be between 1 and 15."
  }
}

variable "scheduler_regions" {
  type        = string
  default     = ""
  description = "Optional comma-separated Regions for multi-region cycles, e.g. ap-southeast-2,eu-west-1. Empty means the primary Region only. The primary Region (aws_region) must be included when set."
  validation {
    condition     = var.scheduler_regions == "" || can(regex("^[a-z]{2,}(-[a-z]+)+-[0-9]+(,[a-z]{2,}(-[a-z]+)+-[0-9]+)*$", var.scheduler_regions))
    error_message = "scheduler_regions must be empty or a comma-separated list of Region names."
  }
}

variable "assume_role_arn" {
  type        = string
  default     = ""
  description = "Optional cross-account read-only audit role ARN the scheduler assumes (client account). When set, the instance role is granted sts:AssumeRole on exactly this ARN; the same ARN and the External ID still go in the host env file after boot. Empty for same-account scans."
  validation {
    condition     = var.assume_role_arn == "" || can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$", var.assume_role_arn))
    error_message = "assume_role_arn must be empty or an IAM role ARN."
  }
}

variable "extra_policy_arns" {
  type        = list(string)
  default     = []
  description = "Extra IAM policy ARNs to attach to the instance role, e.g. a read-only discovery policy for same-account scans. Keep read-only; the scheduler never mutates AWS."
  validation {
    condition     = alltrue([for arn in var.extra_policy_arns : can(regex("^arn:aws[a-z-]*:iam::(aws|[0-9]{12}):policy/.+$", arn))])
    error_message = "extra_policy_arns entries must be IAM policy ARNs."
  }
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Extra tags merged onto every resource this module creates."
}
