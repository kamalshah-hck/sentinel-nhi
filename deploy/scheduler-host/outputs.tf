output "instance_id" {
  description = "EC2 instance ID of the scheduler host."
  value       = aws_instance.scheduler.id
}

output "private_ip" {
  description = "Private IPv4 address of the scheduler host."
  value       = aws_instance.scheduler.private_ip
}

output "public_ip" {
  description = "Public IPv4 address, only when associate_public_ip_address = true (egress only; still no inbound rules)."
  value       = aws_instance.scheduler.public_ip
}

output "security_group_id" {
  description = "Security group ID (no inbound rules; HTTPS/DNS egress only)."
  value       = aws_security_group.scheduler.id
}

output "iam_role_arn" {
  description = "Instance role ARN (SSM core plus any extra/assume-role permissions configured)."
  value       = aws_iam_role.scheduler.arn
}

output "instance_profile_name" {
  description = "IAM instance profile name attached to the host."
  value       = aws_iam_instance_profile.scheduler.name
}

output "ssm_start_session_command" {
  description = "Operator access: SSM Session Manager (no SSH, no inbound ports)."
  value       = "aws ssm start-session --target ${aws_instance.scheduler.id} --region ${var.aws_region}"
}

output "next_steps" {
  description = "The service is installed but not started until the env placeholders are filled in on the host."
  value       = "SSM into the host, edit /etc/sentinel-nhi/scheduler.env (expected account ID, optional audit role + External ID), then: sudo systemctl enable --now sentinel-nhi-scheduler && systemctl status sentinel-nhi-scheduler"
}
