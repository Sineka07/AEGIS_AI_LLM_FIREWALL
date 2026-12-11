output "vpc_id" {
  description = "ID of the provisioned AWS VPC."
  value       = aws_vpc.main.id
}

output "public_subnet_id" {
  description = "ID of the public subnet."
  value       = aws_subnet.public.id
}

output "internet_gateway_id" {
  description = "ID of the VPC Internet Gateway."
  value       = aws_internet_gateway.main.id
}

output "security_group_id" {
  description = "ID of the EC2 Security Group."
  value       = aws_security_group.ec2.id
}

output "iam_role_arn" {
  description = "ARN of the EC2 IAM role."
  value       = aws_iam_role.ec2.arn
}

output "iam_instance_profile_name" {
  description = "Name of the EC2 IAM instance profile."
  value       = aws_iam_instance_profile.ec2.name
}

output "cloudwatch_log_group_name" {
  description = "CloudWatch Log Group name allocated for the gateway."
  value       = aws_cloudwatch_log_group.gateway.name
}

output "secrets_manager_secret_arn_pattern" {
  description = "ARN pattern scoped in IAM for AWS Secrets Manager access."
  value       = "arn:aws:secretsmanager:${var.aws_region}:${data.aws_caller_identity.current.account_id}:secret:${local.secret_name}-*"
}

output "ec2_instance_id" {
  description = "ID of the AI Security Gateway EC2 instance."
  value       = aws_instance.gateway.id
}

output "ec2_private_ip" {
  description = "Private IPv4 address of the EC2 instance."
  value       = aws_instance.gateway.private_ip
}

output "ec2_public_ip" {
  description = "Public IPv4 address of the EC2 instance (null when associate_public_ip is false)."
  value       = aws_instance.gateway.public_ip
}

output "ecr_backend_repository_url" {
  description = "ECR repository URL for the ai-security-gateway-backend image."
  value       = aws_ecr_repository.backend.repository_url
}

output "ecr_backend_repository_arn" {
  description = "ARN of the ai-security-gateway-backend ECR repository."
  value       = aws_ecr_repository.backend.arn
}

output "ecr_frontend_repository_url" {
  description = "ECR repository URL for the ai-security-gateway-frontend image."
  value       = aws_ecr_repository.frontend.repository_url
}

output "ecr_frontend_repository_arn" {
  description = "ARN of the ai-security-gateway-frontend ECR repository."
  value       = aws_ecr_repository.frontend.arn
}
