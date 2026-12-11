variable "aws_region" {
  description = "AWS region where the AI Security Gateway infrastructure will be provisioned."
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Project identifier used in resource names and tags."
  type        = string
  default     = "aegis-ai-security-gateway"
}

variable "environment" {
  description = "Deployment environment name (dev, staging, or prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "vpc_cidr" {
  description = "CIDR block for the dedicated AWS VPC."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet hosting the EC2 instance or edge proxy."
  type        = string
  default     = "10.20.1.0/24"

  validation {
    condition     = can(cidrhost(var.public_subnet_cidr, 0))
    error_message = "public_subnet_cidr must be a valid IPv4 CIDR block."
  }
}

variable "availability_zone" {
  description = "Optional Availability Zone override. Defaults to the first available AZ in the region."
  type        = string
  default     = ""
}

variable "ec2_instance_type" {
  description = "EC2 instance type sized for Java 21, Docker Compose, Redis, and PostgreSQL."
  type        = string
  default     = "t3.medium"
}

variable "root_volume_size_gb" {
  description = "Encrypted gp3 root EBS volume size in GiB."
  type        = number
  default     = 30

  validation {
    condition     = var.root_volume_size_gb >= 20
    error_message = "root_volume_size_gb must be at least 20 GiB for Docker images and persistent volumes."
  }
}

variable "enable_ssh" {
  description = "Whether to enable restricted SSH ingress (prefer AWS SSM Session Manager when false)."
  type        = bool
  default     = false
}

variable "admin_ssh_cidr" {
  description = "Administrator IPv4 CIDR allowed for SSH when enable_ssh is true. Never 0.0.0.0/0."
  type        = string
  default     = "203.0.113.10/32"

  validation {
    condition     = can(cidrhost(var.admin_ssh_cidr, 0)) && var.admin_ssh_cidr != "0.0.0.0/0" && var.admin_ssh_cidr != "::/0"
    error_message = "admin_ssh_cidr must be a valid restricted CIDR and must never be 0.0.0.0/0 or ::/0."
  }
}

variable "ssh_key_name" {
  description = "Existing AWS EC2 Key Pair name for SSH access (optional when using SSM Session Manager)."
  type        = string
  default     = ""
}

variable "associate_public_ip" {
  description = "Whether to assign a public IPv4 address to the EC2 instance. Keep false when behind an ALB/NAT."
  type        = bool
  default     = false
}

variable "allowed_http_cidrs" {
  description = "List of IPv4 CIDRs permitted to reach HTTP port 80 (for example, ALB security range or redirect)."
  type        = list(string)
  default     = []
}

variable "allowed_https_cidrs" {
  description = "List of IPv4 CIDRs permitted to reach HTTPS port 443."
  type        = list(string)
  default     = []
}

variable "secrets_manager_secret_name" {
  description = "AWS Secrets Manager secret name/prefix containing runtime credentials (never stored in Terraform)."
  type        = string
  default     = ""
}

variable "cloudwatch_log_group_name" {
  description = "Optional CloudWatch Log Group name override."
  type        = string
  default     = ""
}

variable "cloudwatch_log_retention_days" {
  description = "Retention period in days for Gateway CloudWatch logs."
  type        = number
  default     = 30
}
