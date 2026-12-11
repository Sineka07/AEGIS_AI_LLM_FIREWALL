data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

# Official Canonical Ubuntu 24.04 LTS (Noble) gp3 AMI
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

locals {
  name_prefix    = "${var.project_name}-${var.environment}"
  selected_az    = var.availability_zone != "" ? var.availability_zone : data.aws_availability_zones.available.names[0]
  secret_name    = var.secrets_manager_secret_name != "" ? var.secrets_manager_secret_name : "aegis/${var.environment}/gateway"
  log_group_name = var.cloudwatch_log_group_name != "" ? var.cloudwatch_log_group_name : "/aegis/${var.environment}/gateway"

  common_tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}
