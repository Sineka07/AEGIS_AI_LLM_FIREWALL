resource "aws_security_group" "ec2" {
  name        = "${local.name_prefix}-ec2-sg"
  description = "Least-privilege security group for AI Security Gateway EC2 host (no public Redis or PostgreSQL)."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-ec2-sg"
  }
}

# Restricted SSH ingress (disabled by default; never 0.0.0.0/0)
resource "aws_vpc_security_group_ingress_rule" "ssh_admin" {
  count = var.enable_ssh ? 1 : 0

  security_group_id = aws_security_group.ec2.id
  description       = "Restricted administrator SSH access"
  cidr_ipv4         = var.admin_ssh_cidr
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

# Configurable HTTP ingress (for example, reverse proxy TLS redirect or ALB target traffic)
resource "aws_vpc_security_group_ingress_rule" "http" {
  for_each = toset(var.allowed_http_cidrs)

  security_group_id = aws_security_group.ec2.id
  description       = "Configurable HTTP access"
  cidr_ipv4         = each.value
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

# Configurable HTTPS ingress
resource "aws_vpc_security_group_ingress_rule" "https" {
  for_each = toset(var.allowed_https_cidrs)

  security_group_id = aws_security_group.ec2.id
  description       = "Configurable HTTPS access"
  cidr_ipv4         = each.value
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# Outbound HTTPS for AWS Secrets Manager, CloudWatch, container registries, and external Gemini/Groq APIs
resource "aws_vpc_security_group_egress_rule" "https_outbound" {
  security_group_id = aws_security_group.ec2.id
  description       = "Outbound HTTPS for AWS APIs, Docker images, and LLM providers"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# Outbound HTTP for Ubuntu apt package mirrors during initial provisioning
resource "aws_vpc_security_group_egress_rule" "http_outbound" {
  security_group_id = aws_security_group.ec2.id
  description       = "Outbound HTTP for OS package repository updates"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}
