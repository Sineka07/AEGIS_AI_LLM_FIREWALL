# AI Security Gateway — Terraform Infrastructure

This directory contains Terraform Infrastructure as Code (IaC) definitions for provisioning the AWS networking, security group, IAM role, CloudWatch log group, and Ubuntu EC2 host for the **AI Security Gateway**.

> **Important:** These definitions prepare infrastructure only. Do **not** store secrets (`JWT_SECRET`, `POSTGRES_PASSWORD`, `GEMINI_API_KEY`, `GROQ_API_KEY`) in Terraform files or `terraform.tfvars`. Runtime secrets are fetched on the EC2 host from **AWS Secrets Manager** using the attached IAM Instance Profile (see [EC2_DEPLOYMENT_GUIDE.md](../EC2_DEPLOYMENT_GUIDE.md)).

---

## 1. Terraform Architecture

| File | Responsibility |
| :--- | :--- |
| [versions.tf](./versions.tf) | Pins Terraform `>= 1.6.0` and `hashicorp/aws ~> 5.0`. |
| [providers.tf](./providers.tf) | Configures the AWS provider region and default resource tags. |
| [variables.tf](./variables.tf) | Declares configurable inputs and validation rules (e.g., rejecting `0.0.0.0/0` for SSH). |
| [main.tf](./main.tf) | Queries caller identity, availability zones, and latest Ubuntu 24.04 LTS AMI; defines naming locals. |
| [networking.tf](./networking.tf) | Provisions VPC, public subnet (`map_public_ip_on_launch = false`), Internet Gateway, and route table. |
| [security_groups.tf](./security_groups.tf) | Provisions least-privilege EC2 Security Group rules (no public Redis `6379` or PostgreSQL `5432`). |
| [iam.tf](./iam.tf) | Creates CloudWatch Log Group, EC2 IAM Role, instance profile, and least-privilege Secrets Manager, Logs, and ECR pull policies. |
| [ecr.tf](./ecr.tf) | Defines private `ai-security-gateway-backend` and `ai-security-gateway-frontend` ECR repositories with scan-on-push, AES-256 encryption, immutable tags, and lifecycle rules. |
| [ec2.tf](./ec2.tf) | Defines the Ubuntu 24.04 EC2 instance with IMDSv2 enforced and encrypted `gp3` EBS root volume. |
| [outputs.tf](./outputs.tf) | Exposes VPC, subnet, Security Group, IAM role, log group, EC2, and ECR repository URL/ARN outputs. |
| [terraform.tfvars.example](./terraform.tfvars.example) | Non-sensitive variable template (copy to `terraform.tfvars`). |
| [.gitignore](./.gitignore) | Prevents committing `.terraform/`, `*.tfstate*`, and `*.tfvars` files. |

---

## 2. Prerequisites

- **Terraform CLI** `>= 1.6.0`
- **AWS CLI v2** configured with an IAM identity permitted to manage VPC, EC2, IAM, ECR, and CloudWatch resources
- **AWS Secrets Manager Secret** created separately (for example `aegis/dev/gateway`) holding `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `JWT_SECRET`, `LLM_PROVIDER`, `LLM_MODEL`, `GEMINI_API_KEY`, and `GROQ_API_KEY`

---

## 3. AWS Authentication

Authenticate using an AWS CLI named profile or temporary environment credentials (never embed static access keys inside `.tf` files):

```bash
# Option A: AWS CLI named profile (recommended with AWS SSO)
export AWS_PROFILE=aegis-admin
aws sso login --profile aegis-admin

# Option B: Temporary STS environment credentials
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_SESSION_TOKEN="..."

# Verify active identity before running Terraform
aws sts get-caller-identity
```

---

## 4. Standard Terraform Workflow

Work inside `infrastructure/terraform/`:

```bash
cd infrastructure/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars (set admin_ssh_cidr to your /32 IP if enabling SSH, allowed_https_cidrs, etc.)
```

### Initialize Providers & Modules
```bash
terraform init
```

### Check Formatting
```bash
terraform fmt -check -recursive
```

### Validate Configuration Syntax & Constraints
```bash
terraform validate
```

### Preview Changes Safely
```bash
terraform plan -out=tfplan
```

### How to Review the Plan Before Applying
Before ever running `terraform apply`, inspect `terraform plan` carefully:
1. Verify `+ create`, `~ update`, and `-/+ replace` counts—confirm no unintended resource replacements (`aws_instance` or `aws_vpc`).
2. Check `aws_vpc_security_group_ingress_rule` resources to confirm SSH (`22`) is absent or restricted to your exact `/32` CIDR, and ports `5432` (PostgreSQL) and `6379` (Redis) never appear.
3. Check `aws_iam_policy` statements to verify `secretsmanager:GetSecretValue` and `logs:PutLogEvents` target only your scoped ARNs (no `*` wildcards).
4. Confirm `root_block_device.encrypted` is `true` and `metadata_options.http_tokens` is `"required"`.

---

## 5. Destroying Test Infrastructure Safely

When tearing down a non-production test environment:

```bash
terraform plan -destroy -out=destroy.tfplan
# Review every `- destroy` resource in destroy.tfplan
terraform destroy
```

Verify in the AWS Console or via AWS CLI that EBS volumes, EC2 instances, and Security Groups were removed cleanly, and delete local `tfplan` / `destroy.tfplan` files afterward.

---

## 6. State-File Security & Remote State Recommendations

- **Never commit `terraform.tfstate` or `terraform.tfstate.backup`**: Local state files can contain sensitive metadata and resource attributes. Both are excluded in [.gitignore](./.gitignore).
- **Use Encrypted Remote State for Shared/Production Environments**:
  - Store state in a private, versioned **Amazon S3** bucket with **SSE-KMS** encryption and public access blocked.
  - Enable S3 state locking (`use_lockfile = true` in Terraform `>= 1.10`) or an **Amazon DynamoDB** lock table to prevent concurrent state corruption.
  - Restrict S3 bucket and KMS key IAM policies strictly to authorized deployment roles.
