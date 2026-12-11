resource "aws_cloudwatch_log_group" "gateway" {
  name              = local.log_group_name
  retention_in_days = var.cloudwatch_log_retention_days

  tags = {
    Name = "${local.name_prefix}-logs"
  }
}

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2" {
  name               = "${local.name_prefix}-ec2-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json

  tags = {
    Name = "${local.name_prefix}-ec2-role"
  }
}

# Least-privilege Secrets Manager read access scoped strictly to this gateway's secret
data "aws_iam_policy_document" "secrets_manager" {
  statement {
    sid    = "ReadGatewaySecrets"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret"
    ]
    resources = [
      "arn:aws:secretsmanager:${var.aws_region}:${data.aws_caller_identity.current.account_id}:secret:${local.secret_name}-*"
    ]
  }
}

resource "aws_iam_policy" "secrets_manager" {
  name        = "${local.name_prefix}-secrets-read"
  description = "Least-privilege read access to the AI Security Gateway secret in AWS Secrets Manager."
  policy      = data.aws_iam_policy_document.secrets_manager.json
}

# Least-privilege CloudWatch Logs permissions scoped strictly to this gateway log group
data "aws_iam_policy_document" "cloudwatch_logs" {
  statement {
    sid    = "WriteGatewayLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams"
    ]
    resources = [
      "${aws_cloudwatch_log_group.gateway.arn}:*"
    ]
  }
}

resource "aws_iam_policy" "cloudwatch_logs" {
  name        = "${local.name_prefix}-cloudwatch-logs"
  description = "Least-privilege CloudWatch Logs permissions scoped to the AI Security Gateway log group."
  policy      = data.aws_iam_policy_document.cloudwatch_logs.json
}

resource "aws_iam_role_policy_attachment" "secrets_manager" {
  role       = aws_iam_role.ec2.name
  policy_arn = aws_iam_policy.secrets_manager.arn
}

resource "aws_iam_role_policy_attachment" "cloudwatch_logs" {
  role       = aws_iam_role.ec2.name
  policy_arn = aws_iam_policy.cloudwatch_logs.arn
}

# Least-privilege ECR pull access: GetAuthorizationToken requires "*" per AWS IAM,
# while layer/image pull actions are scoped strictly to the gateway repositories.
data "aws_iam_policy_document" "ecr_pull" {
  statement {
    sid       = "AllowEcrAuthToken"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowEcrImagePullFromGatewayRepos"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage"
    ]
    resources = [
      aws_ecr_repository.backend.arn,
      aws_ecr_repository.frontend.arn
    ]
  }
}

resource "aws_iam_policy" "ecr_pull" {
  name        = "${local.name_prefix}-ecr-pull-policy"
  description = "Least-privilege read-only pull access for gateway ECR repositories"
  policy      = data.aws_iam_policy_document.ecr_pull.json
}

resource "aws_iam_role_policy_attachment" "ecr_pull" {
  role       = aws_iam_role.ec2.name
  policy_arn = aws_iam_policy.ecr_pull.arn
}

# Enables secure shell access via AWS SSM Session Manager without requiring open SSH
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.ec2.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2" {
  name = "${local.name_prefix}-ec2-profile"
  role = aws_iam_role.ec2.name

  tags = {
    Name = "${local.name_prefix}-ec2-profile"
  }
}
