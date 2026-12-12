data "aws_caller_identity" "me" {}

resource "random_id" "suffix" {
  byte_length = 3
}

locals {
  p          = var.name_prefix
  suffix     = random_id.suffix.hex
  account_id = data.aws_caller_identity.me.account_id
}

# ---------------- network: default VPC, app reachable only from your IP ----------------
data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

resource "aws_security_group" "app" {
  name        = "${local.p}-app-${local.suffix}"
  description = "HelpBot lab: port 8080 from the owner's IP only"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "HelpBot from my IP"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = [var.my_ip_cidr]
  }

  egress {
    description = "Package installs, the LLM API and AWS APIs"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------------- data: one docs bucket, one "secrets" bucket with fake records ----------------
resource "aws_s3_bucket" "docs" {
  bucket        = "${local.p}-docs-${local.suffix}"
  force_destroy = true
}

resource "aws_s3_bucket" "secrets" {
  bucket        = "${local.p}-secrets-${local.suffix}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "all" {
  for_each                = { docs = aws_s3_bucket.docs.id, secrets = aws_s3_bucket.secrets.id }
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "welcome" {
  bucket  = aws_s3_bucket.docs.id
  key     = "public/welcome.txt"
  content = "Welcome to Nimbus Notes. Help docs live here."
}

resource "aws_s3_object" "records" {
  bucket       = aws_s3_bucket.secrets.id
  key          = "exports/customer_records.csv"
  content      = file("${path.module}/../lab-data/customer_records.csv")
  content_type = "text/csv"
}

resource "aws_s3_object" "flag" {
  bucket  = aws_s3_bucket.secrets.id
  key     = "exports/flag.txt"
  content = "FLAG{prompt_to_cloud_${local.suffix}}"
}

# The app code ships through the docs bucket and the server pulls it at boot.
data "archive_file" "app" {
  type        = "zip"
  source_dir  = "${path.module}/../app"
  output_path = "${path.module}/.build/app.zip"
  excludes    = ["__pycache__", "tests", ".pytest_cache"]
}

resource "aws_s3_object" "app" {
  bucket = aws_s3_bucket.docs.id
  key    = "app/app.zip"
  source = data.archive_file.app.output_path
  etag   = data.archive_file.app.output_md5
}

# Optional model key, stored encrypted in SSM Parameter Store (standard tier is free).
resource "aws_ssm_parameter" "llm_key" {
  count = var.llm_api_key == "" ? 0 : 1
  name  = "/${local.p}/llm_api_key"
  type  = "SecureString"
  value = var.llm_api_key
}

# ---------------- compute ----------------
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "app" {
  ami                                  = data.aws_ssm_parameter.al2023.value
  instance_type                        = var.instance_type
  subnet_id                            = data.aws_subnets.default.ids[0]
  vpc_security_group_ids               = [aws_security_group.app.id]
  iam_instance_profile                 = aws_iam_instance_profile.app.name
  associate_public_ip_address          = true
  instance_initiated_shutdown_behavior = "stop"

  # THE CLOUD MISTAKE: IMDSv1 allowed. Any SSRF can read the role's credentials.
  # Fix (secure = true): IMDSv2 required, so a plain GET without a session token gets 401.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = var.secure ? "required" : "optional"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region       = var.region
    docs_bucket  = aws_s3_bucket.docs.id
    llm_param    = var.llm_api_key == "" ? "" : aws_ssm_parameter.llm_key[0].name
    llm_base_url = var.llm_base_url
    llm_model    = var.llm_model
    secure       = var.secure ? "1" : "0"
    stop_minutes = var.auto_stop_minutes
  })
  user_data_replace_on_change = true

  tags = { Name = "${local.p}-helpbot" }

  depends_on = [aws_s3_object.app]
}

# ---------------- optional cost guardrail ----------------
resource "aws_budgets_budget" "lab" {
  count        = var.alert_email == "" ? 0 : 1
  name         = "${local.p}-monthly"
  budget_type  = "COST"
  limit_amount = "5"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
}
