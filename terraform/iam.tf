# ---------------- the app server's role ----------------
data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "${local.p}-app-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.p}-app-profile"
  role = aws_iam_role.app.name
}

data "aws_iam_policy_document" "app" {
  statement {
    sid       = "ReadAppAndDocs"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.docs.arn, "${aws_s3_bucket.docs.arn}/*"]
  }

  dynamic "statement" {
    for_each = var.llm_api_key == "" ? [] : [1]
    content {
      sid       = "ReadModelKey"
      actions   = ["ssm:GetParameter"]
      resources = [aws_ssm_parameter.llm_key[0].arn]
    }
  }

  # THE IAM MISTAKES (vulnerable mode only): recon on roles, and a path to the ops role.
  dynamic "statement" {
    for_each = var.secure ? [] : [1]
    content {
      sid       = "ReconRoles"
      actions   = ["iam:ListRoles", "iam:GetRole"]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.secure ? [] : [1]
    content {
      sid       = "ChainToOps"
      actions   = ["sts:AssumeRole"]
      resources = [aws_iam_role.ops.arn]
    }
  }
}

resource "aws_iam_role_policy" "app" {
  name   = "${local.p}-app-policy"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app.json
}

# ---------------- the ops role that can read the "secrets" bucket ----------------
# Vulnerable: it trusts the app role, so stolen app credentials can become ops.
# Secure: only people in this account who signed in with MFA can assume it.
data "aws_iam_policy_document" "ops_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.secure ? ["arn:aws:iam::${local.account_id}:root"] : [aws_iam_role.app.arn]
    }
    dynamic "condition" {
      for_each = var.secure ? [1] : []
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

resource "aws_iam_role" "ops" {
  name               = "${local.p}-ops-role"
  assume_role_policy = data.aws_iam_policy_document.ops_trust.json
}

data "aws_iam_policy_document" "ops" {
  statement {
    sid       = "FindBuckets"
    actions   = ["s3:ListAllMyBuckets"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadExports"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.secrets.arn, "${aws_s3_bucket.secrets.arn}/*"]
  }
}

resource "aws_iam_role_policy" "ops" {
  name   = "${local.p}-ops-policy"
  role   = aws_iam_role.ops.id
  policy = data.aws_iam_policy_document.ops.json
}
