terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { purpose = "vigia" }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  arn        = "arn:${local.partition}"
  databases  = distinct([for t in values(var.tables) : split(".", t)[0]])
}

# ---------------------------------------------------------------- your rules, and the results of the queries

resource "aws_s3_bucket" "this" {
  bucket        = "${var.name_prefix}${local.account_id}-${var.region}"
  force_destroy = true # What is usual for each identity is learnt again from the tables. The cases are in DynamoDB.
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    id     = "results"
    status = "Enabled"
    filter {
      prefix = "results/"
    }
    expiration {
      days = 7
    }
  }
}

resource "aws_s3_object" "rule" {
  for_each = var.rules_dir == null ? toset([]) : fileset(var.rules_dir, "*.sql")
  bucket   = aws_s3_bucket.this.id
  key      = "rules/${each.value}"
  source   = "${var.rules_dir}/${each.value}"
  etag     = filemd5("${var.rules_dir}/${each.value}")
}

resource "aws_athena_workgroup" "this" {
  name          = "${var.name_prefix}rules"
  force_destroy = true
  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = false
    bytes_scanned_cutoff_per_query     = var.max_gb_per_query * 1024 * 1024 * 1024
    result_configuration {
      output_location = "s3://${aws_s3_bucket.this.id}/results/"
    }
  }
}

# ---------------------------------------------------------------- signals, cases, and what was already checked

resource "aws_dynamodb_table" "this" {
  name                        = "${var.name_prefix}state"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "pk"
  range_key                   = "sk"
  deletion_protection_enabled = var.protect_state
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  ttl {
    attribute_name = "expires"
    enabled        = true
  }
  point_in_time_recovery {
    enabled = true
  }
}

# ---------------------------------------------------------------- who is told

resource "aws_sns_topic" "cases" {
  name = "${var.name_prefix}cases"
}

resource "aws_sns_topic_subscription" "email" {
  for_each  = var.emails
  topic_arn = aws_sns_topic.cases.arn
  protocol  = "email"
  endpoint  = each.value
}

# ---------------------------------------------------------------- the function

data "aws_iam_policy_document" "assume" {
  for_each = toset(["lambda", "scheduler"])
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["${each.value}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.name_prefix}lambda"
  assume_role_policy = data.aws_iam_policy_document.assume["lambda"].json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "Queries"
    actions   = ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"]
    resources = [aws_athena_workgroup.this.arn]
  }
  statement {
    sid     = "Catalog"
    actions = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"]
    resources = concat(
      ["${local.arn}:glue:${var.region}:${local.account_id}:catalog"],
      [for d in local.databases : "${local.arn}:glue:${var.region}:${local.account_id}:database/${d}"],
      [for t in values(var.tables) : "${local.arn}:glue:${var.region}:${local.account_id}:table/${replace(t, ".", "/")}"],
    )
  }
  statement {
    sid       = "ReadLogs"
    actions   = ["s3:GetObject"]
    resources = [for b in var.warehouse_buckets : "${local.arn}:s3:::${b}/*"]
  }
  statement {
    sid       = "ListLogs"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = concat([aws_s3_bucket.this.arn], [for b in var.warehouse_buckets : "${local.arn}:s3:::${b}"])
  }
  statement {
    sid       = "ReadRules"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.this.arn}/rules/*"]
  }
  statement {
    sid       = "Results"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.this.arn}/results/*"]
  }
  statement {
    sid       = "Usual"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.this.arn}/state/*"]
  }
  statement {
    sid       = "State"
    actions   = ["dynamodb:Query", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.this.arn]
  }
  statement {
    sid       = "Tell"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.cases.arn]
  }
  statement {
    sid       = "Log"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.this.arn}:*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "vigia"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${var.name_prefix}run"
  retention_in_days = 30
}

resource "aws_lambda_function" "this" {
  function_name    = "${var.name_prefix}run"
  role             = aws_iam_role.lambda.arn
  filename         = var.lambda_zip_path
  source_code_hash = filebase64sha256(var.lambda_zip_path)
  runtime          = "provided.al2023"
  handler          = "bootstrap"
  architectures    = ["arm64"]
  memory_size      = 512
  timeout          = 900
  # Two runs at the same time would tell the same case twice.
  reserved_concurrent_executions = var.reserve_concurrency ? 1 : -1
  environment {
    variables = {
      VIGIA_TABLES         = join(",", [for source, table in var.tables : "${source}=${table}"])
      VIGIA_BUCKET         = aws_s3_bucket.this.id
      VIGIA_WORKGROUP      = aws_athena_workgroup.this.name
      VIGIA_STATE_TABLE    = aws_dynamodb_table.this.name
      VIGIA_TOPIC_ARN      = aws_sns_topic.cases.arn
      VIGIA_DISABLED_RULES = join(",", var.disabled_rules)
      VIGIA_MUTE           = join("\n", [for m in var.mute : "${m.rule}@${m.identity}"])
    }
  }
  depends_on = [aws_cloudwatch_log_group.this, aws_iam_role_policy.lambda]
}

# The next run does the same work: a retry of a failed one would only be noise.
resource "aws_lambda_function_event_invoke_config" "this" {
  function_name          = aws_lambda_function.this.function_name
  maximum_retry_attempts = 0
}

# ---------------------------------------------------------------- when

resource "aws_iam_role" "scheduler" {
  name               = "${var.name_prefix}scheduler"
  assume_role_policy = data.aws_iam_policy_document.assume["scheduler"].json
}

resource "aws_iam_role_policy" "scheduler" {
  name = "invoke"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.this.arn }]
  })
}

resource "aws_scheduler_schedule" "this" {
  name                = "${var.name_prefix}run"
  schedule_expression = var.every_minutes == 1 ? "rate(1 minute)" : "rate(${var.every_minutes} minutes)"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_lambda_function.this.arn
    role_arn = aws_iam_role.scheduler.arn
  }
}

# ---------------------------------------------------------------- a detector that stops looks like a quiet day

resource "aws_cloudwatch_metric_alarm" "failed" {
  alarm_name          = "${var.name_prefix}failed"
  alarm_description   = "A vigia run failed: some rule was not checked. The log of the function says which. The next run tries again."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  dimensions          = { FunctionName = aws_lambda_function.this.function_name }
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "ignore"
  alarm_actions       = [aws_sns_topic.cases.arn]
  ok_actions          = [aws_sns_topic.cases.arn]
}

resource "aws_cloudwatch_metric_alarm" "stopped" {
  alarm_name          = "${var.name_prefix}stopped"
  alarm_description   = "vigia has not run: nobody is checking the rules. Look at the schedule."
  namespace           = "AWS/Lambda"
  metric_name         = "Invocations"
  statistic           = "Sum"
  dimensions          = { FunctionName = aws_lambda_function.this.function_name }
  period              = 3600
  evaluation_periods  = 1 + ceil(var.every_minutes / 60)
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.cases.arn]
  ok_actions          = [aws_sns_topic.cases.arn]
}
