mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

variables {
  tables            = { cloudtrail = "floe.cloudtrail", dns = "floe_dns.dns" }
  warehouse_buckets = ["warehouse"]
  lambda_zip_path   = "main.tf" # Any file: nothing is created.
}

run "the_function_knows_the_tables" {
  command = plan
  assert {
    condition     = aws_lambda_function.this.environment[0].variables.VIGIA_TABLES == "cloudtrail=floe.cloudtrail,dns=floe_dns.dns"
    error_message = "VIGIA_TABLES must have every table by its source."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.stopped.treat_missing_data == "breaching"
    error_message = "No runs at all must be an alarm."
  }
}

run "a_source_that_does_not_exist_is_refused" {
  command = plan
  variables {
    tables = { syslog = "a.b" }
  }
  expect_failures = [var.tables]
}

run "a_table_without_a_database_is_refused" {
  command = plan
  variables {
    tables = { dns = "dns" }
  }
  expect_failures = [var.tables]
}

run "your_own_rules_are_uploaded" {
  command = plan
  variables {
    rules_dir = "../../rules"
  }
  assert {
    condition     = contains(keys(aws_s3_object.rule), "root-usage.sql")
    error_message = "Every .sql file of rules_dir goes to the bucket."
  }
}

run "what_is_muted_reaches_the_function" {
  command = plan
  variables {
    mute = [{ rule = "*", identity = "arn:aws:iam::*:role/ci" }, { rule = "user-created", identity = "arn:aws:iam::1:user/ana" }]
  }
  assert {
    condition     = aws_lambda_function.this.environment[0].variables.VIGIA_MUTE == "*@arn:aws:iam::*:role/ci\nuser-created@arn:aws:iam::1:user/ana"
    error_message = "One rule@identity per line."
  }
}
