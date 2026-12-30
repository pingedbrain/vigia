output "topic_arn" {
  description = "Findings and alarms are published here."
  value       = aws_sns_topic.findings.arn
}

output "function_name" {
  value = aws_lambda_function.this.function_name
}

output "findings_table" {
  value = aws_dynamodb_table.this.name
}

output "workgroup" {
  description = "For `vigia test --workgroup`."
  value       = aws_athena_workgroup.this.name
}
