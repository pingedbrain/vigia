output "topic_arn" {
  description = "Cases and alarms are published here."
  value       = aws_sns_topic.cases.arn
}

output "function_name" {
  value = aws_lambda_function.this.function_name
}

output "state_table" {
  description = "For `vigia cases --state`."
  value       = aws_dynamodb_table.this.name
}

output "workgroup" {
  description = "For `vigia hunt --workgroup`."
  value       = aws_athena_workgroup.this.name
}
