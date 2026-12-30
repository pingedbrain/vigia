-- title: New IAM access key
-- severity: medium
-- source: cloudtrail
-- runbook: Confirm with the person. Long-lived keys are a common way to keep access after a break-in; prefer roles.
SELECT DISTINCT event_id, cast(event_time AS varchar) AS time, event_name,
       coalesce(user_identity.arn, '-') AS arn,
       coalesce(recipient_account_id, '-') AS account, coalesce(aws_region, '-') AS region,
       coalesce(source_ip_address, '-') AS source_ip,
       coalesce(json_extract_scalar(response_elements, '$.accessKey.userName'),
                json_extract_scalar(request_parameters, '$.userName'), '-') AS target
FROM cloudtrail
WHERE event_source = 'iam.amazonaws.com'
  AND event_name = 'CreateAccessKey'
  AND error_code IS NULL
