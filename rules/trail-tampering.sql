-- title: CloudTrail trail stopped or changed
-- severity: critical
-- source: cloudtrail
-- runbook: Check who did it and why. If it was not planned, start the trail again: from this moment floe may stop receiving logs.
SELECT DISTINCT event_id, cast(event_time AS varchar) AS time, event_name,
       coalesce(user_identity.arn, '-') AS arn,
       coalesce(recipient_account_id, '-') AS account, coalesce(aws_region, '-') AS region,
       coalesce(source_ip_address, '-') AS source_ip,
       coalesce(json_extract_scalar(request_parameters, '$.name'),
                json_extract_scalar(request_parameters, '$.trailName'), '-') AS target
FROM cloudtrail
WHERE event_source = 'cloudtrail.amazonaws.com'
  AND event_name IN ('StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors')
  AND error_code IS NULL
