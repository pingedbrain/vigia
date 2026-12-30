-- title: GuardDuty turned off
-- severity: critical
-- source: cloudtrail
-- runbook: Turn it on again and review what the same identity did before and after.
SELECT DISTINCT event_id, cast(event_time AS varchar) AS time, event_name,
       coalesce(user_identity.arn, '-') AS arn,
       coalesce(recipient_account_id, '-') AS account, coalesce(aws_region, '-') AS region,
       coalesce(source_ip_address, '-') AS source_ip,
       coalesce(json_extract_scalar(request_parameters, '$.detectorId'), '-') AS target
FROM cloudtrail
WHERE event_source = 'guardduty.amazonaws.com'
  AND error_code IS NULL
  AND (event_name IN ('DeleteDetector', 'StopMonitoringMembers', 'DisassociateMembers', 'DeleteMembers',
                      'DisassociateFromAdministratorAccount', 'DisassociateFromMasterAccount')
       OR (event_name = 'UpdateDetector'
           AND json_extract_scalar(request_parameters, '$.enable') = 'false'))
