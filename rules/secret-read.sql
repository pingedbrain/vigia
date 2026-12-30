-- title: Secret read by an identity that never did it
-- severity: medium
-- tactic: credential-access
-- source: cloudtrail
-- only: first-time
-- runbook: Check what this identity is for. If it should not read secrets, change the ones that it read.
WHERE ok
  AND ((event_source = 'secretsmanager.amazonaws.com' AND event_name IN ('GetSecretValue', 'BatchGetSecretValue'))
       OR (event_source = 'ssm.amazonaws.com' AND event_name IN ('GetParameter', 'GetParameters', 'GetParametersByPath')
           AND json_extract_scalar(request_parameters, '$.withDecryption') = 'true'))
