-- title: Function that anybody can call
-- severity: high
-- tactic: persistence
-- source: cloudtrail
-- runbook: Take the permission out, or ask for IAM in the URL of the function. It is a way back in that needs no key.
WHERE event_source = 'lambda.amazonaws.com'
  AND ok
  AND ((event_name LIKE 'AddPermission%' AND json_extract_scalar(request_parameters, '$.principal') = '*')
       OR (event_name LIKE '%FunctionUrlConfig%' AND json_extract_scalar(request_parameters, '$.authType') = 'NONE'))
