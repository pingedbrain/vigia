-- title: Code or layers of a function changed by a new identity
-- severity: low
-- tactic: execution
-- source: cloudtrail
-- only: first-time
-- runbook: Compare the code with your repository. A deploy from a new pipeline looks the same.
WHERE event_source = 'lambda.amazonaws.com'
  AND (event_name LIKE 'UpdateFunctionCode%'
       OR (event_name LIKE 'UpdateFunctionConfiguration%' AND json_extract(request_parameters, '$.layers') IS NOT NULL))
  AND ok
