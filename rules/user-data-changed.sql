-- title: Start script of a machine changed
-- severity: medium
-- tactic: execution
-- source: cloudtrail
-- runbook: The script runs as root when the machine starts. Compare it with the one that you expect.
WHERE event_source = 'ec2.amazonaws.com'
  AND event_name = 'ModifyInstanceAttribute'
  AND ok
  AND json_extract(request_parameters, '$.userData') IS NOT NULL
