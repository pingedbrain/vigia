-- title: Start script of a machine read
-- severity: medium
-- tactic: discovery
-- source: cloudtrail
-- only: first-time
-- runbook: These scripts often have passwords in them. Look at what the script of each machine says. It counts even if it failed.
WHERE event_source = 'ec2.amazonaws.com'
  AND event_name = 'DescribeInstanceAttribute'
  AND json_extract_scalar(request_parameters, '$.attribute') = 'userData'
