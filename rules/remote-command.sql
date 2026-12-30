-- title: Command run on a machine through Systems Manager
-- severity: medium
-- tactic: execution
-- source: cloudtrail
-- only: first-time
-- runbook: Read the command in the history of Run Command and check who asked for it.
WHERE event_source = 'ssm.amazonaws.com'
  AND event_name = 'SendCommand'
  AND ok
