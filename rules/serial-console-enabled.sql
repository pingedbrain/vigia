-- title: Serial console turned on
-- severity: medium
-- tactic: lateral-movement
-- source: cloudtrail
-- runbook: Turn it off if nobody needs it: it gets into a machine that has no network.
WHERE event_source = 'ec2.amazonaws.com'
  AND event_name = 'EnableSerialConsoleAccess'
  AND ok
