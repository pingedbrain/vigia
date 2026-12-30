-- title: New IAM user
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: Check that a person or a system of yours needs it.
WHERE event_source = 'iam.amazonaws.com'
  AND event_name = 'CreateUser'
  AND ok
