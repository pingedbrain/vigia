-- title: New IAM access key
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: Confirm with the person. Long-lived keys are a common way to keep access after a break-in; prefer roles.
WHERE event_source = 'iam.amazonaws.com'
  AND event_name = 'CreateAccessKey'
  AND ok
