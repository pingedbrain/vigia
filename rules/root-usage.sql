-- title: Root user activity
-- severity: critical
-- tactic: initial-access
-- source: cloudtrail
-- runbook: Ask the account owner. If nobody did it, reset the root password, delete any root access key and review the session.
WHERE user_identity.type = 'Root'
  AND user_identity.invoked_by IS NULL
  AND coalesce(event_type, '-') <> 'AwsServiceEvent'
