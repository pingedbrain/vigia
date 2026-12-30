-- title: Console password set for a user
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: Confirm with the person. Somebody with a stolen key does this to get into the console.
WHERE event_source = 'iam.amazonaws.com'
  AND event_name IN ('CreateLoginProfile', 'UpdateLoginProfile')
  AND ok
