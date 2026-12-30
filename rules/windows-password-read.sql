-- title: Password of a Windows machine read
-- severity: medium
-- tactic: credential-access
-- source: cloudtrail
-- only: first-time
-- runbook: Check who asked for it. It counts even if it failed: few identities have a reason to try.
WHERE event_source = 'ec2.amazonaws.com'
  AND event_name = 'GetPasswordData'
