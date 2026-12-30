-- title: Identity asked who it is, for the first time
-- severity: low
-- tactic: discovery
-- source: cloudtrail
-- only: first-time
-- runbook: It is the first call that most people make with a stolen key, and one that many tools make too.
WHERE event_source = 'sts.amazonaws.com'
  AND event_name = 'GetCallerIdentity'
  AND ok
