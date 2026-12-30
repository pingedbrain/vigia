-- title: Temporary session made from a long-lived key
-- severity: low
-- tactic: credential-access
-- source: cloudtrail
-- only: first-time
-- runbook: Normal for people who use MFA on the command line. Not for a system.
WHERE event_source = 'sts.amazonaws.com'
  AND event_name = 'GetSessionToken'
  AND ok
