-- title: Session made from a long-lived key
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: A session made this way goes on for up to 36 hours after the key is turned off. Few systems need it.
WHERE event_source = 'sts.amazonaws.com'
  AND event_name = 'GetFederationToken'
  AND ok
