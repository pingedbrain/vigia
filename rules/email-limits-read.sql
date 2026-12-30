-- title: Limits for sending mail read
-- severity: medium
-- tactic: discovery
-- source: cloudtrail
-- only: first-time
-- runbook: Stolen keys are often used to send spam. Check that this identity sends mail.
WHERE event_source = 'ses.amazonaws.com'
  AND event_name IN ('GetAccount', 'GetSendQuota', 'ListIdentities', 'GetAccountSendingEnabled')
