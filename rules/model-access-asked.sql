-- title: Access to AI models asked for
-- severity: medium
-- tactic: impact
-- source: cloudtrail
-- only: first-time
-- runbook: Stolen accounts are used to call expensive models. Check that somebody needs them.
WHERE event_source = 'bedrock.amazonaws.com'
  AND event_name IN ('PutFoundationModelEntitlement', 'PutUseCaseForModelAccess', 'CreateFoundationModelAgreement')
  AND ok
