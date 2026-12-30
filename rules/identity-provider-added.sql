-- title: New way to log in from outside
-- severity: high
-- tactic: persistence
-- source: cloudtrail
-- runbook: Check that the identity provider or the certificate is yours. Whoever controls it can get in without a key.
WHERE event_source IN ('iam.amazonaws.com', 'rolesanywhere.amazonaws.com')
  AND event_name IN ('CreateSAMLProvider', 'UpdateSAMLProvider', 'CreateOpenIDConnectProvider', 'CreateTrustAnchor')
  AND ok
