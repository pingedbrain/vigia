-- title: New person or access in IAM Identity Center
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: Check that the person exists and needs that access: it can reach every account.
WHERE event_source IN ('sso.amazonaws.com', 'sso-directory.amazonaws.com', 'identitystore.amazonaws.com')
  AND event_name IN ('CreateUser', 'CreateGroup', 'AddMemberToGroup', 'CreateGroupMembership', 'CreateAccountAssignment', 'CreatePermissionSet')
  AND ok
