-- title: Account tried to leave the organization
-- severity: high
-- tactic: defense-evasion
-- source: cloudtrail
-- runbook: Outside the organization its policies and its trail stop working. It counts even if it failed.
WHERE event_source = 'organizations.amazonaws.com'
  AND event_name IN ('LeaveOrganization', 'RemoveAccountFromOrganization')
