-- title: Console login without MFA
-- severity: high
-- tactic: initial-access
-- source: cloudtrail
-- runbook: Turn on MFA for this user. Federated logins are left out: their MFA happens at the identity provider and CloudTrail cannot see it.
WHERE event_name = 'ConsoleLogin'
  AND user_identity.type IN ('IAMUser', 'Root')
  AND json_extract_scalar(response_elements, '$.ConsoleLogin') = 'Success'
  AND json_extract_scalar(additional_event_data, '$.MFAUsed') = 'No'
