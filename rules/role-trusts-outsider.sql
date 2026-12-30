-- title: Role that another account or anybody can assume
-- severity: high
-- tactic: persistence
-- source: cloudtrail
-- runbook: Check that the other account is a provider of yours, and that the policy asks for an ExternalId.
WHERE event_source = 'iam.amazonaws.com'
  AND event_name IN ('CreateRole', 'UpdateAssumeRolePolicy')
  AND ok
  AND any_match(
        regexp_extract_all(coalesce(json_extract_scalar(request_parameters, '$.assumeRolePolicyDocument'),
                                    json_extract_scalar(request_parameters, '$.policyDocument'), ''),
                           '"AWS"\s*:\s*(\[[^\]]*\]|"[^"]*")'),
        p -> regexp_like(p, '"\*"')
          OR any_match(regexp_extract_all(p, '(?<![0-9])[0-9]{12}(?![0-9])'), a -> a <> recipient_account_id))
