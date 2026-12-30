-- title: Administrator permissions granted
-- severity: high
-- tactic: privilege-escalation
-- source: cloudtrail
-- runbook: Check that this identity should be an administrator. Matches the AWS policies AdministratorAccess and IAMFullAccess, and policies that allow every action on every resource without conditions.
WHERE event_source = 'iam.amazonaws.com'
  AND event_name IN ('AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy',
                     'PutUserPolicy', 'PutRolePolicy', 'PutGroupPolicy',
                     'CreatePolicy', 'CreatePolicyVersion')
  AND ok
  AND (regexp_like(json_extract_scalar(request_parameters, '$.policyArn'), ':iam::aws:policy/(AdministratorAccess|IAMFullAccess)$')
       -- "Statement" can be one object or a list, and so can "Action" and "Resource".
       OR any_match(
            coalesce(try(cast(json_extract(json_extract_scalar(request_parameters, '$.policyDocument'), '$.Statement') AS array(json))),
                     ARRAY[try(json_extract(json_extract_scalar(request_parameters, '$.policyDocument'), '$.Statement'))]),
            s -> json_extract_scalar(s, '$.Effect') = 'Allow'
              AND json_extract(s, '$.Condition') IS NULL
              AND (json_extract_scalar(s, '$.Action') IN ('*', '*:*')
                   OR json_array_contains(json_extract(s, '$.Action'), '*')
                   OR json_array_contains(json_extract(s, '$.Action'), '*:*'))
              AND (json_extract_scalar(s, '$.Resource') = '*'
                   OR json_array_contains(json_extract(s, '$.Resource'), '*'))))
