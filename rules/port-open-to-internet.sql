-- title: Port open to the internet
-- severity: high
-- tactic: initial-access
-- source: cloudtrail
-- runbook: Close it, or limit it to known addresses. Rules only for port 80 or only for port 443 are not reported. For ModifySecurityGroupRules the log does not say if the rule is inbound, so every change to an open range is reported.
WHERE event_source = 'ec2.amazonaws.com'
  AND event_name IN ('AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules')
  AND ok
  AND regexp_like(request_parameters, '"[0-9a-f.:]+/0"')
  -- The old form of the call has the rule at the top level, without a list.
  AND (event_name = 'ModifySecurityGroupRules'
       OR any_match(
            coalesce(nullif(try(cast(json_extract(request_parameters, '$.ipPermissions.items') AS array(json))), ARRAY[]),
                     ARRAY[json_parse(request_parameters)]),
            p -> regexp_like(json_format(p), '"[0-9a-f.:]+/0"')
              AND NOT (coalesce(json_extract_scalar(p, '$.fromPort'), '-') IN ('80', '443')
                       AND json_extract_scalar(p, '$.fromPort') = coalesce(json_extract_scalar(p, '$.toPort'), '-'))))
