-- title: Large or many machines asked for
-- severity: medium
-- tactic: impact
-- source: cloudtrail
-- only: first-time
-- runbook: Stolen accounts are used to mine. Check that somebody needs these machines. It counts even if it failed.
WHERE event_source = 'ec2.amazonaws.com'
  AND event_name = 'RunInstances'
  AND (regexp_like(json_extract_scalar(request_parameters, '$.instanceType'), '^(p[2-9]|g[3-9]|gr6|trn|inf|dl|x[12]|u-|c[5-9][a-z]*\.(1[2-9]|2[0-9]|3[0-9]|4[0-9]|metal))')
       OR try(cast(json_extract_scalar(request_parameters, '$.instancesSet.items[0].maxCount') AS integer)) >= 20)
