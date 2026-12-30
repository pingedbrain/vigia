-- title: S3 bucket open to anybody
-- severity: critical
-- tactic: exfiltration
-- source: cloudtrail
-- runbook: Turn Block Public Access back on, then look at who read it. A policy with a condition is not reported.
WHERE event_source = 's3.amazonaws.com'
  AND ok
  AND ((event_name IN ('CreateBucket', 'PutBucketAcl')
        AND regexp_like(request_parameters, 'global/(AllUsers|AuthenticatedUsers)|"(public-read|public-read-write|authenticated-read)"'))
       OR (event_name = 'PutBucketPolicy'
           AND any_match(
                 coalesce(try(cast(json_extract(request_parameters, '$.bucketPolicy.Statement') AS array(json))),
                          ARRAY[json_extract(request_parameters, '$.bucketPolicy.Statement')]),
                 s -> json_extract_scalar(s, '$.Effect') = 'Allow'
                   AND json_extract(s, '$.Condition') IS NULL
                   AND (json_extract_scalar(s, '$.Principal') = '*'
                        OR json_extract_scalar(s, '$.Principal.AWS') = '*'
                        OR json_array_contains(json_extract(s, '$.Principal.AWS'), '*')))))
