-- title: Protection against public buckets removed
-- severity: high
-- tactic: exfiltration
-- source: cloudtrail
-- runbook: Turn Block Public Access back on. The bucket is not public yet, but now it can be.
WHERE event_source = 's3.amazonaws.com'
  AND ok
  AND (event_name IN ('DeleteBucketPublicAccessBlock', 'DeleteAccountPublicAccessBlock')
       OR (event_name IN ('PutBucketPublicAccessBlock', 'PutAccountPublicAccessBlock')
           AND regexp_like(request_parameters, ':\s*"?false')))
