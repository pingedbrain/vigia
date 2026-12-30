-- title: Many objects deleted from a bucket
-- severity: high
-- tactic: impact
-- source: cloudtrail
-- key: actor, account, bucket, hour
-- runbook: If the bucket keeps versions, they can be brought back. Needs a trail with S3 data events. The limit is 1000 per hour.
SELECT actor, recipient_account_id AS account,
       json_extract_scalar(request_parameters, '$.bucketName') AS bucket,
       cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id, max_by(source_ip_address, event_time) AS ip, arbitrary(user_identity.access_key_id) AS key_id,
       '["s3.amazonaws.com:DeleteObject"]' AS actions, count(*) AS count
FROM cloudtrail
WHERE event_source = 's3.amazonaws.com' AND event_name IN ('DeleteObject', 'DeleteObjects') AND ok
GROUP BY 1, 2, 3, 4
HAVING count(*) >= 1000
