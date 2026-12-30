-- title: Start scripts of many machines read
-- severity: high
-- tactic: credential-access
-- source: cloudtrail
-- key: actor, account, hour
-- runbook: Somebody is looking for passwords in them. Change the ones that are there.
SELECT actor, recipient_account_id AS account,
       cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id, max_by(source_ip_address, event_time) AS ip, arbitrary(user_identity.access_key_id) AS key_id,
       '["ec2.amazonaws.com:DescribeInstanceAttribute"]' AS actions,
       count(DISTINCT json_extract_scalar(request_parameters, '$.instanceId')) AS count
FROM cloudtrail
WHERE event_source = 'ec2.amazonaws.com' AND event_name = 'DescribeInstanceAttribute'
  AND json_extract_scalar(request_parameters, '$.attribute') = 'userData'
GROUP BY 1, 2, 3
HAVING count(DISTINCT json_extract_scalar(request_parameters, '$.instanceId')) >= 10
