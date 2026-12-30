-- title: Many secrets read in one hour
-- severity: high
-- tactic: credential-access
-- source: cloudtrail
-- key: actor, account, hour
-- runbook: Turn off the identity and change every secret that it read. A backup or a migration looks the same.
SELECT actor, recipient_account_id AS account,
       cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id, max_by(source_ip_address, event_time) AS ip, arbitrary(user_identity.access_key_id) AS key_id,
       '["secretsmanager.amazonaws.com:GetSecretValue"]' AS actions,
       count(DISTINCT json_extract_scalar(request_parameters, '$.secretId')) AS count
FROM cloudtrail
WHERE event_source = 'secretsmanager.amazonaws.com' AND event_name = 'GetSecretValue' AND ok
GROUP BY 1, 2, 3
HAVING count(DISTINCT json_extract_scalar(request_parameters, '$.secretId')) >= 10
