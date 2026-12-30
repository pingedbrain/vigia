-- title: Credentials of a machine used from two places
-- severity: high
-- tactic: credential-access
-- source: cloudtrail
-- key: actor, account, machine, day
-- runbook: The credentials of a machine should only be used from it. Isolate the machine and revoke the sessions of its role.
SELECT actor, recipient_account_id AS account, regexp_extract(user_identity.arn, '/(i-[0-9a-zA-Z]{8,17})$', 1) AS machine,
       cast(date(event_time) AS varchar) AS day,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       max_by(event_id, event_time) AS event_id, max_by(source_ip_address, event_time) AS ip,
       json_format(cast(slice(array_agg(DISTINCT user_identity.access_key_id), 1, 20) AS json)) AS keys,
       json_format(cast(slice(array_agg(DISTINCT source_ip_address), 1, 20) AS json)) AS targets,
       count(DISTINCT source_ip_address) AS count
FROM cloudtrail
WHERE user_identity.type = 'AssumedRole'
  AND regexp_like(user_identity.arn, '/i-[0-9a-zA-Z]{8,17}$')
  -- Only public addresses: the private ones and the names of AWS services are the machine itself.
  AND regexp_like(source_ip_address, '^[0-9a-f.:]+$')
  AND NOT regexp_like(source_ip_address, '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|f[cd])')
GROUP BY 1, 2, 3, 4
HAVING count(DISTINCT source_ip_address) >= 2
