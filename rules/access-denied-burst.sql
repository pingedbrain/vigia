-- title: Many access denied errors from one identity
-- severity: medium
-- tactic: discovery
-- source: cloudtrail
-- key: actor, account, hour
-- runbook: Usually a broken role or a new deploy. If it is a person or a key that tries many services, treat it as stolen. The limit is 20 per identity and hour; change it to fit your account.
SELECT actor, recipient_account_id AS account,
       cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id, max_by(source_ip_address, event_time) AS ip, arbitrary(user_identity.access_key_id) AS key_id,
       json_format(cast(slice(array_agg(DISTINCT event_source || ':' || event_name), 1, 20) AS json)) AS actions,
       count(*) AS count, count(*) AS failed
FROM cloudtrail
WHERE error_code LIKE '%AccessDenied%' OR error_code LIKE '%UnauthorizedOperation%'
GROUP BY 1, 2, 3
HAVING count(*) >= 20
