-- title: Several users checked from one address
-- severity: high
-- tactic: discovery
-- source: cloudtrail
-- key: ip, day
-- runbook: Somebody is trying a list of keys. Turn off the keys of all these users.
SELECT source_ip_address AS ip, cast(date(event_time) AS varchar) AS day,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id,
       json_format(cast(slice(array_agg(DISTINCT user_identity.access_key_id), 1, 20) AS json)) AS keys,
       json_format(cast(slice(array_agg(DISTINCT actor), 1, 20) AS json)) AS targets,
       count(DISTINCT actor) AS count
FROM cloudtrail
WHERE event_source = 'sts.amazonaws.com' AND event_name = 'GetCallerIdentity' AND user_identity.type = 'IAMUser'
GROUP BY 1, 2
HAVING count(DISTINCT actor) >= 3
