-- title: Many failed logins to the console
-- severity: medium
-- tactic: credential-access
-- source: cloudtrail
-- key: ip, account, hour
-- runbook: If one of them worked after the failures, treat the user as stolen.
SELECT source_ip_address AS ip, recipient_account_id AS account,
       cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id, count(*) AS count, count(*) AS failed
FROM cloudtrail
WHERE event_name = 'ConsoleLogin' AND json_extract_scalar(response_elements, '$.ConsoleLogin') = 'Failure'
GROUP BY 1, 2, 3
HAVING count(*) >= 5
