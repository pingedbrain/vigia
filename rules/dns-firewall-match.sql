-- title: DNS Firewall matched a name
-- severity: high
-- tactic: command-and-control
-- source: dns
-- runbook: Look at what runs on that machine. BLOCK means that it got no answer, not that it is clean.
SELECT instance_id AS machine, srcaddr AS address, query_name, firewall_rule_action AS action, account_id AS account,
       cast(date(event_time) AS varchar) AS day,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last, count(*) AS count
FROM dns
WHERE firewall_rule_action IN ('BLOCK', 'ALERT')
GROUP BY 1, 2, 3, 4, 5, 6
