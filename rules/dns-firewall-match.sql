-- title: DNS Firewall matched a name
-- severity: high
-- source: dns
-- runbook: Look at what runs on that machine. BLOCK means that it got no answer, not that it is clean. One alert per machine, name and day.
SELECT coalesce(instance_id, srcaddr, '-') AS machine, query_name, firewall_rule_action AS action,
       coalesce(account_id, '-') AS account, coalesce(vpc_id, '-') AS vpc,
       cast(date(event_time) AS varchar) AS day, count(*) AS value
FROM dns
WHERE firewall_rule_action IN ('BLOCK', 'ALERT')
GROUP BY 1, 2, 3, 4, 5, 6
