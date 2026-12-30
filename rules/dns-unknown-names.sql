-- title: A machine asks for many names that do not exist
-- severity: medium
-- tactic: command-and-control
-- source: dns
-- runbook: Malware that looks for its server does this, and so does a wrong search domain. Look at the names in the dns table. The limit is 200 names per machine and hour; change it to fit your network.
SELECT instance_id AS machine, srcaddr AS address, account_id AS account, cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       count(DISTINCT query_name) AS count
FROM dns
WHERE rcode = 'NXDOMAIN'
GROUP BY 1, 2, 3, 4
HAVING count(DISTINCT query_name) >= 200
