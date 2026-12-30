-- title: A machine asks for many names that do not exist
-- severity: medium
-- source: dns
-- runbook: Malware that looks for its server does this, and so does a wrong search domain. Look at the names in the dns table. The limit is 200 names per machine and hour; change it to fit your network.
SELECT coalesce(instance_id, srcaddr, '-') AS machine, coalesce(account_id, '-') AS account,
       coalesce(vpc_id, '-') AS vpc, cast(date_trunc('hour', event_time) AS varchar) AS hour,
       count(DISTINCT query_name) AS value
FROM dns
WHERE rcode = 'NXDOMAIN'
GROUP BY 1, 2, 3, 4
HAVING count(DISTINCT query_name) >= 200
