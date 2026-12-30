-- title: Object written or deleted without credentials
-- severity: critical
-- tactic: impact
-- source: s3access
-- runbook: Anybody on the internet can write to this bucket. Turn Block Public Access on, then check what was written.
SELECT bucket, remote_ip AS ip, operation, cast(date_trunc('hour', event_time) AS varchar) AS hour,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last, count(*) AS count
FROM s3access
WHERE requester IS NULL AND remote_ip IS NOT NULL
  AND operation IN ('REST.PUT.OBJECT', 'REST.POST.OBJECT', 'REST.DELETE.OBJECT', 'REST.POST.MULTI_OBJECT_DELETE')
  AND http_status BETWEEN 200 AND 299
GROUP BY 1, 2, 3, 4
