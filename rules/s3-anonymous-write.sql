-- title: Object written or deleted without credentials
-- severity: critical
-- source: s3access
-- runbook: Anybody on the internet can write to this bucket. Turn Block Public Access on, then check what was written. One alert per bucket, address and hour.
SELECT bucket, coalesce(remote_ip, '-') AS source_ip, operation,
       cast(date_trunc('hour', event_time) AS varchar) AS hour, count(*) AS value
FROM s3access
WHERE requester IS NULL AND remote_ip IS NOT NULL
  AND operation IN ('REST.PUT.OBJECT', 'REST.POST.OBJECT', 'REST.DELETE.OBJECT', 'REST.POST.MULTI_OBJECT_DELETE')
  AND http_status BETWEEN 200 AND 299
GROUP BY 1, 2, 3, 4
