-- title: GuardDuty finding of high severity
-- severity: high
-- source: guardduty
-- key: id
-- runbook: Open the finding in GuardDuty and follow its own advice. One alert per finding: GuardDuty updates the same one while the activity goes on.
SELECT id, max_by(type, event_time) AS type, max_by(title, event_time) AS title,
       coalesce(max_by(account_id, event_time), '-') AS account, coalesce(max_by(aws_region, event_time), '-') AS region,
       cast(max(severity) AS varchar) AS severity
FROM guardduty
GROUP BY id
HAVING max(severity) >= 7
