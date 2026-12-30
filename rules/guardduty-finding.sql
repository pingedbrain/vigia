-- title: GuardDuty finding of high severity
-- severity: critical
-- tactic: execution
-- source: guardduty
-- key: id
-- runbook: Open the finding in GuardDuty and follow its own advice.
SELECT id, max_by(title, event_time) AS title, max_by(account_id, event_time) AS account,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       max_by(json_extract_scalar(resource, '$.instanceDetails.instanceId'), event_time) AS machine,
       max_by(json_extract_scalar(resource, '$.accessKeyDetails.accessKeyId'), event_time) AS key_id,
       max_by(json_extract_scalar(service, '$.action.awsApiCallAction.remoteIpDetails.ipAddressV4'), event_time) AS ip
FROM guardduty
GROUP BY id
HAVING max(severity) >= 7
