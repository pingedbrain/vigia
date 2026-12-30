-- title: CloudTrail trail stopped or deleted
-- severity: critical
-- tactic: defense-evasion
-- source: cloudtrail
-- runbook: Start the trail again. From this moment floe may stop receiving logs, so look at what was happening just before.
WHERE event_source = 'cloudtrail.amazonaws.com'
  AND event_name IN ('StopLogging', 'DeleteTrail', 'DeleteEventDataStore', 'StopEventDataStoreIngestion')
  AND ok
