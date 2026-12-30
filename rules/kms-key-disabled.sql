-- title: Encryption key disabled or about to be deleted
-- severity: high
-- tactic: impact
-- source: cloudtrail
-- runbook: If it was not planned, cancel the deletion before the waiting period ends (7 to 30 days) or enable the key again. After that, the data is lost.
WHERE event_source = 'kms.amazonaws.com'
  AND event_name IN ('ScheduleKeyDeletion', 'DisableKey', 'DeleteImportedKeyMaterial')
  AND ok
