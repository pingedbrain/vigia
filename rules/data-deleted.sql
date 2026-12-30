-- title: Database, backup or snapshot deleted
-- severity: medium
-- tactic: impact
-- source: cloudtrail
-- only: first-time
-- runbook: Check that it was planned, and look for what else the same identity deleted.
WHERE event_name IN ('DeleteDBInstance', 'DeleteDBCluster', 'DeleteDBSnapshot', 'DeleteDBClusterSnapshot', 'DeleteBackupVault',
                     'DeleteRecoveryPoint', 'DeleteSnapshot')
  AND ok
