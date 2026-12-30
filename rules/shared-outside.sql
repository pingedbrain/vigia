-- title: Disk, image or database shared with another account
-- severity: high
-- tactic: exfiltration
-- source: cloudtrail
-- runbook: Take the permission out if the account is not yours. If it is, what was shared may have been copied already.
WHERE event_name IN ('ModifyImageAttribute', 'ModifySnapshotAttribute', 'ModifyDBSnapshotAttribute', 'ModifyDBClusterSnapshotAttribute')
  AND ok
  AND (json_extract(request_parameters, '$.launchPermission.add') IS NOT NULL
       OR json_extract(request_parameters, '$.createVolumePermission.add') IS NOT NULL
       OR json_array_length(json_extract(request_parameters, '$.valuesToAdd')) > 0)
