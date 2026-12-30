-- title: MFA taken away or made weaker
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: Confirm with the person. If nobody asked for it, treat the user as stolen.
WHERE event_name IN ('DeactivateMFADevice', 'DeleteVirtualMFADevice', 'UpdateMfaDeviceManagementForDirectory')
  AND ok
