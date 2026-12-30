-- title: GuardDuty turned off
-- severity: critical
-- tactic: defense-evasion
-- source: cloudtrail
-- runbook: Turn it on again and review what the same identity did before and after.
WHERE event_source = 'guardduty.amazonaws.com'
  AND ok
  AND (event_name IN ('DeleteDetector', 'StopMonitoringMembers', 'DisassociateMembers', 'DeleteMembers',
                      'DisassociateFromAdministratorAccount', 'DisassociateFromMasterAccount')
       OR (event_name = 'UpdateDetector' AND json_extract_scalar(request_parameters, '$.enable') = 'false'))
