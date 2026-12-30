-- title: Security service turned off
-- severity: high
-- tactic: defense-evasion
-- source: cloudtrail
-- runbook: Check who asked for it, and turn it on again.
WHERE event_name IN ('DisableSecurityHub', 'StopConfigurationRecorder', 'DeleteConfigurationRecorder', 'DeleteDeliveryChannel',
                     'DisableMacie', 'DeleteAnalyzer', 'DisableAWSServiceAccess', 'DeleteWebACL')
  AND ok
