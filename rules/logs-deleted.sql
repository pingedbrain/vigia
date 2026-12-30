-- title: Network or DNS logs turned off
-- severity: high
-- tactic: defense-evasion
-- source: cloudtrail
-- runbook: Turn them on again. What the machines did after this moment is not recorded.
WHERE event_name IN ('DeleteFlowLogs', 'DeleteResolverQueryLogConfig', 'DisassociateResolverQueryLogConfig')
  AND ok
