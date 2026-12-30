-- title: Resource shared through Resource Access Manager
-- severity: medium
-- tactic: exfiltration
-- source: cloudtrail
-- runbook: Check that the accounts in the share are yours.
WHERE event_source = 'ram.amazonaws.com'
  AND event_name IN ('CreateResourceShare', 'AssociateResourceShare')
  AND ok
  AND json_array_length(json_extract(request_parameters, '$.principals')) > 0
