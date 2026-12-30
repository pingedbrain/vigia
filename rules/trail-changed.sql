-- title: What CloudTrail records was changed
-- severity: high
-- tactic: defense-evasion
-- source: cloudtrail
-- runbook: Compare the trail with the one that you expect: with fewer events recorded, some of this story can be missing.
WHERE event_source = 'cloudtrail.amazonaws.com'
  AND event_name IN ('UpdateTrail', 'PutEventSelectors')
  AND ok
