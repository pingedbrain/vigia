-- title: Session opened on a machine
-- severity: medium
-- tactic: lateral-movement
-- source: cloudtrail
-- only: first-time
-- runbook: Ask the person. The history of Session Manager has what they did, if it is turned on.
WHERE ok
  AND ((event_source = 'ssm.amazonaws.com' AND event_name = 'StartSession')
       OR (event_source = 'ec2-instance-connect.amazonaws.com' AND event_name IN ('SendSSHPublicKey', 'SendSerialConsoleSSHPublicKey', 'OpenTunnel')))
