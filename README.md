# vigia

Watches the AWS logs that [floe](https://github.com/pingedbrain/floe) keeps in Iceberg, and tells you about an attack as
one story, not as eighty alerts. It runs in your own account.

> **Pre-release (0.1.0).** It ran in AWS for a short test, not for weeks. Read the [limits](#limits) before you depend on it.

An intruder who takes two weeks and eight identities leaves a trail of small alerts, each one easy to ignore. vigia joins
them by who was behind, follows temporary credentials back to who asked for them, and sends one message when it adds up:

```text
Case dc5f6445: 5 tactics, 3 identities, 2 accounts in 1 day
Score 275 (a case is told at 100). From 2026-12-30 20:35 to 2026-12-30 21:31 UTC.

WHO
  user/dev in 555555555555, from 203.0.113.99
  role/far in 666666666666, from 203.0.113.150
    its credentials came from: AssumeRole by role/near; AssumeRole by user/dev
  user/support in 666666666666, from 203.0.113.200

WHAT HAPPENED
  20:35:01  discovery: Identity asked who it is, for the first time. GetCallerIdentity by user/dev
  20:50:01  persistence: New IAM user. CreateUser by role/far on support
  20:51:01  privilege-escalation: Administrator permissions granted. AttachUserPolicy by role/far on support
  20:52:01  persistence: New IAM access key. CreateAccessKey by role/far on support
  21:30:37  credential-access: Secret read by an identity that never did it. GetSecretValue by user/support on prod/payments
  21:31:37  defense-evasion: CloudTrail trail stopped or deleted. StopLogging by user/support on main

DO FIRST
  1. Turn off the key AKIA...: aws iam update-access-key --access-key-id AKIA... --status Inactive --user-name dev
  2. ...
```

That is a message from the test in AWS, with made-up events, shortened. Three addresses and two accounts: only the chain of
credentials ties them. The real one has the id of the CloudTrail event on every line, so you can check it.

## How it works

1. **A rule leaves a signal, not an alert.** There are 50, in SQL, each with a severity and an ATT&CK tactic.
2. **What is usual counts for little.** vigia remembers what each identity did and from where, starting with the last 30 days.
   The same signal is worth a fifth when that identity has been doing it for more than a week.
3. **Signals become a case** when they share an identity, a key, the origin of the credentials, a machine, something that
   one made and another used, or an address that is new. For up to 30 days. An address that many identities use ties nothing.
4. **The score counts different rules and tactics**, not repetitions: the same rule sixty times counts once.
5. **One message per case**, at 100 points, and another only when it grows. Text that comes from the log is cleaned, because
   whoever attacks you can write in it.

One Lambda in Go, a schedule, Athena, DynamoDB and SNS. No servers, no screens, no AI.

## Look at your past first

`hunt` replays up to 31 days of a table and prints the cases. It saves nothing and tells nobody:

```bash
vigia hunt --tables cloudtrail=floe.cloudtrail --workgroup my-workgroup --from 2026-12-01 --to 2026-12-31
```

## What was measured

| Check | Result |
|---|---|
| Records of 36 real attack techniques, from [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | A signal for all 36. The rules were written with those files at hand, so this shows that they work, not that they catch what nobody thought of. CI repeats it |
| The [intrusion that Elastic described](https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion) (16 days, 4 accounts, 8 identities), made again by us from the article, inside six weeks of made-up normal work | One case, with the 8 identities and nobody else |
| Eight days of December of a real development account, 126,556 events | 2 cases told. Both were legitimate work: an administrator who deleted trails and bucket protections in a test, and a deploy pipeline |
| An attack in two parts, live in AWS | One message, and one update when it went on. No repeats |
| Athena, small tables | 13 queries and about 0.14 GB billed for the first run, 0.1 GB for one with new logs, 0.01 GB for one without |

## Rules

`vigia rules` lists them. A rule can be only a condition, and all of those run in one query:

```sql
-- title: New IAM user
-- severity: medium
-- tactic: persistence
-- source: cloudtrail
-- runbook: Check that a person or a system of yours needs it.
WHERE event_name = 'CreateUser' AND event_source = 'iam.amazonaws.com' AND ok
```

- `ok` is a call that did not fail, and `actor` is the identity: the role, not the session.
- `-- only: first-time` keeps the signal only when it is new for that identity.
- A rule that counts is a whole query. Look at `rules/secrets-many.sql`.
- `source` is one of floe's: `cloudtrail`, `guardduty`, `vpcflow`, `alb`, `waf`, `dns` or `s3access`. The rules run only for
  the sources that you have. vigia puts in the days, so a rule has no dates.
- Try yours on the past: `vigia test --table floe.cloudtrail --from 2026-12-01 --to 2026-12-31 my-rule.sql`

## Install

You need the tables of floe 0.5 or later, partitioned by day, which is the default.

```hcl
tables            = { cloudtrail = "floe.cloudtrail", guardduty = "floe_guardduty.guardduty" }
warehouse_buckets = ["<warehouse_bucket output of each floe stack>"]
emails            = ["you@example.com"]
rules_dir         = "./my-rules" # optional
mute              = [{ rule = "access-key-created", identity = "arn:aws:iam::*:role/terraform" }] # optional
lambda_zip_path   = "vigia-v0.1.0-lambda-arm64.zip"
```

```bash
git clone --branch v0.1.0 https://github.com/pingedbrain/vigia
cd vigia/deploy/terraform
gh release download v0.1.0 -R pingedbrain/vigia -p '*lambda-arm64.zip'
terraform init && terraform apply
```

`make zip` builds the same zip, and `go install github.com/pingedbrain/vigia@v0.1.0` the command.

The first run looks at the last 7 days. After that, `vigia cases --state vigia-state` lists the cases, also the ones with few
points; `vigia case` shows one, and `vigia close` ends it.

Two alarms are normal at the start. `stopped` goes on until the first run. `failed` stays on while one of the `tables` does
not exist: floe makes it with the first log that arrives.

## Limits

- **Not real time.** A case takes what AWS takes to deliver the log, plus up to an hour (`every_minutes`).
- **It has not run for weeks, nor with big tables.** While logs keep coming, every run reads the whole day again, though only
  the columns that the rules use. Athena charges for that.
- **It does not know your account on day one.** With less than a month of logs, more things look new. An identity that comes
  from another address each time, like a pipeline, looks new until vigia has seen 20 of them: use `mute`.
- **It can join too much or too little.** An intruder who changes address, key and identity at once, with nothing in between
  in the logs, is two cases.
- **It only sees what the logs have.** A trail of one region or one account cuts the thread. Reads of objects are not in
  CloudTrail unless you turn data events on.
- Events older than 7 days when they arrive, like the ones that `floe backfill` loads, are not checked. Use `vigia hunt`.
- It answers to nothing by itself: it tells you what to do first.

Apache-2.0. The records in `tests/stratus` are from Stratus Red Team, by Datadog, also Apache-2.0.
