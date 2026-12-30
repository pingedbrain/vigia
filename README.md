# vigia

Detection rules in SQL over the tables that [floe](https://github.com/pingedbrain/floe) keeps in Iceberg. Each finding is
told once, by SNS, from your own AWS account.

> **Pre-release (0.1.0).** It ran in AWS for an hour, not for days. Read the [limits](#limits) before you depend on it.

- **A rule is a SQL query.** Every row it returns is a finding. It can count over an hour or a day.
- **Logs that arrive late are not missed.** Every run looks at which days of the table have new rows, up to 7 days back,
  and checks those days whole.
- **Each finding is told once.** vigia remembers them in DynamoDB. If a run stops between telling and writing it down, that
  finding is told twice, never zero times.
- **Quiet is not the same as broken.** There is an alarm for a rule that fails, and another for a vigia that does not run.
- One Lambda in Go, a schedule, Athena, DynamoDB and SNS. No servers, no screens.

## Rules

`vigia rules` lists the 14 that it comes with: root activity, console login without MFA, a trail or GuardDuty turned off, new
access keys, administrator permissions, public buckets, open ports, KMS keys about to go, bursts of denied access, GuardDuty
findings of high severity, DNS Firewall matches, machines that ask for names that do not exist, and objects written without
credentials. The rules run only for the sources that you have.

```sql
-- title: Root user activity
-- severity: critical
-- source: cloudtrail
-- runbook: Ask the account owner. If nobody did it, reset the root password.
SELECT recipient_account_id AS account, source_ip_address AS source_ip,
       cast(date_trunc('hour', event_time) AS varchar) AS hour, count(*) AS value
FROM cloudtrail
WHERE user_identity.type = 'Root' AND user_identity.invoked_by IS NULL
GROUP BY 1, 2, 3
```

- `source` is one of floe's: `cloudtrail`, `guardduty`, `vpcflow`, `alb`, `waf`, `dns` or `s3access`. Read it by that name.
  vigia puts in the days, so the rule has no dates. A window of time cannot go across midnight UTC.
- Two rows are the same finding when all their columns are, except `value`. With `-- key: id`, only `id` counts.
- Try it on the past before you turn it on. It tells nobody:

  ```bash
  vigia test --table floe.cloudtrail --workgroup vigia-rules --from 2026-12-01 --to 2026-12-31 my-rule.sql
  ```

## Install

You need the tables of floe 0.5 or later, partitioned by day, which is the default.

```hcl
tables            = { cloudtrail = "floe.cloudtrail", guardduty = "floe_guardduty.guardduty" }
warehouse_buckets = ["<warehouse_bucket output of each floe stack>"]
emails            = ["you@example.com"]
rules_dir         = "./my-rules" # optional
lambda_zip_path   = "vigia-v0.1.0-lambda-arm64.zip"
```

```bash
git clone --branch v0.1.0 https://github.com/pingedbrain/vigia
cd vigia/deploy/terraform
gh release download v0.1.0 -R pingedbrain/vigia -p '*lambda-arm64.zip'
terraform init && terraform apply
```

`make zip` builds the same zip, and `go install github.com/pingedbrain/vigia@v0.1.0` the command.

The first run checks the last 7 days, and tells what it finds in them. Each rule sends one message per run.

Two alarms are normal at the start. `stopped` goes on until the first run. `failed` stays on while one of the `tables` does
not exist: floe makes it with the first log that arrives.

## Limits

- **Not real time.** A finding takes what AWS takes to deliver the log, plus up to an hour (`every_minutes`).
- Events older than 7 days when they arrive, like the ones that `floe backfill` loads, are not checked. Use `vigia test` for those.
- **Athena charges for 10 MB at least per query.** With all the rules and a run every hour that is about USD 0.60 a month,
  calculated and not measured. Big tables cost more: while logs keep coming, every run reads the whole day again, though
  only the columns that the rule uses.
- **Tried in AWS on 30 Dec 2026** for an hour, with real DNS and WAF logs and made-up CloudTrail events: each finding was
  told once, one that arrived three days late included. It has not run for days, nor with big tables.
- It does not keep cases, group alerts or answer to them.
- A rule that finds more than 5,000 things fails: it is too wide.

Apache-2.0.
