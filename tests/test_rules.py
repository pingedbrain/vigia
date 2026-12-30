"""Runs every rule in a local Trino, the engine behind Athena v3, against made-up logs, and the ones of CloudTrail
against the records of the attacks in tests/stratus too: each attack must give a signal. Needs Docker and Go, no AWS.

python3 tests/test_rules.py
"""
import datetime as dt
import json
import pathlib
import subprocess
import sys
import time

import events

IMAGE = "trinodb/trino:476"
NAME = "vigia-rules-test"
DAY = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
NOON = DAY.strftime("%Y-%m-%d 12:00:00")
CLOUDTRAIL = list(events.CASES)

DETAILS = """'{"instanceDetails": {"instanceId": "i-1"}}', '{}'"""

# source -> (columns, rows). Only the columns that the rules use.
TABLES = {
    "guardduty": ("id, event_time, type, title, account_id, aws_region, severity, resource, service", [
        f"('bad', timestamp '{NOON}', 'T', 'old title', '1', 'r', 5e0, {DETAILS})",
        f"('bad', timestamp '{NOON}' + interval '1' hour, 'T', 'new title', '1', 'r', 8e0, {DETAILS})",
        f"('mild', timestamp '{NOON}', 'T', 't', '1', 'r', 5e0, {DETAILS})"]),
    "dns": ("event_time, instance_id, srcaddr, account_id, vpc_id, query_name, rcode, firewall_rule_action", [
        f"(timestamp '{NOON}', 'i-blocked', '10.0.0.1', '1', 'v', 'bad.example.', 'NXDOMAIN', 'BLOCK')",
        f"(timestamp '{NOON}', 'i-blocked', '10.0.0.1', '1', 'v', 'bad.example.', 'NXDOMAIN', 'BLOCK')",
        *(f"(timestamp '{NOON}', 'i-loud', '10.0.0.2', '1', 'v', 'n{i}.example.', 'NXDOMAIN', NULL)" for i in range(200)),
        # One name many times is not many names.
        *(f"(timestamp '{NOON}', 'i-quiet', '10.0.0.3', '1', 'v', 'n{i % 199}.example.', 'NXDOMAIN', NULL)" for i in range(300))]),
    "s3access": ("event_time, bucket, remote_ip, requester, operation, http_status", [
        f"(timestamp '{NOON}', 'open', '192.0.2.1', NULL, 'REST.PUT.OBJECT', 200)",
        f"(timestamp '{NOON}', 'open', '192.0.2.1', NULL, 'REST.GET.OBJECT', 200)",
        f"(timestamp '{NOON}', 'closed', '192.0.2.1', NULL, 'REST.PUT.OBJECT', 403)",
        f"(timestamp '{NOON}', 'mine', '192.0.2.1', 'arn', 'REST.PUT.OBJECT', 200)",
        f"(timestamp '{NOON}', 'expired', NULL, NULL, 'REST.DELETE.OBJECT', 204)"]),
}
# rule -> (column, what it must return)
EXPECTED = {
    "guardduty-finding": ("title", ["new title"]),
    "guardduty-minor": ("id", ["mild"]),
    "dns-firewall-match": ("machine", ["i-blocked"]),
    "dns-unknown-names": ("machine", ["i-loud"]),
    "s3-anonymous-write": ("bucket", ["open"]),
}


def scalar(path):
    return f"json_extract_scalar(j, '$.{path}')"


def cloudtrail(rows, table="cloudtrail"):
    """In pieces: Trino takes a million characters per query."""
    selects = [select(rows[i:i + 500]) for i in range(0, len(rows), 500)]
    return [f"CREATE TABLE {table} AS " + selects[0], *(f"INSERT INTO {table} " + s for s in selects[1:])]


def select(rows):
    values = ",\n".join("(json '" + json.dumps(r).replace("'", "''") + "')" for r in rows)
    return f"""SELECT {scalar('eventID')} AS event_id,
  cast(from_iso8601_timestamp({scalar('eventTime')}) AT TIME ZONE 'UTC' AS timestamp(6)) AS event_time,
  {scalar('eventSource')} AS event_source, {scalar('eventName')} AS event_name, {scalar('awsRegion')} AS aws_region,
  {scalar('sourceIPAddress')} AS source_ip_address, {scalar('errorCode')} AS error_code, {scalar('eventType')} AS event_type,
  {scalar('recipientAccountId')} AS recipient_account_id,
  json_format(nullif(json_extract(j, '$.requestParameters'), json 'null')) AS request_parameters,
  json_format(nullif(json_extract(j, '$.responseElements'), json 'null')) AS response_elements,
  json_format(json_extract(j, '$.additionalEventData')) AS additional_event_data,
  'agent' AS user_agent,
  cast(row({scalar('userIdentity.type')}, {scalar('userIdentity.principalId')}, {scalar('userIdentity.arn')},
    {scalar('userIdentity.accessKeyId')}, {scalar('userIdentity.userName')}, {scalar('userIdentity.invokedBy')}, row(row({scalar('userIdentity.sessionContext.sessionIssuer.arn')})))
    AS row(type varchar, principal_id varchar, arn varchar, access_key_id varchar, user_name varchar, invoked_by varchar,
           session_context row(session_issuer row(arn varchar)))) AS user_identity
FROM (VALUES {values}) t(j)"""


def trino(statements):
    """Runs the statements and returns the rows of each one, and what went wrong."""
    script = "".join(f"SELECT {i} AS mark;\n{s};\n" for i, s in enumerate(statements))
    r = subprocess.run(["docker", "exec", "-i", NAME, "sh", "-c", "cat > /tmp/q.sql && trino --catalog memory --schema default "
                        "--output-format JSON --ignore-errors -f /tmp/q.sql"], input=script, text=True, capture_output=True)
    out = [[] for _ in statements]
    at = 0
    for line in r.stdout.splitlines():
        row = json.loads(line)
        if "mark" in row:
            at = row["mark"]
        else:
            out[at].append(row)
    if r.returncode not in (0, 1):  # 1: a query failed, and it is in stderr.
        sys.exit(f"the client of Trino stopped with {r.returncode} after {at + 1} of {len(statements)} queries: {r.stderr[-2000:]}")
    return out, "\n".join(x for x in r.stderr.splitlines() if not x.endswith((" row", " rows")))


def main():
    listed = subprocess.run(["go", "run", ".", "rules"], check=True, capture_output=True, text=True).stdout
    rules = {line.split()[0]: line.split()[3] for line in listed.splitlines()}
    assert set(rules) == set(CLOUDTRAIL) | set(EXPECTED), "a rule without a test"
    day = DAY.strftime("%Y-%m-%d")
    subprocess.run(["go", "build", "-o", "/tmp/vigia-under-test", "."], check=True)

    def query(rule, table, start, end):
        return subprocess.run(["/tmp/vigia-under-test", "test", "--print", "--table", f"default.{table}", "--from", start, "--to", end, rule],
                              check=True, capture_output=True, text=True).stdout

    queries = [query(rule, source, day, day) for rule, source in rules.items()]
    attacks = {f.stem.removeprefix("aws."): json.loads(f.read_text()) for f in sorted((pathlib.Path(__file__).parent / "stratus").glob("*.json"))}
    records = [e for log in attacks.values() for e in log]
    # By year: vigia test takes 366 days at most.
    years = sorted({e["eventTime"][:4] for e in records})
    checks = [(rule, year) for year in years for rule in CLOUDTRAIL]
    on_attacks = [query(rule, "stratus", f"{year}-01-01", f"{year}-12-31") for rule, year in checks]
    setup = cloudtrail(list(events.records(DAY.replace(hour=12, minute=0, second=0))))
    setup += cloudtrail(records, "stratus")
    for name, (columns, rows) in TABLES.items():
        setup.append(f"CREATE TABLE {name} AS SELECT * FROM (VALUES {', '.join(rows)}) t({columns})")

    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "--memory", "6g", "--network", "none", IMAGE],
                   check=True, capture_output=True)
    try:
        for _ in range(60):
            if trino(["SELECT 1"])[0][0]:
                break
            time.sleep(2)
        out, err = trino(setup + queries + on_attacks)
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    failed = " failed: " in err
    for rule, got in zip(rules, out[len(setup):]):
        column, want = EXPECTED.get(rule) or events.expected(rule)
        found = [row[column] for row in got]
        ok = sorted(found) == sorted(want)
        failed |= not ok
        print("ok  " if ok else "FAIL", rule, len(got), "" if ok else f"found {found}, not {want}")
    signals = {}
    for (rule, _), got in zip(checks, out[len(setup) + len(queries):]):
        for row in got:
            signals.setdefault(row["event_id"], set()).add(rule)
    seen = 0
    for name, log in attacks.items():
        by = sorted(set().union(*(signals.get(e["eventID"], set()) for e in log)))
        seen += bool(by)
        print("ok  " if by else "FAIL", "attack", name, by)
    print(f"{seen} of {len(attacks)} attacks seen")
    failed |= seen < len(attacks)
    if failed:
        print(err)
    sys.exit(failed)


if __name__ == "__main__":
    main()
