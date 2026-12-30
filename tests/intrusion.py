"""The intrusion that Elastic wrote about, made again: 16 days, 4 accounts, 8 identities, one address.

https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion

The steps, their order and the time between them are the ones of that article. The names, the accounts and the
addresses are made up. Before and around it there are six weeks of normal work from the same identities and from
others: it must not end in the case.
"""
import datetime as dt
import json
import random
import uuid

ATTACKER = "203.0.113.77"
ACCOUNTS = ["111111111111", "222222222222", "333333333333", "444444444444"]
OFFICE = "198.51.100.10"
random.seed(7)


def event(when, account, who, name, source, ip, request=None, response=None, error=None, key=None, read_only=True):
    """who: "user/ana", "role/app/i-0123" (role and session)."""
    kind, first, *rest = who.split("/")
    if kind == "user":
        identity = {"type": "IAMUser", "principalId": "AIDA" + first.upper(), "arn": f"arn:aws:iam::{account}:user/{first}",
                    "accountId": account, "accessKeyId": key or key_of(account, who), "userName": first}
    else:
        identity = {"type": "AssumedRole", "principalId": f"AROA{first.upper()}:{rest[0]}",
                    "arn": f"arn:aws:sts::{account}:assumed-role/{first}/{rest[0]}", "accountId": account,
                    "accessKeyId": key or key_of(account, who),
                    "sessionContext": {"sessionIssuer": {"type": "Role", "principalId": "AROA" + first.upper(),
                                                         "arn": f"arn:aws:iam::{account}:role/{first}",
                                                         "accountId": account, "userName": first},
                                       "attributes": {"creationDate": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                      "mfaAuthenticated": "false"}}}
    e = {"eventVersion": "1.10", "userIdentity": identity, "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "eventSource": f"{source}.amazonaws.com", "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip,
         "userAgent": "aws-cli/2.17.0", "requestParameters": request, "responseElements": response,
         "requestID": str(uuid.UUID(int=random.getrandbits(128))), "eventID": str(uuid.UUID(int=random.getrandbits(128))),
         "readOnly": read_only, "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": account,
         "eventCategory": "Management"}
    if error:
        e["errorCode"] = error
    return e


def key_of(account, who):
    prefix = "AKIA" if who.startswith("user/") else "ASIA"
    return prefix + "".join(random.Random(account + who).choices("ABCDEFGHJKLMNPQRSTUVWXYZ234567", k=16))


def intrusion():
    a, b, c, d = ACCOUNTS
    t = dt.datetime(2026, 9, 30, 9, 12, tzinfo=dt.timezone.utc)
    at = lambda **k: t + dt.timedelta(**k)
    out = []
    whoami = lambda when, account, user: out.append(event(when, account, f"user/{user}", "GetCallerIdentity", "sts", ATTACKER))
    app, nonprod, box = "role/app-role/i-0a11111111111111a", "role/nonprod-role/i-0b22222222222222b", "role/container-role/i-0c33333333333333c"
    secret = lambda when, account, who, name: out.append(
        event(when, account, who, "GetSecretValue", "secretsmanager", ATTACKER, {"secretId": name}))
    # 30 September: it tries the keys, and reads what the stolen role of a machine can read.
    whoami(at(), a, "email-svc-user")
    whoami(at(minutes=20), b, "cert-renew-user")
    whoami(at(minutes=51), c, "logship-user-1")
    whoami(at(minutes=51), c, "logship-user-2")
    for m in (4, 9):
        out.append(event(at(minutes=m), a, "user/email-svc-user", "GetSessionToken", "sts", ATTACKER,
                         response={"credentials": {"accessKeyId": "ASIAEMAILSVC0000000" + str(m), "expiration": "x"}}))
    for account, user in ((a, "email-svc-user"), (b, "cert-renew-user"), (c, "logship-user-1")):
        whoami(at(minutes=58), account, user)
    secret(at(hours=1), a, app, "prod/db")
    read = lambda when, n: out.append(event(when, a, app, "DescribeInstanceAttribute", "ec2", ATTACKER,
                                            {"attribute": "userData", "instanceId": f"i-0{n:016x}"}))
    read(at(hours=4, minutes=18), 1)
    for n in range(56):
        read(at(hours=7, minutes=10), n)
    # 1 October
    for account, user in ((a, "email-svc-user"), (b, "cert-renew-user"), (c, "logship-user-1"), (c, "logship-user-2")):
        whoami(at(days=1), account, user)
    secret(at(days=1, hours=1), a, app, "prod/api")
    read(at(days=1, hours=1, minutes=5), 2)
    secret(at(days=1, hours=4, minutes=10), b, nonprod, "nonprod/db")
    secret(at(days=1, hours=4, minutes=14), b, nonprod, "nonprod/api")
    # 2 October
    out.append(event(at(days=2), d, box, "GetParameter", "ssm", ATTACKER, {"name": "/app/token", "withDecryption": True}))
    out.append(event(at(days=2, seconds=29), d, box, "SendCommand", "ssm", ATTACKER,
                     {"documentName": "AWS-RunShellScript", "instanceIds": ["i-0c33333333333333c"]}, read_only=False))
    # 16 October: it comes back after 14 days.
    out.append(event(at(days=16), a, "user/named-user", "GetSessionToken", "sts", ATTACKER,
                     response={"credentials": {"accessKeyId": "ASIANAMEDUSER0000001", "expiration": "x"}}))
    whoami(at(days=16, minutes=3), c, "logship-user-1")
    whoami(at(days=16, minutes=4), c, "logship-user-2")
    return out


def normal_work(first=dt.date(2026, 9, 1), days=46):
    """What an ordinary company does: people in an office, a pipeline that deploys, machines and functions."""
    a, b, c, d = ACCOUNTS
    out = []
    for n in range(days):
        day = dt.datetime.combine(first + dt.timedelta(days=n), dt.time(0), dt.timezone.utc)
        at = lambda hour: day + dt.timedelta(hours=hour, seconds=random.randrange(3000))
        # Users of systems, each from its own server, that do one thing.
        for account, user, name, source, ip in ((a, "email-svc-user", "SendEmail", "ses", "198.51.100.21"),
                                                (b, "cert-renew-user", "ChangeResourceRecordSets", "route53", "198.51.100.22"),
                                                (c, "logship-user-1", "PutLogEvents", "logs", "198.51.100.23"),
                                                (c, "logship-user-2", "PutLogEvents", "logs", "198.51.100.24")):
            out += [event(at(h), account, f"user/{user}", name, source, ip) for h in (3, 9, 15, 21)]
        # Machines that work from inside.
        for account, who in ((a, "role/app-role/i-0a11111111111111a"), (b, "role/nonprod-role/i-0b22222222222222b"),
                             (d, "role/container-role/i-0c33333333333333c")):
            out += [event(at(h), account, who, "DescribeInstances", "ec2", "10.0.1.5") for h in range(0, 24, 4)]
        # Functions that read their secret all day.
        out += [event(at(h), a, "role/billing-function/billing", "GetSecretValue", "secretsmanager", "10.0.2.9",
                      {"secretId": "billing"}) for h in range(24)]
        if (first + dt.timedelta(days=n)).weekday() < 5:
            # People in the office, behind one address, that ask who they are when they start.
            for user in ("ana", "bruno", "carla", "named-user"):
                for account in (a, b):
                    out.append(event(at(12), account, f"user/{user}", "GetCallerIdentity", "sts", OFFICE))
                    out.append(event(at(13), account, f"user/{user}", "DescribeInstances", "ec2", OFFICE))
            # A pipeline, each time from another address, that creates roles and changes functions.
            ip = f"192.0.2.{random.randrange(1, 250)}"
            for account in (a, b, c):
                ci = f"role/deploy/run-{n}"
                out.append(event(at(14), account, ci, "UpdateFunctionCode20150331v2", "lambda", ip, {"functionName": "api"}, read_only=False))
                if n % 7 in (1, 3):
                    out.append(event(at(14), account, ci, "CreateRole", "iam", ip,
                                     {"roleName": f"svc-{n}", "assumeRolePolicyDocument": '{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'},
                                     {"role": {"arn": f"arn:aws:iam::{account}:role/svc-{n}"}}, read_only=False))
                    out.append(event(at(14), account, ci, "GetSecretValue", "secretsmanager", ip, {"secretId": "deploy"}))
            # An administrator that makes a user or a key now and then.
            if n % 9 == 0:
                out.append(event(at(16), a, "user/ana", "CreateUser", "iam", OFFICE, {"userName": f"new-{n}"},
                                 {"user": {"arn": f"arn:aws:iam::{a}:user/new-{n}"}}, read_only=False))
                out.append(event(at(16), a, "user/ana", "CreateAccessKey", "iam", OFFICE, {"userName": f"new-{n}"},
                                 {"accessKey": {"accessKeyId": key_of(a, f"user/new-{n}"), "userName": f"new-{n}"}}, read_only=False))
    return out


if __name__ == "__main__":
    for e in intrusion() + normal_work():
        print(json.dumps(e))
