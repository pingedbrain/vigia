"""CloudTrail events for the tests of the rules. `hit` must raise the rule, `miss` must not.

Shapes come from the AWS docs where they show one. ModifySecurityGroupRules, the ACL grants and the
GuardDuty calls are built from the API reference: we have not seen a real record of those. For the attacks
that Stratus Red Team makes there are real ones, in tests/stratus.
"""
import datetime as dt
import json

ACCOUNT = "123456789012"
USER = {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/demo", "accountId": ACCOUNT, "userName": "demo"}
ROOT = {"type": "Root", "arn": f"arn:aws:iam::{ACCOUNT}:root", "accountId": ACCOUNT}
SSO = {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/sso/demo", "accountId": ACCOUNT}


def role(name, session):
    return {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{name}/{session}", "accountId": ACCOUNT,
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{name}"}}}


def ev(service, name, params=None, **more):
    return {"eventSource": f"{service}.amazonaws.com", "eventName": name, "requestParameters": params, **more}


def login(who, mfa, result="Success"):
    return ev("signin", "ConsoleLogin", userIdentity=who, eventType="AwsConsoleSignIn",
              responseElements={"ConsoleLogin": result}, additionalEventData={"MFAUsed": mfa, "MobileVersion": "No"})


def policy(statement, name="PutRolePolicy"):
    return ev("iam", name, {"roleName": "demo", "policyName": "p",
                            "policyDocument": json.dumps({"Version": "2012-10-17", "Statement": statement}, indent=2)})


def bucket(statement):
    return ev("s3", "PutBucketPolicy", {"bucketName": "demo", "bucketPolicy": {"Statement": statement}, "policy": ""})


def block(value):
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return ev("s3", "PutBucketPublicAccessBlock", {
        "bucketName": "demo", "publicAccessBlock": "",
        "PublicAccessBlockConfiguration": {"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/", **dict.fromkeys(keys, value)}})


def port(first, last, cidr="0.0.0.0/0", extra=(), name="AuthorizeSecurityGroupIngress"):
    v6 = ":" in cidr
    item = {"ipProtocol": "tcp", "fromPort": first, "toPort": last, "groups": {}, "prefixListIds": {},
            "ipRanges": {} if v6 else {"items": [{"cidrIp": cidr}]},
            "ipv6Ranges": {"items": [{"cidrIpv6": cidr}]} if v6 else {}}
    return ev("ec2", name, {"groupId": "sg-demo", "ipPermissions": {"items": [item, *extra]}})


ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
GET = {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}
PUBLIC = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::demo/*"}
TLS = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::demo/*",
       "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
DENIED = {"errorCode": "AccessDenied", "errorMessage": "Access Denied"}
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
SSH = port(22, 22)["requestParameters"]["ipPermissions"]["items"][0]
GRANT = {"bucketName": "demo", "acl": "", "AccessControlPolicy": {"AccessControlList": {"Grant": [
    {"Grantee": {"xsi:type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}}}

def trust(principal, name="UpdateAssumeRolePolicy"):
    document = json.dumps({"Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})
    return ev("iam", name, {"roleName": "demo", "assumeRolePolicyDocument" if name == "CreateRole" else "policyDocument": document})


def user(name, key):
    return {**USER, "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "userName": name, "accessKeyId": key}


def many(n, make):
    return [make(i) for i in range(n)]


def secret(i, who):
    return ev("secretsmanager", "GetSecretValue", {"secretId": f"s{i}"}, userIdentity=role(who, "s"))


def script(i, who):
    return ev("ec2", "DescribeInstanceAttribute", {"attribute": "userData", "instanceId": f"i-{i}"}, userIdentity=role(who, "s"))


def machine(name, *ips):
    return [ev("s3", "ListBuckets", userIdentity=role("machine", name), sourceIPAddress=ip) for ip in ips]


def denied(name, params=None, service="ec2"):
    return ev(service, name, params, errorCode="Client.UnauthorizedOperation")


# rule -> (hits, misses). Every hit is one signal, except the rules in GROUPED.
CASES = {
    "root-usage": (
        [ev("s3", "ListBuckets", userIdentity=ROOT)],
        [ev("kms", "GenerateDataKey", userIdentity={**ROOT, "invokedBy": "s3.amazonaws.com"}),
         ev("kms", "RotateKey", userIdentity=ROOT, eventType="AwsServiceEvent")]),
    "console-login-without-mfa": (
        [login(USER, "No")],
        [login(USER, "Yes"), login(USER, "YES"), login(USER, "No", "Failure"), login(SSO, "No")]),
    "trail-tampering": (
        [ev("cloudtrail", "StopLogging", {"name": "demo"}), ev("cloudtrail", "DeleteTrail", {"name": "demo"})],
        [ev("cloudtrail", "StopLogging", {"name": "demo"}, **DENIED), ev("cloudtrail", "StartLogging", {"name": "demo"})]),
    "access-key-created": (
        [ev("iam", "CreateAccessKey", {"userName": "demo"}, responseElements={"accessKey": {"userName": "demo", "status": "Active"}}),
         ev("iam", "CreateAccessKey", None)],
        [ev("iam", "CreateAccessKey", {"userName": "demo"}, **DENIED), ev("iam", "ListAccessKeys", {"userName": "demo"})]),
    "admin-policy": (
        [ev("iam", "AttachRolePolicy", {"roleName": "demo", "policyArn": ADMIN}),
         policy(ALL), policy([GET, {**ALL, "Action": ["s3:*", "*"], "Resource": ["*"]}], "CreatePolicy")],
        [ev("iam", "AttachRolePolicy", {"roleName": "demo", "policyArn": ADMIN.replace("Administrator", "ReadOnly")}),
         ev("iam", "DetachRolePolicy", {"roleName": "demo", "policyArn": ADMIN}),
         policy({**ALL, "Effect": "Deny"}), policy([GET]), policy({**ALL, "Action": "s3:*"}),
         policy({**ALL, "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}),
         ev("iam", "PutRolePolicy", {"roleName": "demo", "policyDocument": "not json"})]),
    "public-bucket": (
        [bucket([TLS, PUBLIC]), bucket({**PUBLIC, "Principal": {"AWS": ["*"]}}), ev("s3", "PutBucketAcl", GRANT),
         ev("s3", "PutBucketAcl", {"bucketName": "demo", "x-amz-acl": ["public-read"]})],
        [bucket([TLS]), bucket([{**PUBLIC, "Principal": {"Service": "cloudtrail.amazonaws.com"}}]), block(True),
         bucket({**PUBLIC, "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-1"}}}),
         ev("s3", "CreateBucket", {"bucketName": "demo", "x-amz-acl": ["private"]}),
         ev("s3", "PutBucketAcl", GRANT, **DENIED)]),
    "port-open-to-internet": (
        [port(22, 22), port(3389, 3389, "::/0"), port(443, 443, extra=[SSH]), port(80, 443),
         ev("ec2", "AuthorizeSecurityGroupIngress", {"groupId": "sg-demo", "ipProtocol": "-1", "cidrIp": "0.0.0.0/0", "ipPermissions": {}}),
         ev("ec2", "ModifySecurityGroupRules", {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-demo", "SecurityGroupRule": {
             "tag": 1, "SecurityGroupRuleId": "sgr-1", "SecurityGroupRule": {"CidrIpv4": "0.0.0.0/0", "FromPort": 22, "ToPort": 22}}}})],
        [port(443, 443), port(80, 80, "::/0"), port(22, 22, "10.0.0.0/8"), port(22, 22, name="AuthorizeSecurityGroupEgress")]),
    "kms-key-disabled": (
        [ev("kms", "ScheduleKeyDeletion", {"keyId": "k", "pendingWindowInDays": 7}), ev("kms", "DisableKey", {"keyId": "k"})],
        [ev("kms", "CancelKeyDeletion", {"keyId": "k"}), ev("kms", "DisableKeyRotation", {"keyId": "k"})]),
    "guardduty-disabled": (
        [ev("guardduty", "DeleteDetector", {"detectorId": "d"}), ev("guardduty", "UpdateDetector", {"detectorId": "d", "enable": False})],
        [ev("guardduty", "UpdateDetector", {"detectorId": "d", "enable": True}),
         ev("guardduty", "UpdateDetector", {"detectorId": "d", "findingPublishingFrequency": "ONE_HOUR"})]),
    "access-denied-burst": (
        many(20, lambda i: ev("s3", "GetObject", userIdentity=role("loud", f"s{i}"), **DENIED)),
        many(19, lambda i: ev("ec2", "RunInstances", userIdentity=role("quiet", "s"), errorCode="Client.UnauthorizedOperation"))),
    "trail-changed": (
        [ev("cloudtrail", "PutEventSelectors", {"trailName": "demo"}), ev("cloudtrail", "UpdateTrail", {"name": "demo"})],
        [ev("cloudtrail", "GetEventSelectors", {"trailName": "demo"})]),
    "public-access-block-removed": (
        [block(False), ev("s3", "DeleteBucketPublicAccessBlock", {"bucketName": "demo"})], [block(True)]),
    "remote-command": ([ev("ssm", "SendCommand", {"documentName": "AWS-RunShellScript"})], [ev("ssm", "ListCommands")]),
    "user-data-changed": (
        [ev("ec2", "ModifyInstanceAttribute", {"instanceId": "i-1", "userData": "<sensitiveDataRemoved>"})],
        [ev("ec2", "ModifyInstanceAttribute", {"instanceId": "i-1", "ebsOptimized": {"value": True}})]),
    "lambda-code-changed": (
        [ev("lambda", "UpdateFunctionCode20150331v2", {"functionName": "f"}),
         ev("lambda", "UpdateFunctionConfiguration20150331v2", {"functionName": "f", "layers": ["arn"]})],
        [ev("lambda", "UpdateFunctionConfiguration20150331v2", {"functionName": "f", "timeout": 3})]),
    "user-created": ([ev("iam", "CreateUser", {"userName": "demo"})], [ev("iam", "CreateUser", {"userName": "demo"}, **DENIED)]),
    "console-password-set": (
        [ev("iam", "CreateLoginProfile", {"userName": "demo"}), ev("iam", "UpdateLoginProfile", {"userName": "demo"})],
        [ev("iam", "DeleteLoginProfile", {"userName": "demo"})]),
    "role-trusts-outsider": (
        [trust({"AWS": "arn:aws:iam::999999999999:root"}), trust({"AWS": "999999999999"}, "CreateRole"), trust({"AWS": "*"}),
         trust({"AWS": [f"arn:aws:iam::{ACCOUNT}:root", "arn:aws:iam::999999999999:role/x"]})],
        [trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), trust({"Service": "ec2.amazonaws.com"}, "CreateRole"),
         trust({"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/x"})]),
    "federation-token": ([ev("sts", "GetFederationToken", {"name": "x"})], [ev("sts", "AssumeRole", {"roleArn": "x"})]),
    "identity-provider-added": (
        [ev("iam", "CreateSAMLProvider", {"name": "x"}), ev("rolesanywhere", "CreateTrustAnchor", {"name": "x"})],
        [ev("iam", "ListSAMLProviders")]),
    "mfa-removed": (
        [ev("iam", "DeactivateMFADevice", {"userName": "demo"}), ev("sso", "UpdateMfaDeviceManagementForDirectory")],
        [ev("iam", "EnableMFADevice", {"userName": "demo"})]),
    "identity-center-changed": (
        [ev("sso-directory", "CreateUser", {}), ev("sso", "CreateAccountAssignment", {})], [ev("sso", "ListAccountAssignments", {})]),
    "function-open-to-anybody": (
        [ev("lambda", "AddPermission20150331v2", {"functionName": "f", "principal": "*"}),
         ev("lambda", "CreateFunctionUrlConfig", {"functionName": "f", "authType": "NONE"})],
        [ev("lambda", "AddPermission20150331v2", {"functionName": "f", "principal": "s3.amazonaws.com"}),
         ev("lambda", "CreateFunctionUrlConfig", {"functionName": "f", "authType": "AWS_IAM"})]),
    "logs-deleted": (
        [ev("ec2", "DeleteFlowLogs"), ev("route53resolver", "DisassociateResolverQueryLogConfig")], [ev("ec2", "DescribeFlowLogs")]),
    "security-service-off": (
        [ev("config", "StopConfigurationRecorder"), ev("organizations", "DisableAWSServiceAccess")], [ev("config", "StartConfigurationRecorder")]),
    "organization-leave": ([ev("organizations", "LeaveOrganization", **DENIED)], [ev("organizations", "DescribeOrganization")]),
    "secret-read": (
        [ev("secretsmanager", "BatchGetSecretValue"), ev("ssm", "GetParameter", {"name": "x", "withDecryption": True}),
         *many(10, lambda i: secret(i, "greedy")), *many(9, lambda i: secret(i, "modest"))],
        [ev("ssm", "GetParameter", {"name": "x"}), ev("secretsmanager", "GetSecretValue", {"secretId": "s"}, **DENIED)]),
    "secrets-many": ([], []),  # The ones of secret-read.
    "windows-password-read": ([denied("GetPasswordData", {"instanceId": "i-1"})], [ev("ec2", "GetConsoleOutput", {"instanceId": "i-1"})]),
    "session-token": ([ev("sts", "GetSessionToken")], [ev("sts", "GetSessionToken", **DENIED)]),
    "machine-credentials-elsewhere": (
        machine("i-0aaaaaaaaaaaaaaaa", "198.51.100.1", "203.0.113.9"),
        machine("i-0bbbbbbbbbbbbbbbb", "198.51.100.1", "10.0.0.5", "172.20.1.1", "100.64.0.9", "ec2.amazonaws.com")),
    "console-login-failures": (many(5, lambda i: login(USER, "No", "Failure") | {"sourceIPAddress": "203.0.113.5"}),
                               many(4, lambda i: login(USER, "No", "Failure") | {"sourceIPAddress": "203.0.113.6"})),
    "whoami": (
        [ev("sts", "GetCallerIdentity", userIdentity=user(f"u{i}", f"AKIA{i}"), sourceIPAddress="203.0.113.7") for i in range(3)]
        + [ev("sts", "GetCallerIdentity", userIdentity=user(f"v{i % 2}", f"AKIAV{i}"), sourceIPAddress=f"203.0.113.{80 + i // 2}") for i in (0, 1, 3)],
        []),
    "whoami-many": ([], []),  # The ones of whoami.
    "user-data-read": (
        [denied("DescribeInstanceAttribute", {"attribute": "userData", "instanceId": "i-1"}),
         *many(10, lambda i: script(i, "curious")), *many(9, lambda i: script(i, "calm"))],
        [ev("ec2", "DescribeInstanceAttribute", {"attribute": "instanceType", "instanceId": "i-1"})]),
    "user-data-read-many": ([], []),  # The ones of user-data-read.
    "email-limits-read": ([ev("ses", "GetSendQuota")], [ev("ses", "SendEmail")]),
    "session-on-machine": (
        [ev("ssm", "StartSession", {"target": "i-1"}), ev("ec2-instance-connect", "SendSSHPublicKey", {"instanceId": "i-1"})],
        [ev("ssm", "TerminateSession")]),
    "serial-console-enabled": ([ev("ec2", "EnableSerialConsoleAccess")], [ev("ec2", "GetSerialConsoleAccessStatus")]),
    "shared-outside": (
        [ev("ec2", "ModifyImageAttribute", {"imageId": "a", "launchPermission": {"add": {"items": [{"userId": "9"}]}}}),
         ev("rds", "ModifyDBSnapshotAttribute", {"dBSnapshotIdentifier": "x", "attributeName": "restore", "valuesToAdd": ["9"]})],
        [ev("ec2", "ModifyImageAttribute", {"imageId": "a", "launchPermission": {"remove": {"items": [{"userId": "9"}]}}}),
         ev("rds", "ModifyDBSnapshotAttribute", {"dBSnapshotIdentifier": "x", "attributeName": "restore", "valuesToRemove": ["9"]})]),
    "resource-shared": (
        [ev("ram", "CreateResourceShare", {"name": "x", "principals": ["9"]})], [ev("ram", "CreateResourceShare", {"name": "x"})]),
    "data-deleted": ([ev("rds", "DeleteDBInstance", {"dBInstanceIdentifier": "x"})], [ev("rds", "StopDBInstance", {})]),
    "objects-deleted-many": (many(1000, lambda i: ev("s3", "DeleteObject", {"bucketName": "gone", "key": str(i)}, userIdentity=role("eraser", "s"))),
                             many(999, lambda i: ev("s3", "DeleteObject", {"bucketName": "kept", "key": str(i)}, userIdentity=role("eraser", "s")))),
    "large-machines": (
        [denied("RunInstances", {"instanceType": "p4d.24xlarge"}), ev("ec2", "RunInstances", {"instanceType": "c6i.32xlarge"}),
         ev("ec2", "RunInstances", {"instanceType": "t3.micro", "instancesSet": {"items": [{"maxCount": 20}]}})],
        [ev("ec2", "RunInstances", {"instanceType": "t3.micro", "instancesSet": {"items": [{"maxCount": 1}]}}),
         ev("ec2", "RunInstances", {"instanceType": "c6i.2xlarge"}), ev("ec2", "RunInstances", None)]),
    "model-access-asked": ([ev("bedrock", "PutUseCaseForModelAccess")], [ev("bedrock", "ListFoundationModels")]),
}
ROLE = f"arn:aws:iam::{ACCOUNT}:role/"
# These rules count: this is the one signal that they must raise, as (column, value).
GROUPED = {
    "access-denied-burst": ("actor", ROLE + "loud"),
    "secrets-many": ("actor", ROLE + "greedy"),
    "machine-credentials-elsewhere": ("machine", "i-0aaaaaaaaaaaaaaaa"),
    "console-login-failures": ("ip", "203.0.113.5"),
    "whoami-many": ("ip", "203.0.113.7"),
    "user-data-read-many": ("actor", ROLE + "curious"),
    "objects-deleted-many": ("bucket", "gone"),
}


def records(when=None):
    """All the events, with ids like `admin-policy.hit.0`. `when` is one time for all of them.

    A rule gives one signal per identity, address and day, so each event has an address of its own. The ones of
    the rules that count share theirs."""
    when = when or dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0) - dt.timedelta(hours=2)
    n = 0
    for rule, groups in CASES.items():
        for kind, events in zip(("hit", "miss"), groups):
            for i, e in enumerate(events):
                n += 1
                yield {"eventVersion": "1.11", "userIdentity": USER, "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.10" if rule in GROUPED else f"198.18.{n >> 8}.{n & 255}", "userAgent": "demo",
                       "responseElements": None, "requestID": f"{rule}.{kind}.{i}", "eventID": f"{rule}.{kind}.{i}",
                       "readOnly": False, "eventType": "AwsApiCall", "managementEvent": True,
                       "recipientAccountId": ACCOUNT, "eventCategory": "Management", **e}


def expected(rule):
    """What the rule must return: ("event_id", {ids}) or the column and values of a grouped rule."""
    if rule in GROUPED:
        column, value = GROUPED[rule]
        return column, {value}
    return "event_id", {f"{rule}.hit.{i}" for i in range(len(CASES[rule][0]))}
