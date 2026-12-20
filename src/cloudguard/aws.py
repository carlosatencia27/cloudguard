"""Análisis de una cuenta de AWS ya desplegada. Solo llamadas de lectura (ver iam/cloudguard-readonly-policy.json).

Si un permiso falta, ese control queda como "no evaluado" con el motivo: nunca se asume que está bien.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from .models import Finding
from .terraform import classify_ingress, is_admin_statement, is_public_principal

PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                   "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")
KEY_MAX_AGE = timedelta(days=90)


@dataclass
class AwsScan:
    account: str | None = None
    regions: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    not_evaluated: list[dict] = field(default_factory=list)


class _Ctx:
    def __init__(self, session, endpoint_url, scan: AwsScan):
        self.session, self.endpoint_url, self.scan = session, endpoint_url, scan

    def client(self, name, region=None):
        c = self.session.client(name, region_name=region, endpoint_url=self.endpoint_url)
        if self.endpoint_url and name == "s3control":
            # Con un emulador, s3control no puede anteponer la cuenta al host (123456789012.moto:5000 no existe).
            def strip_account(request, **_):
                if self.scan.account:
                    request.url = request.url.replace(f"://{self.scan.account}.", "://", 1)
            c.meta.events.register("before-sign.s3-control", strip_account)
        return c

    def add(self, cid, resource, evidence, region=None):
        self.scan.findings.append(Finding(cid, "aws", resource, evidence, region=region))

    def skip(self, area, err, region=None):
        code = err.response.get("Error", {}).get("Code") if isinstance(err, ClientError) else type(err).__name__
        self.scan.not_evaluated.append({"area": area, "region": region, "reason": str(code)})


def _code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def _s3(ctx: _Ctx):
    s3 = ctx.client("s3")
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as e:
        return ctx.skip("s3", e)
    account_pab = {}
    if ctx.scan.account:
        try:
            account_pab = ctx.client("s3control").get_public_access_block(
                AccountId=ctx.scan.account)["PublicAccessBlockConfiguration"]
        except ClientError as e:
            if _code(e) not in ("NoSuchPublicAccessBlockConfiguration",):
                ctx.skip("s3:account-public-access-block", e)
        except BotoCoreError as e:
            ctx.skip("s3:account-public-access-block", e)
    for b in buckets:
        name = b["Name"]
        arn = f"arn:aws:s3:::{name}"
        try:
            pab = dict(account_pab)
            try:
                for k, v in s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"].items():
                    pab[k] = pab.get(k) or v
            except ClientError as e:
                if _code(e) != "NoSuchPublicAccessBlockConfiguration":
                    raise
            missing = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
                       if not pab.get(k)]
            if missing:
                ctx.add("CG-S3-001", arn, "sin bloqueo: " + ", ".join(missing))
            if not (pab.get("IgnorePublicAcls") or pab.get("BlockPublicAcls")):
                for g in s3.get_bucket_acl(Bucket=name).get("Grants", []):
                    uri = g.get("Grantee", {}).get("URI")
                    if uri in PUBLIC_GRANTEES:
                        ctx.add("CG-S3-002", arn, f"{g.get('Permission')} para {uri.rsplit('/', 1)[-1]}")
                        break
            if not (pab.get("BlockPublicPolicy") or pab.get("RestrictPublicBuckets")):
                try:
                    doc = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
                    stmts = doc.get("Statement", [])
                    stmts = stmts if isinstance(stmts, list) else [stmts]
                    if any(is_public_principal(s) for s in stmts):
                        ctx.add("CG-S3-003", arn, "la política permite Principal \"*\" sin condición")
                except ClientError as e:
                    if _code(e) != "NoSuchBucketPolicy":
                        raise
            if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
                ctx.add("CG-S3-004", arn, "versionado desactivado")
        except (ClientError, BotoCoreError) as e:
            ctx.skip(f"s3:{name}", e)


def _ec2(ctx: _Ctx, region: str):
    ec2 = ctx.client("ec2", region)
    try:
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for sg in page["SecurityGroups"]:
                for perm in sg.get("IpPermissions", []):
                    cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])] + \
                            [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])]
                    proto = str(perm.get("IpProtocol", "tcp"))
                    lo = perm.get("FromPort", 0 if proto == "-1" else None)
                    hi = perm.get("ToPort", 65535 if proto == "-1" else None)
                    for cid, ev in classify_ingress(lo, hi, proto, cidrs):
                        ctx.add(cid, f"{sg['GroupId']} ({sg.get('GroupName', '')})", ev, region)
    except (ClientError, BotoCoreError) as e:
        ctx.skip("ec2:security-groups", e, region)
    try:
        for page in ec2.get_paginator("describe_instances").paginate():
            for res in page["Reservations"]:
                for inst in res["Instances"]:
                    if inst.get("State", {}).get("Name") == "terminated":
                        continue
                    tokens = inst.get("MetadataOptions", {}).get("HttpTokens", "optional")
                    if tokens != "required":
                        ctx.add("CG-EC2-004", inst["InstanceId"], f"HttpTokens = {tokens}", region)
    except (ClientError, BotoCoreError) as e:
        ctx.skip("ec2:instances", e, region)
    try:
        for page in ec2.get_paginator("describe_volumes").paginate():
            for v in page["Volumes"]:
                if not v.get("Encrypted"):
                    att = ", ".join(a["InstanceId"] for a in v.get("Attachments", [])) or "sin adjuntar"
                    ctx.add("CG-EBS-001", v["VolumeId"], f"Encrypted = false ({att})", region)
    except (ClientError, BotoCoreError) as e:
        ctx.skip("ec2:volumes", e, region)


def _rds(ctx: _Ctx, region: str):
    try:
        for page in ctx.client("rds", region).get_paginator("describe_db_instances").paginate():
            for db in page["DBInstances"]:
                arn = db.get("DBInstanceArn", db["DBInstanceIdentifier"])
                if db.get("PubliclyAccessible"):
                    ctx.add("CG-RDS-001", arn, "PubliclyAccessible = true", region)
                if not db.get("StorageEncrypted"):
                    ctx.add("CG-RDS-002", arn, "StorageEncrypted = false", region)
    except (ClientError, BotoCoreError) as e:
        ctx.skip("rds", e, region)


def _iam(ctx: _Ctx, now: datetime):
    iam = ctx.client("iam")
    try:
        for page in iam.get_paginator("list_policies").paginate(Scope="Local"):
            for p in page["Policies"]:
                doc = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
                if isinstance(doc, str):
                    doc = json.loads(unquote(doc))
                stmts = doc.get("Statement", [])
                stmts = stmts if isinstance(stmts, list) else [stmts]
                if any(is_admin_statement(s) for s in stmts):
                    ctx.add("CG-IAM-001", p["Arn"], 'Allow "*" sobre "*"')
    except (ClientError, BotoCoreError) as e:
        ctx.skip("iam:policies", e)
    try:
        for page in iam.get_paginator("list_users").paginate():
            for u in page["Users"]:
                name = u["UserName"]
                try:
                    iam.get_login_profile(UserName=name)
                    has_console = True
                except ClientError as e:
                    if _code(e) != "NoSuchEntity":
                        raise
                    has_console = False
                if has_console and not iam.list_mfa_devices(UserName=name).get("MFADevices"):
                    ctx.add("CG-IAM-002", u["Arn"], "tiene contraseña de consola y ningún MFA")
                for k in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                    created = k["CreateDate"]
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    if k.get("Status") == "Active" and now - created > KEY_MAX_AGE:
                        ctx.add("CG-IAM-003", f"{u['Arn']}/{k['AccessKeyId'][:8]}…",
                                f"activa desde hace {(now - created).days} días")
    except (ClientError, BotoCoreError) as e:
        ctx.skip("iam:users", e)


def _cloudtrail(ctx: _Ctx, region: str):
    try:
        trails = ctx.client("cloudtrail", region).describe_trails().get("trailList", [])
    except (ClientError, BotoCoreError) as e:
        return ctx.skip("cloudtrail", e, region)
    if not any(t.get("IsMultiRegionTrail") for t in trails):
        ctx.add("CG-CT-001", f"cuenta {ctx.scan.account or ''}".strip(), "no hay un trail multi-región", region)


def scan_account(session: boto3.Session | None = None, regions: list[str] | None = None,
                 endpoint_url: str | None = None, now: datetime | None = None) -> AwsScan:
    session = session or boto3.Session()
    regions = regions or [session.region_name or "us-east-1"]
    scan = AwsScan(regions=regions)
    ctx = _Ctx(session, endpoint_url, scan)
    try:
        scan.account = ctx.client("sts", regions[0]).get_caller_identity()["Account"]
    except (ClientError, BotoCoreError) as e:
        ctx.skip("sts", e)
    _s3(ctx)
    _iam(ctx, now or datetime.now(timezone.utc))
    for r in regions:
        _ec2(ctx, r)
        _rds(ctx, r)
    _cloudtrail(ctx, regions[0])
    return scan
