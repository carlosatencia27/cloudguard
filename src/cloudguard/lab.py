"""Laboratorio: despliega en el EMULADOR (moto) la infraestructura insegura de Acme Andina y luego la corrige.

Solo acepta un endpoint local: nunca toca una cuenta real de AWS.
"""
from __future__ import annotations

import json
from urllib.parse import urlparse

import boto3

BUCKET = "acme-andina-reportes"
TRAIL_BUCKET = "acme-andina-auditoria"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "moto", "host.docker.internal"}


class LabError(RuntimeError):
    pass


def _clients(endpoint_url: str | None, region: str = "us-east-1", in_process_mock: bool = False):
    if endpoint_url is None and not in_process_mock:
        raise LabError("indica --endpoint-url del emulador (p. ej. http://localhost:5000)")
    if endpoint_url is not None and urlparse(endpoint_url).hostname not in LOCAL_HOSTS:
        raise LabError(f"el laboratorio solo corre contra un emulador local, no contra {endpoint_url}")
    s = boto3.Session(region_name=region)
    return lambda name: s.client(name, endpoint_url=endpoint_url)


def deploy_insecure(endpoint_url: str | None, region: str = "us-east-1", in_process_mock: bool = False) -> dict:
    c = _clients(endpoint_url, region, in_process_mock)
    s3, ec2, rds, iam = c("s3"), c("ec2"), c("rds"), c("iam")
    s3.create_bucket(Bucket=BUCKET)
    s3.delete_public_access_block(Bucket=BUCKET)
    s3.put_bucket_acl(Bucket=BUCKET, ACL="public-read")
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{BUCKET}/*"}]}))

    sg = ec2.create_security_group(GroupName="web", Description="web de Acme Andina")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ])
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    inst = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro",
                             SecurityGroupIds=[sg])["Instances"][0]["InstanceId"]
    vol = ec2.create_volume(AvailabilityZone=f"{region}a", Size=20, Encrypted=False)["VolumeId"]

    rds.create_db_instance(DBInstanceIdentifier="clientes", Engine="postgres", DBInstanceClass="db.t3.micro",
                           AllocatedStorage=20, MasterUsername="acme", MasterUserPassword="solo-laboratorio-1",
                           PubliclyAccessible=True, StorageEncrypted=False)

    pol = iam.create_policy(PolicyName="admin-total", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))["Policy"]["Arn"]
    iam.create_user(UserName="ana.contabilidad")
    iam.create_login_profile(UserName="ana.contabilidad", Password="Laboratorio-Solo-2026!")
    iam.create_access_key(UserName="ana.contabilidad")
    return {"security_group": sg, "instance": inst, "volume": vol, "policy": pol}


def remediate(endpoint_url: str | None, region: str = "us-east-1", in_process_mock: bool = False) -> list[str]:
    """Aplica en el emulador lo mismo que proponen los fragmentos de Terraform de cada control."""
    c = _clients(endpoint_url, region, in_process_mock)
    s3, ec2, rds, iam, ct = c("s3"), c("ec2"), c("rds"), c("iam"), c("cloudtrail")
    done = []

    s3.put_bucket_acl(Bucket=BUCKET, ACL="private")
    s3.delete_bucket_policy(Bucket=BUCKET)
    s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    done.append("S3: ACL privada, sin política pública, bloqueo de acceso público y versionado")

    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        public = [p for p in sg.get("IpPermissions", [])
                  if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))
                  or any(r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges", []))]
        if public:
            ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=public)
            ec2.authorize_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
            done.append(f"EC2: {sg['GroupId']} solo expone 443")

    for res in ec2.describe_instances()["Reservations"]:
        for i in res["Instances"]:
            ec2.modify_instance_metadata_options(InstanceId=i["InstanceId"], HttpTokens="required")
    done.append("EC2: IMDSv2 obligatorio")

    # Un volumen no se cifra en sitio: se reemplaza por uno cifrado (en la vida real, snapshot + copia cifrada).
    for v in ec2.describe_volumes()["Volumes"]:
        if not v.get("Encrypted"):
            for a in v.get("Attachments", []):
                ec2.detach_volume(VolumeId=v["VolumeId"], InstanceId=a["InstanceId"], Force=True)
            ec2.delete_volume(VolumeId=v["VolumeId"])
            ec2.create_volume(AvailabilityZone=v["AvailabilityZone"], Size=v["Size"], Encrypted=True)
    ec2.enable_ebs_encryption_by_default()
    done.append("EBS: volúmenes reemplazados por cifrados y cifrado por defecto activo")

    # RDS tampoco se cifra en sitio: se recrea cifrada y privada (en la vida real, snapshot cifrado + restauración).
    rds.delete_db_instance(DBInstanceIdentifier="clientes", SkipFinalSnapshot=True)
    rds.create_db_instance(DBInstanceIdentifier="clientes", Engine="postgres", DBInstanceClass="db.t3.micro",
                           AllocatedStorage=20, MasterUsername="acme", ManageMasterUserPassword=True,
                           PubliclyAccessible=False, StorageEncrypted=True)
    done.append("RDS: privada y cifrada")

    for p in iam.list_policies(Scope="Local")["Policies"]:
        if p["PolicyName"] == "admin-total":
            iam.create_policy_version(PolicyArn=p["Arn"], SetAsDefault=True, PolicyDocument=json.dumps(
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                                                          "Resource": [f"arn:aws:s3:::{BUCKET}", f"arn:aws:s3:::{BUCKET}/*"]}]}))
            iam.delete_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="ana.contabilidad")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="ana.contabilidad", SerialNumber=mfa, AuthenticationCode1="123456",
                          AuthenticationCode2="654321")
    for k in iam.list_access_keys(UserName="ana.contabilidad")["AccessKeyMetadata"]:
        iam.update_access_key(UserName="ana.contabilidad", AccessKeyId=k["AccessKeyId"], Status="Inactive")
    done.append("IAM: mínimo privilegio, MFA y llave vieja desactivada")

    s3.create_bucket(Bucket=TRAIL_BUCKET)
    s3.put_public_access_block(Bucket=TRAIL_BUCKET, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket=TRAIL_BUCKET, VersioningConfiguration={"Status": "Enabled"})
    ct.create_trail(Name="auditoria", S3BucketName=TRAIL_BUCKET, IsMultiRegionTrail=True, EnableLogFileValidation=True)
    ct.start_logging(Name="auditoria")
    done.append("CloudTrail: trail multi-región con validación de integridad")
    return done
