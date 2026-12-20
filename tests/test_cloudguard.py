import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudguard.aws import scan_account
from cloudguard.cli import POLICY_FILE, main
from cloudguard.lab import LabError, deploy_insecure, remediate
from cloudguard.terraform import _hcl_object_to_json, load_project, parse_policy, scan_project

ROOT = Path(__file__).parents[1]
TF = ROOT / "demo" / "terraform"
LATER = datetime.now(timezone.utc) + timedelta(days=100)


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)


def planted_in(path: Path) -> set[tuple[str, int]]:
    """Verdad de referencia: cada recurso del .tf lleva un comentario '# CG-XXX' con lo que debe detectarse."""
    out = set()
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        for cid in re.findall(r"CG-[A-Z0-9]+-\d{3}", line):
            out.add((cid, n))
    return out


# ---------------- Terraform ----------------

def test_terraform_detects_every_planted_flaw_at_its_line():
    findings = scan_project(load_project(TF / "insecure"))
    got = {(f.check_id, f.line) for f in findings}
    expected = planted_in(TF / "insecure" / "main.tf")
    missing = expected - got
    extra = got - expected
    print(f"\nTerraform: verdaderos positivos {len(expected - missing)}/{len(expected)}, falsos positivos {len(extra)}")
    assert not missing, f"no detectados: {sorted(missing)}"
    assert not extra, f"sobran: {sorted(extra)}"


def test_terraform_secure_version_has_zero_findings():
    assert scan_project(load_project(TF / "secure")) == []


def test_secret_value_never_appears_in_output(tmp_path):
    assert main(["terraform", str(TF / "insecure"), "--out", str(tmp_path)]) == 2
    for name in ("report.json", "report.md", "cloudguard.sarif"):
        assert "Contrasena-Demo-2026" not in (tmp_path / name).read_text(encoding="utf-8")


def test_cli_terraform_exit_codes_and_sarif(tmp_path):
    assert main(["terraform", str(TF / "secure"), "--out", str(tmp_path / "s")]) == 0
    assert main(["terraform", str(TF / "insecure"), "--out", str(tmp_path / "i")]) == 2
    sarif = json.loads((tmp_path / "i" / "cloudguard.sarif").read_text(encoding="utf-8"))
    run = sarif["runs"][0]
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] > 1
    md = (tmp_path / "i" / "report.md").read_text(encoding="utf-8")
    assert "aws_s3_bucket_public_access_block" in md  # incluye el fragmento que lo corrige


def test_fail_on_critical_ignores_lower(tmp_path):
    tf = tmp_path / "x.tf"
    tf.write_text('resource "aws_s3_bucket_versioning" "v" {}\nresource "aws_ebs_volume" "d" { size = 1 }\n',
                  encoding="utf-8")
    assert main(["terraform", str(tmp_path), "--out", str(tmp_path / "o"), "--fail-on", "critical"]) == 0
    assert main(["terraform", str(tmp_path), "--out", str(tmp_path / "o"), "--fail-on", "medium"]) == 2


def test_broken_hcl_is_an_error_not_a_pass(tmp_path):
    (tmp_path / "bad.tf").write_text('resource "aws_s3_bucket" "x" {\n', encoding="utf-8")
    assert main(["terraform", str(tmp_path), "--out", str(tmp_path / "o")]) == 1
    assert main(["terraform", str(tmp_path / "vacio"), "--out", str(tmp_path / "o")]) == 1


@pytest.mark.parametrize("tf,expected", [
    ('resource "aws_iam_role_policy" "p" {\n policy = <<EOF\n{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}\nEOF\n}\n', ["CG-IAM-001"]),
    ('data "aws_iam_policy_document" "d" {\n statement {\n actions = ["*"]\n resources = ["*"]\n }\n}\n'
     'resource "aws_iam_policy" "p" {\n policy = data.aws_iam_policy_document.d.json\n}\n', ["CG-IAM-001"]),
    ('resource "aws_iam_policy" "p" {\n policy = jsonencode({Statement = [{Effect = "Deny", Action = "*", Resource = "*"}]})\n}\n', []),
    ('resource "aws_vpc_security_group_ingress_rule" "r" {\n cidr_ipv4 = "0.0.0.0/0"\n from_port = 3389\n to_port = 3389\n ip_protocol = "tcp"\n}\n', ["CG-EC2-001"]),
    ('resource "aws_security_group" "s" {\n ingress {\n from_port = 443\n to_port = 443\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n }\n}\n', []),
    ('provider "aws" {\n access_key = "AKIAEJEMPLOFALSO"\n}\n', ["CG-TF-001"]),
    ('resource "aws_db_instance" "d" {\n password = var.p\n storage_encrypted = true\n}\n', []),
    ('resource "aws_ebs_encryption_by_default" "e" { enabled = true }\nresource "aws_ebs_volume" "v" { size = 1 }\n', []),
])
def test_terraform_variants(tmp_path, tf, expected):
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    assert sorted(f.check_id for f in scan_project(load_project(tmp_path))) == expected


def test_hcl_object_to_json_keeps_strings_intact():
    js = _hcl_object_to_json('{A = "x = y", "aws:Key" = "false", B = ["*"]}')
    assert json.loads(js) == {"A": "x = y", "aws:Key": "false", "B": ["*"]}
    assert parse_policy('${jsonencode({Statement = [{Effect = "Allow", Action = "*", Resource = "*"}]})}')


# ---------------- AWS (emulado con moto) ----------------

EXPECTED_AWS = {"CG-S3-001", "CG-S3-002", "CG-S3-003", "CG-S3-004", "CG-EC2-001", "CG-EC2-002", "CG-EC2-003",
                "CG-EC2-004", "CG-EBS-001", "CG-RDS-001", "CG-RDS-002", "CG-IAM-001", "CG-IAM-002",
                "CG-IAM-003", "CG-CT-001"}


@mock_aws
def test_aws_detects_insecure_lab_and_is_clean_after_remediation():
    deploy_insecure(None, in_process_mock=True)
    before = scan_account(regions=["us-east-1"], now=LATER)
    assert {f.check_id for f in before.findings} == EXPECTED_AWS
    assert before.not_evaluated == []
    remediate(None, in_process_mock=True)
    after = scan_account(regions=["us-east-1"], now=LATER)
    assert after.findings == [], [(f.check_id, f.resource) for f in after.findings]


@mock_aws
def test_new_account_without_resources_only_misses_cloudtrail():
    sc = scan_account(regions=["us-east-1"])
    assert [f.check_id for f in sc.findings] == ["CG-CT-001"]


def _iam_action(service: str, op: str) -> str:
    special = {("s3", "ListBuckets"): "s3:ListAllMyBuckets",
               ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
               ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock"}
    return special.get((service, op), f"{service}:{op}")


@mock_aws
def test_scanner_uses_exactly_the_documented_read_only_permissions():
    deploy_insecure(None, in_process_mock=True)
    calls = set()
    session = boto3.Session(region_name="us-east-1")
    session.events.register("before-call", lambda model, **_: calls.add(
        _iam_action(model.service_model.service_name if model.service_model.service_name != "sts" else "sts",
                    model.name)))
    scan_account(session, regions=["us-east-1"], now=LATER)
    policy = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    allowed = {a for s in policy["Statement"] for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])}
    assert calls <= allowed, f"usa permisos no documentados: {calls - allowed}"
    assert allowed <= calls, f"la política pide de más: {allowed - calls}"
    assert not any(a.split(":")[1].startswith(("Put", "Create", "Delete", "Update", "Modify", "Attach"))
                   for a in calls)


class _DeniedClient:
    def __getattr__(self, name):
        def deny(*a, **k):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, name)
        return deny

    def get_paginator(self, name):
        class P:
            def paginate(self, **k):
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, name)
        return P()


class _DeniedSession:
    region_name = "us-east-1"

    def client(self, *a, **k):
        return _DeniedClient()


def test_missing_permissions_are_reported_not_assumed_safe():
    sc = scan_account(_DeniedSession(), regions=["us-east-1"])
    assert sc.findings == []
    areas = {n["area"] for n in sc.not_evaluated}
    assert {"sts", "s3", "iam:policies", "iam:users", "ec2:security-groups", "rds", "cloudtrail"} <= areas
    assert all(n["reason"] == "AccessDenied" for n in sc.not_evaluated)


def test_lab_refuses_real_aws_endpoints():
    with pytest.raises(LabError):
        deploy_insecure("https://s3.amazonaws.com")
    with pytest.raises(LabError):
        deploy_insecure(None)


def test_documented_policy_file_matches_packaged_one():
    assert json.loads((ROOT / "iam" / "cloudguard-readonly-policy.json").read_text(encoding="utf-8")) == \
        json.loads(POLICY_FILE.read_text(encoding="utf-8"))
