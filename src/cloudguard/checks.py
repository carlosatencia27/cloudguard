"""Catálogo de controles. Cada uno sirve para Terraform (antes de desplegar), AWS (después) o ambos."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: str  # critical | high | medium | low
    service: str
    why: str
    fix: str  # fragmento de Terraform que lo corrige
    reference: str = ""
    terraform: bool = True
    runtime: bool = True


CHECKS: dict[str, Check] = {c.id: c for c in [
    Check("CG-S3-001", "Bucket S3 sin bloqueo de acceso público", "high", "s3",
          "Sin el bloqueo, una ACL o política mal puesta basta para exponer los datos a internet.",
          '''resource "aws_s3_bucket_public_access_block" "<nombre>" {
  bucket                  = aws_s3_bucket.<nombre>.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}''', "CIS AWS 2.1.4"),
    Check("CG-S3-002", "Bucket S3 con ACL pública", "critical", "s3",
          "Cualquier persona en internet puede leer (o escribir) los objetos.",
          '''# Elimina la ACL pública y usa propiedad del bucket:
resource "aws_s3_bucket_ownership_controls" "<nombre>" {
  bucket = aws_s3_bucket.<nombre>.id
  rule { object_ownership = "BucketOwnerEnforced" }
}''', "CIS AWS 2.1.4"),
    Check("CG-S3-003", "Política de bucket que permite acceso a cualquiera (Principal \"*\")", "critical", "s3",
          "Una sentencia Allow con Principal \"*\" y sin condición hace públicos los objetos.",
          '''# Da acceso a un rol concreto en lugar de "*":
Principal = { AWS = aws_iam_role.<lector>.arn }''', "CIS AWS 2.1.4"),
    Check("CG-S3-004", "Bucket S3 sin versionado", "low", "s3",
          "Sin versiones, un borrado accidental o un ransomware no se puede deshacer.",
          '''resource "aws_s3_bucket_versioning" "<nombre>" {
  bucket = aws_s3_bucket.<nombre>.id
  versioning_configuration { status = "Enabled" }
}'''),
    Check("CG-EC2-001", "Puerto de administración (SSH/RDP) abierto a internet", "high", "ec2",
          "SSH (22) o RDP (3389) abiertos a 0.0.0.0/0 reciben ataques de fuerza bruta en minutos.",
          '''cidr_blocks = ["10.0.0.0/16"]  # solo la red interna o la VPN
# Mejor aún: quita la regla y entra con AWS Systems Manager Session Manager''', "CIS AWS 5.2 / 5.3"),
    Check("CG-EC2-002", "Grupo de seguridad con todos los puertos abiertos a internet", "critical", "ec2",
          "Protocolo -1 o rango 0-65535 desde internet expone todos los servicios de la instancia.",
          '''# Abre solo los puertos que el servicio necesita:
from_port = 443
to_port   = 443
protocol  = "tcp"''', "CIS AWS 5.2"),
    Check("CG-EC2-003", "Puerto de base de datos abierto a internet", "high", "ec2",
          "MySQL, PostgreSQL, SQL Server, MongoDB o Redis no deben ser alcanzables desde internet.",
          '''security_groups = [aws_security_group.app.id]  # solo desde la capa de aplicación'''),
    Check("CG-EC2-004", "Instancia EC2 sin IMDSv2 obligatorio", "medium", "ec2",
          "Con IMDSv1 un SSRF puede robar las credenciales del rol de la instancia.",
          '''metadata_options {
  http_tokens = "required"
}''', "CIS AWS 5.6"),
    Check("CG-EBS-001", "Volumen EBS sin cifrar", "medium", "ec2",
          "Los snapshots y discos sin cifrar exponen los datos si se comparten o copian por error.",
          '''encrypted = true
# y a nivel de cuenta: resource "aws_ebs_encryption_by_default" "x" { enabled = true }''', "CIS AWS 2.2.1"),
    Check("CG-RDS-001", "Base de datos RDS accesible públicamente", "high", "rds",
          "Una base de datos con IP pública queda a un solo error de contraseña de ser robada.",
          '''publicly_accessible = false''', "CIS AWS 2.3.3"),
    Check("CG-RDS-002", "Base de datos RDS sin cifrado en reposo", "medium", "rds",
          "Los respaldos y snapshots quedan legibles para quien los obtenga.",
          '''storage_encrypted = true''', "CIS AWS 2.3.1"),
    Check("CG-IAM-001", "Política IAM con permisos de administrador total (\"*\" sobre \"*\")", "critical", "iam",
          "Quien tenga esta política controla toda la cuenta. Viola el principio de mínimo privilegio.",
          '''Action   = ["s3:GetObject", "s3:ListBucket"]   # solo lo necesario
Resource = [aws_s3_bucket.<nombre>.arn, "${aws_s3_bucket.<nombre>.arn}/*"]''', "CIS AWS 1.16"),
    Check("CG-IAM-002", "Usuario IAM con consola y sin MFA", "high", "iam",
          "Una contraseña filtrada basta para entrar a la consola.",
          "# Exige MFA y prefiere SSO (IAM Identity Center) en lugar de usuarios IAM", "CIS AWS 1.10",
          terraform=False),
    Check("CG-IAM-003", "Access key activa con más de 90 días", "medium", "iam",
          "Las llaves viejas suelen estar copiadas en lugares olvidados.",
          "# Rota la llave o reemplázala por roles con credenciales temporales", "CIS AWS 1.14",
          terraform=False),
    Check("CG-CT-001", "Sin CloudTrail multi-región", "medium", "cloudtrail",
          "Sin registro de auditoría no hay forma de investigar un incidente.",
          '''resource "aws_cloudtrail" "auditoria" {
  name                          = "auditoria"
  s3_bucket_name                = aws_s3_bucket.auditoria.id
  is_multi_region_trail         = true
  enable_log_file_validation    = true
}''', "CIS AWS 3.1", terraform=False),
    Check("CG-TF-001", "Secreto escrito en texto plano en Terraform", "high", "terraform",
          "La contraseña queda en git y en el state de Terraform.",
          '''variable "db_password" {
  type      = string
  sensitive = true
}
password = var.db_password  # o manage_master_user_password = true en RDS''', runtime=False),
]}
