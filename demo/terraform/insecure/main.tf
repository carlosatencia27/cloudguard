# Infraestructura de Acme Andina con fallas PUESTAS A PROPÓSITO.
# Cada falla lleva al lado el control de CloudGuard que debe detectarla (verdad de referencia para las pruebas).
# No la despliegues en una cuenta real.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "reportes" { # CG-S3-001 (sin bloqueo de acceso público) · CG-S3-004 (sin versionado)
  bucket = "acme-andina-reportes"
}

resource "aws_s3_bucket_acl" "reportes" { # CG-S3-002
  bucket = aws_s3_bucket.reportes.id
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "reportes" { # CG-S3-003
  bucket = aws_s3_bucket.reportes.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::acme-andina-reportes/*"
    }]
  })
}

resource "aws_security_group" "web" {
  name = "web"

  ingress { # CG-EC2-001
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress { # CG-EC2-003
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_security_group_rule" "todo_abierto" { # CG-EC2-002
  type              = "ingress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}

resource "aws_instance" "app" { # CG-EC2-004 (sin IMDSv2) · CG-EBS-001 (disco raíz sin cifrar)
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  root_block_device {
    encrypted = false
  }
}

resource "aws_ebs_volume" "datos" { # CG-EBS-001
  availability_zone = "us-east-1a"
  size              = 20
}

resource "aws_db_instance" "clientes" { # CG-RDS-001 · CG-RDS-002 · CG-TF-001
  identifier          = "clientes"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "acme"
  password            = "Contrasena-Demo-2026"
  publicly_accessible = true
}

resource "aws_iam_policy" "admin_total" { # CG-IAM-001
  name = "admin-total"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
