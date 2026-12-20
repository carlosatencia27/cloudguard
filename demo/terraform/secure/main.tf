# La misma infraestructura de Acme Andina, corregida. CloudGuard no debe reportar nada aquí.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_kms_key" "datos" {
  description         = "Cifrado de datos de Acme Andina"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "reportes" {
  bucket = "acme-andina-reportes"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reportes" {
  bucket = aws_s3_bucket.reportes.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.datos.arn
    }
  }
}

resource "aws_s3_bucket_logging" "reportes" {
  bucket        = aws_s3_bucket.reportes.id
  target_bucket = aws_s3_bucket.reportes.id
  target_prefix = "accesos/"
}

resource "aws_s3_bucket_public_access_block" "reportes" {
  bucket                  = aws_s3_bucket.reportes.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "reportes" {
  bucket = aws_s3_bucket.reportes.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "reportes" {
  bucket = aws_s3_bucket.reportes.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "SoloTLS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = "arn:aws:s3:::acme-andina-reportes/*"
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_security_group" "web" {
  name        = "web"
  description = "Trafico web de Acme Andina"

  ingress {
    description = "HTTPS publico"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "SSH solo desde la red interna"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_instance" "app" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    encrypted = true
  }
}

resource "aws_ebs_volume" "datos" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = true
  kms_key_id        = aws_kms_key.datos.arn
}

resource "aws_db_instance" "clientes" {
  identifier          = "clientes"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "acme"
  password            = var.db_password
  publicly_accessible = false
  storage_encrypted   = true
  kms_key_id          = aws_kms_key.datos.arn

  backup_retention_period             = 7
  deletion_protection                 = true
  iam_database_authentication_enabled = true
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.datos.arn
  enabled_cloudwatch_logs_exports     = ["postgresql"]
}

resource "aws_iam_policy" "lectura_reportes" {
  name = "lectura-reportes"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = ["arn:aws:s3:::acme-andina-reportes", "arn:aws:s3:::acme-andina-reportes/*"]
    }]
  })
}
