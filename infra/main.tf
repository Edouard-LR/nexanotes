# Infrastructure de NexaNotes sur AWS (extrait pédagogique, corrigé au TP 4)
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "eu-west-3"
}

# ---------------------------------------------------------------------------
# Variables
# ---------------------------------------------------------------------------

variable "admin_cidr" {
  description = "Plage d'adresses autorisée en SSH (VPN d'administration de l'entreprise)"
  type        = string
  default     = "203.0.113.0/24" # plage de documentation (RFC 5737), à remplacer par celle du VPN
}

variable "access_logs_bucket" {
  description = "Bucket central de journalisation des accès S3, géré hors de ce module"
  type        = string
  default     = "nexanotes-central-access-logs"
}

# ---------------------------------------------------------------------------
# Clé KMS dédiée au chiffrement des exports
# ---------------------------------------------------------------------------

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "exports" {
  description             = "Chiffrement du bucket des exports NexaNotes"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AdministrationParLeCompte"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

# ---------------------------------------------------------------------------
# Bucket des exports de notes
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "exports" {
  bucket = "nexanotes-exports-demo"
}

# Suppression de l'ACL public-read : blocage complet de l'accès public
resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Chiffrement au repos avec la clé KMS dédiée
resource "aws_s3_bucket_server_side_encryption_configuration" "exports" {
  bucket = aws_s3_bucket.exports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.exports.arn
    }
    bucket_key_enabled = true
  }
}

# Versioning : protection contre l'écrasement et la suppression accidentelle
resource "aws_s3_bucket_versioning" "exports" {
  bucket = aws_s3_bucket.exports.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Cycle de vie : les exports sont des fichiers temporaires
resource "aws_s3_bucket_lifecycle_configuration" "exports" {
  bucket = aws_s3_bucket.exports.id

  rule {
    id     = "expiration-des-exports"
    status = "Enabled"

    filter {}

    expiration {
      days = 90
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Journalisation des accès vers le bucket central de logs
resource "aws_s3_bucket_logging" "exports" {
  bucket        = aws_s3_bucket.exports.id
  target_bucket = var.access_logs_bucket
  target_prefix = "nexanotes-exports/"
}

# ---------------------------------------------------------------------------
# Groupe de sécurité de la machine d'administration
# ---------------------------------------------------------------------------

resource "aws_security_group" "admin" {
  name        = "nexanotes-admin"
  description = "Acces administration"

  ingress {
    description = "SSH depuis le VPN d'administration uniquement"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    description = "HTTPS sortant uniquement (mises a jour, API)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
