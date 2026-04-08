terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# ── S3 Audit Bucket ──────────────────────────────────────────────────────────

resource "aws_s3_bucket" "audit" {
  bucket = var.audit_bucket_name

  tags = {
    ManagedBy   = "iam-lifecycle-pipeline"
    Environment = var.environment
  }
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── IAM Groups ───────────────────────────────────────────────────────────────

resource "aws_iam_group" "engineering" {
  name = "grp-engineering"
}

resource "aws_iam_group" "finance" {
  name = "grp-finance"
}

resource "aws_iam_group" "hr" {
  name = "grp-hr"
}

resource "aws_iam_group" "security" {
  name = "grp-security"
}

resource "aws_iam_group" "contractors" {
  name = "grp-contractors"
}

# ── CloudTrail ───────────────────────────────────────────────────────────────

resource "aws_cloudtrail" "iam_audit" {
  name                          = "iam-lifecycle-trail"
  s3_bucket_name                = aws_s3_bucket.audit.id
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_log_file_validation    = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  tags = {
    ManagedBy = "iam-lifecycle-pipeline"
  }
}

# ── IAM Access Analyzer ──────────────────────────────────────────────────────

resource "aws_accessanalyzer_analyzer" "main" {
  analyzer_name = "iam-lifecycle-analyzer"
  type          = "ACCOUNT"

  tags = {
    ManagedBy = "iam-lifecycle-pipeline"
  }
}
