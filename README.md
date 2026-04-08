# aws-iam-lifecycle-pipeline

An end-to-end Identity and Access Management (IAM) lifecycle pipeline built on AWS. Automates the full joiner-mover-leaver identity workflow — provisioning users from an HR feed, running periodic access reviews to flag dormant and over-privileged accounts, and cleanly deprovisioning leavers — with every action logged to an audit trail in S3.

Built to mirror real enterprise IAM operations under NIST 800-53, CMMC, and Zero Trust Architecture (ZTA) mandates.

---

## Architecture

```
HR Feed (CSV)
     │
     ▼
┌─────────────────────┐
│  provision_users.py │  ── Creates IAM users, assigns to least-privilege groups,
└─────────────────────┘     enforces MFA via policy condition
     │
     ▼
┌──────────────────────────┐
│  run_access_review.py    │  ── Flags dormant accounts (CloudTrail + Credential Report)
│                          │     Surfaces overly permissive policies (Access Analyzer)
└──────────────────────────┘     Outputs JSON review report → S3
     │
     ▼
┌──────────────────────────┐
│  deprovision_users.py    │  ── Removes groups, detaches policies, kills access keys,
└──────────────────────────┘     disables MFA, disables console — tags user DEPROVISIONED
     │
     ▼
┌───────────────┐
│  S3 (Audit)   │  ── Encrypted, versioned audit log + access review reports
└───────────────┘
     │
CloudTrail ── Full API activity log for all IAM actions
Access Analyzer ── Continuous policy analysis for public/cross-account exposure
```

---

## Tech Stack

| Layer | Tool |
|---|---|
| Cloud | AWS IAM, S3, CloudTrail, IAM Access Analyzer |
| Automation | Python 3.12 + boto3 |
| Infrastructure | Terraform (AWS provider ~5.0) |
| CI/CD | GitHub Actions |
| Testing | pytest |
| Linting | flake8 |

---

## Project Structure

```
aws-iam-lifecycle-pipeline/
├── terraform/
│   ├── main.tf              # S3 audit bucket, CloudTrail, Access Analyzer
│   ├── iam_policies.tf      # MFA enforcement policy, contractor restrictions
│   ├── variables.tf
│   └── outputs.tf
├── python/
│   ├── provisioning/
│   │   └── provision_users.py      # Joiner workflow
│   ├── access_review/
│   │   └── run_access_review.py    # Mover/reviewer workflow
│   ├── deprovisioning/
│   │   └── deprovision_users.py    # Leaver workflow
│   └── utils/
│       ├── aws_helpers.py          # boto3 clients, group mapping, S3 upload
│       └── logger.py               # Structured logging + JSONL audit log
├── data/sample_inputs/
│   ├── hr_feed.csv                 # Simulated HR joiner feed
│   └── deprovision_list.csv        # Simulated leaver list
├── tests/
│   ├── test_provisioning.py
│   └── test_access_review.py
├── .github/workflows/
│   └── ci.yml                      # Lint, test, dry-run, terraform validate
└── reports/                        # Generated at runtime — gitignored
```

---

## Key Design Decisions

**Least Privilege by Default**
Users are assigned to department-scoped IAM groups (engineering, finance, hr, security) at provisioning time. Contractors go into a separate restricted group regardless of department. No permissions are granted directly to users.

**MFA Enforcement via Policy Condition**
A custom IAM policy (`EnforceMFAPolicy`) is attached at provisioning that denies all actions unless `aws:MultiFactorAuthPresent` is true. Users cannot do anything in the account until they enroll MFA.

**Users Are Never Deleted**
Deprovisioned users are fully stripped of access (groups, policies, keys, MFA, console login) but the IAM user object is preserved and tagged `Status: DEPROVISIONED`. This maintains the audit trail for compliance — an important requirement under CMMC and NIST 800-53 AC-2.

**Audit-Ready by Design**
Every action (provision, flag, deprovision) writes a structured JSON entry to a local JSONL audit log and optionally to S3. CloudTrail captures all API-level activity. Access review reports are timestamped JSON uploaded to a versioned, encrypted S3 bucket.

**Dry Run Mode**
All three scripts support `--dry-run`, which logs every action that *would* be taken without making any AWS API calls. CI runs the full pipeline in dry-run mode on every push to validate logic without requiring AWS credentials.

---

## Setup

### Prerequisites
- AWS account with IAM admin permissions
- Terraform >= 1.5
- Python >= 3.12
- AWS CLI configured (`aws configure`)

### 1. Deploy Infrastructure

```bash
cd terraform
terraform init
terraform apply -var="audit_bucket_name=your-iam-audit-bucket"
```

Note the outputs — you'll need `mfa_enforcement_policy_arn` for provisioning.

### 2. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the Pipeline

**Provision users from HR feed:**
```bash
python -m python.provisioning.provision_users \
  --input data/sample_inputs/hr_feed.csv \
  --mfa-policy-arn <mfa_enforcement_policy_arn from terraform output>
```

**Run access review:**
```bash
python -m python.access_review.run_access_review \
  --dormant-days 90 \
  --bucket your-iam-audit-bucket
```

**Deprovision leavers:**
```bash
python -m python.deprovisioning.deprovision_users \
  --input data/sample_inputs/deprovision_list.csv
```

**Dry run any step:**
```bash
python -m python.provisioning.provision_users --input data/sample_inputs/hr_feed.csv --dry-run
```

### 4. Run Tests

```bash
pytest tests/ -v
```

---

## CI/CD

GitHub Actions runs on every push to `main` or `develop`:

1. **Lint** — flake8 across all Python source
2. **Unit Tests** — pytest (all AWS calls mocked, no credentials needed)
3. **Dry Run** — full provisioning and deprovisioning pipeline in `--dry-run` mode
4. **Terraform Validate** — `terraform validate` + `terraform fmt -check`

---

## Compliance Alignment

| Control | Implementation |
|---|---|
| NIST 800-53 AC-2 | Automated joiner/leaver lifecycle, deprovisioned users preserved for audit |
| NIST 800-53 AC-6 | Least-privilege group assignment; MFA enforced before any access granted |
| NIST 800-53 AC-17 | Contractor group with additional deny policies |
| NIST 800-53 AU-2 | CloudTrail + S3 audit log for all IAM actions |
| CMMC Level 2 AC.L2-3.1.1 | Authorized access enforced via IAM groups and policy conditions |
| ZTA Pillar: Identity | Identity is the perimeter — MFA required, dormant accounts flagged, access reviewed on schedule |

---

## What's Next

- [ ] EventBridge rule to trigger access review on a schedule (e.g., every 30 days)
- [ ] SNS alerts when Access Analyzer finds a new critical finding
- [ ] Tableau or QuickSight dashboard over the S3 audit logs
- [ ] Okta or Azure AD integration to sync the HR feed automatically
