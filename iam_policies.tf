# ── MFA Enforcement Policy ────────────────────────────────────────────────────
# Denies all actions except MFA setup if the user has not enrolled MFA.
# Attached to all provisioned users at creation time.

resource "aws_iam_policy" "enforce_mfa" {
  name        = "EnforceMFAPolicy"
  description = "Denies all actions unless MFA is active. Applied to all pipeline-managed users."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowViewAccountInfo"
        Effect = "Allow"
        Action = [
          "iam:GetAccountPasswordPolicy",
          "iam:GetAccountSummary",
          "iam:ListVirtualMFADevices"
        ]
        Resource = "*"
      },
      {
        Sid    = "AllowManageOwnMFA"
        Effect = "Allow"
        Action = [
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:GetUser",
          "iam:ListMFADevices",
          "iam:ResyncMFADevice"
        ]
        Resource = [
          "arn:aws:iam::*:mfa/$${aws:username}",
          "arn:aws:iam::*:user/$${aws:username}"
        ]
      },
      {
        Sid    = "DenyAllExceptMFASetupWithoutMFA"
        Effect = "Deny"
        NotAction = [
          "iam:CreateVirtualMFADevice",
          "iam:EnableMFADevice",
          "iam:GetUser",
          "iam:ListMFADevices",
          "iam:ListVirtualMFADevices",
          "iam:ResyncMFADevice",
          "sts:GetSessionToken"
        ]
        Resource = "*"
        Condition = {
          BoolIfExists = {
            "aws:MultiFactorAuthPresent" = "false"
          }
        }
      }
    ]
  })
}

# ── Attach MFA Policy to Each Group ──────────────────────────────────────────

resource "aws_iam_group_policy_attachment" "engineering_mfa" {
  group      = aws_iam_group.engineering.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

resource "aws_iam_group_policy_attachment" "finance_mfa" {
  group      = aws_iam_group.finance.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

resource "aws_iam_group_policy_attachment" "contractors_mfa" {
  group      = aws_iam_group.contractors.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

# ── Contractor Deny Policy ────────────────────────────────────────────────────
# Contractors get extra restrictions: no IAM self-service, no billing access.

resource "aws_iam_policy" "contractor_restrictions" {
  name        = "ContractorRestrictions"
  description = "Additional restrictions applied to contractor group."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyIAMAndBilling"
        Effect = "Deny"
        Action = [
          "iam:*",
          "aws-portal:*",
          "budgets:*"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_group_policy_attachment" "contractors_restrictions" {
  group      = aws_iam_group.contractors.name
  policy_arn = aws_iam_policy.contractor_restrictions.arn
}
