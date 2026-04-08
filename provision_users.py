"""
Provisioning script — Joiner workflow.

Reads an HR feed CSV and for each active user:
  1. Creates an IAM user
  2. Assigns them to the correct IAM group (least-privilege by department/role)
  3. Enforces MFA requirement via an IAM policy condition
  4. Logs every action to the audit log

Run:
    python -m python.provisioning.provision_users --input data/sample_inputs/hr_feed.csv [--dry-run]
"""

import argparse
import csv
import sys

from botocore.exceptions import ClientError

from python.utils.aws_helpers import get_iam_client, resolve_group, user_exists
from python.utils.logger import audit_log, get_logger

logger = get_logger(__name__)

MFA_ENFORCEMENT_POLICY_ARN = "arn:aws:iam::aws:policy/IAMUserChangePassword"  # replaced by custom in terraform


def create_user(iam_client, username: str, dry_run: bool = False) -> bool:
    """Create an IAM user. Returns True if created, False if already exists."""
    if user_exists(iam_client, username):
        logger.warning(f"User already exists, skipping creation: {username}")
        return False

    if dry_run:
        logger.info(f"[DRY RUN] Would create user: {username}")
        return True

    try:
        iam_client.create_user(
            UserName=username,
            Tags=[{"Key": "ManagedBy", "Value": "iam-lifecycle-pipeline"}],
        )
        logger.info(f"Created IAM user: {username}")
        return True
    except ClientError as e:
        logger.error(f"Failed to create user {username}: {e}")
        raise


def assign_group(iam_client, username: str, group: str, dry_run: bool = False):
    if dry_run:
        logger.info(f"[DRY RUN] Would add {username} to group: {group}")
        return

    try:
        iam_client.add_user_to_group(GroupName=group, UserName=username)
        logger.info(f"Added {username} to group: {group}")
    except ClientError as e:
        logger.error(f"Failed to add {username} to group {group}: {e}")
        raise


def enforce_mfa_policy(iam_client, username: str, policy_arn: str, dry_run: bool = False):
    """Attach the MFA enforcement policy directly to the user."""
    if dry_run:
        logger.info(f"[DRY RUN] Would attach MFA policy to: {username}")
        return

    try:
        iam_client.attach_user_policy(UserName=username, PolicyArn=policy_arn)
        logger.info(f"Attached MFA enforcement policy to: {username}")
    except ClientError as e:
        logger.error(f"Failed to attach MFA policy to {username}: {e}")
        raise


def provision_from_feed(input_path: str, dry_run: bool = False, mfa_policy_arn: str = None):
    iam = get_iam_client()
    results = {"created": [], "skipped": [], "failed": []}

    with open(input_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            username = row["username"].strip()
            department = row["department"].strip().lower()
            role = row["role"].strip().lower()
            status = row["status"].strip().lower()

            if status != "active":
                logger.info(f"Skipping inactive user: {username}")
                results["skipped"].append(username)
                continue

            group = resolve_group(department, role)

            try:
                created = create_user(iam, username, dry_run=dry_run)
                if created:
                    assign_group(iam, username, group, dry_run=dry_run)
                    if mfa_policy_arn:
                        enforce_mfa_policy(iam, username, mfa_policy_arn, dry_run=dry_run)
                    audit_log(
                        action="PROVISION",
                        username=username,
                        details={"department": department, "role": role, "group": group},
                        dry_run=dry_run,
                    )
                    results["created"].append(username)
                else:
                    results["skipped"].append(username)
            except Exception as e:
                logger.error(f"Provisioning failed for {username}: {e}")
                results["failed"].append(username)

    logger.info(
        f"Provisioning complete — created: {len(results['created'])}, "
        f"skipped: {len(results['skipped'])}, failed: {len(results['failed'])}"
    )
    return results


def main():
    parser = argparse.ArgumentParser(description="Provision IAM users from an HR feed CSV.")
    parser.add_argument("--input", required=True, help="Path to HR feed CSV")
    parser.add_argument("--dry-run", action="store_true", help="Simulate actions without making AWS calls")
    parser.add_argument("--mfa-policy-arn", default=None, help="ARN of MFA enforcement IAM policy")
    args = parser.parse_args()

    results = provision_from_feed(args.input, dry_run=args.dry_run, mfa_policy_arn=args.mfa_policy_arn)
    if results["failed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
