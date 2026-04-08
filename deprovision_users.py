"""
Deprovisioning script — Leaver workflow.

Reads a deprovision list CSV and for each user:
  1. Removes all IAM group memberships
  2. Detaches all managed policies
  3. Deletes inline policies
  4. Deactivates MFA devices
  5. Deletes access keys
  6. Disables console login (delete login profile)
  7. Tags user as DEPROVISIONED (preserved for audit — not deleted)
  8. Logs every action to the audit log

Users are intentionally NOT deleted — the account is disabled and tagged
so the audit trail remains intact for compliance purposes.

Run:
    python -m python.deprovisioning.deprovision_users --input data/sample_inputs/deprovision_list.csv [--dry-run]
"""

import argparse
import csv
import sys

from botocore.exceptions import ClientError

from python.utils.aws_helpers import get_iam_client, user_exists
from python.utils.logger import audit_log, get_logger

logger = get_logger(__name__)


def remove_from_all_groups(iam_client, username: str, dry_run: bool = False):
    groups = iam_client.list_groups_for_user(UserName=username)["Groups"]
    for group in groups:
        if dry_run:
            logger.info(f"[DRY RUN] Would remove {username} from group: {group['GroupName']}")
            continue
        iam_client.remove_user_from_group(GroupName=group["GroupName"], UserName=username)
        logger.info(f"Removed {username} from group: {group['GroupName']}")


def detach_managed_policies(iam_client, username: str, dry_run: bool = False):
    policies = iam_client.list_attached_user_policies(UserName=username)["AttachedPolicies"]
    for policy in policies:
        if dry_run:
            logger.info(f"[DRY RUN] Would detach policy: {policy['PolicyName']} from {username}")
            continue
        iam_client.detach_user_policy(UserName=username, PolicyArn=policy["PolicyArn"])
        logger.info(f"Detached policy {policy['PolicyName']} from {username}")


def delete_inline_policies(iam_client, username: str, dry_run: bool = False):
    policy_names = iam_client.list_user_policies(UserName=username)["PolicyNames"]
    for name in policy_names:
        if dry_run:
            logger.info(f"[DRY RUN] Would delete inline policy: {name} from {username}")
            continue
        iam_client.delete_user_policy(UserName=username, PolicyName=name)
        logger.info(f"Deleted inline policy {name} from {username}")


def deactivate_mfa_devices(iam_client, username: str, dry_run: bool = False):
    devices = iam_client.list_mfa_devices(UserName=username)["MFADevices"]
    for device in devices:
        if dry_run:
            logger.info(f"[DRY RUN] Would deactivate MFA device: {device['SerialNumber']}")
            continue
        iam_client.deactivate_mfa_device(UserName=username, SerialNumber=device["SerialNumber"])
        logger.info(f"Deactivated MFA device for {username}: {device['SerialNumber']}")


def delete_access_keys(iam_client, username: str, dry_run: bool = False):
    keys = iam_client.list_access_keys(UserName=username)["AccessKeyMetadata"]
    for key in keys:
        if dry_run:
            logger.info(f"[DRY RUN] Would delete access key: {key['AccessKeyId']} for {username}")
            continue
        iam_client.delete_access_key(UserName=username, AccessKeyId=key["AccessKeyId"])
        logger.info(f"Deleted access key {key['AccessKeyId']} for {username}")


def disable_console_access(iam_client, username: str, dry_run: bool = False):
    try:
        if dry_run:
            logger.info(f"[DRY RUN] Would delete login profile for {username}")
            return
        iam_client.delete_login_profile(UserName=username)
        logger.info(f"Deleted console login profile for {username}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            logger.info(f"No console login profile found for {username} — skipping")
        else:
            raise


def tag_as_deprovisioned(iam_client, username: str, reason: str, dry_run: bool = False):
    if dry_run:
        logger.info(f"[DRY RUN] Would tag {username} as DEPROVISIONED")
        return
    iam_client.tag_user(
        UserName=username,
        Tags=[
            {"Key": "Status", "Value": "DEPROVISIONED"},
            {"Key": "DeprovisionReason", "Value": reason},
            {"Key": "ManagedBy", "Value": "iam-lifecycle-pipeline"},
        ],
    )
    logger.info(f"Tagged {username} as DEPROVISIONED")


def deprovision_user(iam_client, username: str, reason: str, dry_run: bool = False):
    if not user_exists(iam_client, username):
        logger.warning(f"User not found, skipping: {username}")
        return False

    logger.info(f"Starting deprovisioning for: {username}")
    remove_from_all_groups(iam_client, username, dry_run)
    detach_managed_policies(iam_client, username, dry_run)
    delete_inline_policies(iam_client, username, dry_run)
    deactivate_mfa_devices(iam_client, username, dry_run)
    delete_access_keys(iam_client, username, dry_run)
    disable_console_access(iam_client, username, dry_run)
    tag_as_deprovisioned(iam_client, username, reason, dry_run)

    audit_log(
        action="DEPROVISION",
        username=username,
        details={"reason": reason},
        dry_run=dry_run,
    )
    logger.info(f"Deprovisioning complete for: {username}")
    return True


def deprovision_from_list(input_path: str, dry_run: bool = False):
    iam = get_iam_client()
    results = {"deprovisioned": [], "skipped": [], "failed": []}

    with open(input_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            username = row["username"].strip()
            reason = row.get("reason", "unspecified").strip()
            try:
                success = deprovision_user(iam, username, reason, dry_run=dry_run)
                if success:
                    results["deprovisioned"].append(username)
                else:
                    results["skipped"].append(username)
            except Exception as e:
                logger.error(f"Deprovisioning failed for {username}: {e}")
                results["failed"].append(username)

    logger.info(
        f"Deprovisioning complete — processed: {len(results['deprovisioned'])}, "
        f"skipped: {len(results['skipped'])}, failed: {len(results['failed'])}"
    )
    return results


def main():
    parser = argparse.ArgumentParser(description="Deprovision IAM users from a leaver list CSV.")
    parser.add_argument("--input", required=True, help="Path to deprovision list CSV")
    parser.add_argument("--dry-run", action="store_true", help="Simulate without making AWS calls")
    args = parser.parse_args()

    results = deprovision_from_list(args.input, dry_run=args.dry_run)
    if results["failed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
