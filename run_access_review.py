"""
Access Review script — Mover/Reviewer workflow.

For every IAM user tagged as managed by this pipeline:
  1. Checks last activity via IAM credential report
  2. Flags dormant accounts (no activity in N days)
  3. Pulls IAM Access Analyzer findings for overly permissive policies
  4. Generates a JSON access review report and writes it to S3

Run:
    python -m python.access_review.run_access_review [--dormant-days 90] [--bucket my-audit-bucket] [--dry-run]
"""

import argparse
import csv
import io
import json
import time
from datetime import datetime, timezone, timedelta

from botocore.exceptions import ClientError

from python.utils.aws_helpers import (
    get_iam_client,
    get_access_analyzer_client,
    get_s3_client,
    upload_report_to_s3,
)
from python.utils.logger import audit_log, get_logger

logger = get_logger(__name__)

PIPELINE_TAG = "iam-lifecycle-pipeline"


def get_managed_users(iam_client) -> list[dict]:
    """Return all IAM users tagged as managed by this pipeline."""
    paginator = iam_client.get_paginator("list_users")
    managed = []
    for page in paginator.paginate():
        for user in page["Users"]:
            tags_resp = iam_client.list_user_tags(UserName=user["UserName"])
            tags = {t["Key"]: t["Value"] for t in tags_resp["Tags"]}
            if tags.get("ManagedBy") == PIPELINE_TAG:
                managed.append(user)
    return managed


def generate_credential_report(iam_client):
    """Trigger and wait for IAM credential report generation."""
    while True:
        resp = iam_client.generate_credential_report()
        if resp["State"] == "COMPLETE":
            break
        logger.info("Waiting for credential report...")
        time.sleep(3)

    report = iam_client.get_credential_report()
    content = report["Content"].decode("utf-8")
    reader = csv.DictReader(io.StringIO(content))
    return {row["user"]: row for row in reader}


def flag_dormant_accounts(users: list[dict], cred_report: dict, dormant_days: int) -> list[dict]:
    """Flag users with no console or key activity in the past N days."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=dormant_days)
    flagged = []

    for user in users:
        username = user["UserName"]
        row = cred_report.get(username)
        if not row:
            continue

        last_used_str = row.get("password_last_used", "no_information")
        dormant = False

        if last_used_str in ("no_information", "N/A", ""):
            # Never logged in — flag if account is older than cutoff
            created_at = user["CreateDate"]
            if created_at.replace(tzinfo=timezone.utc) < cutoff:
                dormant = True
        else:
            last_used = datetime.fromisoformat(last_used_str.replace("Z", "+00:00"))
            if last_used < cutoff:
                dormant = True

        if dormant:
            flagged.append({
                "username": username,
                "reason": "DORMANT",
                "last_activity": last_used_str,
                "dormant_threshold_days": dormant_days,
            })
            logger.warning(f"Dormant account flagged: {username} (last activity: {last_used_str})")

    return flagged


def get_access_analyzer_findings(analyzer_client) -> list[dict]:
    """Return all active Access Analyzer findings (overly permissive policies, public access, etc.)."""
    try:
        analyzers = analyzer_client.list_analyzers()["analyzers"]
        if not analyzers:
            logger.warning("No Access Analyzer configured. Skipping findings.")
            return []

        analyzer_arn = analyzers[0]["arn"]
        paginator = analyzer_client.get_paginator("list_findings")
        findings = []
        for page in paginator.paginate(analyzerArn=analyzer_arn, filter={"status": {"eq": ["ACTIVE"]}}):
            findings.extend(page["findings"])
        return findings
    except ClientError as e:
        logger.error(f"Access Analyzer error: {e}")
        return []


def run_access_review(dormant_days: int = 90, bucket: str = None, dry_run: bool = False):
    iam = get_iam_client()
    analyzer = get_access_analyzer_client()
    s3 = get_s3_client() if bucket else None

    logger.info("Fetching managed users...")
    users = get_managed_users(iam)
    logger.info(f"Found {len(users)} managed users.")

    logger.info("Generating credential report...")
    cred_report = generate_credential_report(iam)

    logger.info(f"Checking for dormant accounts (threshold: {dormant_days} days)...")
    dormant_flags = flag_dormant_accounts(users, cred_report, dormant_days)

    logger.info("Pulling Access Analyzer findings...")
    analyzer_findings = get_access_analyzer_findings(analyzer)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_users_reviewed": len(users),
        "dormant_accounts": dormant_flags,
        "access_analyzer_findings_count": len(analyzer_findings),
        "access_analyzer_findings": [
            {
                "id": f["id"],
                "resource": f["resource"],
                "resource_type": f["resourceType"],
                "condition": f.get("condition", {}),
                "status": f["status"],
            }
            for f in analyzer_findings
        ],
    }

    for flag in dormant_flags:
        audit_log(
            action="ACCESS_REVIEW_FLAG",
            username=flag["username"],
            details={"reason": flag["reason"], "last_activity": flag["last_activity"]},
            dry_run=dry_run,
        )

    report_json = json.dumps(report, indent=2)
    report_key = f"access-reviews/{datetime.now(timezone.utc).strftime('%Y-%m-%d')}-access-review.json"

    if bucket and not dry_run:
        upload_report_to_s3(s3, bucket, report_key, report_json)
    else:
        logger.info(f"[DRY RUN] Would upload report to s3://{bucket}/{report_key}" if bucket else "No S3 bucket specified — report not uploaded.")
        print(report_json)

    logger.info(
        f"Access review complete — {len(dormant_flags)} dormant accounts flagged, "
        f"{len(analyzer_findings)} Access Analyzer findings."
    )
    return report


def main():
    parser = argparse.ArgumentParser(description="Run IAM access review.")
    parser.add_argument("--dormant-days", type=int, default=90, help="Days of inactivity before flagging")
    parser.add_argument("--bucket", default=None, help="S3 bucket to upload the review report")
    parser.add_argument("--dry-run", action="store_true", help="Simulate without uploading to S3")
    args = parser.parse_args()

    run_access_review(dormant_days=args.dormant_days, bucket=args.bucket, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
