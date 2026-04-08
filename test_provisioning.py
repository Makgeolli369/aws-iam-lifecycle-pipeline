"""
Unit tests for provisioning logic.
All AWS calls are mocked — no real credentials needed.
"""

import pytest
from unittest.mock import MagicMock, patch
from botocore.exceptions import ClientError

from python.provisioning.provision_users import create_user, assign_group, provision_from_feed
from python.utils.aws_helpers import resolve_group


# ── resolve_group ─────────────────────────────────────────────────────────────

def test_resolve_group_engineering():
    assert resolve_group("engineering", "developer") == "grp-engineering"

def test_resolve_group_finance():
    assert resolve_group("finance", "analyst") == "grp-finance"

def test_resolve_group_contractor_overrides_department():
    # Contractors always go to grp-contractors regardless of department
    assert resolve_group("engineering", "contractor") == "grp-contractors"
    assert resolve_group("finance", "contractor") == "grp-contractors"

def test_resolve_group_unknown_department():
    assert resolve_group("unknown_dept", "developer") == "grp-default"


# ── create_user ───────────────────────────────────────────────────────────────

def test_create_user_success():
    mock_iam = MagicMock()
    mock_iam.get_user.side_effect = ClientError(
        {"Error": {"Code": "NoSuchEntity"}}, "get_user"
    )
    result = create_user(mock_iam, "testuser", dry_run=False)
    assert result is True
    mock_iam.create_user.assert_called_once_with(
        UserName="testuser",
        Tags=[{"Key": "ManagedBy", "Value": "iam-lifecycle-pipeline"}],
    )

def test_create_user_already_exists():
    mock_iam = MagicMock()
    mock_iam.get_user.return_value = {"User": {"UserName": "testuser"}}
    result = create_user(mock_iam, "testuser", dry_run=False)
    assert result is False
    mock_iam.create_user.assert_not_called()

def test_create_user_dry_run():
    mock_iam = MagicMock()
    mock_iam.get_user.side_effect = ClientError(
        {"Error": {"Code": "NoSuchEntity"}}, "get_user"
    )
    result = create_user(mock_iam, "testuser", dry_run=True)
    assert result is True
    mock_iam.create_user.assert_not_called()


# ── assign_group ──────────────────────────────────────────────────────────────

def test_assign_group_called():
    mock_iam = MagicMock()
    assign_group(mock_iam, "testuser", "grp-engineering", dry_run=False)
    mock_iam.add_user_to_group.assert_called_once_with(
        GroupName="grp-engineering", UserName="testuser"
    )

def test_assign_group_dry_run_skips_aws():
    mock_iam = MagicMock()
    assign_group(mock_iam, "testuser", "grp-engineering", dry_run=True)
    mock_iam.add_user_to_group.assert_not_called()
