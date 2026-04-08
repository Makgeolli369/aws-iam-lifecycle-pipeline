"""
Unit tests for access review logic.
"""

from datetime import datetime, timezone, timedelta
from python.access_review.run_access_review import flag_dormant_accounts


def _make_user(username: str, days_old: int = 200):
    return {
        "UserName": username,
        "CreateDate": datetime.now(timezone.utc) - timedelta(days=days_old),
    }


def test_dormant_account_flagged_by_last_used():
    users = [_make_user("olduser")]
    last_used = (datetime.now(timezone.utc) - timedelta(days=100)).isoformat()
    cred_report = {"olduser": {"password_last_used": last_used}}

    flags = flag_dormant_accounts(users, cred_report, dormant_days=90)
    assert len(flags) == 1
    assert flags[0]["username"] == "olduser"
    assert flags[0]["reason"] == "DORMANT"


def test_active_account_not_flagged():
    users = [_make_user("activeuser")]
    last_used = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    cred_report = {"activeuser": {"password_last_used": last_used}}

    flags = flag_dormant_accounts(users, cred_report, dormant_days=90)
    assert len(flags) == 0


def test_never_logged_in_old_account_flagged():
    users = [_make_user("neverlogin", days_old=200)]
    cred_report = {"neverlogin": {"password_last_used": "no_information"}}

    flags = flag_dormant_accounts(users, cred_report, dormant_days=90)
    assert len(flags) == 1


def test_never_logged_in_new_account_not_flagged():
    users = [_make_user("newuser", days_old=5)]
    cred_report = {"newuser": {"password_last_used": "no_information"}}

    flags = flag_dormant_accounts(users, cred_report, dormant_days=90)
    assert len(flags) == 0


def test_multiple_users_mixed():
    users = [_make_user("olduser", 200), _make_user("newuser", 10)]
    old_last_used = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    new_last_used = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    cred_report = {
        "olduser": {"password_last_used": old_last_used},
        "newuser": {"password_last_used": new_last_used},
    }

    flags = flag_dormant_accounts(users, cred_report, dormant_days=90)
    assert len(flags) == 1
    assert flags[0]["username"] == "olduser"
