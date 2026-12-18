"""purge_audit_log, erase_audit_log_user and the deletes behind them."""

from datetime import timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.utils import timezone

from django_audit_log.models import (
    AccessLog,
    LogIpAddress,
    LogPath,
    LogSessionKey,
    LogUser,
    LogUserAgent,
    sha256_hex,
)
from django_audit_log.retention import (
    delete_in_batches,
    erase_users,
    purge,
    unused_ip_addresses,
    unused_paths,
    unused_sessions,
    unused_user_agents,
    unused_users,
)

pytestmark = pytest.mark.django_db


def _agent(text: str) -> LogUserAgent:
    return LogUserAgent.objects.get_or_create(sha256=sha256_hex(text), defaults={"user_agent": text})[0]


def _log(
    *,
    days_ago: float = 0,
    user: str | None = None,
    ip: str | None = None,
    session: str | None = None,
    agent: str | None = None,
    route: str | None = None,
    path: str | None = None,
    referrer: str | None = None,
    response_url: str | None = None,
) -> AccessLog:
    return AccessLog.objects.create(
        timestamp=timezone.now() - timedelta(days=days_ago),
        method="GET",
        status_code=200,
        user=LogUser.objects.get_or_create(user_pk=user)[0] if user else None,
        ip=LogIpAddress.objects.get_or_create(address=ip)[0] if ip else None,
        session_key=LogSessionKey.objects.get_or_create(key_hash=session)[0] if session else None,
        user_agent=_agent(agent) if agent else None,
        route=LogPath.get_for(route) if route else None,
        path=LogPath.get_for(path) if path else None,
        referrer=LogPath.get_for(referrer) if referrer else None,
        response_url=LogPath.get_for(response_url) if response_url else None,
    )


def _purge(*args: str) -> str:
    out = StringIO()
    call_command("purge_audit_log", *args, stdout=out)
    return out.getvalue()


def test_purge_deletes_only_rows_older_than_days():
    old = _log(days_ago=31)
    recent = _log(days_ago=29)
    output = _purge("--days", "30")
    assert list(AccessLog.objects.all()) == [recent]
    assert not AccessLog.objects.filter(pk=old.pk).exists()
    assert "access logs: 1" in output


def test_purge_requires_days():
    with pytest.raises(CommandError, match="--days"):
        call_command("purge_audit_log")


@pytest.mark.parametrize("days", ["0", "-5"])
def test_purge_refuses_days_below_one(days):
    _log(days_ago=1)
    with pytest.raises(CommandError, match="1 or more"):
        _purge("--days", days)
    assert AccessLog.objects.count() == 1


def test_purge_refuses_batch_size_below_one():
    with pytest.raises(CommandError, match="batch-size"):
        _purge("--days", "1", "--batch-size", "0")


def test_purge_dry_run_deletes_nothing():
    _log(days_ago=40, user="1")
    output = _purge("--days", "30", "--dry-run")
    assert AccessLog.objects.count() == 1
    assert LogUser.objects.count() == 1
    assert "Would delete 1 access logs" in output


def test_purge_deletes_in_batches():
    for _ in range(5):
        _log(days_ago=10)
    _purge("--days", "1", "--batch-size", "2")
    assert AccessLog.objects.count() == 0


def test_purge_removes_lookup_rows_left_unused():
    _log(
        days_ago=40,
        user="old-user",
        ip="192.0.2.1",
        session="a" * 64,
        agent="old agent",
        route="/old/",
        path="/old/1/",
        referrer="/from/",
        response_url="/to/",
    )
    _purge("--days", "30")
    assert LogUser.objects.count() == 0
    assert LogIpAddress.objects.count() == 0
    assert LogSessionKey.objects.count() == 0
    assert LogUserAgent.objects.count() == 0
    assert LogPath.objects.count() == 0


def test_purge_keeps_lookup_rows_still_used():
    shared = {"user": "7", "ip": "192.0.2.7", "session": "b" * 64, "agent": "shared agent"}
    _log(days_ago=40, route="/a/", path="/p/", referrer="/r/", response_url="/u/", **shared)
    # Each path survives only through the one column that still points at it.
    _log(days_ago=1, route="/p/", **shared)
    _log(days_ago=1, path="/r/")
    _log(days_ago=1, referrer="/u/")
    _log(days_ago=1, response_url="/a/")
    _purge("--days", "30")
    assert LogUser.objects.filter(user_pk="7").exists()
    assert LogIpAddress.objects.filter(address="192.0.2.7").exists()
    assert LogSessionKey.objects.filter(key_hash="b" * 64).exists()
    assert LogUserAgent.objects.filter(user_agent="shared agent").exists()
    assert set(LogPath.objects.values_list("path", flat=True)) == {"/a/", "/p/", "/r/", "/u/"}


def test_purge_keeps_excluded_paths_and_agents():
    """An exclusion is a setting kept in the table; losing it would start logging again."""
    LogPath.objects.create(path="/healthz", sha256=sha256_hex("/healthz"), exclude_path=True)
    LogUserAgent.objects.create(user_agent="probe", sha256=sha256_hex("probe"), exclude_agent=True)
    LogPath.get_for("/unused/")
    _agent("unused agent")
    _purge("--days", "30")
    assert list(LogPath.objects.values_list("path", flat=True)) == ["/healthz"]
    assert list(LogUserAgent.objects.values_list("user_agent", flat=True)) == ["probe"]


def test_purge_function_reports_counts():
    _log(days_ago=5, user="1", ip="192.0.2.1")
    _log(days_ago=0, route="/kept/")
    counts = purge(timezone.now() - timedelta(days=1))
    assert counts.access_logs == 1
    assert counts.lookups["users"] == 1
    assert counts.lookups["IP addresses"] == 1
    assert LogPath.objects.filter(path="/kept/").exists()


@pytest.mark.parametrize(
    ("unused", "column", "make"),
    [
        (unused_users, "user", lambda: LogUser.objects.create(user_pk="race")),
        (unused_sessions, "session_key", lambda: LogSessionKey.objects.create(key_hash="d" * 64)),
        (unused_ip_addresses, "ip", lambda: LogIpAddress.objects.create(address="192.0.2.99")),
        (unused_user_agents, "user_agent", lambda: _agent("race agent")),
        (unused_paths, "route", lambda: LogPath.get_for("/race/")),
    ],
    ids=["user-cascade", "session-set-null", "ip-set-null", "agent-protect", "path-protect"],
)
def test_lookup_used_after_it_was_picked_is_kept_with_its_new_log(unused, column, make):
    """A request logged between picking a batch and deleting it keeps its log and its lookup.

    Django's delete() would cascade (users) or empty the column (sessions, IPs) by primary
    key here, removing or blanking a log committed after the batch was picked.
    """
    row = make()
    logged = []

    def log_before_first_write(execute, sql, params, many, context):
        """Commit a request's log just before the first DELETE or UPDATE runs."""
        if not logged and sql.lstrip().upper().startswith(("DELETE", "UPDATE")):
            logged.append(AccessLog.objects.create(method="GET", **{column: row}))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(log_before_first_write):
        delete_in_batches(unused(), batch_size=10)
    assert len(logged) == 1
    assert type(row).objects.filter(pk=row.pk).exists()
    assert AccessLog.objects.filter(pk=logged[0].pk, **{column: row}).exists()


def test_delete_in_batches_refuses_batch_size_below_one():
    with pytest.raises(ValueError, match="batch_size"):
        delete_in_batches(AccessLog.objects.all(), batch_size=0)


def _erase(*args: str) -> str:
    out = StringIO()
    call_command("erase_audit_log_user", *args, stdout=out)
    return out.getvalue()


def test_erase_deletes_the_users_rows_and_what_only_they_used():
    _log(user="42", ip="192.0.2.42", session="c" * 64, agent="their phone", route="/mine/")
    _log(user="42", ip="192.0.2.1", agent="shared browser", route="/shared/")
    _log(user="43", ip="192.0.2.1", agent="shared browser", route="/shared/")
    output = _erase("42")
    assert not LogUser.objects.filter(user_pk="42").exists()
    assert AccessLog.objects.filter(user__user_pk="43").count() == 1
    assert AccessLog.objects.count() == 1
    assert list(LogIpAddress.objects.values_list("address", flat=True)) == ["192.0.2.1"]
    assert LogSessionKey.objects.count() == 0
    assert list(LogUserAgent.objects.values_list("user_agent", flat=True)) == ["shared browser"]
    assert list(LogPath.objects.values_list("path", flat=True)) == ["/shared/"]
    assert "Erased 1 user(s)" in output
    assert "access logs: 2" in output


def test_erase_several_users_and_report_unknown_ones():
    _log(user="1")
    _log(user="2")
    output = _erase("1", "2", "999")
    assert LogUser.objects.count() == 0
    assert AccessLog.objects.count() == 0
    assert "No access logs for user 999." in output
    assert "Erased 2 user(s)" in output


def test_erase_unknown_user_deletes_nothing():
    _log(user="1")
    LogPath.get_for("/unused/")
    output = _erase("999")
    assert AccessLog.objects.count() == 1
    assert LogPath.objects.filter(path="/unused/").exists()
    assert "Erased" not in output


def test_erase_refuses_batch_size_below_one():
    with pytest.raises(CommandError, match="batch-size"):
        _erase("1", "--batch-size", "0")


def test_erase_users_in_batches():
    for _ in range(5):
        _log(user="5")
    counts = erase_users(["5"], batch_size=2)
    assert counts.access_logs == 5
    assert counts.lookups["users"] == 1
    assert AccessLog.objects.count() == 0
