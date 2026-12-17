"""DatabaseWriter and BackgroundWriter: lookup rows, races, remembered ids and batches."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from django.db import IntegrityError, connection
from django.db.models import QuerySet
from django.test.utils import CaptureQueriesContext

from django_audit_log.models import (
    AccessLog,
    DeviceType,
    LogIpAddress,
    LogPath,
    LogSessionKey,
    LogUser,
    LogUserAgent,
    sha256_hex,
)
from django_audit_log.protocols import ParsedUserAgent, RequestRecord
from django_audit_log.writer import DatabaseWriter, RememberedIds, fit_to_columns
from tests.writes_support import FakeParser, writes_settings  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("writes_settings")

RECORD = RequestRecord(
    timestamp=datetime(2026, 12, 18, 1, 0, tzinfo=UTC),
    method="POST",
    status_code=201,
    route="/items/<int:pk>/",
    path="/items/5/",
    referrer="/from/",
    response_url="/to/",
    user_pk="42",
    user_name="ana",
    session_key_hash="a" * 64,
    ip="203.0.113.7",
    user_agent="Firefox/120",
    data={"post": {"q": "x"}},
    headers={"X-App-Version": "3.7"},
    sample_rate=0.5,
)


@pytest.mark.django_db
def test_write_stores_every_field():
    DatabaseWriter().write(RECORD)
    row = AccessLog.objects.select_related(
        "route", "path", "referrer", "response_url", "user", "session_key", "ip", "user_agent"
    ).get()
    assert (row.method, row.status_code, row.timestamp) == ("POST", 201, RECORD.timestamp)
    assert row.route is not None
    assert row.route.path == "/items/<int:pk>/"
    assert row.path is not None
    assert row.path.path == "/items/5/"
    assert row.referrer is not None
    assert row.referrer.path == "/from/"
    assert row.response_url is not None
    assert row.response_url.path == "/to/"
    assert row.user is not None
    assert (row.user.user_pk, row.user.user_name) == ("42", "ana")
    assert row.session_key is not None
    assert row.session_key.key_hash == "a" * 64
    assert row.ip is not None
    assert row.ip.address == "203.0.113.7"
    assert row.user_agent is not None
    assert (row.user_agent.user_agent, row.user_agent.browser) == ("Firefox/120", "Test")
    assert row.user_agent.device_type == DeviceType.DESKTOP
    assert (row.data, row.headers, row.sample_rate) == (RECORD.data, RECORD.headers, 0.5)


@pytest.mark.django_db
def test_empty_fields_stay_empty():
    bare = RequestRecord(timestamp=RECORD.timestamp, method="GET", status_code=404, route=None)
    DatabaseWriter().write(bare)
    row = AccessLog.objects.get()
    assert [row.route_id, row.path_id, row.user_id, row.session_key_id, row.ip_id, row.user_agent_id] == [None] * 6
    assert LogPath.objects.count() == LogUser.objects.count() == LogUserAgent.objects.count() == 0


@pytest.mark.django_db
def test_lookup_rows_are_shared():
    writer = DatabaseWriter()
    writer.write(RECORD)
    DatabaseWriter().write(RECORD)
    assert AccessLog.objects.count() == 2
    assert LogPath.objects.count() == 4
    assert LogUser.objects.count() == LogSessionKey.objects.count() == LogIpAddress.objects.count() == 1
    assert LogUserAgent.objects.count() == 1


@pytest.mark.django_db
def test_user_agent_is_parsed_once():
    DatabaseWriter().write(RECORD)
    DatabaseWriter().write(RECORD)
    assert FakeParser.calls == 1


@pytest.mark.django_db(transaction=True)
def test_username_follows_the_latest_request():
    # One writer, so the rename must get past the ids it remembers.
    writer = DatabaseWriter()
    writer.write(RECORD)
    writer.write(replace(RECORD, user_name="ana.maria"))
    assert LogUser.objects.get().user_name == "ana.maria"


@pytest.mark.django_db
def test_user_agent_inserted_by_another_process_meanwhile(monkeypatch):
    # Finding 2.5: two first requests with one agent at the same moment. The other
    # process inserts the row after this one looked and found nothing.
    def parse_while_another_process_inserts(_self, user_agent):
        LogUserAgent.objects.create(user_agent=user_agent, sha256=sha256_hex(user_agent), browser="Other")
        return ParsedUserAgent(browser="Mine")

    monkeypatch.setattr(FakeParser, "parse", parse_while_another_process_inserts)
    DatabaseWriter().write(RECORD)
    agent = LogUserAgent.objects.get()
    assert agent.browser == "Other"
    assert AccessLog.objects.get().user_agent_id == agent.pk


@pytest.mark.django_db
def test_path_inserted_by_another_process_meanwhile(monkeypatch):
    # get_or_create's first read misses; the insert then hits the unique sha256, and
    # the writer must use the other process's row rather than fail.
    real_get = QuerySet.get
    inserted: list[LogPath] = []

    def get_after_other_insert(queryset, *args, **kwargs):
        if queryset.model is LogPath and not inserted:
            inserted.append(LogPath.objects.create(path="/items/<int:pk>/", sha256=sha256_hex("/items/<int:pk>/")))
            raise LogPath.DoesNotExist
        return real_get(queryset, *args, **kwargs)

    monkeypatch.setattr(QuerySet, "get", get_after_other_insert)
    DatabaseWriter().write(replace(RECORD, path=None, referrer=None, response_url=None))
    assert AccessLog.objects.get().route_id == inserted[0].pk
    assert LogPath.objects.count() == 1


# --- Remembered ids (need real commits, so transaction=True) ---


@pytest.mark.django_db(transaction=True)
def test_steady_state_is_one_insert():
    writer = DatabaseWriter()
    writer.write(RECORD)
    with CaptureQueriesContext(connection) as ctx:
        writer.write(replace(RECORD, data={}))
    inserts = [q["sql"] for q in ctx.captured_queries if q["sql"].startswith("INSERT")]
    assert len(inserts) == 1
    assert len([q for q in ctx.captured_queries if q["sql"].startswith("SELECT")]) == 0
    assert AccessLog.objects.count() == 2


@pytest.mark.django_db(transaction=True)
def test_remembered_row_deleted_meanwhile_is_made_again():
    writer = DatabaseWriter()
    writer.write(RECORD)
    # As purge_audit_log or a per-user erase would: the rows the writer remembers go.
    AccessLog.objects.all().delete()
    LogUser.objects.all().delete()
    LogPath.objects.all().delete()
    writer.write(RECORD)
    row = AccessLog.objects.get()
    assert row.user_id == LogUser.objects.get().pk
    assert LogPath.objects.count() == 4


def test_remembered_ids_empty_when_full(monkeypatch):
    remembered = RememberedIds()
    monkeypatch.setattr(remembered, "max_size", 2)
    remembered.put("path", "a", 1)
    remembered.put("path", "b", 2)
    remembered.put("path", "c", 3)
    assert (remembered.get("path", "a"), remembered.get("path", "c")) == (None, 3)


@pytest.mark.django_db
def test_remembered_ids_are_not_trusted_inside_a_transaction():
    # Inside a transaction a stale id only fails at commit, too late to retry, so every
    # value is looked up again.
    writer = DatabaseWriter()
    writer.write(RECORD)
    with CaptureQueriesContext(connection) as ctx:
        writer.write(RECORD)
    assert any(q["sql"].startswith("SELECT") for q in ctx.captured_queries)


@pytest.mark.django_db
def test_failed_insert_inside_a_transaction_is_not_retried(monkeypatch):
    writer = DatabaseWriter()
    calls = []

    def failing_insert(_records, *, trust_remembered):
        calls.append(trust_remembered)
        raise IntegrityError("stale")

    monkeypatch.setattr(writer, "_insert", failing_insert)
    with pytest.raises(IntegrityError):
        writer.write(RECORD)
    assert calls == [False]


@pytest.mark.django_db
def test_long_parsed_values_are_cut_to_their_columns(monkeypatch):
    # Finding from review: ua-parser can return a device model longer than its column,
    # and Postgres then refuses the insert, so that agent is never logged.
    monkeypatch.setattr(
        FakeParser, "parse", lambda _self, _ua: ParsedUserAgent(device_model="M" * 300, browser="B" * 300)
    )
    DatabaseWriter().write(RECORD)
    agent = LogUserAgent.objects.get()
    assert (len(agent.device_model), len(agent.browser)) == (100, 100)


def test_fit_to_columns_leaves_short_and_non_text_values():
    values = {"browser": "Firefox", "is_bot": True, "device_type": DeviceType.MOBILE}
    assert fit_to_columns(LogUserAgent, values) == values
