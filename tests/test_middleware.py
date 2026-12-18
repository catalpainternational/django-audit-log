"""AuditLogMiddleware and AccessLogMixin, end to end through the test client."""

from __future__ import annotations

import pytest
from django.contrib.auth.models import User
from django.core.signals import request_finished
from django.db import close_old_connections, connection
from django.http import HttpResponse
from django.test import AsyncClient, Client, RequestFactory
from django.test.utils import CaptureQueriesContext

from django_audit_log.middleware import AuditLogMiddleware
from django_audit_log.models import AccessLog, LogPath
from tests.writes_support import writes_settings  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("audit_middleware")

# First in the list, as the docs say, so it sees the response the client gets.
MIDDLEWARE = [
    "django_audit_log.middleware.AuditLogMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.http.ConditionalGetMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
WITHOUT_AUDIT = MIDDLEWARE[1:]
UA = "Firefox/120"


@pytest.fixture
def audit_middleware(writes_settings):  # noqa: F811 - the fixture imported above
    writes_settings.MIDDLEWARE = MIDDLEWARE
    return writes_settings


class FailingWriter:
    def write(self, record):
        raise RuntimeError("database is down")

    async def awrite(self, record):
        raise RuntimeError("database is down")


class FailingRules:
    def decide(self, request, response):
        raise RuntimeError("rules broke")


@pytest.mark.django_db
def test_a_request_is_logged():
    user = User.objects.create_user("ana")
    client = Client(HTTP_USER_AGENT=UA)
    client.force_login(user)
    response = client.get("/items/5/?q=x")
    assert response.status_code == 200
    row = AccessLog.objects.select_related("route", "user", "user_agent").get()
    assert row.route is not None
    assert row.route.path == "/items/<int:pk>/"
    assert row.path_id is None
    assert row.user is not None
    assert row.user.user_pk == str(user.pk)
    assert row.session_key_id is not None
    assert row.data == {"get": {"q": "x"}}
    assert row.status_code == 200


@pytest.mark.django_db
def test_a_nul_in_the_query_string_is_still_logged():
    # On Postgres the jsonb column refused it and the row was lost (review round 1).
    Client().get("/items/1/?a=%00")
    assert AccessLog.objects.get().data == {"get": {"a": "\ufffd"}}


@pytest.mark.django_db
def test_a_lone_surrogate_in_the_query_string_is_still_logged():
    # Review round 2: Postgres refused it, and the row was lost.
    Client().get("/items/1/?a=%5Cud800", CONTENT_TYPE="text/plain; charset=unicode_escape")
    assert AccessLog.objects.get().data == {"get": {"a": "\ufffd"}}


@pytest.mark.django_db
def test_too_many_query_fields_are_still_logged():
    # Review round 3: Django's field limit made the whole row disappear.
    query = "&".join(f"f{n}=1" for n in range(1001))
    assert Client().get(f"/items/1/?{query}").status_code == 200
    assert AccessLog.objects.get().data == {}


@pytest.mark.django_db
def test_a_session_cookie_with_a_nul_is_still_logged():
    # Review round 4: on Postgres, loading the session for this cookie fails, and the
    # row was lost. On SQLite the lookup simply finds nothing.
    response = Client().get("/items/5/", HTTP_COOKIE='sessionid="abcdefgh\\000"')
    assert response.status_code == 200
    assert AccessLog.objects.get().user_id is None


@pytest.mark.django_db
def test_a_404_is_logged_without_a_route():
    assert Client().get("/nowhere/").status_code == 404
    assert AccessLog.objects.get().route_id is None


@pytest.mark.django_db
def test_a_failing_view_is_logged_as_500():
    client = Client(raise_request_exception=False)
    assert client.get("/boom/").status_code == 500
    assert AccessLog.objects.get().status_code == 500


@pytest.mark.django_db
def test_write_waits_for_the_response_to_close():
    request = RequestFactory().get("/items/1/")
    response = AuditLogMiddleware(lambda _request: HttpResponse("ok"))(request)
    assert AccessLog.objects.count() == 0
    # As the test client does: closing fires request_finished, which would close the
    # test's database connection.
    request_finished.disconnect(close_old_connections)
    try:
        response.close()
    finally:
        request_finished.connect(close_old_connections)
    assert AccessLog.objects.count() == 1


@pytest.mark.django_db
def test_a_redirect_made_by_a_later_middleware_is_logged():
    # Review round 1: placed below CommonMiddleware, the write went with the response
    # CommonMiddleware threw away for its add-a-slash redirect.
    assert Client().get("/items/5").status_code == 301
    assert AccessLog.objects.get().status_code == 301


@pytest.mark.django_db
def test_a_304_made_by_a_later_middleware_is_logged():
    response = Client().get("/items/5/")
    Client().get("/items/5/", HTTP_IF_NONE_MATCH=response["ETag"])
    assert sorted(AccessLog.objects.values_list("status_code", flat=True)) == [200, 304]


@pytest.mark.django_db
def test_a_response_without_closers_is_written_at_once():
    class BareResponse(HttpResponse):
        def __getattribute__(self, name):
            if name == "_resource_closers":
                raise AttributeError(name)
            return super().__getattribute__(name)

    AuditLogMiddleware(lambda _request: BareResponse("ok"))(RequestFactory().get("/items/1/"))
    assert AccessLog.objects.count() == 1


@pytest.mark.django_db
def test_a_failing_writer_does_not_fail_the_request(settings, caplog):
    settings.AUDIT_LOG_WRITER = "tests.test_middleware.FailingWriter"
    response = Client().get("/items/1/")
    assert (response.status_code, response.content) == (200, b"ok")
    assert "could not write" in caplog.text
    assert "database is down" in caplog.text


@pytest.mark.django_db
def test_failing_rules_do_not_fail_the_request(settings, caplog):
    settings.AUDIT_LOG_RULES = "tests.test_middleware.FailingRules"
    assert Client().get("/items/1/").status_code == 200
    assert "could not read the request to /items/1/" in caplog.text


@pytest.mark.django_db
def test_a_missing_writer_class_does_not_fail_the_request(settings, caplog):
    settings.AUDIT_LOG_WRITER = "nowhere.Writer"
    assert Client().get("/items/1/").status_code == 200
    assert "AUDIT_LOG_WRITER" in caplog.text


@pytest.mark.django_db
def test_excluded_request_writes_nothing(settings):
    settings.AUDIT_LOG_EXCLUDED_URLS = [r"/items/"]
    with CaptureQueriesContext(connection) as ctx:
        Client().get("/items/1/")
    assert AccessLog.objects.count() == LogPath.objects.count() == 0
    # The URL check comes first and needs no database.
    assert len(ctx) == 0


@pytest.mark.django_db
def test_mixin_logs_a_view_without_the_middleware(settings):
    settings.MIDDLEWARE = WITHOUT_AUDIT
    Client().get("/mixin/")
    Client().get("/items/1/")
    assert AccessLog.objects.count() == 1


@pytest.mark.django_db
def test_mixin_and_middleware_log_once():
    Client().get("/mixin/")
    assert AccessLog.objects.count() == 1


# --- Async (transaction=True: the async ORM writes on another thread's connection) ---


@pytest.mark.django_db(transaction=True)
async def test_async_request_is_logged():
    response = await AsyncClient(HTTP_USER_AGENT=UA).get("/async/3/")
    assert response.status_code == 200
    row = await AccessLog.objects.select_related("route").aget()
    assert row.route is not None
    assert row.route.path == "/async/<int:pk>/"


@pytest.mark.django_db(transaction=True)
async def test_async_signed_in_user_is_logged():
    user = await User.objects.acreate_user("bea")
    client = AsyncClient()
    await client.aforce_login(user)
    await client.get("/async/3/")
    row = await AccessLog.objects.select_related("user").aget()
    assert row.user is not None
    assert row.user.user_pk == str(user.pk)


@pytest.mark.django_db(transaction=True)
async def test_async_failing_writer_does_not_fail_the_request(settings, caplog):
    settings.AUDIT_LOG_WRITER = "tests.test_middleware.FailingWriter"
    response = await AsyncClient().get("/async/3/")
    assert response.status_code == 200
    assert "database is down" in caplog.text


@pytest.mark.django_db(transaction=True)
async def test_async_mixin_view_is_logged_once():
    await AsyncClient().get("/async-mixin/")
    assert await AccessLog.objects.acount() == 1


@pytest.mark.django_db(transaction=True)
async def test_async_mixin_without_middleware(settings):
    settings.MIDDLEWARE = WITHOUT_AUDIT
    await AsyncClient().get("/async-mixin/")
    assert await AccessLog.objects.acount() == 1


def test_middleware_is_sync_and_async_capable():
    assert AuditLogMiddleware.sync_capable
    assert AuditLogMiddleware.async_capable


@pytest.mark.django_db(transaction=True)
def test_queries_per_logged_request():
    # Finding 3.2: 0.0.7 added 23 queries to a first request and 13 to each one after.
    user = User.objects.create_user("cai")
    client = Client(HTTP_USER_AGENT=UA, REMOTE_ADDR="203.0.113.7")
    client.force_login(user)
    counts = []
    for pk in (1, 2, 3):
        with CaptureQueriesContext(connection) as ctx:
            client.get(f"/items/{pk}/")
        counts.append(len(ctx))
    # Steady state: the session and user loads (Django's own, which the logging
    # triggers) and one insert.
    assert counts[1:] == [3, 3]
    assert AccessLog.objects.count() == 3
