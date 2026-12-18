"""What is copied out of a request: client IP, route, scrubbing and the STORE_* switches."""

from __future__ import annotations

import io

import pytest
from django.contrib.auth.models import AnonymousUser, User
from django.contrib.sessions.backends.base import SessionBase
from django.contrib.sessions.backends.db import SessionStore
from django.db import DataError
from django.http import HttpResponse, HttpResponseRedirect
from django.test import RequestFactory
from django.urls import resolve

from django_audit_log.conf import get_settings
from django_audit_log.models import LogSessionKey
from django_audit_log.protocols import Decision
from django_audit_log.request_info import (
    MAX_TEXT,
    SCRUBBED,
    build_record,
    clean_text,
    client_ip,
    is_sensitive,
    route_of,
)
from tests.writes_support import writes_settings  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("writes_settings")

factory = RequestFactory()
LOG = Decision(log=True, reason="test", sample_rate=0.5)


def resolved(request):
    request.resolver_match = resolve(request.path_info)
    return request


def record(request, response=None, user=None):
    return build_record(request, response or HttpResponse(), LOG, get_settings(), user)


# --- Client IP ---


def test_ip_without_proxies_ignores_forwarded_header():
    request = factory.get("/", REMOTE_ADDR="203.0.113.7", HTTP_X_FORWARDED_FOR="127.0.0.1")
    assert client_ip(request, 0) == "203.0.113.7"


def test_ip_behind_one_proxy_is_the_rightmost_entry():
    # The client wrote "127.0.0.1"; the proxy appended the address it saw.
    request = factory.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="127.0.0.1, 198.51.100.9")
    assert client_ip(request, 1) == "198.51.100.9"


def test_ip_behind_two_proxies_is_second_from_right():
    request = factory.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="1.1.1.1, 198.51.100.9, 10.0.0.1")
    assert client_ip(request, 2) == "198.51.100.9"


def test_ip_with_fewer_entries_than_proxies_falls_back_to_remote_addr():
    request = factory.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="198.51.100.9")
    assert client_ip(request, 2) == "10.0.0.2"


@pytest.mark.parametrize("junk", ["not-an-ip", "1.2.3.4.5", "<script>"])
def test_ip_that_is_not_an_address_is_none(junk):
    assert client_ip(factory.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR=junk), 1) is None


def test_ipv6_is_normalised():
    assert client_ip(factory.get("/", REMOTE_ADDR="2001:DB8:0:0::1"), 0) == "2001:db8::1"


# --- Route ---


def test_route_is_the_pattern_not_the_path():
    assert route_of(resolved(factory.get("/items/42/"))) == "/items/<int:pk>/"


def test_route_joins_included_patterns():
    assert route_of(resolved(factory.get("/api/things/abc/"))) == "/api/things/<slug:slug>/"


def test_regex_route_loses_its_caret():
    assert route_of(resolved(factory.get("/legacy/7/"))) == r"/legacy/(?P<pk>\d+)/$"


def test_route_of_unresolved_request_is_none():
    assert route_of(factory.get("/nowhere/")) is None


# --- Scrubbing ---


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "old_password",
        "new_password1",
        "new_password2",
        "otp",
        "token",
        "reset_token",
        "client_secret",
        "code",
        "api_key",
        "csrfmiddlewaretoken",
        "Authorization",
    ],
)
def test_sensitive_names_are_scrubbed(name):
    data = record(factory.get("/", {name: "s3cret", "q": "kept"})).data
    assert data["get"] == {name: SCRUBBED, "q": "kept"}


def test_sensitive_match_ignores_case():
    assert is_sensitive("NEW_PASSWORD1", ("pass",))
    assert not is_sensitive("username", ("pass",))


def test_post_fields_are_scrubbed():
    request = factory.post(
        "/", "username=ana&old_password=x&new_password1=y", content_type="application/x-www-form-urlencoded"
    )
    assert record(request).data == {"post": {"username": "ana", "old_password": SCRUBBED, "new_password1": SCRUBBED}}


def test_repeated_fields_are_kept_as_a_list():
    assert record(factory.get("/?tag=a&tag=b")).data == {"get": {"tag": ["a", "b"]}}


def test_json_body_is_not_stored():
    request = factory.post("/", data='{"password": "x"}', content_type="application/json")
    assert record(request).data == {}


def test_store_data_off_stores_nothing(settings):
    settings.AUDIT_LOG_STORE_DATA = False
    assert record(factory.get("/", {"q": "x"})).data == {}


# --- STORE_* switches ---


def test_ip_stored_by_default_and_not_when_switched_off(settings):
    request = factory.get("/", REMOTE_ADDR="203.0.113.7")
    assert record(request).ip == "203.0.113.7"
    settings.AUDIT_LOG_STORE_IP = False
    assert record(request).ip is None


def test_raw_paths_only_when_store_path_is_on(settings):
    request = resolved(factory.get("/items/5/", HTTP_REFERER="https://example.com/from/here/?code=1"))
    response = HttpResponseRedirect("/to/there/?token=abc")
    off = record(request, response)
    assert (off.route, off.path, off.referrer, off.response_url) == ("/items/<int:pk>/", None, None, None)
    settings.AUDIT_LOG_STORE_PATH = True
    on = record(request, response)
    # Query strings, which can carry tokens, are dropped from all three.
    assert (on.path, on.referrer, on.response_url) == ("/items/5/", "/from/here/", "/to/there/")


@pytest.mark.django_db
def test_user_id_and_name(settings):
    user = User.objects.create_user("ana")
    stored = record(factory.get("/"), user=user)
    assert (stored.user_pk, stored.user_name) == (str(user.pk), "ana")
    settings.AUDIT_LOG_STORE_USERNAME = False
    assert record(factory.get("/"), user=user).user_name == ""


def test_anonymous_user_is_not_stored():
    assert record(factory.get("/"), user=AnonymousUser()).user_pk is None


@pytest.mark.django_db
def test_session_key_is_stored_as_its_hash():
    request = factory.get("/")
    request.session = SessionStore()
    request.session.create()
    key = request.session.session_key
    assert key is not None
    stored = record(request).session_key_hash
    assert stored == LogSessionKey.hash_key(key)
    assert key not in stored


@pytest.mark.django_db
def test_saved_empty_session_is_stored():
    """Sites give anonymous visitors a session key with nothing in it; it still groups
    their requests."""
    request = factory.get("/")
    request.session = SessionStore()
    request.session.create()
    key = request.session.session_key
    assert key is not None
    request.session = SessionStore(session_key=key)
    assert record(request).session_key_hash == LogSessionKey.hash_key(key)


def test_no_session_no_hash():
    assert record(factory.get("/")).session_key_hash is None


def test_chosen_headers_are_kept(settings):
    settings.AUDIT_LOG_HEADERS = ["X-App-Version"]
    request = factory.get("/", HTTP_X_APP_VERSION="3.7.1", HTTP_X_OTHER="no")
    assert record(request).headers == {"X-App-Version": "3.7.1"}


def test_long_user_agent_is_cut():
    assert len(record(factory.get("/", HTTP_USER_AGENT="x" * 10_000)).user_agent) == MAX_TEXT


def test_record_carries_status_method_and_sample_rate():
    stored = record(factory.put("/"), HttpResponse(status=418))
    assert (stored.method, stored.status_code, stored.sample_rate) == ("PUT", 418, 0.5)


# --- Values a client can send that the database would refuse (review round 1) ---


def test_nul_in_fields_is_replaced():
    # Postgres's jsonb refuses \u0000, so one NUL used to lose the whole row.
    data = record(factory.get("/?a%00b=x%00y")).data
    assert data == {"get": {"a\ufffdb": "x\ufffdy"}}


def test_nul_in_path_and_header_is_replaced(settings):
    settings.AUDIT_LOG_STORE_PATH = True
    settings.AUDIT_LOG_HEADERS = ["X-App-Version"]
    stored = record(factory.get("/a%00b/", HTTP_X_APP_VERSION="1\x002", HTTP_USER_AGENT="UA\x00"))
    assert (stored.path, stored.headers["X-App-Version"], stored.user_agent) == ("/a\ufffdb/", "1\ufffd2", "UA\ufffd")


def test_long_header_and_method_are_cut(settings):
    settings.AUDIT_LOG_HEADERS = ["X-App-Version"]
    request = factory.generic("X" * 40, "/", HTTP_X_APP_VERSION="v" * 5000)
    stored = record(request)
    assert (len(stored.headers["X-App-Version"]), len(stored.method)) == (MAX_TEXT, 16)


def test_one_proxy_without_forwarded_header_uses_remote_addr():
    assert client_ip(factory.get("/", REMOTE_ADDR="10.0.0.2"), 1) == "10.0.0.2"


def test_unparsed_multipart_body_is_not_read():
    request = factory.post("/", {"name": "x", "upload": io.BytesIO(b"data")})
    assert record(request).data == {}
    assert not hasattr(request, "_post")


def test_multipart_body_the_view_parsed_is_stored():
    request = factory.post("/", {"name": "x"})
    request.POST  # the view read it  # noqa: B018
    assert record(request).data == {"post": {"name": "x"}}


def test_body_django_refuses_still_logs_the_rest(settings):
    settings.DATA_UPLOAD_MAX_NUMBER_FIELDS = 1
    request = factory.post("/?q=1", "a=1&b=2", content_type="application/x-www-form-urlencoded")
    assert record(request).data == {"get": {"q": "1"}}


def test_lone_surrogate_is_replaced():
    # Django decodes the query string with a charset the client names; unicode_escape
    # turns "\\ud800" into a lone surrogate, which Postgres refuses (review round 2).
    request = factory.get("/?a=%5Cud800", CONTENT_TYPE="text/plain; charset=unicode_escape")
    assert request.GET["a"] == "\ud800"
    assert record(request).data == {"get": {"a": "\ufffd"}}


def test_valid_text_is_kept():
    assert clean_text("ok é 😀") == "ok é 😀"


def test_sensitive_name_is_cleaned_too():
    assert record(factory.get("/?pass%00word=x")).data == {"get": {"pass\ufffdword": SCRUBBED}}


def test_every_repeated_value_is_cleaned():
    assert record(factory.get("/?t=a%00&t=b%00")).data == {"get": {"t": ["a\ufffd", "b\ufffd"]}}


def test_referrer_path_is_cleaned_and_long_paths_cut(settings):
    settings.AUDIT_LOG_STORE_PATH = True
    stored = record(factory.get("/" + "p" * 5000, HTTP_REFERER="https://example.com/x\x00y/"))
    assert stored.referrer == "/x\ufffdy/"
    assert stored.path is not None
    assert len(stored.path) == MAX_TEXT


def test_method_is_cleaned():
    assert record(factory.generic("GE\x00T", "/")).method == "GE\ufffdT"


def test_too_many_query_fields_still_logs_the_rest(settings):
    # Review round 3: Django refuses to read the query string, and the whole row was lost.
    settings.DATA_UPLOAD_MAX_NUMBER_FIELDS = 2
    stored = record(factory.get("/?a=1&b=2&c=3", REMOTE_ADDR="203.0.113.7"))
    assert (stored.data, stored.ip) == ({}, "203.0.113.7")


@pytest.mark.django_db
def test_long_user_name_is_cut_to_its_column(monkeypatch):
    user = User.objects.create_user("ana")
    monkeypatch.setattr(user, "get_username", lambda: "n" * 300)
    assert len(record(factory.get("/"), user=user).user_name) == 255


# --- Parts Django reads on the record's behalf (review round 4) ---


class UserThatFailsToLoad:
    """Like request.user when the session lookup fails on a client's bad cookie."""

    @property
    def is_authenticated(self):
        raise DataError("PostgreSQL text fields cannot contain NUL")


def test_a_user_that_fails_to_load_is_left_out():
    stored = record(factory.get("/?q=1"), user=UserThatFailsToLoad())
    assert (stored.user_pk, stored.user_name, stored.data) == (None, "", {"get": {"q": "1"}})


def test_a_session_that_fails_to_read_is_left_out():
    class BrokenSession(SessionBase):
        @property
        def session_key(self):
            raise DataError("bad key")

    request = factory.get("/")
    request.session = BrokenSession()
    assert record(request).session_key_hash is None


@pytest.mark.django_db
def test_user_name_is_cleaned(monkeypatch):
    user = User.objects.create_user("ana")
    monkeypatch.setattr(user, "get_username", lambda: "a\x00b")
    assert record(factory.get("/"), user=user).user_name == "a\ufffdb"
