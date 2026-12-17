"""What a client sends cannot sign a user out, bloat the log, or plant a session."""

from urllib.parse import urlencode

import pytest
from django.contrib.auth.models import User
from django.db import connection
from django.test.utils import CaptureQueriesContext

from django_audit_log.models import AccessLog, LogPath
from django_audit_log.request_info import FIELDS_LEFT_OUT, MAX_FIELDS, MAX_TEXT
from django_audit_log.retention import delete_in_batches, unused_paths
from tests.test_middleware import MIDDLEWARE
from tests.writes_support import writes_settings  # noqa: F401 - a fixture

pytestmark = pytest.mark.django_db


@pytest.fixture
def audit_middleware(writes_settings):  # noqa: F811 - the fixture imported above
    writes_settings.MIDDLEWARE = MIDDLEWARE
    return writes_settings


def test_rotated_secret_key_does_not_sign_the_user_out(client, audit_middleware):
    """Loading the user after a SECRET_KEY rotation gives the session a new key, too late
    for the cookie already written; a view that never read request.user then signed its
    user out."""
    audit_middleware.SECRET_KEY = "the-old-secret"
    user = User.objects.create_superuser("ana", password="pw")
    client.force_login(user)
    audit_middleware.SECRET_KEY = "the-new-secret"
    audit_middleware.SECRET_KEY_FALLBACKS = ["the-old-secret"]

    assert client.get("/items/5/").status_code == 200
    assert AccessLog.objects.filter(user__user_pk=str(user.pk)).exists()
    assert client.get("/admin/").status_code == 200


@pytest.mark.usefixtures("audit_middleware")
def test_signed_in_user_is_recorded_when_the_view_never_read_it(client):
    user = User.objects.create_user("ana", password="pw")
    client.force_login(user)
    client.get("/items/5/")
    assert list(AccessLog.objects.values_list("user__user_pk", "user__user_name")) == [(str(user.pk), "ana")]


@pytest.mark.usefixtures("audit_middleware")
def test_anonymous_request_has_no_user(client):
    client.get("/items/5/")
    assert AccessLog.objects.get().user is None


@pytest.mark.usefixtures("audit_middleware")
def test_form_names_values_and_field_count_are_capped(client):
    fields = {"comment": "x" * (MAX_TEXT * 3), "n" * (MAX_TEXT * 2): "v"}
    fields |= {f"f{i}": "1" for i in range(MAX_FIELDS + 20)}
    client.post("/nowhere/", urlencode(fields), content_type="application/x-www-form-urlencoded")
    post = AccessLog.objects.get().data["post"]
    assert len(post["comment"]) == MAX_TEXT
    assert "n" * MAX_TEXT in post
    assert post[FIELDS_LEFT_OUT] == len(fields) - MAX_FIELDS
    assert len(post) == MAX_FIELDS + 1


@pytest.mark.usefixtures("audit_middleware")
def test_repeated_values_of_one_field_are_capped(client):
    client.get("/items/1/?" + urlencode([("tag", str(i)) for i in range(MAX_FIELDS * 2)]))
    assert len(AccessLog.objects.get().data["get"]["tag"]) == MAX_FIELDS


def test_made_up_session_cookie_is_not_recorded(client, audit_middleware):
    """Without the auth middleware nothing loads the session, and session_key is then
    the cookie's own text."""
    audit_middleware.MIDDLEWARE = [m for m in MIDDLEWARE if "auth" not in m]
    client.cookies[audit_middleware.SESSION_COOKIE_NAME] = "attackerchosen1234"
    client.get("/items/1/")
    assert AccessLog.objects.get().session_key is None


def test_real_session_is_recorded_without_the_auth_middleware(client, audit_middleware):
    audit_middleware.MIDDLEWARE = [m for m in MIDDLEWARE if "auth" not in m]
    session = client.session
    session["seen"] = True
    session.save()
    client.cookies[audit_middleware.SESSION_COOKIE_NAME] = session.session_key
    client.get("/items/1/")
    assert AccessLog.objects.get().session_key is not None


def test_each_batch_starts_after_the_last():
    """Rows that stay (lookups still in use) must not be scanned again for every batch."""
    used = LogPath.get_for("/used/")
    AccessLog.objects.create(method="GET", route=used)
    for n in range(3):
        LogPath.get_for(f"/unused/{n}/")
    with CaptureQueriesContext(connection) as queries:
        assert delete_in_batches(unused_paths(), batch_size=1) == 3
    picks = [q["sql"] for q in queries.captured_queries if q["sql"].startswith("SELECT")]
    assert len(picks) == 4
    assert all('"id" >' in sql for sql in picks[1:])
    assert list(LogPath.objects.values_list("path", flat=True)) == ["/used/"]
