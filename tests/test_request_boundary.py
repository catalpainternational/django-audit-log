"""What a client sends cannot sign a user out, bloat the log, or plant a session."""

from urllib.parse import urlencode

import pytest
from django.contrib.auth.models import User
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils.functional import SimpleLazyObject

from django_audit_log.models import AccessLog, LogPath
from django_audit_log.request_info import FIELDS_LEFT_OUT, MAX_FIELDS, MAX_PART_TEXT, MAX_TEXT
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


def stored_characters(part):
    return sum(
        len(name) + sum(len(v) for v in ([value] if isinstance(value, str) else value)) for name, value in part.items()
    )


@pytest.mark.usefixtures("audit_middleware")
def test_a_whole_form_post_is_capped_not_just_each_field(client):
    """10 fields sent 100 times each with 2,048 characters: about 2 MB, inside Django's
    own limits, and every field and value inside the per-field caps."""
    body = urlencode([(f"f{n}", "x" * MAX_TEXT) for n in range(10) for _ in range(100)])
    client.post("/nowhere/", body, content_type="application/x-www-form-urlencoded")
    post = AccessLog.objects.get().data["post"]
    assert stored_characters({k: v for k, v in post.items() if k != FIELDS_LEFT_OUT}) == MAX_PART_TEXT
    assert post[FIELDS_LEFT_OUT] == 9
    assert all(post["f0"]), "values past the budget are dropped, not kept empty"


@pytest.mark.usefixtures("audit_middleware")
def test_a_client_field_cannot_pose_as_the_left_out_count(client):
    client.get("/items/1/?" + urlencode({FIELDS_LEFT_OUT: "0", "q": "a"}))
    assert AccessLog.objects.get().data["get"] == {"q": "a", FIELDS_LEFT_OUT: 1}


def logged_user_pk():
    user = AccessLog.objects.get().user
    return None if user is None else user.user_pk


@pytest.mark.usefixtures("audit_middleware")
def test_inactive_user_is_not_recorded(client):
    """Django serves a deactivated user's old cookie as anonymous, so must the log."""
    user = User.objects.create_user("ana", password="pw")
    client.force_login(user)
    User.objects.filter(pk=user.pk).update(is_active=False)
    client.get("/items/5/")
    assert logged_user_pk() is None


@pytest.mark.usefixtures("audit_middleware")
def test_session_from_before_a_password_change_is_not_recorded(client):
    user = User.objects.create_user("ana", password="pw")
    client.force_login(user)
    user.set_password("new")
    user.save()
    client.get("/items/5/")
    assert logged_user_pk() is None


def test_session_of_a_backend_no_longer_listed_is_not_recorded(client, audit_middleware):
    user = User.objects.create_user("ana", password="pw")
    client.force_login(user)
    audit_middleware.AUTHENTICATION_BACKENDS = ["django.contrib.auth.backends.RemoteUserBackend"]
    client.get("/items/5/")
    assert logged_user_pk() is None


def token_user(get_response):
    """Stands in for token middleware: a lazy user that has nothing to do with the session."""

    def middleware(request):
        request.user = SimpleLazyObject(lambda: User.objects.get(username="ana"))
        return get_response(request)

    return middleware


def test_lazy_user_from_other_middleware_is_recorded(client, audit_middleware):
    audit_middleware.MIDDLEWARE = [*MIDDLEWARE, "tests.test_request_boundary.token_user"]
    user = User.objects.create_user("ana", password="pw")
    client.get("/items/5/")
    assert logged_user_pk() == str(user.pk)


def test_made_up_session_cookie_is_not_recorded(client, audit_middleware):
    """Without the auth middleware nothing loads the session, and session_key is then
    the cookie's own text."""
    audit_middleware.MIDDLEWARE = [m for m in MIDDLEWARE if "auth" not in m]
    client.cookies[audit_middleware.SESSION_COOKIE_NAME] = "attackerchosen1234"
    client.get("/items/1/")
    assert AccessLog.objects.get().session_key is None


def test_made_up_signed_cookie_session_is_not_recorded(client, audit_middleware):
    audit_middleware.SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
    client.cookies[audit_middleware.SESSION_COOKIE_NAME] = "attackerchosen1234"
    client.get("/items/1/")
    assert AccessLog.objects.get().session_key is None


def test_real_signed_cookie_session_is_recorded(client, audit_middleware):
    audit_middleware.SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
    client.force_login(User.objects.create_user("ana", password="pw"))
    client.get("/items/1/")
    assert AccessLog.objects.get().session_key is not None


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
