"""The admin pages: escaping, permissions, buttons and how many queries a page costs."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from django.contrib import admin
from django.contrib.auth.models import Permission, User
from django.db import connection
from django.db.models import OuterRef, Q
from django.db.models.signals import post_save
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from django_audit_log.admin import base
from django_audit_log.admin.ip import LogIpAddressAdmin
from django_audit_log.admin.path import LogPathAdmin
from django_audit_log.admin.session import LogSessionKeyAdmin
from django_audit_log.admin.user import LogUserAdmin
from django_audit_log.admin.user_agent import LogUserAgentAdmin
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

pytestmark = pytest.mark.django_db

SCRIPT = "<script>alert('x')</script>"
ESCAPED = "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"
AUDIT_MODELS = (AccessLog, LogIpAddress, LogPath, LogSessionKey, LogUser, LogUserAgent)


def make_agent(text: str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", **fields) -> LogUserAgent:
    defaults = {"browser": "Firefox", "operating_system": "Linux", "device_type": DeviceType.DESKTOP}
    return LogUserAgent.objects.create(user_agent=text, sha256=sha256_hex(text), **(defaults | fields))


def make_logs(count: int, *, user: LogUser | None = None, agent: LogUserAgent | None = None) -> list[AccessLog]:
    user = user or LogUser.objects.get_or_create(user_pk="1", defaults={"user_name": "alice"})[0]
    agent = agent or LogUserAgent.objects.filter(sha256=sha256_hex("default")).first() or make_agent("default")
    route = LogPath.get_for("/items/<int:pk>/")
    ip = LogIpAddress.objects.get_or_create(address="192.0.2.1")[0]
    session = LogSessionKey.objects.get_or_create(key_hash=LogSessionKey.hash_key("s1"))[0]
    return AccessLog.objects.bulk_create(
        AccessLog(method="GET", status_code=200, route=route, user=user, user_agent=agent, ip=ip, session_key=session)
        for _ in range(count)
    )


def staff_client(*perms: str) -> Client:
    """A client signed in as staff holding only ``perms`` (codenames in this app)."""
    user = User.objects.create_user("staff", password="pw", is_staff=True)
    user.user_permissions.set(
        Permission.objects.filter(content_type__app_label="django_audit_log", codename__in=perms)
    )
    client = Client()
    client.force_login(user)
    return client


@pytest.fixture
def superuser_client() -> Client:
    user = User.objects.create_superuser("root", password="pw")
    client = Client()
    client.force_login(user)
    return client


def change_url(obj) -> str:
    return reverse(f"admin:django_audit_log_{obj._meta.model_name}_change", args=[obj.pk])


# --- Escaping (report finding 2.1) ---


def test_script_in_user_agent_and_path_is_shown_as_text_on_every_page(superuser_client):
    """A visitor controls the user agent and the path; neither may run in a staff browser."""
    agent = make_agent(f"Evil {SCRIPT}", browser=SCRIPT, operating_system=SCRIPT, device_model=SCRIPT)
    user = LogUser.objects.create(user_pk="7", user_name=SCRIPT)
    route = LogPath.get_for(f"/{SCRIPT}/")
    raw_path = LogPath.get_for(f"/raw/{SCRIPT}")
    ip = LogIpAddress.objects.create(address="192.0.2.9")
    session = LogSessionKey.objects.create(key_hash="a" * 64)
    log = AccessLog.objects.create(
        method="GET",
        status_code=404,
        route=route,
        path=raw_path,
        referrer=raw_path,
        user=user,
        user_agent=agent,
        ip=ip,
        session_key=session,
        data={"q": SCRIPT},
        headers={"X-App-Version": SCRIPT},
    )
    pages = [
        reverse("admin:django_audit_log_accesslog_changelist"),
        reverse("admin:django_audit_log_loguser_changelist"),
        reverse("admin:django_audit_log_loguseragent_changelist"),
        reverse("admin:django_audit_log_logpath_changelist"),
        *(change_url(obj) for obj in (log, user, agent, route, raw_path, ip, session)),
        reverse("admin:django_audit_log_loguser_delete_logs", args=[user.pk]),
    ]
    for page in pages:
        response = superuser_client.get(page)
        assert response.status_code == 200, page
        content = response.content.decode()
        assert SCRIPT not in content, page
        assert ESCAPED in content, page


# --- Permissions (report finding 2.4) ---


def test_view_only_staff_cannot_bulk_delete_access_logs():
    make_logs(10)
    client = staff_client("view_accesslog")
    ids = list(AccessLog.objects.values_list("pk", flat=True))
    response = client.post(
        reverse("admin:django_audit_log_accesslog_changelist"),
        {"action": "delete_selected", "_selected_action": ids, "post": "yes"},
    )
    assert response.status_code in {200, 302}
    assert AccessLog.objects.count() == 10


def test_staff_with_delete_permission_can_bulk_delete_access_logs():
    make_logs(10)
    client = staff_client("view_accesslog", "delete_accesslog")
    ids = list(AccessLog.objects.values_list("pk", flat=True))
    client.post(
        reverse("admin:django_audit_log_accesslog_changelist"),
        {"action": "delete_selected", "_selected_action": ids, "post": "yes"},
    )
    assert AccessLog.objects.count() == 0


@pytest.mark.parametrize("model", [LogUser, LogUserAgent, LogPath, LogIpAddress, LogSessionKey])
def test_view_only_staff_cannot_run_delete_logs_action(model):
    make_logs(10)
    client = staff_client(f"view_{model._meta.model_name}")
    ids = list(model.objects.values_list("pk", flat=True))
    client.post(
        reverse(f"admin:django_audit_log_{model._meta.model_name}_changelist"),
        {"action": "delete_logs_action", "_selected_action": ids},
    )
    assert AccessLog.objects.count() == 10


@pytest.mark.parametrize("model", [LogUser, LogUserAgent, LogPath, LogIpAddress, LogSessionKey])
def test_delete_logs_action_deletes_only_the_selected_rows_logs(model):
    make_logs(3)
    other_user = LogUser.objects.create(user_pk="2")
    other = make_logs(2, user=other_user, agent=make_agent("other"))
    AccessLog.objects.filter(pk__in=[log.pk for log in other]).update(route=None, ip=None, session_key=None)
    client = staff_client(f"view_{model._meta.model_name}", "delete_accesslog")
    selected = model.objects.filter(pk=getattr(AccessLog.objects.exclude(user=other_user).first(), _fk(model)).pk)
    url = reverse(f"admin:django_audit_log_{model._meta.model_name}_changelist")
    form = {"action": "delete_logs_action", "_selected_action": list(selected.values_list("pk", flat=True))}

    confirm = client.post(url, form)
    assert confirm.status_code == 200
    assert "3 access log rows belong to 1 selected" in " ".join(confirm.content.decode().split())
    assert AccessLog.objects.count() == 5

    # Post back exactly the hidden fields the confirmation page rendered.
    client.post(url, hidden_fields(confirm.content.decode()))
    assert set(AccessLog.objects.values_list("pk", flat=True)) == {log.pk for log in other}


def test_delete_logs_action_on_a_path_also_deletes_logs_that_stored_it_as_the_raw_path(superuser_client):
    raw = LogPath.get_for("/raw/1/")
    kept = make_logs(1)[0]
    AccessLog.objects.create(method="GET", path=raw)
    superuser_client.post(
        reverse("admin:django_audit_log_logpath_changelist"),
        {"action": "delete_logs_action", "_selected_action": [raw.pk], "post": "yes"},
    )
    assert list(AccessLog.objects.values_list("pk", flat=True)) == [kept.pk]


def test_delete_logs_action_across_all_pages_asks_first_and_names_a_capped_count(superuser_client, monkeypatch):
    monkeypatch.setattr(base, "COUNT_CAP", 3)
    for i in range(5):
        make_logs(2, user=LogUser.objects.create(user_pk=f"u{i}"))
    url = reverse("admin:django_audit_log_loguser_changelist")
    listing = superuser_client.get(url).content.decode()
    assert "Select all 3+ users" in listing
    assert "All 3+ selected" in listing
    form = {"action": "delete_logs_action", "select_across": "1", "_selected_action": ["1"]}

    confirm = " ".join(superuser_client.post(url, form).content.decode().split())
    assert "More than 3 access log rows belong to more than 3 selected users" in confirm
    assert 'name="select_across" value="1"' in confirm
    assert AccessLog.objects.count() == 10

    superuser_client.post(url, form | {"post": "yes"})
    assert AccessLog.objects.count() == 0


def hidden_fields(page: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for name, value in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', page):
        fields.setdefault(name, []).append(value)
    return fields


def test_confirmed_delete_across_a_filtered_list_keeps_to_the_filter(superuser_client):
    """The confirmation form posts back to the list's own address, so its search still applies."""
    alice, bob = (
        LogUser.objects.create(user_pk="a", user_name="alice"),
        LogUser.objects.create(user_pk="b", user_name="bob"),
    )
    make_logs(2, user=alice)
    make_logs(2, user=LogUser.objects.create(user_pk="c", user_name="alice2"))  # matches the search, not ticked
    kept = make_logs(2, user=bob)
    url = reverse("admin:django_audit_log_loguser_changelist") + "?q=alice"
    form = {"action": "delete_logs_action", "select_across": "1", "_selected_action": [str(alice.pk)]}
    confirm = superuser_client.post(url, form).content.decode()
    assert '<form method="post">' in confirm  # no action attribute: the browser keeps ?q=alice
    superuser_client.post(url, hidden_fields(confirm))
    assert set(AccessLog.objects.values_list("pk", flat=True)) == {log.pk for log in kept}


def test_count_columns_are_not_sortable():
    """Sorting by a capped count would count for every row of the table."""
    for model_admin in (LogUserAdmin, LogUserAgentAdmin, LogPathAdmin, LogIpAddressAdmin, LogSessionKeyAdmin):
        assert not hasattr(model_admin.requests, "admin_order_field"), model_admin.__name__


def _fk(model) -> str:
    return {LogUser: "user", LogUserAgent: "user_agent", LogPath: "route", LogIpAddress: "ip"}.get(
        model, "session_key"
    )


def test_every_action_names_the_permission_it_needs():
    """Without allowed_permissions, Django shows an action to anyone who can open the list."""
    for model in AUDIT_MODELS:
        model_admin = admin.site._registry[model]
        for action in model_admin.actions or ():
            func = getattr(model_admin, action) if isinstance(action, str) else action
            assert getattr(func, "allowed_permissions", None), f"{model.__name__}.{action}"


def test_only_log_ip_and_session_rows_can_be_deleted_and_nothing_added_or_edited(superuser_client):
    make_logs(1)
    for model in AUDIT_MODELS:
        model_admin = admin.site._registry[model]
        request = superuser_client.get("/").wsgi_request
        request.user = User.objects.get(username="root")
        obj = model.objects.first()
        assert not model_admin.has_add_permission(request)
        assert not model_admin.has_change_permission(request, obj)
        deletable = model in {AccessLog, LogIpAddress, LogSessionKey}
        assert model_admin.has_delete_permission(request, obj) == deletable, model.__name__


# --- Buttons ---


def test_delete_logs_button_needs_delete_permission():
    log = make_logs(2)[0]
    assert log.user is not None
    url = reverse("admin:django_audit_log_loguser_delete_logs", args=[log.user.pk])
    client = staff_client("view_loguser")
    assert client.get(url).status_code == 403
    assert client.post(url).status_code == 403
    assert AccessLog.objects.count() == 2
    page = client.get(change_url(log.user)).content.decode()
    assert url not in page


def test_delete_logs_button_confirms_then_deletes_and_ignores_next(superuser_client):
    user = LogUser.objects.create(user_pk="9", user_name="bob")
    make_logs(3, user=user)
    make_logs(2)
    url = reverse("admin:django_audit_log_loguser_delete_logs", args=[user.pk])
    assert url in superuser_client.get(change_url(user)).content.decode()

    confirm = superuser_client.get(url)
    assert confirm.status_code == 200
    assert "3 access log rows belong to" in " ".join(confirm.content.decode().split())
    assert AccessLog.objects.count() == 5

    response = superuser_client.post(url, {"next": "https://evil.example/"})
    assert response.status_code == 302
    assert response["Location"] == change_url(user)
    assert AccessLog.objects.filter(user=user).count() == 0
    assert AccessLog.objects.count() == 2


def test_delete_logs_button_needs_view_permission_on_the_row():
    """Delete permission on logs alone must not show a username or IP the user cannot view."""
    log = make_logs(1)[0]
    assert log.user is not None
    url = reverse("admin:django_audit_log_loguser_delete_logs", args=[log.user.pk])
    client = staff_client("delete_accesslog")
    assert client.get(url).status_code == 403
    assert client.post(url).status_code == 403
    assert AccessLog.objects.count() == 1


def test_delete_logs_confirmation_names_a_capped_count(superuser_client, monkeypatch):
    monkeypatch.setattr(base, "COUNT_CAP", 3)
    log = make_logs(5)[0]
    assert log.user is not None
    page = superuser_client.get(reverse("admin:django_audit_log_loguser_delete_logs", args=[log.user.pk]))
    assert "More than 3 access log rows belong to" in " ".join(page.content.decode().split())


def test_delete_logs_button_for_a_missing_row_is_404(superuser_client):
    assert superuser_client.get(reverse("admin:django_audit_log_loguser_delete_logs", args=[999])).status_code == 404


@pytest.mark.parametrize(("model", "field"), [(LogPath, "exclude_path"), (LogUserAgent, "exclude_agent")])
def test_exclusion_button_toggles_and_needs_change_permission(model, field):
    make_logs(1)
    obj = model.objects.first()
    name = model._meta.model_name
    url = reverse(f"admin:django_audit_log_{name}_toggle_exclusion", args=[obj.pk])

    viewer = staff_client(f"view_{name}")
    assert viewer.post(url).status_code == 403
    assert "Stop logging it" not in viewer.get(change_url(obj)).content.decode()
    assert url not in viewer.get(change_url(obj)).content.decode()
    obj.refresh_from_db()
    assert getattr(obj, field) is False

    viewer.logout()
    User.objects.filter(username="staff").delete()
    editor = staff_client(f"view_{name}", f"change_{name}")
    page = editor.get(change_url(obj)).content.decode()
    assert url in page
    assert "Stop logging it" in page
    assert editor.get(url).status_code == 405
    response = editor.post(url, {"next": "https://evil.example/"})
    assert response["Location"] == change_url(obj)
    obj.refresh_from_db()
    assert getattr(obj, field) is True
    page = editor.get(change_url(obj)).content.decode()
    assert "Log it again" in page
    assert "are no longer logged" in page
    assert "are logged again" in editor.post(url, follow=True).content.decode()
    obj.refresh_from_db()
    assert getattr(obj, field) is False


@pytest.mark.parametrize(("model", "field"), [(LogPath, "exclude_path"), (LogUserAgent, "exclude_agent")])
def test_exclusion_actions(model, field):
    make_logs(1)
    name = model._meta.model_name
    ids = list(model.objects.values_list("pk", flat=True))
    url = reverse(f"admin:django_audit_log_{name}_changelist")

    staff_client(f"view_{name}").post(url, {"action": "exclude_action", "_selected_action": ids})
    assert not model.objects.filter(**{field: True}).exists()

    User.objects.filter(username="staff").delete()
    editor = staff_client(f"view_{name}", f"change_{name}")
    editor.post(url, {"action": "exclude_action", "_selected_action": ids})
    assert model.objects.filter(**{field: True}).count() == len(ids)
    editor.post(url, {"action": "include_action", "_selected_action": ids})
    assert not model.objects.filter(**{field: True}).exists()


# --- Counts and queries (report finding 3.5) ---


def test_list_counts_stop_at_the_cap(superuser_client, monkeypatch):
    monkeypatch.setattr(base, "COUNT_CAP", 3)
    make_logs(5)
    page = superuser_client.get(reverse("admin:django_audit_log_accesslog_changelist")).content.decode()
    assert "3+ access logs" in page
    users = superuser_client.get(reverse("admin:django_audit_log_loguser_changelist")).content.decode()
    assert "3+" in users


def test_per_row_count_reads_no_further_than_the_cap(monkeypatch):
    """The count column stops counting at the cap, rather than counting and then hiding it."""
    monkeypatch.setattr(base, "COUNT_CAP", 3)
    make_logs(5)
    counted = LogUser.objects.annotate(n=base.CappedLogCount(Q(user=OuterRef("pk")))).values_list("n", flat=True)
    assert list(counted) == [4]


def test_a_count_of_exactly_the_cap_is_exact(superuser_client, monkeypatch):
    monkeypatch.setattr(base, "COUNT_CAP", 3)
    make_logs(3)
    page = superuser_client.get(reverse("admin:django_audit_log_accesslog_changelist")).content.decode()
    assert "3 access logs" in page
    assert "3+" not in page
    users = superuser_client.get(reverse("admin:django_audit_log_loguser_changelist")).content.decode()
    assert '<td class="field-requests">3</td>' in users


def test_list_counts_below_the_cap_are_exact(superuser_client):
    make_logs(5)
    page = superuser_client.get(reverse("admin:django_audit_log_accesslog_changelist")).content.decode()
    assert "5 access logs" in page
    assert 'data-actions-icnt="5"' in page  # Django's own action-bar counter, below the cap
    users = superuser_client.get(reverse("admin:django_audit_log_loguser_changelist")).content.decode()
    assert '<td class="field-requests">5</td>' in users


def queries_for(client: Client, url: str) -> int:
    with CaptureQueriesContext(connection) as queries:
        assert client.get(url).status_code == 200
    return len(queries)


@pytest.mark.parametrize(
    "url_name",
    [
        "accesslog_changelist",
        "loguser_changelist",
        "loguseragent_changelist",
        "logpath_changelist",
        "logipaddress_changelist",
        "logsessionkey_changelist",
    ],
)
def test_list_page_queries_do_not_grow_with_rows(superuser_client, url_name):
    """0.0.x ran 252 queries for 60 access log rows; a list page now costs the same for 5 or 50."""
    url = reverse(f"admin:django_audit_log_{url_name}")
    for i in range(5):
        make_logs(1, user=LogUser.objects.create(user_pk=f"u{i}"), agent=make_agent(f"agent {i}"))
    few = queries_for(superuser_client, url)
    for i in range(5, 50):
        make_logs(1, user=LogUser.objects.create(user_pk=f"u{i}"), agent=make_agent(f"agent {i}"))
    assert queries_for(superuser_client, url) == few


def test_unfiltered_access_log_list_shows_device_charts(superuser_client):
    make_logs(3)
    url = reverse("admin:django_audit_log_accesslog_changelist")
    assert "Browsers, systems and devices" in superuser_client.get(url).content.decode()
    assert "Browsers, systems and devices" not in superuser_client.get(url, {"method": "GET"}).content.decode()


def test_user_page_shows_charts_and_ip_counts(superuser_client):
    log = make_logs(4)[0]
    AccessLog.objects.filter(pk=log.pk).update(ip=LogIpAddress.objects.create(address="198.51.100.7"))
    content = superuser_client.get(change_url(log.user)).content.decode()
    assert "192.0.2.1" in content
    assert "198.51.100.7" in content
    assert 'max="4" value="3"' in content  # the meter for the busier IP
    assert 'max="4" value="4"' in content  # browser, system and device: all four requests
    assert "Firefox" in content


# --- Filters ---


@pytest.mark.parametrize(("status", "kept"), [("2", 200), ("3", 302), ("4", 404), ("5", 503)])
def test_status_filter_keeps_one_class(superuser_client, status, kept):
    for code in (200, 299, 300, 302, 404, 503):
        AccessLog.objects.create(method="GET", status_code=code)
    changelist = superuser_client.get(reverse("admin:django_audit_log_accesslog_changelist"), {"status": status})
    codes = {log.status_code for log in changelist.context["cl"].result_list}
    assert kept in codes
    assert all(code is not None and code // 100 == int(status) for code in codes)


def test_active_filter_keeps_users_seen_in_the_window(superuser_client):
    recent, stale = LogUser.objects.create(user_pk="recent"), LogUser.objects.create(user_pk="stale")
    AccessLog.objects.create(method="GET", user=recent)
    AccessLog.objects.create(method="GET", user=stale, timestamp=timezone.now() - timedelta(days=40))
    changelist = superuser_client.get(reverse("admin:django_audit_log_loguser_changelist"), {"active": "30"})
    assert list(changelist.context["cl"].result_list) == [recent]


@pytest.mark.parametrize("model", [LogPath, LogUserAgent])
def test_exclusion_changes_send_post_save(superuser_client, model):
    """The request rules cache the exclusion flags and drop the cache on post_save."""
    make_logs(1)
    obj = model.objects.get()
    name = model._meta.model_name
    saved: list[object] = []

    def receiver(instance, **_):
        saved.append(instance.pk)

    post_save.connect(receiver, sender=model)
    try:
        superuser_client.post(reverse(f"admin:django_audit_log_{name}_toggle_exclusion", args=[obj.pk]))
        superuser_client.post(
            reverse(f"admin:django_audit_log_{name}_changelist"),
            {"action": "include_action", "_selected_action": [obj.pk]},
        )
    finally:
        post_save.disconnect(receiver, sender=model)
    assert saved == [obj.pk, obj.pk]
