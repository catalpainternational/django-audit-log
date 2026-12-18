"""SettingsRules: each check, its order, and no database work per request."""

from __future__ import annotations

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.db import connection
from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import resolve

from django_audit_log.conf import get_rules
from django_audit_log.models import LogPath, LogUserAgent, sha256_hex
from django_audit_log.request_info import MAX_TEXT
from django_audit_log.rules import SettingsRules, excluded_flags
from tests.writes_support import FakeParser, writes_settings  # noqa: F401 - a fixture

pytestmark = [pytest.mark.usefixtures("writes_settings"), pytest.mark.django_db]

factory = RequestFactory()
OK = HttpResponse()


def request_to(path, **extra):
    extra.setdefault("REMOTE_ADDR", "203.0.113.7")
    request = factory.get(path, **extra)
    request.resolver_match = resolve(path) if not path.startswith("/nowhere") else None
    return request


def decide(path="/items/1/", response=OK, **extra):
    return get_rules().decide(request_to(path, **extra), response)


def test_logs_by_default():
    decision = decide()
    assert decision.log
    assert decision.sample_rate == 1.0


def test_disabled_logs_nothing(settings):
    settings.AUDIT_LOG_ENABLED = False
    assert decide().reason == "disabled"


# --- IPs ---


def test_excluded_ip(settings):
    settings.AUDIT_LOG_EXCLUDED_IPS = ["203.0.113.7"]
    assert decide().reason == "excluded ip"
    assert decide(REMOTE_ADDR="203.0.113.8").log


def test_excluded_network(settings):
    settings.AUDIT_LOG_EXCLUDED_IPS = ["10.0.0.0/8"]
    assert decide(REMOTE_ADDR="10.20.30.40").reason == "excluded ip"


def test_client_cannot_exclude_itself_with_a_forged_header(settings):
    # Finding 2.6: a client sent X-Forwarded-For: 127.0.0.1 and was never logged.
    settings.AUDIT_LOG_EXCLUDED_IPS = ["127.0.0.1"]
    assert decide(HTTP_X_FORWARDED_FOR="127.0.0.1").log
    settings.AUDIT_LOG_TRUSTED_PROXY_COUNT = 1
    assert decide(HTTP_X_FORWARDED_FOR="127.0.0.1, 198.51.100.9").log


def test_bad_excluded_ip_setting_is_reported(settings):
    settings.AUDIT_LOG_EXCLUDED_IPS = ["localhost"]
    with pytest.raises(ImproperlyConfigured, match="EXCLUDED_IPS"):
        get_rules()


# --- Excluded URLs and the status list (finding 1.2) ---


def test_excluded_url_is_skipped_when_it_succeeds(settings):
    settings.AUDIT_LOG_EXCLUDED_URLS = [r"/status/"]
    assert decide("/status/200/", HttpResponse(status=200)).reason == "excluded url"
    assert decide("/status/304/", HttpResponse(status=304)).reason == "excluded url"


def test_failing_excluded_url_is_still_logged(settings):
    settings.AUDIT_LOG_EXCLUDED_URLS = [r"/status/"]
    assert decide("/status/503/", HttpResponse(status=503)).log


def test_empty_status_list_skips_any_status(settings):
    settings.AUDIT_LOG_EXCLUDED_URLS = [r"/status/"]
    settings.AUDIT_LOG_EXCLUDED_URL_STATUSES = []
    assert decide("/status/503/", HttpResponse(status=503)).reason == "excluded url"


def test_excluded_url_matches_from_the_start(settings):
    settings.AUDIT_LOG_EXCLUDED_URLS = [r"items/"]
    assert decide("/items/1/").log


# --- Flags set in the admin ---


def test_route_marked_exclude():
    LogPath.objects.create(path="/items/<int:pk>/", sha256=sha256_hex("/items/<int:pk>/"), exclude_path=True)
    assert decide("/items/9/").reason == "path marked exclude"
    assert decide("/redirect/").log


def test_raw_path_marked_exclude():
    LogPath.objects.create(path="/items/9/", sha256=sha256_hex("/items/9/"), exclude_path=True)
    assert decide("/items/9/").reason == "path marked exclude"
    assert decide("/items/8/").log


def test_user_agent_marked_exclude():
    LogUserAgent.objects.create(user_agent="Probe/1", sha256=sha256_hex("Probe/1"), exclude_agent=True)
    assert decide(HTTP_USER_AGENT="Probe/1").reason == "user agent marked exclude"
    assert decide(HTTP_USER_AGENT="Probe/2").log


def test_saving_a_flag_is_seen_at_once():
    assert decide().log
    row = LogPath.objects.create(path="/items/1/", sha256=sha256_hex("/items/1/"))
    row.exclude_path = True
    row.save()
    assert not decide().log


def test_new_flagged_row_is_seen_at_once():
    assert decide().log
    LogPath.objects.create(path="/items/1/", sha256=sha256_hex("/items/1/"), exclude_path=True)
    assert not decide().log


def test_new_unflagged_row_does_not_reread_the_flags():
    decide()
    LogPath.objects.create(path="/items/1/", sha256=sha256_hex("/items/1/"))
    with CaptureQueriesContext(connection) as ctx:
        decide()
    assert len(ctx) == 0


def test_deleting_a_flagged_row_is_seen_at_once():
    row = LogUserAgent.objects.create(user_agent="Probe/1", sha256=sha256_hex("Probe/1"), exclude_agent=True)
    assert not decide(HTTP_USER_AGENT="Probe/1").log
    row.delete()
    assert decide(HTTP_USER_AGENT="Probe/1").log


def test_flag_on_a_long_user_agent_matches_the_stored_string():
    # The stored agent is cut to MAX_TEXT; the flag must match the same cut.
    long_agent = "L" * (MAX_TEXT + 500)
    stored = long_agent[:MAX_TEXT]
    LogUserAgent.objects.create(user_agent=stored, sha256=sha256_hex(stored), exclude_agent=True)
    assert decide(HTTP_USER_AGENT=long_agent).reason == "user agent marked exclude"


def test_new_flagged_user_agent_is_seen_at_once():
    assert decide(HTTP_USER_AGENT="Probe/9").log
    LogUserAgent.objects.create(user_agent="Probe/9", sha256=sha256_hex("Probe/9"), exclude_agent=True)
    assert not decide(HTTP_USER_AGENT="Probe/9").log


def test_flag_on_a_long_path_matches_the_stored_path():
    long_path = "/items/" + "9" * 3000 + "/"
    stored = long_path[:MAX_TEXT]
    LogPath.objects.create(path=stored, sha256=sha256_hex(stored), exclude_path=True)
    assert decide(long_path).reason == "path marked exclude"


def test_flags_are_read_once_not_per_request():
    with CaptureQueriesContext(connection) as first:
        decide()
    with CaptureQueriesContext(connection) as later:
        for _ in range(5):
            decide(HTTP_USER_AGENT="Probe/3")
    assert len(first) == 2  # paths and user agents marked exclude
    assert len(later) == 0


def test_flags_are_read_again_when_old(monkeypatch):
    decide()
    monkeypatch.setattr(excluded_flags, "max_age", -1.0)
    with CaptureQueriesContext(connection) as again:
        decide()
    assert len(again) == 2


# --- Bots ---


def test_bots_logged_unless_excluded(settings):
    assert decide(HTTP_USER_AGENT="FriendlyBot/2").log
    settings.AUDIT_LOG_EXCLUDE_BOTS = True
    assert decide(HTTP_USER_AGENT="FriendlyBot/2").reason == "bot"
    assert decide(HTTP_USER_AGENT="Firefox/120").log


def test_bot_check_parses_each_agent_once(settings):
    settings.AUDIT_LOG_EXCLUDE_BOTS = True
    for _ in range(3):
        decide(HTTP_USER_AGENT="FriendlyBot/2")
    assert FakeParser.calls == 1


# --- Sampling ---


def rules_with_random(value: float) -> SettingsRules:
    rules = SettingsRules()
    rules.random = lambda: value
    return rules


def test_sample_rate(settings):
    settings.AUDIT_LOG_SAMPLE_RATE = 0.25
    request = request_to("/items/1/")
    logged = rules_with_random(0.2).decide(request, OK)
    assert (logged.log, logged.sample_rate) == (True, 0.25)
    assert rules_with_random(0.3).decide(request, OK).reason == "sampled out"


def test_sample_rate_zero_logs_nothing(settings):
    settings.AUDIT_LOG_SAMPLE_RATE = 0.0
    assert rules_with_random(0.0).decide(request_to("/items/1/"), OK).reason == "sampled out"


def test_always_log_urls_beat_the_rate(settings):
    settings.AUDIT_LOG_SAMPLE_RATE = 0.0
    settings.AUDIT_LOG_ALWAYS_LOG_URLS = [r"/redirect/"]
    decision = rules_with_random(0.9).decide(request_to("/redirect/"), OK)
    assert (decision.log, decision.sample_rate) == (True, 1.0)


def test_only_sample_urls_are_logged_when_set(settings):
    settings.AUDIT_LOG_SAMPLE_URLS = [r"/items/"]
    settings.AUDIT_LOG_ALWAYS_LOG_URLS = [r"/redirect/"]
    assert decide("/items/1/").log
    assert decide("/redirect/").log
    assert decide("/status/200/").reason == "not a sampled url"


def test_sampling_needs_no_database():
    # Finding 3.1: a sampled-out request used to cost 3 queries and add rows.
    decide()
    with CaptureQueriesContext(connection) as ctx:
        rules_with_random(0.99).decide(request_to("/items/1/"), OK)
    assert len(ctx) == 0
    assert LogPath.objects.count() == 0
