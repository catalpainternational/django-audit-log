from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings

from django_audit_log.models import DeviceType, LogUserAgent, sha256_hex
from django_audit_log.protocols import ParsedUserAgent

pytestmark = pytest.mark.django_db

WINDOWS_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _stored(text: str, **values) -> LogUserAgent:
    """A row as 0.0.x would have left it: parsed wrongly."""
    return LogUserAgent.objects.create(user_agent=text, sha256=sha256_hex(text), **values)


def _reimport(*args: str) -> str:
    out = StringIO()
    call_command("reimport_user_agents", *args, stdout=out)
    return out.getvalue()


def test_reimport_fixes_rows_parsed_wrongly_and_keeps_exclusions():
    row = _stored(WINDOWS_CHROME, browser="Chrome", device_type=DeviceType.MOBILE, exclude_agent=True)
    output = _reimport()
    row.refresh_from_db()
    assert row.device_type == DeviceType.DESKTOP
    assert (row.operating_system, row.operating_system_version) == ("Windows", "10")
    assert row.exclude_agent is True
    assert "1 changed, 0 unchanged" in output


def test_reimport_leaves_rows_already_right():
    _stored(WINDOWS_CHROME)
    _reimport()
    output = _reimport()
    assert "Parsed 1 user agents: 0 changed, 1 unchanged." in output


def test_reimport_goes_through_every_batch():
    texts = [f"{WINDOWS_CHROME} Extra/{n}" for n in range(5)]
    for text in texts:
        _stored(text)
    output = _reimport("--batch-size", "2")
    assert "Parsed 5 user agents: 5 changed" in output
    assert set(LogUserAgent.objects.values_list("device_type", flat=True)) == {DeviceType.DESKTOP}


def test_reimport_uses_app_user_agents():
    row = _stored("MyApp/3.1 (Linux; Android 14)")
    with override_settings(AUDIT_LOG_APP_USER_AGENTS=[{"name": "My app", "pattern": r"MyApp/([\d.]+)"}]):
        _reimport()
    row.refresh_from_db()
    assert (row.browser, row.browser_version) == ("My app", "3.1")


def test_reimport_refuses_batch_size_below_one():
    with pytest.raises(CommandError, match="batch-size"):
        _reimport("--batch-size", "0")


class EverythingIsATablet:
    def parse(self, user_agent: str) -> ParsedUserAgent:
        return ParsedUserAgent(browser="Fake", device_type=DeviceType.TABLET)


def test_reimport_uses_the_configured_parser():
    row = _stored(WINDOWS_CHROME)
    with override_settings(AUDIT_LOG_USER_AGENT_PARSER=f"{__name__}.EverythingIsATablet"):
        _reimport()
    row.refresh_from_db()
    assert (row.browser, row.device_type) == ("Fake", DeviceType.TABLET)
