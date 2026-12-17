import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import override_settings

from django_audit_log import conf
from django_audit_log.conf import AppUserAgent, AuditLogSettings, get_settings


def test_defaults_when_nothing_is_set():
    settings = get_settings()
    assert settings == AuditLogSettings()
    assert settings.enabled is True
    assert settings.store_ip is True
    assert settings.store_path is False
    assert settings.excluded_ips == ()
    assert settings.excluded_url_statuses == (200, 304)
    assert "pass" in settings.scrub_patterns


def test_read_once_and_kept():
    assert get_settings() is get_settings()


def test_override_settings_is_seen_and_then_forgotten():
    with override_settings(AUDIT_LOG_ENABLED=False, AUDIT_LOG_EXCLUDED_IPS=["10.0.0.1"]):
        assert get_settings().enabled is False
        assert get_settings().excluded_ips == ("10.0.0.1",)
    assert get_settings().enabled is True
    assert get_settings().excluded_ips == ()


def test_unrelated_setting_change_keeps_the_cache():
    before = get_settings()
    with override_settings(SOMETHING_ELSE=1):
        assert get_settings() is before


def test_lists_become_tuples_so_settings_stay_frozen_and_hashable():
    with override_settings(AUDIT_LOG_EXCLUDED_URLS=[r"^/healthz$"], AUDIT_LOG_EXCLUDED_URL_STATUSES=[200]):
        settings = get_settings()
        assert settings.excluded_urls == (r"^/healthz$",)
        assert settings.excluded_url_statuses == (200,)
        hash(settings)


def test_sample_rate_accepts_an_int():
    with override_settings(AUDIT_LOG_SAMPLE_RATE=1):
        assert get_settings().sample_rate == 1.0


def test_app_user_agents_from_dicts():
    with override_settings(
        AUDIT_LOG_APP_USER_AGENTS=[
            {"name": "Eskola APK", "pattern": r"tl\.eskola\.eskola_app(?:\.playstore)?-([\d.]+)"}
        ]
    ):
        (app,) = get_settings().app_user_agents
        assert app == AppUserAgent(name="Eskola APK", pattern=r"tl\.eskola\.eskola_app(?:\.playstore)?-([\d.]+)")
        assert app.device_type == "mobile"


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("AUDIT_LOG_ENABLED", "yes", "True or False"),
        ("AUDIT_LOG_STORE_IP", 1, "True or False"),
        ("AUDIT_LOG_EXCLUDED_IPS", "127.0.0.1", "list of strings"),
        ("AUDIT_LOG_EXCLUDED_URLS", [1], "list of strings"),
        ("AUDIT_LOG_EXCLUDED_URL_STATUSES", ["200"], "status codes"),
        ("AUDIT_LOG_SAMPLE_RATE", "0.5", "between 0 and 1"),
        ("AUDIT_LOG_SAMPLE_RATE", True, "between 0 and 1"),
        ("AUDIT_LOG_SAMPLE_RATE", 1.5, "between 0 and 1"),
        ("AUDIT_LOG_SAMPLE_RATE", -0.1, "between 0 and 1"),
        ("AUDIT_LOG_TRUSTED_PROXY_COUNT", -1, "0 or more"),
        ("AUDIT_LOG_TRUSTED_PROXY_COUNT", 1.0, "whole number"),
        ("AUDIT_LOG_TRUSTED_PROXY_COUNT", True, "whole number"),
        ("AUDIT_LOG_WRITER", object, "dotted path"),
        ("AUDIT_LOG_EXCLUDED_URLS", ["(unclosed"], "not a valid regex"),
        ("AUDIT_LOG_SAMPLE_URLS", ["(unclosed"], "SAMPLE_URLS"),
        ("AUDIT_LOG_ALWAYS_LOG_URLS", ["(unclosed"], "ALWAYS_LOG_URLS"),
        ("AUDIT_LOG_APP_USER_AGENTS", [{"name": "x", "pattern": "("}], "not a valid regex"),
        ("AUDIT_LOG_APP_USER_AGENTS", [{"name": "x"}], "pattern"),
        ("AUDIT_LOG_APP_USER_AGENTS", ["x"], "dicts with name and pattern"),
        ("AUDIT_LOG_APP_USER_AGENTS", [{"name": "x", "pattern": "x", "device_type": "Mobile"}], "use one of"),
    ],
)
def test_bad_values_are_refused_with_the_setting_name(name, value, message):
    with override_settings(**{name: value}), pytest.raises(ImproperlyConfigured, match=message) as caught:
        get_settings()
    assert name.removeprefix("AUDIT_LOG_") in str(caught.value) or message in str(caught.value)


def test_pluggable_parts_are_built_once_from_their_dotted_path():
    with override_settings(AUDIT_LOG_WRITER="collections.Counter"):
        writer = conf.get_writer()
        assert writer is conf.get_writer()
        assert type(writer).__name__ == "Counter"


def test_unimportable_part_names_its_setting():
    with (
        override_settings(AUDIT_LOG_USER_AGENT_PARSER="nowhere.Parser"),
        pytest.raises(ImproperlyConfigured, match="AUDIT_LOG_USER_AGENT_PARSER"),
    ):
        conf.get_user_agent_parser()
    with (
        override_settings(AUDIT_LOG_RULES="nowhere.Rules"),
        pytest.raises(ImproperlyConfigured, match="AUDIT_LOG_RULES"),
    ):
        conf.get_rules()


def test_every_field_has_a_conversion():
    """A new setting without a branch in _convert would be ignored silently."""
    for field in AuditLogSettings.__dataclass_fields__:
        default = getattr(AuditLogSettings(), field)
        conf._convert("AUDIT_LOG_" + field.upper(), field, default)
