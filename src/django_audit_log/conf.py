"""Every ``AUDIT_LOG_*`` setting, read once into a frozen dataclass.

Call :func:`get_settings` wherever a setting is needed. It reads Django's settings the
first time and keeps the result; ``override_settings`` in tests clears it through the
``setting_changed`` signal, so a test sees the value it set.

docs/settings.md describes each setting for people adopting the package. A wrong type or
an unknown value raises ``ImproperlyConfigured`` the first time the settings are read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, fields
from functools import cache
from typing import TYPE_CHECKING, Any

from django.conf import settings as django_settings
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.dispatch import receiver
from django.utils.module_loading import import_string

if TYPE_CHECKING:
    from django_audit_log.protocols import LogWriter, RequestRules, UserAgentParser

PREFIX = "AUDIT_LOG_"

# Form and query fields whose name contains one of these (case ignored) are stored as
# "[scrubbed]". Wide on purpose: a false positive loses a harmless value, a false
# negative stores a password.
DEFAULT_SCRUB_PATTERNS = ("pass", "token", "otp", "secret", "code", "key", "csrf", "auth")


@dataclass(frozen=True, slots=True)
class AppUserAgent:
    """A client the parser cannot know, such as a project's own Android app.

    ``pattern`` is a regular expression searched for in the user agent. A group named
    ``version`` is the app's version (otherwise the first group, if there is one), and a
    group named ``model`` is the device model. ``device_type`` is one of the DeviceType
    values: desktop, mobile, tablet, bot or unknown.
    """

    name: str
    pattern: str
    device_type: str = "mobile"


@dataclass(frozen=True, slots=True)
class AuditLogSettings:
    """The package's settings. Each field is ``AUDIT_LOG_<FIELD NAME IN CAPITALS>``."""

    # Turns all logging off when False, without removing the middleware. Useful in test
    # settings, where a write per request adds queries to query-count assertions.
    enabled: bool = True

    # --- Which requests are logged (decided before any database access) ---
    # Requests from these client IPs are not logged. The client IP is worked out as
    # described under trusted_proxy_count.
    excluded_ips: tuple[str, ...] = ()
    # Regular expressions matched against the request path. A match is skipped only when
    # the response status is in excluded_url_statuses, so a failing health check is still
    # logged. An empty excluded_url_statuses skips a match whatever the status.
    excluded_urls: tuple[str, ...] = ()
    excluded_url_statuses: tuple[int, ...] = (200, 304)
    # Skip requests whose user agent the parser marks as a bot.
    exclude_bots: bool = False
    # Sampling. URLs matching always_log_urls are always logged. If sample_urls is set,
    # only URLs matching it (or always_log_urls) are logged, at sample_rate. If neither
    # list is set, every request is logged at sample_rate.
    sample_rate: float = 1.0
    always_log_urls: tuple[str, ...] = ()
    sample_urls: tuple[str, ...] = ()

    # --- What is stored ---
    # The client IP. Off means the ip column stays empty.
    store_ip: bool = True
    # How many proxies the site sits behind. 0 means REMOTE_ADDR is the client and
    # X-Forwarded-For is ignored. With N proxies, the client is the Nth address from the
    # right of X-Forwarded-For, which a client cannot forge.
    trusted_proxy_count: int = 0
    # The raw request path (and the referrer and redirect paths), as well as the route
    # pattern. Off by default because paths can carry tokens and grow the table with
    # every record id.
    store_path: bool = False
    # GET and POST fields, with any field whose name matches scrub_patterns replaced.
    store_data: bool = True
    scrub_patterns: tuple[str, ...] = DEFAULT_SCRUB_PATTERNS
    # The username next to the user's id. The id alone is enough to match Sentry's.
    store_username: bool = True
    # Request headers to keep, by their HTTP name (for example "X-App-Version").
    headers: tuple[str, ...] = ()

    # --- Pluggable parts (dotted paths to classes) ---
    # Writes each request's record. See protocols.LogWriter.
    writer: str = "django_audit_log.writer.DatabaseWriter"
    # Turns a user agent string into browser, OS and device. See protocols.UserAgentParser.
    user_agent_parser: str = "django_audit_log.user_agent.UaParser"
    # Decides whether a request is logged. See protocols.RequestRules.
    rules: str = "django_audit_log.rules.SettingsRules"
    # Clients the parser cannot know, checked before it (see AppUserAgent).
    app_user_agents: tuple[AppUserAgent, ...] = ()

    @classmethod
    def from_django_settings(cls) -> AuditLogSettings:
        values: dict[str, Any] = {}
        for field in fields(cls):
            name = PREFIX + field.name.upper()
            if hasattr(django_settings, name):
                values[field.name] = _convert(name, field.name, getattr(django_settings, name))
        result = cls(**values)
        result.validate()
        return result

    def validate(self) -> None:
        """Raise ImproperlyConfigured for values that are the right type but unusable."""
        if not 0.0 <= self.sample_rate <= 1.0:
            raise ImproperlyConfigured(f"{PREFIX}SAMPLE_RATE must be between 0 and 1, not {self.sample_rate}")
        if self.trusted_proxy_count < 0:
            raise ImproperlyConfigured(f"{PREFIX}TRUSTED_PROXY_COUNT must be 0 or more")
        for setting, patterns in (
            ("EXCLUDED_URLS", self.excluded_urls),
            ("ALWAYS_LOG_URLS", self.always_log_urls),
            ("SAMPLE_URLS", self.sample_urls),
            ("APP_USER_AGENTS", tuple(app.pattern for app in self.app_user_agents)),
        ):
            for pattern in patterns:
                try:
                    re.compile(pattern)
                except re.error as error:
                    raise ImproperlyConfigured(f"{PREFIX}{setting}: {pattern!r} is not a valid regex ({error})")
        from django_audit_log.models import DeviceType  # models need the app registry; conf must not

        device_types = {choice.value for choice in DeviceType}
        for app in self.app_user_agents:
            if app.device_type not in device_types:
                raise ImproperlyConfigured(
                    f"{PREFIX}APP_USER_AGENTS: {app.name!r} has device_type {app.device_type!r};"
                    f" use one of {', '.join(sorted(device_types))}"
                )


_BOOLS = {"enabled", "exclude_bots", "store_ip", "store_path", "store_data", "store_username"}
_STRING_TUPLES = {"excluded_ips", "excluded_urls", "always_log_urls", "sample_urls", "scrub_patterns", "headers"}
_DOTTED_PATHS = {"writer", "user_agent_parser", "rules"}


def _convert(name: str, field: str, value: Any) -> Any:
    """Check one setting's type and turn lists into tuples, so the dataclass stays hashable."""
    if field in _BOOLS:
        if not isinstance(value, bool):
            raise ImproperlyConfigured(f"{name} must be True or False, not {value!r}")
        return value
    if field in _STRING_TUPLES:
        if isinstance(value, str) or not all(isinstance(item, str) for item in value):
            raise ImproperlyConfigured(f"{name} must be a list of strings, not {value!r}")
        return tuple(value)
    if field == "excluded_url_statuses":
        if not all(isinstance(item, int) for item in value):
            raise ImproperlyConfigured(f"{name} must be a list of status codes, not {value!r}")
        return tuple(value)
    if field in _DOTTED_PATHS:
        if not isinstance(value, str):
            raise ImproperlyConfigured(f"{name} must be a dotted path to a class, not {value!r}")
        return value
    if field == "sample_rate":
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ImproperlyConfigured(f"{name} must be a number between 0 and 1, not {value!r}")
        return float(value)
    if field == "trusted_proxy_count":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ImproperlyConfigured(f"{name} must be a whole number, not {value!r}")
        return value
    if field == "app_user_agents":
        return tuple(_app_user_agent(name, item) for item in value)
    raise AssertionError(f"no conversion for {field}")  # a new field without a branch here


def _app_user_agent(name: str, item: Any) -> AppUserAgent:
    if isinstance(item, AppUserAgent):
        return item
    if isinstance(item, dict):
        try:
            return AppUserAgent(**item)
        except TypeError as error:
            raise ImproperlyConfigured(f"{name}: {item!r}: {error}")
    raise ImproperlyConfigured(f"{name} entries must be dicts with name and pattern, not {item!r}")


@cache
def get_settings() -> AuditLogSettings:
    """The package settings, read from Django's settings once."""
    return AuditLogSettings.from_django_settings()


@receiver(setting_changed)
def _clear_on_override(*, setting: str, **kwargs: Any) -> None:  # noqa: ARG001 - receivers must take **kwargs
    if setting.startswith(PREFIX):
        clear_caches()


# --- The pluggable parts, built once from their dotted paths ---
# Imported lazily, so a missing or broken class fails when first used, with its setting's
# name in the error, rather than at startup.


@cache
def get_rules() -> RequestRules:
    return _build("RULES", get_settings().rules)


@cache
def get_writer() -> LogWriter:
    return _build("WRITER", get_settings().writer)


@cache
def get_user_agent_parser() -> UserAgentParser:
    return _build("USER_AGENT_PARSER", get_settings().user_agent_parser)


def _build(setting: str, dotted_path: str) -> Any:
    try:
        return import_string(dotted_path)()
    except ImportError as error:
        raise ImproperlyConfigured(f"{PREFIX}{setting}: cannot import {dotted_path!r} ({error})")


def clear_caches() -> None:
    """Forget the settings and the parts built from them."""
    for cached in (get_settings, get_rules, get_writer, get_user_agent_parser):
        cached.cache_clear()
