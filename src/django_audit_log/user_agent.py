"""Turning a user agent string into browser, operating system and device.

``UaParser`` is the default ``AUDIT_LOG_USER_AGENT_PARSER``. It checks the site's own apps
(``AUDIT_LOG_APP_USER_AGENTS``) first, then asks the ``ua-parser`` library, whose patterns
are maintained upstream. ``ua-parser`` names browsers, systems and devices but does not say
whether a client is a phone, a tablet or a desktop, so ``device_type_for`` works that out.

Parsing happens once per new user agent string. After upgrading ``ua-parser`` (or this
package), ``manage.py reimport_user_agents`` parses every stored string again.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

import ua_parser

from django_audit_log.conf import get_settings
from django_audit_log.models import DeviceType, LogUserAgent
from django_audit_log.protocols import ParsedUserAgent

if TYPE_CHECKING:
    from collections.abc import Iterable

    from django_audit_log.conf import AppUserAgent

logger = logging.getLogger(__name__)

# Only this much of a user agent is parsed. Real ones are a few hundred characters; the
# whole string is still stored.
MAX_PARSED_LENGTH = 1024

# Operating systems that only run on phones, or on phones and tablets told apart below.
_MOBILE_SYSTEMS = frozenset(
    {"Android", "iOS", "KaiOS", "Windows Phone", "BlackBerry OS", "Symbian OS", "Firefox OS", "HarmonyOS", "Tizen"}
)
# Operating systems that only run on desktops and laptops.
_DESKTOP_SYSTEMS = frozenset(
    {
        "Windows",
        "Mac OS X",
        "Linux",
        "Chrome OS",
        "Ubuntu",
        "Fedora",
        "Debian",
        "FreeBSD",
        "OpenBSD",
        "NetBSD",
        "Solaris",
        "openSUSE",
        "Red Hat",
        "CentOS",
        "Gentoo",
        "Mageia",
        "Kubuntu",
        "Xubuntu",
        "Lubuntu",
        "Slackware",
        "Linux Mint",
        "Arch Linux",
    }
)
# ua-parser's name for a phone it cannot name (Windows CE, IE Mobile). Its "Generic
# Feature Phone" is not used: it matches script clients by their first four letters.
_GENERIC_PHONE = "Generic Smartphone"
_TABLET_DEVICES = re.compile(r"\b(iPad|Kindle|Tablet|Tab)\b", re.IGNORECASE)
# Values ua-parser gives when it does not know, which are stored as "".
_UNKNOWN_VALUES = frozenset({"Other", "Generic", "Generic_Android", "Generic_Android_Tablet", "Generic Feature Phone"})
# Chrome's reduced user agent sends "K" in place of the phone model.
_REDUCED_MODEL = "K"


class UaParser:
    """The default parser: the site's apps first, then ``ua-parser``. Never raises."""

    def parse(self, user_agent: str) -> ParsedUserAgent:
        try:
            return self._parse(user_agent[:MAX_PARSED_LENGTH])
        except Exception:  # a parser bug must not stop a request being logged
            logger.exception("Could not parse user agent %r", user_agent[:200])
            return ParsedUserAgent()

    def _parse(self, user_agent: str) -> ParsedUserAgent:
        result = ua_parser.parse(user_agent)
        browser = result.user_agent
        system = result.os
        device = result.device

        browser_name = _known(browser.family if browser else "")
        browser_version = _version(browser.major, browser.minor, browser.patch, browser.patch_minor) if browser else ""
        system_name = _known(system.family if system else "")
        system_version = _version(system.major, system.minor, system.patch, system.patch_minor) if system else ""
        brand = _known(device.brand or "") if device else ""
        model = _known(device.model or "") if device else ""
        if model == _REDUCED_MODEL:
            model = ""
        is_bot = device is not None and device.family == "Spider"
        device_type = device_type_for(user_agent, system_name, device.family if device else "")
        if is_bot:
            # ua-parser fills brand and model with "Spider" and "Desktop" for crawlers.
            brand = model = ""

        app = _match_app(user_agent, get_settings().app_user_agents)
        if app is not None:
            name, version, app_model, app_device_type = app
            browser_name, browser_version = name, version
            model = app_model or model
            device_type = app_device_type
            is_bot = False

        return ParsedUserAgent(
            browser=browser_name,
            browser_version=browser_version,
            operating_system=system_name,
            operating_system_version=system_version,
            device_type=device_type,
            device_brand=brand,
            device_model=model,
            is_bot=is_bot,
        )


def device_type_for(user_agent: str, system: str, device_family: str) -> DeviceType:
    """Desktop, phone, tablet, bot or unknown, from what ua-parser found.

    A client with no recognisable system (curl, a script, an empty string) is unknown,
    never assumed to be a phone.
    """
    if device_family == "Spider":
        return DeviceType.BOT
    if _TABLET_DEVICES.search(device_family):
        return DeviceType.TABLET
    if system in _MOBILE_SYSTEMS:
        # Android tablets leave "Mobile" out of the user agent; Android apps built on
        # Dalvik and Opera Mini leave it out too, so those count as phones.
        if system == "Android" and not any(word in user_agent for word in ("Mobile", "Dalvik", "Opera Mini")):
            return DeviceType.TABLET
        return DeviceType.MOBILE
    if device_family == _GENERIC_PHONE:
        return DeviceType.MOBILE
    if system in _DESKTOP_SYSTEMS or system.startswith("Windows"):
        return DeviceType.DESKTOP
    return DeviceType.UNKNOWN


def _match_app(user_agent: str, apps: Iterable[AppUserAgent]) -> tuple[str, str, str, DeviceType] | None:
    """The first of the site's apps whose pattern is in the user agent, as (name, version, model, device type).

    The version is the pattern's group named ``version``; a pattern with no named groups
    takes its first group as the version. The model is its group named ``model``, if any.
    """
    for app in apps:
        match = re.search(app.pattern, user_agent)
        if match is None:
            continue
        groups = match.groupdict()
        version_group = "version" if "version" in groups else (1 if match.re.groups and not groups else None)
        version = (match.group(version_group) or "") if version_group is not None else ""
        try:
            device_type = DeviceType(app.device_type)
        except ValueError:
            logger.warning("AUDIT_LOG_APP_USER_AGENTS: %r has an unknown device_type %r", app.name, app.device_type)
            device_type = DeviceType.UNKNOWN
        return app.name, version, groups.get("model") or "", device_type
    return None


def _known(value: str) -> str:
    return "" if value in _UNKNOWN_VALUES else value


def _version(*parts: str | None) -> str:
    """ "131.0.6778" from ("131", "0", "6778", None); stops at the first missing part."""
    known: list[str] = []
    for part in parts:
        if not part:
            break
        known.append(part)
    return ".".join(known)


# The LogUserAgent columns a ParsedUserAgent fills, and their lengths.
PARSED_FIELDS = (
    "browser",
    "browser_version",
    "operating_system",
    "operating_system_version",
    "device_type",
    "device_brand",
    "device_model",
    "is_bot",
)


def parsed_fields(parsed: ParsedUserAgent) -> dict[str, Any]:
    """The LogUserAgent column values for a parse, with text cut to fit its column."""
    values: dict[str, Any] = {}
    for name in PARSED_FIELDS:
        value = getattr(parsed, name)
        if isinstance(value, str) and not isinstance(value, DeviceType):
            max_length = getattr(LogUserAgent._meta.get_field(name), "max_length", None)
            value = value[:max_length] if max_length else value
        values[name] = value
    return values
