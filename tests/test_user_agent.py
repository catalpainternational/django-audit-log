"""The default parser, against user agents the 0.0.x parser got wrong.

The table rebuilds the review's 25-string probe from the cases it names (its script was
not kept): desktops must not be phones, Edge, Opera and Samsung Internet must be named,
Chrome on iOS is not Safari, crawlers are bots and a Cubot phone is not.
"""

from unittest import mock

import pytest
from django.test import override_settings

from django_audit_log.conf import AppUserAgent, get_user_agent_parser
from django_audit_log.models import DeviceType, LogUserAgent
from django_audit_log.protocols import ParsedUserAgent, UserAgentParser
from django_audit_log.user_agent import MAX_PARSED_LENGTH, UaParser, _match_app, device_type_for, parsed_fields

D, M, T, B, U = DeviceType.DESKTOP, DeviceType.MOBILE, DeviceType.TABLET, DeviceType.BOT, DeviceType.UNKNOWN

# (user agent, browser, browser version, operating system, OS version, device type, is bot)
CASES = [
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36",
        "Chrome",
        "131.0.0.0",
        "Windows",
        "10",
        D,
        False,
    ),
    (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/17.6 Safari/605.1.15",
        "Safari",
        "17.6",
        "Mac OS X",
        "10.15.7",
        D,
        False,
    ),
    ("curl/8.5.0", "curl", "8.5.0", "", "", U, False),
    (
        "Mozilla/5.0 (Linux; Android 13; SAMSUNG SM-A515F) AppleWebKit/537.36 (KHTML, like Gecko) "
        "SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36",
        "Samsung Internet",
        "23.0",
        "Android",
        "13",
        M,
        False,
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        "Edge",
        "131.0.0.0",
        "Windows",
        "10",
        D,
        False,
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/129.0.0.0 Safari/537.36 OPR/115.0.0.0",
        "Opera",
        "115.0.0",
        "Windows",
        "10",
        D,
        False,
    ),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot", "2.1", "", "", B, True),
    (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1",
        "Chrome Mobile iOS",
        "131.0.6778.73",
        "iOS",
        "17.7",
        M,
        False,
    ),
    (
        "Mozilla/5.0 (Linux; Android 9; Cubot P20) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Mobile Safari/537.36",
        "Chrome Mobile",
        "120.0.0.0",
        "Android",
        "9",
        M,
        False,
    ),
    (
        "Mozilla/5.0 (Mobile; Nokia_2720_Flip; rv:48.0) Gecko/48.0 Firefox/48.0 KAIOS/2.5.4",
        "Firefox Mobile",
        "48.0",
        "KaiOS",
        "2.5.4",
        M,
        False,
    ),
    (
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
        "GPTBot",
        "1.2",
        "",
        "",
        B,
        True,
    ),
    ("Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "Slackbot-LinkExpanding", "1.0", "", "", B, True),
    ("Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)", "UptimeRobot", "2.0", "", "", B, True),
    (
        "Mozilla/5.0 (Linux; Android 12; SM-A125F Build/SP1A.210812.016; wv) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Version/4.0 Chrome/120.0.6099.230 Mobile Safari/537.36",
        "Chrome Mobile WebView",
        "120.0.6099.230",
        "Android",
        "12",
        M,
        False,
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "Firefox",
        "133.0",
        "Windows",
        "10",
        D,
        False,
    ),
    (
        "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "Firefox",
        "133.0",
        "Linux",
        "",
        D,
        False,
    ),
    (
        "Mozilla/5.0 (iPad; CPU OS 17_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/17.6 Mobile/15E148 Safari/604.1",
        "Mobile Safari",
        "17.6",
        "iOS",
        "17.7",
        T,
        False,
    ),
    (
        "Mozilla/5.0 (Linux; Android 11; SM-T295) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36",
        "Chrome",
        "120.0.0.0",
        "Android",
        "11",
        T,
        False,
    ),
    (
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Mobile Safari/537.36",
        "Chrome Mobile",
        "131.0.0.0",
        "Android",
        "10",
        M,
        False,
    ),
    (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/18.1 Mobile/15E148 Safari/604.1",
        "Mobile Safari",
        "18.1",
        "iOS",
        "18.1",
        M,
        False,
    ),
    (
        "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36",
        "Chrome",
        "131.0.0.0",
        "Chrome OS",
        "14541.0.0",
        D,
        False,
    ),
    (
        "Mozilla/5.0 (Linux; Android 13; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Mobile Safari/537.36 OPR/86.0.0.0",
        "Opera Mobile",
        "86.0.0",
        "Android",
        "13",
        M,
        False,
    ),
    ("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "bingbot", "2.0", "", "", B, True),
    ("python-requests/2.32.3", "Python Requests", "2.32", "", "", U, False),
    ("", "", "", "", "", U, False),
]


@pytest.mark.parametrize(
    ("user_agent", "browser", "browser_version", "system", "system_version", "device_type", "is_bot"),
    CASES,
    ids=[f"{index:02}-{case[1] or 'empty'}" for index, case in enumerate(CASES)],
)
def test_parses_the_review_table(user_agent, browser, browser_version, system, system_version, device_type, is_bot):
    parsed = UaParser().parse(user_agent)
    assert (
        parsed.browser,
        parsed.browser_version,
        parsed.operating_system,
        parsed.operating_system_version,
        parsed.device_type,
        parsed.is_bot,
    ) == (browser, browser_version, system, system_version, device_type, is_bot)


def test_table_has_the_reviews_25_strings():
    assert len(CASES) == 25


def test_is_a_user_agent_parser():
    assert isinstance(UaParser(), UserAgentParser)


def test_phone_brand_and_model_are_kept_and_crawler_ones_are_not():
    phone = UaParser().parse(CASES[3][0])
    assert (phone.device_brand, phone.device_model) == ("Samsung", "SM-A515F")
    crawler = UaParser().parse(CASES[6][0])
    assert (crawler.device_brand, crawler.device_model) == ("", "")


def test_reduced_chrome_model_is_left_empty():
    """Chrome on Android sends "K" for every phone; storing it would group them all."""
    parsed = UaParser().parse(CASES[18][0])
    assert parsed.device_model == ""
    assert parsed.device_brand == ""


ESKOLA = AppUserAgent(
    name="Eskola APK",
    pattern=r"tl\.eskola\.eskola_app(?:\.playstore)?-(?P<version>\d+\.\d+\.\d+)-release(?:/(?P<model>\w+))?",
    device_type="tablet",
)
ESKOLA_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 11; SM-T295 Build/RP1A.200720.012) tl.eskola.eskola_app-1.4.2-release/gta8xx"
)


def test_app_user_agents_are_checked_first():
    with override_settings(AUDIT_LOG_APP_USER_AGENTS=[ESKOLA]):
        parsed = UaParser().parse(ESKOLA_UA)
    assert parsed == ParsedUserAgent(
        browser="Eskola APK",
        browser_version="1.4.2",
        operating_system="Android",
        operating_system_version="11",
        device_type=DeviceType.TABLET,
        device_brand="Samsung",
        device_model="gta8xx",
        is_bot=False,
    )


def test_app_without_a_match_falls_through_to_ua_parser():
    with override_settings(AUDIT_LOG_APP_USER_AGENTS=[ESKOLA]):
        parsed = UaParser().parse(CASES[0][0])
    assert parsed.browser == "Chrome"


def test_app_pattern_takes_its_first_group_as_version_and_keeps_ua_parser_model():
    app = {"name": "Field app", "pattern": r"FieldApp/([\d.]+)"}
    with override_settings(AUDIT_LOG_APP_USER_AGENTS=[app]):
        parsed = UaParser().parse(CASES[3][0] + " FieldApp/2.7")
    assert (parsed.browser, parsed.browser_version, parsed.device_type) == ("Field app", "2.7", DeviceType.MOBILE)
    assert parsed.device_model == "SM-A515F"


def test_app_pattern_without_groups_has_no_version():
    with override_settings(
        AUDIT_LOG_APP_USER_AGENTS=[{"name": "Kiosk", "pattern": "KioskShell", "device_type": "desktop"}]
    ):
        parsed = UaParser().parse("KioskShell")
    assert (parsed.browser, parsed.browser_version, parsed.device_type) == ("Kiosk", "", DeviceType.DESKTOP)


def test_app_matching_a_crawler_is_not_a_bot():
    with override_settings(AUDIT_LOG_APP_USER_AGENTS=[{"name": "Monitor", "pattern": "UptimeRobot"}]):
        parsed = UaParser().parse(CASES[12][0])
    assert parsed.is_bot is False


def test_app_with_an_unknown_device_type_is_unknown():
    """An AppUserAgent built in code skips any settings check, and still must not raise."""
    app = AppUserAgent(name="X", pattern="XApp", device_type="fridge")
    assert _match_app("XApp", [app]) == ("X", "", "", DeviceType.UNKNOWN)


def test_parse_never_raises():
    with mock.patch("django_audit_log.user_agent.ua_parser.parse", side_effect=RuntimeError("boom")):
        assert UaParser().parse("anything") == ParsedUserAgent()


def test_only_the_start_of_a_long_user_agent_is_parsed():
    with mock.patch("django_audit_log.user_agent.ua_parser.parse", wraps=__import__("ua_parser").parse) as parse:
        UaParser().parse("x" * (MAX_PARSED_LENGTH * 10))
    assert len(parse.call_args.args[0]) == MAX_PARSED_LENGTH


@pytest.mark.parametrize(
    ("user_agent", "system", "family", "expected"),
    [
        ("Dalvik/2.1.0 (Linux; U; Android 11; SM-A125F)", "Android", "Samsung SM-A125F", M),
        ("Mozilla/5.0 (Android 13; Tablet; rv:133.0) Firefox/133.0", "Android", "Generic", T),
        ("Mozilla/5.0 (Linux; Android 9; KFTRWI) Silk/120", "Android", "Kindle", T),
        ("Mozilla/5.0 (Windows NT 6.1)", "Windows 7", "Other", D),
        ("Something", "", "Other", U),
    ],
)
def test_device_type_for(user_agent, system, family, expected):
    assert device_type_for(user_agent, system, family) is expected


def test_parsed_fields_cut_text_to_its_column():
    parsed = ParsedUserAgent(browser="b" * 500, device_model="m" * 500, device_type=DeviceType.MOBILE, is_bot=True)
    fields = parsed_fields(parsed)
    assert len(fields["browser"]) == _max_length("browser")
    assert len(fields["device_model"]) == _max_length("device_model")
    assert fields["device_type"] is DeviceType.MOBILE
    assert fields["is_bot"] is True


def _max_length(name: str) -> int:
    return getattr(LogUserAgent._meta.get_field(name), "max_length")  # noqa: B009 - a Field, not a relation


def test_default_setting_builds_this_parser():
    assert isinstance(get_user_agent_parser(), UaParser)


def test_app_pattern_with_only_a_model_group_has_no_version():
    app = AppUserAgent(name="A", pattern=r"App \((?P<model>[^)]+)\)")
    assert _match_app("App (SM-T1)", [app]) == ("A", "", "SM-T1", DeviceType.MOBILE)


def test_app_pattern_named_version_group_need_not_be_first():
    app = AppUserAgent(name="A", pattern=r"App/(?P<model>\w+)/(?P<version>[\d.]+)")
    assert _match_app("App/tab9/2.0.1", [app]) == ("A", "2.0.1", "tab9", DeviceType.MOBILE)


@pytest.mark.parametrize(
    ("user_agent", "expected"),
    [
        ("Opera/9.80 (Android; Opera Mini/36.2.2254/119.132; U; id) Presto/2.12.423 Version/12.16", M),
        ("Mozilla/5.0 (Windows CE; IEMobile 7.11)", M),
        ("Mozilla/5.0 (X11; Linux Mint; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0", D),
        ("Mozilla/5.0 (X11; openSUSE; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0", D),
        ("Mozilla/5.0 (X11; Arch Linux; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0", D),
        # ua-parser calls these "Generic Feature Phone" from their first four letters.
        ("HTTPie/3.2.4", U),
        ("Sendgrid-Webhook/1.0", U),
        (
            "Mozilla/5.0 (X11; Linux armv7l) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 CrKey/1.56",
            U,
        ),
        # An Android tablet with no model: ua-parser says "Generic Smartphone".
        ("Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", T),
    ],
    ids=[
        "opera-mini-android",
        "windows-ce",
        "linux-mint",
        "opensuse",
        "arch",
        "httpie",
        "webhook",
        "chromecast",
        "bare-android",
    ],
)
def test_more_device_types(user_agent, expected):
    assert UaParser().parse(user_agent).device_type is expected
