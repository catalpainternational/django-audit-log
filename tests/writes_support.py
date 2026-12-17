# ruff: noqa: ARG001 - views take request and URL arguments they do not use
"""Views, URLs and a stand-in parser for the middleware, rules and writer tests.

The tests point ``AUDIT_LOG_USER_AGENT_PARSER`` and ``ROOT_URLCONF`` here, so they do not
depend on the real parser or on the admin's URLs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from django.contrib import admin
from django.http import HttpResponse, HttpResponseRedirect
from django.urls import include, path, re_path
from django.views import View

from django_audit_log.mixins import AccessLogMixin
from django_audit_log.models import DeviceType
from django_audit_log.protocols import ParsedUserAgent
from django_audit_log.rules import excluded_flags

if TYPE_CHECKING:
    from django.http import HttpRequest

ROOT_URLCONF = "tests.writes_support"
PARSER = "tests.writes_support.FakeParser"


class FakeParser:
    """Calls this "Bot" when the string contains "bot"; counts its calls."""

    calls = 0

    def parse(self, user_agent: str) -> ParsedUserAgent:
        FakeParser.calls += 1
        if "bot" in user_agent.lower():
            return ParsedUserAgent(browser="Bot", device_type=DeviceType.BOT, is_bot=True)
        return ParsedUserAgent(browser="Test", browser_version="1", device_type=DeviceType.DESKTOP)


def item(request: HttpRequest, pk: int) -> HttpResponse:
    return HttpResponse("ok")


def status(request: HttpRequest, code: int) -> HttpResponse:
    return HttpResponse("status", status=code)


def redirect(request: HttpRequest) -> HttpResponse:
    return HttpResponseRedirect("https://example.com/next/page/?token=abc")


def boom(request: HttpRequest) -> HttpResponse:
    raise RuntimeError("the view failed")


async def async_item(request: HttpRequest, pk: int) -> HttpResponse:
    return HttpResponse("async ok")


class MixinView(AccessLogMixin, View):
    def get(self, request: HttpRequest) -> HttpResponse:
        return HttpResponse("mixin")


class AsyncMixinView(AccessLogMixin, View):
    async def get(self, request: HttpRequest) -> HttpResponse:
        return HttpResponse("async mixin")


nested = [path("things/<slug:slug>/", item, {"pk": 0})]

urlpatterns = [
    path("admin/", admin.site.urls),
    path("items/<int:pk>/", item),
    path("status/<int:code>/", status),
    path("redirect/", redirect),
    path("boom/", boom),
    path("async/<int:pk>/", async_item),
    path("mixin/", MixinView.as_view()),
    path("async-mixin/", AsyncMixinView.as_view()),
    path("api/", include(nested)),
    re_path(r"^legacy/(?P<pk>\d+)/$", item),
]


@pytest.fixture
def writes_settings(settings: Any) -> Any:
    """Route requests to this module's URLs and parse with FakeParser."""
    settings.ROOT_URLCONF = ROOT_URLCONF
    settings.AUDIT_LOG_USER_AGENT_PARSER = PARSER
    FakeParser.calls = 0
    excluded_flags.forget()
    yield settings
    excluded_flags.forget()
