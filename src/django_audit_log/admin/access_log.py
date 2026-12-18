"""The access log list: one row per logged request."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.contrib import admin
from django.utils import timezone
from django.utils.html import format_html

from django_audit_log.admin.base import AuditLogAdmin
from django_audit_log.admin.charts import device_charts, render_charts
from django_audit_log.models import AccessLog, DeviceType

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse

# The charts above an unfiltered list cover this many days: one query, whose cost grows
# with the traffic in that window.
SUMMARY_DAYS = 30


class StatusFilter(admin.SimpleListFilter):
    """By status class. Fixed choices, so the filter itself costs no query."""

    title = "status"
    parameter_name = "status"

    def lookups(self, request: HttpRequest, model_admin: Any) -> list[tuple[str, str]]:
        return [("2", "2xx success"), ("3", "3xx redirect"), ("4", "4xx client error"), ("5", "5xx server error")]

    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        value = self.value()
        if value in {"2", "3", "4", "5"}:
            low = int(value) * 100
            return queryset.filter(status_code__gte=low, status_code__lt=low + 100)
        return queryset


class MethodFilter(admin.SimpleListFilter):
    """By HTTP method. Fixed choices, unlike a field filter that reads every row."""

    title = "method"
    parameter_name = "method"
    methods = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

    def lookups(self, request: HttpRequest, model_admin: Any) -> list[tuple[str, str]]:
        return [(method, method) for method in self.methods]

    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        value = self.value()
        return queryset.filter(method=value) if value in self.methods else queryset


class DeviceFilter(admin.SimpleListFilter):
    title = "device"
    parameter_name = "device"

    def lookups(self, request: HttpRequest, model_admin: Any) -> list[tuple[str, str]]:
        return [(str(value), str(label)) for value, label in DeviceType.choices]

    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        value = self.value()
        return queryset.filter(user_agent__device_type=value) if value in DeviceType.values else queryset


@admin.register(AccessLog)
class AccessLogAdmin(AuditLogAdmin):
    list_display = ("timestamp", "method", "route_or_path", "status_code", "user", "device", "ip")
    list_display_links = ("timestamp",)
    # Every foreign key the list shows, so 50 rows cost one query rather than 250.
    list_select_related = ("route", "path", "user", "user_agent", "ip")
    list_filter = (("timestamp", admin.DateFieldListFilter), MethodFilter, StatusFilter, DeviceFilter)
    # Exact matches on the user, and a substring of the route.
    search_fields = ("=user__user_pk", "=user__user_name", "route__path")
    search_help_text = "A user id or username (exact), or part of a route."
    readonly_fields = ("raw_user_agent",)
    fields = (
        "timestamp",
        "method",
        "status_code",
        "route",
        "path",
        "referrer",
        "response_url",
        "user",
        "session_key",
        "ip",
        "user_agent",
        "raw_user_agent",
        "data",
        "headers",
        "sample_rate",
    )
    change_list_template = "admin/django_audit_log/accesslog/change_list.html"

    @admin.display(description="route or path", ordering="route__path")
    def route_or_path(self, obj: AccessLog) -> str:
        if obj.route is not None:
            return obj.route.path
        return obj.path.path if obj.path is not None else ""

    @admin.display(description="device")
    def device(self, obj: AccessLog) -> str:
        return str(obj.user_agent) if obj.user_agent is not None else ""

    @admin.display(description="user agent string")
    def raw_user_agent(self, obj: AccessLog) -> str:
        if obj.user_agent is None:
            return ""
        return format_html('<code class="dal-raw">{}</code>', obj.user_agent.user_agent)

    def changelist_view(self, request: HttpRequest, extra_context: dict[str, Any] | None = None) -> HttpResponse:
        extra_context = dict(extra_context or {})
        filtered = any(key not in {"p", "o"} for key in request.GET)
        if not filtered:
            since = timezone.now() - timedelta(days=SUMMARY_DAYS)
            extra_context["device_summary"] = render_charts(
                device_charts(AccessLog.objects.filter(timestamp__gte=since)),
                empty=f"Nothing logged in the last {SUMMARY_DAYS} days.",
            )
            extra_context["device_summary_days"] = SUMMARY_DAYS
        return super().changelist_view(request, extra_context)
