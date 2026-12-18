"""User agents: each browser, system and device seen, parsed once."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib import admin
from django.db.models import Count, Max, OuterRef, Q

from django_audit_log.admin.base import CappedLogCount, DeleteLogsMixin, ExclusionMixin, show_count
from django_audit_log.admin.charts import admin_link, render_table
from django_audit_log.models import AccessLog, LogUser, LogUserAgent

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest
    from django.utils.safestring import SafeString

TABLE_ROWS = 20


@admin.register(LogUserAgent)
class LogUserAgentAdmin(DeleteLogsMixin, ExclusionMixin):
    exclusion_field = "exclude_agent"
    list_display = (
        "browser",
        "browser_version",
        "operating_system",
        "operating_system_version",
        "device_type",
        "is_bot",
        "exclude_agent",
        "requests",
    )
    # Filters on the user agent table, which holds one row per distinct string.
    list_filter = ("device_type", "is_bot", "exclude_agent", "browser", "operating_system")
    search_fields = ("user_agent", "browser", "operating_system", "device_model")
    readonly_fields = ("users", "routes")
    actions = ("exclude_action", "include_action", "delete_logs_action")

    def logs_filter(self, queryset: QuerySet[Any]) -> Q:
        return Q(user_agent__in=queryset)

    def get_queryset(self, request: HttpRequest) -> QuerySet[Any]:
        return super().get_queryset(request).annotate(request_count=CappedLogCount(Q(user_agent=OuterRef("pk"))))

    @admin.display(description="requests")
    def requests(self, obj: Any) -> str:
        return show_count(getattr(obj, "request_count", None))

    @admin.display(description="users")
    def users(self, obj: LogUserAgent) -> SafeString:
        rows = list(
            AccessLog.objects.filter(user_agent=obj, user__isnull=False)
            .values("user")
            .annotate(n=Count("pk"), last=Max("timestamp"))
            .order_by("-n")[:TABLE_ROWS]
        )
        users = LogUser.objects.in_bulk([row["user"] for row in rows])
        return render_table(
            ("User", "Requests", "Last used"),
            ((admin_link(users[row["user"]]), row["n"], row["last"]) for row in rows),
            empty="No signed-in user has used it.",
        )

    @admin.display(description="routes")
    def routes(self, obj: LogUserAgent) -> SafeString:
        rows = (
            AccessLog.objects.filter(user_agent=obj, route__isnull=False)
            .values("route__path")
            .annotate(n=Count("pk"))
            .order_by("-n")[:TABLE_ROWS]
        )
        return render_table(("Route", "Requests"), ((row["route__path"], row["n"]) for row in rows))
