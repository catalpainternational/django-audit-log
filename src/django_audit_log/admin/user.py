"""Users: who has been using the site, from which devices and IPs."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.contrib import admin
from django.db.models import Count, Exists, Max, OuterRef, Q, Subquery
from django.utils import timezone

from django_audit_log.admin.base import CappedLogCount, DeleteLogsMixin, show_count
from django_audit_log.admin.charts import admin_link, chart, device_charts, render_charts, render_table
from django_audit_log.models import AccessLog, LogUser, LogUserAgent

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest
    from django.utils.safestring import SafeString

# How many rows the tables on a user's page show.
TABLE_ROWS = 20


class ActiveFilter(admin.SimpleListFilter):
    title = "last active"
    parameter_name = "active"
    days_by_value = {"7": 7, "30": 30, "90": 90}

    def lookups(self, request: HttpRequest, model_admin: Any) -> list[tuple[str, str]]:
        return [(key, f"In the last {days} days") for key, days in self.days_by_value.items()]

    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        days = self.days_by_value.get(self.value() or "")
        if days is None:
            return queryset
        since = timezone.now() - timedelta(days=days)
        recent = AccessLog.objects.filter(user=OuterRef("pk"), timestamp__gte=since)
        return queryset.filter(Exists(recent))


@admin.register(LogUser)
class LogUserAdmin(DeleteLogsMixin):
    list_display = ("user_pk", "user_name", "requests", "last_active")
    search_fields = ("=user_pk", "user_name")
    search_help_text = "A user id (exact) or part of a username."
    list_filter = (ActiveFilter,)
    readonly_fields = ("devices", "ip_addresses", "user_agents", "routes", "recent_requests")
    actions = ("delete_logs_action",)

    def logs_filter(self, queryset: QuerySet[Any]) -> Q:
        return Q(user__in=queryset)

    def get_queryset(self, request: HttpRequest) -> QuerySet[Any]:
        latest = AccessLog.objects.filter(user=OuterRef("pk")).order_by("-timestamp").values("timestamp")[:1]
        return (
            super()
            .get_queryset(request)
            .annotate(request_count=CappedLogCount(Q(user=OuterRef("pk"))), last_timestamp=Subquery(latest))
        )

    @admin.display(description="requests")
    def requests(self, obj: Any) -> str:
        return show_count(getattr(obj, "request_count", None))

    @admin.display(description="last active", ordering="last_timestamp")
    def last_active(self, obj: Any) -> Any:
        return getattr(obj, "last_timestamp", None)

    @admin.display(description="browsers, systems and devices")
    def devices(self, obj: LogUser) -> SafeString:
        return render_charts(device_charts(AccessLog.objects.filter(user=obj)))

    @admin.display(description="IP addresses")
    def ip_addresses(self, obj: LogUser) -> SafeString:
        rows = (
            AccessLog.objects.filter(user=obj, ip__isnull=False)
            .values("ip__address")
            .annotate(n=Count("pk"))
            .order_by()
        )
        counts = Counter({row["ip__address"]: row["n"] for row in rows})
        return render_charts([chart("IP addresses", counts, limit=TABLE_ROWS)], empty="No IP addresses stored.")

    @admin.display(description="user agents")
    def user_agents(self, obj: LogUser) -> SafeString:
        rows = list(
            AccessLog.objects.filter(user=obj, user_agent__isnull=False)
            .values("user_agent")
            .annotate(n=Count("pk"), last=Max("timestamp"))
            .order_by("-n")[:TABLE_ROWS]
        )
        agents = LogUserAgent.objects.in_bulk([row["user_agent"] for row in rows])
        return render_table(
            ("User agent", "Requests", "Last used"),
            ((admin_link(agents[row["user_agent"]]), row["n"], row["last"]) for row in rows),
        )

    @admin.display(description="routes")
    def routes(self, obj: LogUser) -> SafeString:
        rows = (
            AccessLog.objects.filter(user=obj, route__isnull=False)
            .values("route__path")
            .annotate(n=Count("pk"))
            .order_by("-n")[:TABLE_ROWS]
        )
        return render_table(("Route", "Requests"), ((row["route__path"], row["n"]) for row in rows))

    @admin.display(description="recent requests")
    def recent_requests(self, obj: LogUser) -> SafeString:
        logs = AccessLog.objects.filter(user=obj).select_related("route", "path")[:TABLE_ROWS]
        return render_table(
            ("When", "Method", "Route or path", "Status"),
            (
                (
                    admin_link(log, f"{log.timestamp:%Y-%m-%d %H:%M:%S}"),
                    log.method,
                    (log.route or log.path or ""),
                    log.status_code or "",
                )
                for log in logs
            ),
        )
