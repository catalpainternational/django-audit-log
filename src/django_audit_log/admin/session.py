"""Sessions, by an HMAC of the session key (never the key itself)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib import admin
from django.db.models import OuterRef, Q, Subquery

from django_audit_log.admin.base import CappedLogCount, DeleteLogsMixin, show_count
from django_audit_log.admin.charts import admin_link, render_table
from django_audit_log.models import AccessLog, LogSessionKey

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest
    from django.utils.safestring import SafeString

TABLE_ROWS = 20


@admin.register(LogSessionKey)
class LogSessionKeyAdmin(DeleteLogsMixin):
    list_display = ("__str__", "requests", "last_seen")
    # Exact only: the stored value is a hash, so a part of it means nothing.
    search_fields = ("=key_hash",)
    readonly_fields = ("recent_requests",)
    actions = ("delete_logs_action",)

    def logs_filter(self, queryset: QuerySet[Any]) -> Q:
        return Q(session_key__in=queryset)

    def get_queryset(self, request: HttpRequest) -> QuerySet[Any]:
        latest = AccessLog.objects.filter(session_key=OuterRef("pk")).order_by("-timestamp").values("timestamp")[:1]
        return (
            super()
            .get_queryset(request)
            .annotate(request_count=CappedLogCount(Q(session_key=OuterRef("pk"))), last_timestamp=Subquery(latest))
        )

    @admin.display(description="requests")
    def requests(self, obj: Any) -> str:
        return show_count(getattr(obj, "request_count", None))

    @admin.display(description="last seen", ordering="last_timestamp")
    def last_seen(self, obj: Any) -> Any:
        return getattr(obj, "last_timestamp", None)

    @admin.display(description="recent requests")
    def recent_requests(self, obj: LogSessionKey) -> SafeString:
        logs = AccessLog.objects.filter(session_key=obj).select_related("route", "path", "user")[:TABLE_ROWS]
        return render_table(
            ("When", "Method", "Route or path", "User", "Status"),
            (
                (
                    admin_link(log, f"{log.timestamp:%Y-%m-%d %H:%M:%S}"),
                    log.method,
                    log.route or log.path or "",
                    log.user or "",
                    log.status_code or "",
                )
                for log in logs
            ),
        )
