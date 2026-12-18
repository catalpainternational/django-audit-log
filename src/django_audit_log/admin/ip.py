"""IP addresses, when AUDIT_LOG_STORE_IP is on."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib import admin
from django.db.models import Count, OuterRef, Q

from django_audit_log.admin.base import CappedLogCount, DeleteLogsMixin, show_count
from django_audit_log.admin.charts import admin_link, device_charts, render_charts, render_table
from django_audit_log.models import AccessLog, LogIpAddress, LogUser

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest
    from django.utils.safestring import SafeString

TABLE_ROWS = 20


@admin.register(LogIpAddress)
class LogIpAddressAdmin(DeleteLogsMixin):
    list_display = ("address", "requests")
    search_fields = ("address",)
    readonly_fields = ("devices", "users")
    actions = ("delete_logs_action",)

    def logs_filter(self, queryset: QuerySet[Any]) -> Q:
        return Q(ip__in=queryset)

    def get_queryset(self, request: HttpRequest) -> QuerySet[Any]:
        return super().get_queryset(request).annotate(request_count=CappedLogCount(Q(ip=OuterRef("pk"))))

    @admin.display(description="requests")
    def requests(self, obj: Any) -> str:
        return show_count(getattr(obj, "request_count", None))

    @admin.display(description="browsers, systems and devices")
    def devices(self, obj: LogIpAddress) -> SafeString:
        return render_charts(device_charts(AccessLog.objects.filter(ip=obj)))

    @admin.display(description="users")
    def users(self, obj: LogIpAddress) -> SafeString:
        rows = list(
            AccessLog.objects.filter(ip=obj, user__isnull=False)
            .values("user")
            .annotate(n=Count("pk"))
            .order_by("-n")[:TABLE_ROWS]
        )
        users = LogUser.objects.in_bulk([row["user"] for row in rows])
        return render_table(("User", "Requests"), ((admin_link(users[row["user"]]), row["n"]) for row in rows))
