"""What every audit log admin page shares.

The log is a record, so nothing is added or edited here. Staff with the right permission
can delete logs, and exclude a path or user agent from logging, through buttons on its page
or actions on its list. Every action names the permission it needs in
``allowed_permissions``, so Django hides it from anyone without it, and every button's view
checks the same permission again before it changes anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, cast

from django.contrib import admin, messages
from django.contrib.admin import helpers
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import IntegerField, Subquery
from django.http import Http404, HttpRequest, HttpResponse, HttpResponseRedirect
from django.template.response import TemplateResponse
from django.urls import path, reverse
from django.utils.functional import cached_property
from django.views.decorators.http import require_POST

from django_audit_log.models import AccessLog

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.contrib.auth.models import PermissionsMixin
    from django.db.models import Model, Q, QuerySet
    from django.urls import URLPattern

# A list page counts at most this many rows. Past it, the page says "10000+" and offers
# no page links beyond it; filters and the date bar narrow the list instead.
COUNT_CAP = 10_000


class CappedCountPaginator(Paginator):
    """Counts up to ``COUNT_CAP`` rows instead of the whole table.

    ``SELECT COUNT(*)`` on a log table of millions of rows takes seconds on every list
    page; counting a slice is bounded.
    """

    @cached_property
    def count(self) -> int:  # type: ignore[override]
        object_list: Any = self.object_list
        return object_list[: COUNT_CAP + 1].count()

    @property
    def count_is_capped(self) -> bool:
        return self.count > COUNT_CAP


class CappedLogCount(Subquery):
    """How many access log rows match ``condition``, counting no further than ``COUNT_CAP + 1``.

    For a count column on a list page: ``condition`` refers to the listed row with
    ``OuterRef("pk")``. Each row's count stops at the cap, so one busy user agent cannot
    make the page slow. Its column is not sortable: sorting would count for every row of
    the table, not only the page shown.
    """

    template = "(SELECT COUNT(*) FROM (%(subquery)s) AS dal_capped)"

    def __init__(self, condition: Q) -> None:
        logs = AccessLog.objects.filter(condition).order_by().values("pk")[: COUNT_CAP + 1]
        super().__init__(logs, output_field=IntegerField())


def show_count(count: int | None) -> str:
    """A count from :class:`CappedLogCount` or :class:`CappedCountPaginator`, as text."""
    if count is None:
        return "0"
    return f"{COUNT_CAP}+" if count > COUNT_CAP else str(count)


@dataclass(frozen=True, slots=True)
class Button:
    """A button on an object's page, leading to one of the admin's own URLs.

    A "danger" button is a link to a confirmation page; any other button posts directly.
    """

    label: str
    url: str
    style: str = "default"  # "default" or "danger"


class AuditLogAdmin(admin.ModelAdmin):
    """Read-only pages for the audit log tables.

    Deleting follows Django's own delete permission. Change permission is only used for
    the exclusion switches, which are actions and buttons rather than an edit form.
    """

    paginator = CappedCountPaginator
    show_full_result_count = False
    list_per_page = 50
    actions_on_bottom = True
    change_form_template = "admin/django_audit_log/change_form.html"

    class Media:
        css: ClassVar[dict[str, tuple[str, ...]]] = {"all": ("django_audit_log/admin.css",)}

    def has_add_permission(self, request: HttpRequest, obj: Model | None = None) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Model | None = None) -> bool:
        # An object's page is read-only for everyone. Without an object, this answers
        # whether the exclusion actions may run, so it follows the change permission.
        if obj is not None:
            return False
        return super().has_change_permission(request)

    # Rows of these models can be deleted from the admin, with Django's delete permission.
    # Deleting a user, path or user agent would cascade to (or be blocked by) its log rows,
    # and Django's confirmation page would list every one of them; "Delete its logs"
    # removes those instead. An IP or session row only empties the log rows' column.
    deletable_models: ClassVar[frozenset[str]] = frozenset({"accesslog", "logipaddress", "logsessionkey"})

    def has_delete_permission(self, request: HttpRequest, obj: Model | None = None) -> bool:
        if self.opts.model_name not in self.deletable_models:
            return False
        return super().has_delete_permission(request, obj)

    def has_delete_logs_permission(self, request: HttpRequest) -> bool:
        """Whether the user may delete access log rows (not the lookup row itself)."""
        user = cast("PermissionsMixin", request.user)
        return user.has_perm(f"{AccessLog._meta.app_label}.delete_{AccessLog._meta.model_name}")

    def get_readonly_fields(self, request: HttpRequest, obj: Model | None = None) -> list[str]:
        declared = list(super().get_readonly_fields(request, obj))
        model_fields = [field.name for field in self.model._meta.fields]
        return model_fields + [name for name in declared if name not in model_fields]

    def get_buttons(self, request: HttpRequest, obj: Any) -> list[Button]:
        """The buttons on ``obj``'s page that ``request.user`` may use."""
        return []

    def render_change_form(
        self,
        request: HttpRequest,
        context: dict[str, Any],
        add: bool = False,
        change: bool = False,
        form_url: str = "",
        obj: Any = None,
    ) -> HttpResponse:
        context["audit_log_buttons"] = self.get_buttons(request, obj) if obj is not None else []
        return super().render_change_form(request, context, add=add, change=change, form_url=form_url, obj=obj)

    def _url_name(self, suffix: str) -> str:
        return f"{self.opts.app_label}_{self.opts.model_name}_{suffix}"

    def change_url(self, obj: Any) -> str:
        return reverse(f"{self.admin_site.name}:{self.opts.app_label}_{self.opts.model_name}_change", args=[obj.pk])

    def extra_views(self) -> list[tuple[str, str, Callable[..., HttpResponse]]]:
        """(route, url name suffix, view) for this admin's buttons."""
        return []

    def get_urls(self) -> list[URLPattern]:
        extra = [
            path(route, self.admin_site.admin_view(view), name=self._url_name(suffix))
            for route, suffix, view in self.extra_views()
        ]
        return extra + super().get_urls()

    def get_object_or_404(self, request: HttpRequest, object_id: str) -> Any:
        obj = self.get_object(request, object_id)
        if obj is None:
            raise Http404
        return obj


class DeleteLogsMixin(AuditLogAdmin):
    """A "Delete its logs" button on each row's page, and the same as a list action.

    The button opens a page that says how many rows will go; posting from it deletes them.
    Both need permission to delete access logs. The redirect afterwards is always the
    object's own page, never a URL taken from the request.
    """

    delete_logs_label: ClassVar[str] = "Delete its logs"

    def logs_filter(self, queryset: QuerySet[Any]) -> Q:
        """Matches the access log rows that belong to any row of ``queryset``."""
        raise NotImplementedError

    def logs_of(self, obj: Any) -> QuerySet[AccessLog]:
        return AccessLog.objects.filter(self.logs_filter(self.model._default_manager.filter(pk=obj.pk)))

    def delete_logs_url(self, obj: Any) -> str:
        return reverse(f"{self.admin_site.name}:{self._url_name('delete_logs')}", args=[obj.pk])

    def get_buttons(self, request: HttpRequest, obj: Any) -> list[Button]:
        buttons = super().get_buttons(request, obj)
        if self.has_delete_logs_permission(request):
            buttons.append(Button(self.delete_logs_label, self.delete_logs_url(obj), "danger"))
        return buttons

    def extra_views(self) -> list[tuple[str, str, Callable[..., HttpResponse]]]:
        return [*super().extra_views(), ("<path:object_id>/delete-logs/", "delete_logs", self.delete_logs_view)]

    def delete_logs_view(self, request: HttpRequest, object_id: str) -> HttpResponse:
        if not self.has_delete_logs_permission(request):
            raise PermissionDenied
        obj = self.get_object_or_404(request, object_id)
        if not self.has_view_permission(request, obj):
            raise PermissionDenied
        logs = self.logs_of(obj)
        if request.method == "POST":
            with transaction.atomic():
                deleted, _ = logs.delete()
            self.message_user(request, f"Deleted {deleted} access log rows for {obj}.", messages.SUCCESS)
            return HttpResponseRedirect(self.change_url(obj))
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "object": obj,
            "count": logs[: COUNT_CAP + 1].count(),
            "count_cap": COUNT_CAP,
            "title": f"Delete the logs of {obj}?",
            "change_url": self.change_url(obj),
        }
        return TemplateResponse(request, "admin/django_audit_log/delete_logs_confirmation.html", context)

    @admin.action(description="Delete the access logs of the selected rows", permissions=["delete_logs"])
    def delete_logs_action(self, request: HttpRequest, queryset: QuerySet[Any]) -> HttpResponse | None:
        """Asks first, on a page that says how many rows and logs, as Django's delete does."""
        logs = AccessLog.objects.filter(self.logs_filter(queryset))
        if request.POST.get("post") == "yes":
            with transaction.atomic():
                deleted, _ = logs.delete()
            self.message_user(request, f"Deleted {deleted} access log rows.", messages.SUCCESS)
            return None
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Delete the logs of the selected rows?",
            "selected_count": queryset[: COUNT_CAP + 1].count(),
            "count": logs[: COUNT_CAP + 1].count(),
            "count_cap": COUNT_CAP,
            "select_across": request.POST.get("select_across") == "1",
            "selected_ids": request.POST.getlist(helpers.ACTION_CHECKBOX_NAME),
            "action": request.POST.get("action", ""),
        }
        return TemplateResponse(request, "admin/django_audit_log/delete_logs_action_confirmation.html", context)


class ExclusionMixin(AuditLogAdmin):
    """A switch that stops requests matching a row from being logged.

    ``exclusion_field`` names the model's boolean. Needs change permission on the model.
    """

    exclusion_field: ClassVar[str]

    def get_buttons(self, request: HttpRequest, obj: Any) -> list[Button]:
        buttons = super().get_buttons(request, obj)
        if self.has_change_permission(request):
            excluded = getattr(obj, self.exclusion_field)
            label = "Log it again" if excluded else "Stop logging it"
            url = reverse(f"{self.admin_site.name}:{self._url_name('toggle_exclusion')}", args=[obj.pk])
            buttons.append(Button(label, url))
        return buttons

    def extra_views(self) -> list[tuple[str, str, Callable[..., HttpResponse]]]:
        return [
            *super().extra_views(),
            ("<path:object_id>/toggle-exclusion/", "toggle_exclusion", require_POST(self.toggle_exclusion_view)),
        ]

    def toggle_exclusion_view(self, request: HttpRequest, object_id: str) -> HttpResponse:
        if not self.has_change_permission(request):
            raise PermissionDenied
        obj = self.get_object_or_404(request, object_id)
        excluded = not getattr(obj, self.exclusion_field)
        self._save_excluded([obj], excluded)
        state = "no longer logged" if excluded else "logged again"
        self.message_user(request, f"Requests for {obj} are {state}.", messages.SUCCESS)
        return HttpResponseRedirect(self.change_url(obj))

    def _save_excluded(self, rows: Any, excluded: bool) -> int:
        """Saves each row, rather than one UPDATE, so post_save tells the request rules at once."""
        changed = 0
        with transaction.atomic():
            for row in rows:
                setattr(row, self.exclusion_field, excluded)
                row.save(update_fields=[self.exclusion_field])
                changed += 1
        return changed

    def _set_excluded(self, request: HttpRequest, queryset: QuerySet[Any], excluded: bool) -> None:
        changed = self._save_excluded(queryset, excluded)
        state = "no longer logged" if excluded else "logged again"
        self.message_user(request, f"{changed} rows are {state}.", messages.SUCCESS)

    @admin.action(description="Stop logging the selected rows", permissions=["change"])
    def exclude_action(self, request: HttpRequest, queryset: QuerySet[Any]) -> None:
        self._set_excluded(request, queryset, True)

    @admin.action(description="Log the selected rows again", permissions=["change"])
    def include_action(self, request: HttpRequest, queryset: QuerySet[Any]) -> None:
        self._set_excluded(request, queryset, False)
