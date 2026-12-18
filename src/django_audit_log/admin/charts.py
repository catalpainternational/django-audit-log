"""Bar charts of browsers, systems, devices and IPs, drawn by one template.

The admin pages count rows in the database, hand the counts to :func:`chart`, and render
the result with ``django_audit_log/admin/charts.html``. Every label goes through the
template engine, so a user agent or path that contains HTML is shown as text.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from django.db.models import Count
from django.template.loader import render_to_string
from django.urls import reverse

from django_audit_log.models import DeviceType

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from django.db.models import Model, QuerySet
    from django.utils.safestring import SafeString

    from django_audit_log.models import AccessLog

CHARTS_TEMPLATE = "django_audit_log/admin/charts.html"
TABLE_TEMPLATE = "django_audit_log/admin/table.html"
UNKNOWN = "Unknown"


@dataclass(frozen=True, slots=True)
class Bar:
    label: str
    count: int
    percent: float


@dataclass(frozen=True, slots=True)
class Link:
    """A table cell that links to another admin page."""

    text: str
    url: str


def admin_link(obj: Model, text: str | None = None) -> Link:
    """A link to ``obj``'s page in the default admin site."""
    opts = obj._meta
    url = reverse(f"admin:{opts.app_label}_{opts.model_name}_change", args=[obj.pk])
    return Link(str(obj) if text is None else text, url)


@dataclass(frozen=True, slots=True)
class Chart:
    title: str
    bars: tuple[Bar, ...]
    total: int
    # How many labels were left out to keep the chart short.
    others: int = 0


def chart(title: str, counts: Mapping[str, int], limit: int = 10) -> Chart:
    """The ``limit`` largest counts, largest first, each with its share of the total."""
    total = sum(counts.values())
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    bars = tuple(
        Bar(label=label, count=count, percent=round(100 * count / total, 1) if total else 0.0)
        for label, count in ordered[:limit]
    )
    return Chart(title=title, bars=bars, total=total, others=max(len(ordered) - limit, 0))


def device_charts(logs: QuerySet[AccessLog]) -> list[Chart]:
    """Browser, operating system and device charts for some access log rows, in one query."""
    rows = (
        logs.values("user_agent__browser", "user_agent__operating_system", "user_agent__device_type")
        .annotate(n=Count("pk"))
        .order_by()
    )
    browsers: Counter[str] = Counter()
    systems: Counter[str] = Counter()
    devices: Counter[str] = Counter()
    device_labels = dict(DeviceType.choices)
    for row in rows:
        browsers[row["user_agent__browser"] or UNKNOWN] += row["n"]
        systems[row["user_agent__operating_system"] or UNKNOWN] += row["n"]
        devices[str(device_labels.get(row["user_agent__device_type"], UNKNOWN))] += row["n"]
    return [chart("Browsers", browsers), chart("Operating systems", systems), chart("Devices", devices)]


def render_charts(charts: Iterable[Chart], empty: str = "Nothing logged yet.") -> SafeString:
    return render_to_string(CHARTS_TEMPLATE, {"charts": [c for c in charts if c.total], "empty": empty})


def render_table(headers: Iterable[str], rows: Iterable[Iterable[object]], empty: str = "None.") -> SafeString:
    """A plain table; a :class:`Link` cell becomes a link."""
    return render_to_string(
        TABLE_TEMPLATE, {"headers": list(headers), "rows": [list(r) for r in rows], "empty": empty}
    )
