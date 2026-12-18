"""Deleting old rows, one user's rows, and lookup rows nothing uses any more.

The library never deletes on its own. A site runs ``purge_audit_log --days N`` on a
schedule it chooses, and ``erase_audit_log_user`` when someone asks for their data to be
removed. Both delete in batches, each batch its own statement and (outside ``atomic()``)
its own transaction, so a large table is never locked for long, and then remove lookup rows that no access log points at.

Paths and user agents marked "exclude" are settings, not data, so they are kept even when
unused.

Each delete is one SQL statement that carries its own filter ("no access log points at
this row"), so a row an access log points at when the statement runs is never deleted,
and no committed access log is ever removed or emptied by a lookup clean-up. A request
being logged at that moment can still lose its row: the writer may have read the lookup
just before it was deleted, and its insert then fails the foreign key. The middleware
catches and logs that error, so it costs one log row, never a failed request. On Postgres, if
instead the writer commits while the DELETE is running, the database refuses the delete
and the command stops with an IntegrityError; that batch is rolled back, earlier batches
stay deleted, and running it again finishes the job.

Deletes are plain SQL: Django's delete signals do not fire, and a site's own model with
a foreign key to any of this package's tables makes the delete fail rather than cascade.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from django.db.models import Exists, OuterRef, Q

from django_audit_log.models import AccessLog, LogIpAddress, LogPath, LogSessionKey, LogUser, LogUserAgent

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

    from django.db.models import Model, QuerySet

DEFAULT_BATCH_SIZE = 1000


@dataclass
class DeletedCounts:
    """How many rows were deleted, by table."""

    access_logs: int = 0
    lookups: dict[str, int] = field(default_factory=dict)

    def lines(self) -> list[str]:
        result = [f"access logs: {self.access_logs}"]
        result.extend(f"{name}: {count}" for name, count in self.lookups.items())
        return result


def delete_in_batches(queryset: QuerySet[Model], batch_size: int = DEFAULT_BATCH_SIZE) -> int:
    """Delete every row of ``queryset``, ``batch_size`` at a time. Returns how many went.

    Each batch is picked by primary key, then deleted by a single DELETE statement that
    applies the queryset's filter again, so a row that stopped matching between the two (a
    lookup row just used by a new request) is left alone. Django's ``delete()`` would not
    do that: it collects related rows first and then cascades or empties them by primary
    key, whatever happened in between. Only use it on querysets whose rows nothing else
    needs cascading from: access logs, and lookup rows filtered to those no access log uses.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    total = 0
    last_pk: Any = None
    while True:
        # Each batch starts after the last one, so rows that stay (lookup rows still in
        # use) are checked once, not again for every batch.
        remaining = queryset if last_pk is None else queryset.filter(pk__gt=last_pk)
        batch = list(remaining.order_by("pk").values_list("pk", flat=True)[:batch_size])
        if not batch:
            return total
        last_pk = batch[-1]
        # _raw_delete is Django's own one-statement delete, used by delete() when nothing
        # cascades; it is not public API, so the tests pin its behaviour.
        total += queryset.filter(pk__in=batch)._raw_delete(queryset.db)


def access_logs_before(cutoff: datetime) -> QuerySet[AccessLog]:
    return AccessLog.objects.filter(timestamp__lt=cutoff)


def unused_paths() -> QuerySet[LogPath]:
    """Paths and routes no access log points at, except those marked "exclude"."""
    used = Q()
    for column in ("route", "path", "referrer", "response_url"):
        used |= Q(Exists(AccessLog.objects.filter(**{column: OuterRef("pk")})))
    return LogPath.objects.filter(exclude_path=False).exclude(used)


def unused_user_agents() -> QuerySet[LogUserAgent]:
    """User agents no access log points at, except those marked "exclude"."""
    return LogUserAgent.objects.filter(exclude_agent=False).exclude(
        Exists(AccessLog.objects.filter(user_agent=OuterRef("pk")))
    )


def unused_users() -> QuerySet[LogUser]:
    return LogUser.objects.exclude(Exists(AccessLog.objects.filter(user=OuterRef("pk"))))


def unused_sessions() -> QuerySet[LogSessionKey]:
    return LogSessionKey.objects.exclude(Exists(AccessLog.objects.filter(session_key=OuterRef("pk"))))


def unused_ip_addresses() -> QuerySet[LogIpAddress]:
    return LogIpAddress.objects.exclude(Exists(AccessLog.objects.filter(ip=OuterRef("pk"))))


def unused_lookups() -> dict[str, QuerySet[Model]]:
    """Each lookup table's unused rows, by a name for reports."""
    return {
        "users": unused_users(),
        "sessions": unused_sessions(),
        "IP addresses": unused_ip_addresses(),
        "user agents": unused_user_agents(),
        "paths": unused_paths(),
    }


def delete_unused_lookups(batch_size: int = DEFAULT_BATCH_SIZE) -> dict[str, int]:
    return {name: delete_in_batches(queryset, batch_size) for name, queryset in unused_lookups().items()}


def purge(cutoff: datetime, batch_size: int = DEFAULT_BATCH_SIZE) -> DeletedCounts:
    """Delete access logs older than ``cutoff``, then the lookup rows left unused."""
    access_logs = delete_in_batches(access_logs_before(cutoff), batch_size)
    return DeletedCounts(access_logs=access_logs, lookups=delete_unused_lookups(batch_size))


def count_purge(cutoff: datetime) -> int:
    """How many access logs ``purge`` would delete. (The lookup rows it frees are not
    known until the access logs are gone.)"""
    return access_logs_before(cutoff).count()


def erase_users(user_pks: Iterable[str], batch_size: int = DEFAULT_BATCH_SIZE) -> DeletedCounts:
    """Delete everything logged about these users, then the lookup rows left unused.

    ``user_pks`` are ``str(user.pk)``, as stored in ``LogUser.user_pk``. The users' rows go
    with the other unused lookup rows, site-wide; sessions, IPs, user agents and paths
    still used by anyone else are kept. A user who is still signed in gets a new row with
    their next request, so delete or deactivate the account first.
    """
    access_logs = delete_in_batches(AccessLog.objects.filter(user__user_pk__in=list(user_pks)), batch_size)
    return DeletedCounts(access_logs=access_logs, lookups=delete_unused_lookups(batch_size))
