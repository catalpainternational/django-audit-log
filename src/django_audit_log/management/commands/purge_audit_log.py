"""``manage.py purge_audit_log --days N``: delete access logs older than N days."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from django_audit_log.retention import DEFAULT_BATCH_SIZE, count_purge, purge

if TYPE_CHECKING:
    from argparse import ArgumentParser


class Command(BaseCommand):
    help = (
        "Delete access logs older than --days, in batches, then the users, sessions, IP addresses, "
        "user agents and paths no access log uses any more. Paths and user agents marked exclude are kept."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument(
            "--days", type=int, required=True, help="Keep this many days of access logs; delete anything older."
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=DEFAULT_BATCH_SIZE,
            help=f"Rows deleted per transaction (default {DEFAULT_BATCH_SIZE}).",
        )
        parser.add_argument(
            "--dry-run", action="store_true", help="Count the access logs that would go; delete nothing."
        )

    def handle(self, *args: Any, days: int, batch_size: int, dry_run: bool, **options: Any) -> None:
        if days < 1:
            raise CommandError("--days must be 1 or more")
        if batch_size < 1:
            raise CommandError("--batch-size must be 1 or more")
        cutoff = timezone.now() - timedelta(days=days)
        if dry_run:
            self.stdout.write(
                f"Would delete {count_purge(cutoff)} access logs from before {cutoff:%Y-%m-%d %H:%M %Z}."
            )
            return
        counts = purge(cutoff, batch_size)
        self.stdout.write(f"Deleted rows from before {cutoff:%Y-%m-%d %H:%M %Z}:")
        for line in counts.lines():
            self.stdout.write(f"  {line}")
