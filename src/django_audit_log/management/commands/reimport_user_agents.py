"""``manage.py reimport_user_agents``: parse every stored user agent again.

Run it after upgrading ua-parser or this package, or after changing
AUDIT_LOG_APP_USER_AGENTS or AUDIT_LOG_USER_AGENT_PARSER. It changes only the parsed
columns; "exclude this user agent" is kept.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.core.management.base import BaseCommand, CommandError

from django_audit_log.conf import get_user_agent_parser
from django_audit_log.models import LogUserAgent
from django_audit_log.user_agent import PARSED_FIELDS, parsed_fields

if TYPE_CHECKING:
    from argparse import ArgumentParser

DEFAULT_BATCH_SIZE = 1000


class Command(BaseCommand):
    help = "Parse every stored user agent again with the current parser, and save the rows whose result changed."

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument(
            "--batch-size",
            type=int,
            default=DEFAULT_BATCH_SIZE,
            help=f"Rows read and saved at a time (default {DEFAULT_BATCH_SIZE}).",
        )

    def handle(self, *args: Any, batch_size: int, **options: Any) -> None:
        if batch_size < 1:
            raise CommandError("--batch-size must be 1 or more")
        parser = get_user_agent_parser()
        seen = changed = 0
        last_pk = 0
        while True:
            batch = list(LogUserAgent.objects.filter(pk__gt=last_pk).order_by("pk")[:batch_size])
            if not batch:
                break
            last_pk = batch[-1].pk
            to_save = []
            for row in batch:
                values = parsed_fields(parser.parse(row.user_agent))
                if any(getattr(row, name) != value for name, value in values.items()):
                    for name, value in values.items():
                        setattr(row, name, value)
                    to_save.append(row)
            if to_save:
                LogUserAgent.objects.bulk_update(to_save, PARSED_FIELDS)
            seen += len(batch)
            changed += len(to_save)
        self.stdout.write(f"Parsed {seen} user agents: {changed} changed, {seen - changed} unchanged.")
