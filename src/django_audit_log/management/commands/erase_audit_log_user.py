"""``manage.py erase_audit_log_user <user pk>...``: delete everything logged about users."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.core.management.base import BaseCommand, CommandError

from django_audit_log.models import LogUser
from django_audit_log.retention import DEFAULT_BATCH_SIZE, erase_users

if TYPE_CHECKING:
    from argparse import ArgumentParser


class Command(BaseCommand):
    help = (
        "Delete every access log of the given users (by primary key, as the site's user table has it), "
        "then every user, session, IP address, user agent and path no access log uses any more. "
        "Delete or deactivate the account first: a signed-in user is logged again on their next request."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument("user_pks", nargs="+", metavar="user_pk", help="The user's primary key, such as 42.")
        parser.add_argument(
            "--batch-size",
            type=int,
            default=DEFAULT_BATCH_SIZE,
            help=f"Rows deleted per transaction (default {DEFAULT_BATCH_SIZE}).",
        )

    def handle(self, *args: Any, user_pks: list[str], batch_size: int, **options: Any) -> None:
        if batch_size < 1:
            raise CommandError("--batch-size must be 1 or more")
        known = set(LogUser.objects.filter(user_pk__in=user_pks).values_list("user_pk", flat=True))
        for user_pk in user_pks:
            if user_pk not in known:
                self.stdout.write(f"No access logs for user {user_pk}.")
        if not known:
            return
        counts = erase_users(sorted(known), batch_size)
        self.stdout.write(f"Erased {len(known)} user(s):")
        for line in counts.lines():
            self.stdout.write(f"  {line}")
