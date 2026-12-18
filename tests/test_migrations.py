from io import StringIO

import pytest
from django.core.management import call_command
from django.db.migrations.loader import MigrationLoader


@pytest.mark.django_db
def test_models_and_migrations_agree():
    out = StringIO()
    call_command("makemigrations", "django_audit_log", "--check", "--dry-run", stdout=out)
    assert "No changes detected" in out.getvalue()


def test_one_fresh_migration():
    """1.0 starts over at 0001; 0.0.x databases follow docs/upgrading.md."""
    loader = MigrationLoader(None, ignore_no_migrations=True)
    names = sorted(name for app, name in loader.disk_migrations if app == "django_audit_log")
    assert names == ["0001_initial"]
