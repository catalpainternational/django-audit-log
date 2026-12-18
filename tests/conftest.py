import inspect

import pytest
from asgiref.sync import sync_to_async
from django.db import connections

from django_audit_log.conf import clear_caches


@pytest.fixture(autouse=True)
def _fresh_audit_log_settings():
    """Each test reads the settings afresh, so a cached plugin never leaks between tests."""
    clear_caches()
    yield
    clear_caches()


@pytest.fixture(autouse=True)
async def _close_async_connections(request):
    """Async ORM calls open a connection in asgiref's worker thread; close it after the test.

    Left open, Postgres refuses to drop the test database at the end of the run.
    """
    yield
    if inspect.iscoroutinefunction(request.function):
        await sync_to_async(connections.close_all)()
