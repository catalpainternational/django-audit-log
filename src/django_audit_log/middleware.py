"""The middleware that logs requests.

Put ``django_audit_log.middleware.AuditLogMiddleware`` first in ``MIDDLEWARE``. The write
is attached to the response this middleware returns, so a middleware above it that
replaces the response (CommonMiddleware's add-a-slash redirect, ConditionalGetMiddleware's
304) would take the write with it. First in the list it sees the response the client gets,
and by then the session and authentication middleware below it have set the user. It
works under WSGI and ASGI.

Logging never changes a response or fails a request: whatever goes wrong in deciding,
copying or writing is caught and logged to the ``django_audit_log`` logger, and the
response goes out as the view made it.
"""

from __future__ import annotations

import logging
from inspect import iscoroutinefunction, markcoroutinefunction
from typing import TYPE_CHECKING, Any

from asgiref.sync import sync_to_async

from django_audit_log.conf import get_rules, get_settings, get_writer
from django_audit_log.request_info import build_record

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from django.http import HttpRequest
    from django.http.response import HttpResponseBase

    from django_audit_log.protocols import RequestRecord

logger = logging.getLogger("django_audit_log")

# Set on a request once it has been handled, so a view using AccessLogMixin behind the
# middleware is not logged twice.
HANDLED = "_audit_log_handled"


def record_for(request: HttpRequest, response: HttpResponseBase) -> RequestRecord | None:
    """The record to write for this request, or None when it is not to be logged.

    Never raises. Call it from sync code: it may load the user and the exclusion flags.
    """
    if getattr(request, HANDLED, False):
        return None
    try:
        setattr(request, HANDLED, True)
        decision = get_rules().decide(request, response)
        if not decision.log:
            return None
        return build_record(request, response, decision, get_settings(), getattr(request, "user", None))
    except Exception:
        logger.exception("Audit log could not read the request to %s", _safe_path(request))
        return None


def write_record(record: RequestRecord) -> None:
    """Hand the record to the writer. Never raises."""
    try:
        get_writer().write(record)
    except Exception:
        logger.exception("Audit log could not write the record for %s %s", record.method, record.route)


async def awrite_record(record: RequestRecord) -> None:
    """Hand the record to the writer from async code. Never raises."""
    try:
        await get_writer().awrite(record)
    except Exception:
        logger.exception("Audit log could not write the record for %s %s", record.method, record.route)


def write_after_response(request: HttpRequest, response: HttpResponseBase) -> None:
    """Decide now, and write when the server closes the response.

    The server closes a response after the client has it, so the write does not add to
    the request's time. ``record_for`` runs now, while the request (its user, its
    session) is still whole.
    """
    record = record_for(request, response)
    if record is None:
        return
    try:
        # Django's own hook for "after the response is sent": the handler calls
        # response.close(), which runs each closer (and swallows what they raise).
        response._resource_closers.append(lambda: write_record(record))  # ty: ignore[missing-attribute]
    except Exception:
        write_record(record)


async def log_async(request: HttpRequest, response: HttpResponseBase) -> None:
    """Decide and write from async code. Never raises."""
    # Deciding reads the user (a query the first time) and may read the exclusion flags,
    # so it runs on the sync thread; the writer has an async method of its own.
    record = await sync_to_async(record_for)(request, response)
    if record is not None:
        await awrite_record(record)


def _safe_path(request: HttpRequest) -> str:
    try:
        return request.path
    except Exception:
        return "(unknown path)"


class AuditLogMiddleware:
    """Logs each request the rules allow. Sync and async capable."""

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[HttpRequest], Any]) -> None:
        self.get_response = get_response
        self.is_async = iscoroutinefunction(get_response)
        if self.is_async:
            markcoroutinefunction(self)

    def __call__(self, request: HttpRequest) -> Any:
        if self.is_async:
            return self.__acall__(request)
        response = self.get_response(request)
        write_after_response(request, response)
        return response

    async def __acall__(self, request: HttpRequest) -> HttpResponseBase:
        get_response: Callable[[HttpRequest], Awaitable[HttpResponseBase]] = self.get_response
        response = await get_response(request)
        await log_async(request, response)
        return response
