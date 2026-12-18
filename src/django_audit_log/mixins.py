"""Log the requests to chosen class-based views, for sites that do not use the middleware.

With the middleware installed as well, each request is still logged once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django_audit_log.middleware import log_async, write_after_response

if TYPE_CHECKING:
    from django.http import HttpRequest
    from django.views import View

    _ViewBase = View
else:
    _ViewBase = object


class AccessLogMixin(_ViewBase):
    """Put before ``View`` in the bases: ``class Items(AccessLogMixin, ListView)``."""

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
        response = super().dispatch(request, *args, **kwargs)
        if self.view_is_async:
            return _log_async(request, response)
        write_after_response(request, response)
        return response


async def _log_async(request: HttpRequest, pending: Any) -> Any:
    response = await pending
    await log_async(request, response)
    return response
