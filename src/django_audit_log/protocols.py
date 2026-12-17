"""The three pluggable parts, and the plain data passed between them.

A logged request goes through three steps, each behind a Protocol so a site can swap it
with a setting:

1. ``RequestRules.decide`` says whether to log the request, without touching the
   database (``AUDIT_LOG_RULES``).
2. The middleware copies what is to be stored out of the request into a
   ``RequestRecord``: plain values, no ORM objects, scrubbed and ready to write. That
   copy is all a writer sees, so it can be written later or on another thread.
3. ``LogWriter.write`` stores the record (``AUDIT_LOG_WRITER``). It turns each value into
   a lookup row and parses a new user agent with a ``UserAgentParser``
   (``AUDIT_LOG_USER_AGENT_PARSER``).

None of these may raise into the request: the middleware catches and logs anything they
raise, and the response goes out unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from django_audit_log.models import DeviceType

if TYPE_CHECKING:
    from datetime import datetime

    from django.http import HttpRequest
    from django.http.response import HttpResponseBase


@dataclass(frozen=True, slots=True)
class Decision:
    """Whether to log a request, and why (the reason helps tests and debugging)."""

    log: bool
    reason: str
    # The chance this request had of being logged, stored with the row.
    sample_rate: float = 1.0


@dataclass(frozen=True, slots=True)
class RequestRecord:
    """Everything stored about one request, copied out of it.

    Fields that a setting turns off are None or empty, never placeholders.
    """

    timestamp: datetime
    method: str
    status_code: int | None
    # The matched URL pattern, such as "/api/items/<int:pk>/"; None when nothing matched.
    route: str | None
    # Raw paths; None unless AUDIT_LOG_STORE_PATH is on.
    path: str | None = None
    referrer: str | None = None
    response_url: str | None = None
    # str(user.pk); None for anonymous requests.
    user_pk: str | None = None
    user_name: str = ""
    # LogSessionKey.hash_key(session_key); never the key itself.
    session_key_hash: str | None = None
    # None unless AUDIT_LOG_STORE_IP is on.
    ip: str | None = None
    user_agent: str = ""
    # {"get": {...}, "post": {...}} with sensitive fields scrubbed; {} when not stored.
    data: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    sample_rate: float = 1.0


@dataclass(frozen=True, slots=True)
class ParsedUserAgent:
    """What a parser makes of a user agent string. Unknown parts are empty strings."""

    browser: str = ""
    browser_version: str = ""
    operating_system: str = ""
    operating_system_version: str = ""
    device_type: DeviceType = DeviceType.UNKNOWN
    device_brand: str = ""
    device_model: str = ""
    is_bot: bool = False


@runtime_checkable
class RequestRules(Protocol):
    """Decides whether a request is logged. Must not query the database per request.

    Exclusion flags kept in the database (``LogPath.exclude_path``,
    ``LogUserAgent.exclude_agent``) are read through a cache.
    """

    def decide(self, request: HttpRequest, response: HttpResponseBase) -> Decision: ...


@runtime_checkable
class LogWriter(Protocol):
    """Stores records. May write now, after the transaction, or in batches."""

    def write(self, record: RequestRecord) -> None: ...

    async def awrite(self, record: RequestRecord) -> None: ...


@runtime_checkable
class UserAgentParser(Protocol):
    """Turns a user agent string into a ParsedUserAgent. Never raises; unknown is empty."""

    def parse(self, user_agent: str) -> ParsedUserAgent: ...
