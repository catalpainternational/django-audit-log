"""Copy what is to be stored out of a request into a ``RequestRecord``.

Nothing here touches the database, except loading the session and the user when the
view has not already done so. Every
``AUDIT_LOG_STORE_*`` switch is applied here, so a writer only ever sees what may be
stored.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from itertools import chain
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from django.conf import settings as django_settings
from django.contrib.auth import BACKEND_SESSION_KEY, HASH_SESSION_KEY, SESSION_KEY, get_user_model, load_backend
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.functional import SimpleLazyObject, empty

from django_audit_log.models import LogSessionKey
from django_audit_log.protocols import RequestRecord

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.contrib.auth.base_user import AbstractBaseUser
    from django.contrib.auth.models import AnonymousUser
    from django.http import HttpRequest, QueryDict
    from django.http.response import HttpResponseBase

    from django_audit_log.conf import AuditLogSettings
    from django_audit_log.protocols import Decision

logger = logging.getLogger("django_audit_log")

SCRUBBED = "[scrubbed]"
# Longer user agents, paths and header values are cut to this many characters. Real ones
# are under 500; anything longer is a client stuffing the request.
MAX_TEXT = 2048
# Form and query fields kept per request part, and values kept per field.
MAX_FIELDS = 100
FIELDS_LEFT_OUT = "[fields left out]"
# Characters of names and values kept per request part (query string, form post).
MAX_PART_TEXT = 16_384


# LogUser.user_name's column; a custom user model can allow longer names.
USER_NAME_LENGTH = 255

# NUL, and the UTF-16 surrogates, which a Python str holds only when unpaired.
REFUSED_BY_POSTGRES = re.compile("[\x00\ud800-\udfff]")


def clean_text(text: str, limit: int | None = None) -> str:
    """Text Postgres will store, cut to ``limit``.

    A client controls every value that reaches here, and Postgres refuses two things in
    text and jsonb: NUL, and a lone UTF-16 surrogate (which Django produces when a client
    names a charset such as ``unicode_escape``). Either made the insert fail, so the
    request went unlogged. Both are replaced with U+FFFD.
    """
    text = REFUSED_BY_POSTGRES.sub("\ufffd", text)
    return text if limit is None else text[:limit]


def user_agent_of(request: HttpRequest) -> str:
    """The User-Agent header as stored, and as the exclusion flags are matched."""
    return clean_text(request.META.get("HTTP_USER_AGENT", ""), MAX_TEXT)


def path_of(request: HttpRequest) -> str:
    """The request path as stored, and as the exclusion flags are matched."""
    return clean_text(request.path, MAX_TEXT)


def client_ip(request: HttpRequest, trusted_proxy_count: int) -> str | None:
    """The client's IP address, or None when it is missing or not an address.

    With no trusted proxies, ``REMOTE_ADDR`` is the client and ``X-Forwarded-For`` is
    ignored, because the client writes that header. Behind N proxies, each proxy appends
    the address it received the request from, so the Nth entry from the right was written
    by the first trusted proxy and cannot be forged. With fewer entries than proxies, the
    request did not come through all of them, and ``REMOTE_ADDR`` is used.
    """
    candidate: str = request.META.get("REMOTE_ADDR", "")
    if trusted_proxy_count > 0:
        forwarded = [part.strip() for part in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")]
        forwarded = [part for part in forwarded if part]
        if len(forwarded) >= trusted_proxy_count:
            candidate = forwarded[-trusted_proxy_count]
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def route_of(request: HttpRequest) -> str | None:
    """The URL pattern that matched, such as ``/api/items/<int:pk>/``; None for a 404."""
    match = getattr(request, "resolver_match", None)
    if match is None or not match.route:
        return None
    return "/" + match.route.removeprefix("^").removeprefix("/")


def is_sensitive(name: str, patterns: tuple[str, ...]) -> bool:
    """True when a field's name contains one of the patterns, case ignored."""
    lowered = name.lower()
    return any(pattern.lower() in lowered for pattern in patterns)


def scrub(query: QueryDict, patterns: tuple[str, ...]) -> dict[str, Any]:
    """A plain dict of the fields, with sensitive ones replaced by ``[scrubbed]``.

    A field with one value is stored as that value, one with several as a list. So that a
    client cannot store megabytes per request, names and values are cut to ``MAX_TEXT``,
    at most ``MAX_FIELDS`` fields and ``MAX_FIELDS`` values per field are kept, and the
    names and values kept add up to at most ``MAX_PART_TEXT`` characters; the value that
    crosses that line is cut, and the fields after it are left out. A cut part says how
    many fields it left out under ``FIELDS_LEFT_OUT``; a client field of that name is
    left out too.
    """
    result: dict[str, Any] = {}
    budget = MAX_PART_TEXT
    left_out = 0
    for name, values in query.lists():
        key = clean_text(name, MAX_TEXT)
        if len(result) >= MAX_FIELDS or key == FIELDS_LEFT_OUT or len(key) >= budget:
            left_out += 1
            continue
        budget -= len(key)
        if is_sensitive(name, patterns):
            result[key] = SCRUBBED
            continue
        cleaned = []
        for value in values[:MAX_FIELDS]:
            if budget <= 0:
                break
            kept = clean_text(value, min(MAX_TEXT, budget))
            budget -= len(kept)
            cleaned.append(kept)
        result[key] = cleaned[0] if len(cleaned) == 1 else cleaned
    if left_out:
        result[FIELDS_LEFT_OUT] = left_out
    return result


def request_data(request: HttpRequest, patterns: tuple[str, ...]) -> dict[str, Any]:
    """GET and POST fields, scrubbed; a part with no fields is left out.

    JSON bodies are not read: ``request.POST`` only holds form posts. A multipart body is
    read only if the view already parsed it, so a 404 or a refused upload is not parsed
    just to be logged.

    A part Django refuses to read (too many fields, a body too big or in the wrong
    charset) is left out, and the request is still logged: a client must not be able to
    keep a request out of the log by sending data Django rejects.
    """
    data: dict[str, Any] = {}
    if get := optional("query", lambda: scrub(request.GET, patterns), {}):
        data["get"] = get
    form_body = hasattr(request, "_post") or request.content_type == "application/x-www-form-urlencoded"
    if (
        request.method == "POST"
        and form_body
        and (post := optional("form", lambda: scrub(request.POST, patterns), {}))
    ):
        data["post"] = post
    return data


def optional[T](part: str, read: Callable[[], T], default: T) -> T:
    """``read()``, or ``default`` when it raises; for the parts of a record that may be lost.

    Logged at debug level only: a client can cause these failures at will, so they must
    not fill the site's error log either.
    """
    try:
        return read()
    except Exception:
        logger.debug("Audit log left out the %s of a request", part, exc_info=True)
        return default


def kept_headers(request: HttpRequest, names: tuple[str, ...]) -> dict[str, str]:
    """The headers named in ``AUDIT_LOG_HEADERS`` that the request has, cut to length."""
    return {name: clean_text(value, MAX_TEXT) for name in names if (value := request.headers.get(name)) is not None}


def path_only(url: str) -> str | None:
    """The path of a URL, without host or query string (which can hold tokens)."""
    try:
        path = urlsplit(url).path
    except ValueError:
        return None
    return clean_text(path, MAX_TEXT) or None


def session_key_hash(request: HttpRequest) -> str | None:
    """The HMAC of the session's key, for a session that exists.

    Until a session is loaded, ``session_key`` is whatever the client's cookie says.
    Loading it (``keys()``) clears the key when the database or cache has no such session,
    but the signed-cookie backend keeps a made-up cookie as the key, with no data. So a
    session with no data is recorded only if its backend says it exists (a saved empty
    session does; the signed-cookie backend never says so).
    """
    session = getattr(request, "session", None)
    if session is None:
        return None
    holds_data = bool(session.keys())
    key = session.session_key
    if not key:
        return None
    if not holds_data and not session.exists(key):
        return None
    return LogSessionKey.hash_key(key)


def user_of(request: HttpRequest, user: Any) -> Any:
    """The signed-in user, read without side effects on the response.

    When Django's authentication middleware set ``request.user`` and nothing has loaded it
    yet, loading it now could change the session: after a SECRET_KEY rotation Django gives
    the session a new key when it loads the user, but the session cookie has already been
    written to the response, so the user would be signed out. Instead ``session_user``
    makes the same checks as Django without touching the session.

    A lazy user set by other middleware (a token header, say) is loaded as usual.
    """
    if not isinstance(user, SimpleLazyObject) or user._wrapped is not empty:
        return user
    if getattr(user.__dict__.get("_setupfunc"), "__module__", None) != "django.contrib.auth.middleware":
        return user
    session = getattr(request, "session", None)
    return session_user(session) if session is not None else None


def session_user(session: Any) -> Any:
    """The user Django's ``get_user`` would give for this session, or None; the session is
    left as it was.

    The same checks as Django, in the same order: the session names a backend that is
    still in ``AUTHENTICATION_BACKENDS``; that backend's ``get_user`` returns the user
    (Django's own backend refuses an inactive one); and the session's password hash
    matches the user's, under the current SECRET_KEY or one of its fallbacks. Where Django
    would give the session a new key or empty it, this only answers.
    """
    try:
        user_id = get_user_model()._meta.pk.to_python(session[SESSION_KEY])
        backend_path = session[BACKEND_SESSION_KEY]
    except KeyError:
        return None
    if backend_path not in django_settings.AUTHENTICATION_BACKENDS:
        return None
    user = load_backend(backend_path).get_user(user_id)
    if user is None or not hasattr(user, "get_session_auth_hash"):
        return user
    session_hash = session.get(HASH_SESSION_KEY)
    if not session_hash:
        return None
    # Like Django, the fallback keys' hashes are only worked out when the current one fails.
    hashes = chain([user.get_session_auth_hash()], user.get_session_auth_fallback_hash())
    return user if any(constant_time_compare(session_hash, known) for known in hashes) else None


def user_fields(user: AbstractBaseUser | AnonymousUser | None, store_username: bool) -> tuple[str | None, str]:
    """``(str(user.pk), username)`` for a signed-in user, ``(None, "")`` otherwise."""
    if user is None or not user.is_authenticated:
        return None, ""
    name = clean_text(user.get_username(), USER_NAME_LENGTH) if store_username else ""
    return str(user.pk), name


def build_record(
    request: HttpRequest,
    response: HttpResponseBase,
    decision: Decision,
    settings: AuditLogSettings,
    user: AbstractBaseUser | AnonymousUser | None,
) -> RequestRecord:
    """Everything to store about one request, as settings allow.

    ``user`` is ``request.user`` (None without the authentication middleware), passed in
    so the record can be built for any user object.

    The method, status, route, path and user agent are always there. Every other part is
    read through ``optional``: reading it can make Django parse the body or load the
    session and user from the client's cookie, and a client must not be able to keep a
    request out of the log by sending something that makes one of those reads fail. A
    part that fails is left empty and the row is still written.
    """
    user_pk, user_name = optional(
        "user", lambda: user_fields(user_of(request, user), settings.store_username), (None, "")
    )

    path = referrer = response_url = None
    if settings.store_path:
        path = path_of(request)
        referrer = optional("referrer", lambda: path_only(request.META.get("HTTP_REFERER", "")), None)
        if location := response.get("Location"):
            response_url = optional("redirect", lambda: path_only(location), None)

    return RequestRecord(
        timestamp=timezone.now(),
        method=clean_text(request.method or "", 16),
        status_code=response.status_code,
        route=route_of(request),
        path=path,
        referrer=referrer,
        response_url=response_url,
        user_pk=user_pk,
        user_name=user_name,
        session_key_hash=optional("session", lambda: session_key_hash(request), None),
        ip=optional("ip", lambda: client_ip(request, settings.trusted_proxy_count), None)
        if settings.store_ip
        else None,
        user_agent=user_agent_of(request),
        data=optional("data", lambda: request_data(request, settings.scrub_patterns), {})
        if settings.store_data
        else {},
        headers=optional("headers", lambda: kept_headers(request, settings.headers), {}),
        sample_rate=decision.sample_rate,
    )
