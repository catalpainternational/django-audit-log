"""Store ``RequestRecord``s as ``AccessLog`` rows.

``DatabaseWriter``, the default ``AUDIT_LOG_WRITER``, writes each record as it comes. The
middleware hands it the record after the response has gone to the client, so on a WSGI
server the write is not in the request's time.

It remembers the id of each path, user, session, IP and user agent it has used, so a
steady stream of requests costs one insert each. A remembered id whose row has since been
deleted (by ``purge_audit_log``, say) makes the insert fail; the writer then looks every
value up again and tries once more.
"""

from __future__ import annotations

import threading
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from asgiref.sync import sync_to_async
from django.db import IntegrityError, connection, models, transaction

from django_audit_log.conf import get_user_agent_parser
from django_audit_log.models import AccessLog, LogIpAddress, LogPath, LogSessionKey, LogUser, LogUserAgent, sha256_hex

if TYPE_CHECKING:
    from django_audit_log.protocols import RequestRecord


class RememberedIds:
    """Lookup values already in the database, by kind, mapped to their row ids.

    Each kind holds at most ``max_size`` values and is emptied when it fills, which is
    cheaper than tracking use and costs one lookup per value afterwards.
    """

    max_size = 10_000

    def __init__(self) -> None:
        self._ids: dict[str, dict[Any, int]] = {}
        self._lock = threading.Lock()

    def get(self, kind: str, value: Any) -> int | None:
        return self._ids.get(kind, {}).get(value)

    def put(self, kind: str, value: Any, pk: int) -> None:
        with self._lock:
            ids = self._ids.setdefault(kind, {})
            if len(ids) >= self.max_size:
                ids.clear()
            ids[value] = pk

    def clear(self) -> None:
        with self._lock:
            self._ids.clear()


def get_or_create_id(model: Any, lookup: dict[str, Any], defaults: dict[str, Any] | None = None) -> int:
    """The id of the row matching ``lookup``, inserting it if there is none.

    Safe when two processes insert the same value at once: every lookup column is unique,
    so the second insert fails, and ``get_or_create`` then reads the row the first one
    made. The insert runs in a savepoint, so the failure does not spoil a surrounding
    transaction.
    """
    return model.objects.get_or_create(**lookup, defaults=defaults or {})[0].pk


def fit_to_columns(model: type[models.Model], values: dict[str, Any]) -> dict[str, Any]:
    """The values, with text cut to its column's max_length.

    A parser can return a device model longer than its column, and Postgres refuses the
    insert, so that user agent would never be logged.
    """
    fitted = dict(values)
    for name, value in values.items():
        limit = getattr(model._meta.get_field(name), "max_length", None)
        if isinstance(value, str) and limit is not None:
            fitted[name] = value[:limit]
    return fitted


class DatabaseWriter:
    """Writes each record at once, with one insert in the steady state."""

    def __init__(self) -> None:
        self.remembered = RememberedIds()

    # --- LogWriter ---

    def write(self, record: RequestRecord) -> None:
        self.write_many([record])

    async def awrite(self, record: RequestRecord) -> None:
        await sync_to_async(self.write)(record)

    def write_many(self, records: list[RequestRecord]) -> None:
        """Insert the records, retrying once with fresh ids if a remembered one is gone."""
        # Inside a transaction the foreign keys are only checked at its commit, too late to
        # retry, so remembered ids are not trusted there.
        trust = not connection.in_atomic_block
        try:
            self._insert(records, trust_remembered=trust)
        except IntegrityError:
            if not trust:
                raise
            # Looking every value up again also replaces the stale ids it remembered.
            self._insert(records, trust_remembered=False)

    def _insert(self, records: list[RequestRecord], *, trust_remembered: bool) -> None:
        rows = [self.row_for(record, trust_remembered=trust_remembered) for record in records]
        if len(rows) == 1:
            rows[0].save(force_insert=True)
            return
        with transaction.atomic():
            AccessLog.objects.bulk_create(rows)

    def row_for(self, record: RequestRecord, *, trust_remembered: bool = True) -> AccessLog:
        """An unsaved AccessLog for the record, with its lookup rows in place."""

        def path_id(text: str | None) -> int | None:
            if text is None:
                return None
            return self._id("path", text, trust_remembered, lambda: self._path_id(text))

        user_id = None
        if record.user_pk is not None:
            user_pk, user_name = record.user_pk, record.user_name
            user_id = self._id(
                "user", (user_pk, user_name), trust_remembered, lambda: self._user_id(user_pk, user_name)
            )
        session_id = None
        if (key_hash := record.session_key_hash) is not None:
            session_id = self._id(
                "session", key_hash, trust_remembered, lambda: get_or_create_id(LogSessionKey, {"key_hash": key_hash})
            )
        ip_id = None
        if (ip := record.ip) is not None:
            ip_id = self._id("ip", ip, trust_remembered, lambda: get_or_create_id(LogIpAddress, {"address": ip}))
        agent_id = None
        if agent := record.user_agent:
            agent_id = self._id("agent", agent, trust_remembered, lambda: self._user_agent_id(agent))

        return AccessLog(
            timestamp=record.timestamp,
            method=record.method,
            status_code=record.status_code,
            route_id=path_id(record.route),
            path_id=path_id(record.path),
            referrer_id=path_id(record.referrer),
            response_url_id=path_id(record.response_url),
            user_id=user_id,
            session_key_id=session_id,
            ip_id=ip_id,
            user_agent_id=agent_id,
            data=record.data,
            headers=record.headers,
            sample_rate=record.sample_rate,
        )

    def _id(self, kind: str, value: Any, trust_remembered: bool, look_up: Any) -> int:
        if trust_remembered and (pk := self.remembered.get(kind, value)) is not None:
            return pk
        pk = look_up()
        self.remembered.put(kind, value, pk)
        return pk

    @staticmethod
    def _path_id(path: str) -> int:
        return get_or_create_id(LogPath, {"sha256": sha256_hex(path)}, {"path": path})

    @staticmethod
    def _user_id(user_pk: str, user_name: str) -> int:
        user, created = LogUser.objects.get_or_create(user_pk=user_pk, defaults={"user_name": user_name})
        if not created and user.user_name != user_name:
            LogUser.objects.filter(pk=user.pk).update(user_name=user_name)
        return user.pk

    @staticmethod
    def _user_agent_id(user_agent: str) -> int:
        """The agent's id; a new agent is parsed once, before it is inserted."""
        key = sha256_hex(user_agent)
        existing = LogUserAgent.objects.filter(sha256=key).values_list("pk", flat=True).first()
        if existing is not None:
            return existing
        parsed = fit_to_columns(LogUserAgent, asdict(get_user_agent_parser().parse(user_agent)))
        return get_or_create_id(LogUserAgent, {"sha256": key}, {"user_agent": user_agent, **parsed})
