"""Decide whether a request is logged, before anything is written.

``SettingsRules`` applies the ``AUDIT_LOG_*`` settings in one pass, cheapest checks
first. It never queries the database per request: the paths and user agents an admin has
marked "exclude" are loaded together, at most once a minute per process, and again as
soon as this process saves or deletes one through the model. A queryset ``update()``
sends no signal, so code that sets the flag that way calls ``excluded_flags.forget()``.
"""

from __future__ import annotations

import ipaddress
import random
import re
import threading
import time
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ImproperlyConfigured
from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from django_audit_log.conf import PREFIX, get_settings, get_user_agent_parser
from django_audit_log.models import LogPath, LogUserAgent, sha256_hex
from django_audit_log.protocols import Decision
from django_audit_log.request_info import client_ip, path_of, route_of, user_agent_of

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from django.http import HttpRequest
    from django.http.response import HttpResponseBase

    from django_audit_log.conf import AuditLogSettings

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ExcludedFlags:
    """The sha256 keys of paths and user agents marked "exclude" in the admin.

    Read with one query per table when older than ``max_age`` seconds. Other processes
    see an admin's change within that time; this one sees it at once when the change
    went through ``save()`` or ``delete()`` (see ``forget``).
    """

    max_age = 60.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded_at: float | None = None
        self._paths: frozenset[str] = frozenset()
        self._agents: frozenset[str] = frozenset()

    def current(self) -> tuple[frozenset[str], frozenset[str]]:
        """The excluded paths' and user agents' sha256 keys, read again when stale."""
        now = time.monotonic()
        with self._lock:
            if self._loaded_at is None or now - self._loaded_at > self.max_age:
                self._paths = frozenset(LogPath.objects.filter(exclude_path=True).values_list("sha256", flat=True))
                self._agents = frozenset(
                    LogUserAgent.objects.filter(exclude_agent=True).values_list("sha256", flat=True)
                )
                self._loaded_at = now
            return self._paths, self._agents

    def forget(self) -> None:
        with self._lock:
            self._loaded_at = None


excluded_flags = ExcludedFlags()


@receiver(post_save, sender=LogPath)
@receiver(post_save, sender=LogUserAgent)
def _forget_flags_on_save(*, instance: LogPath | LogUserAgent, created: bool, **kwargs: Any) -> None:  # noqa: ARG001 - receivers must take **kwargs
    # The writer adds new rows all the time, unflagged; those change nothing.
    flagged = instance.exclude_path if isinstance(instance, LogPath) else instance.exclude_agent
    if flagged or not created:
        excluded_flags.forget()


@receiver(post_delete, sender=LogPath)
@receiver(post_delete, sender=LogUserAgent)
def _forget_flags_on_delete(**kwargs: Any) -> None:  # noqa: ARG001 - receivers must take **kwargs
    excluded_flags.forget()


def _compile(patterns: Iterable[str]) -> tuple[re.Pattern[str], ...]:
    # conf.validate has already checked that each pattern compiles.
    return tuple(re.compile(pattern) for pattern in patterns)


def _networks(addresses: Iterable[str]) -> tuple[IPNetwork, ...]:
    networks: list[IPNetwork] = []
    for address in addresses:
        try:
            networks.append(ipaddress.ip_network(address.strip(), strict=False))
        except ValueError:
            raise ImproperlyConfigured(f"{PREFIX}EXCLUDED_IPS: {address!r} is not an IP address or network")
    return tuple(networks)


def _matches(patterns: tuple[re.Pattern[str], ...], path: str) -> bool:
    # re.match, as in 0.0.x: a pattern matches from the start of the path.
    return any(pattern.match(path) for pattern in patterns)


class SettingsRules:
    """The default ``RequestRules``: the ``AUDIT_LOG_*`` settings, checked in this order.

    1. ``ENABLED`` off: nothing is logged.
    2. The client IP is in ``EXCLUDED_IPS`` (addresses or networks such as 10.0.0.0/8).
    3. The path matches ``EXCLUDED_URLS`` and the status is in ``EXCLUDED_URL_STATUSES``
       (any status when that list is empty).
    4. The route or path is marked "exclude" in the admin.
    5. The user agent is marked "exclude" in the admin.
    6. ``EXCLUDE_BOTS`` is on and the parser says the user agent is a bot.
    7. Sampling: ``ALWAYS_LOG_URLS`` are logged; if ``SAMPLE_URLS`` is set, other paths
       must match it; what is left is logged with chance ``SAMPLE_RATE``.

    Built once per settings (``conf.get_rules``), so the patterns are compiled once.
    """

    def __init__(self, settings: AuditLogSettings | None = None) -> None:
        self.settings = settings or get_settings()
        self.excluded_ips = _networks(self.settings.excluded_ips)
        self.excluded_urls = _compile(self.settings.excluded_urls)
        self.always_log_urls = _compile(self.settings.always_log_urls)
        self.sample_urls = _compile(self.settings.sample_urls)
        self.random: Callable[[], float] = random.random
        # The parser's bot flag, remembered per string: most traffic repeats a few agents.
        self.is_bot = lru_cache(maxsize=4096)(self._parse_is_bot)

    def decide(self, request: HttpRequest, response: HttpResponseBase) -> Decision:
        settings = self.settings
        if not settings.enabled:
            return Decision(log=False, reason="disabled")

        if self.excluded_ips:
            ip = client_ip(request, settings.trusted_proxy_count)
            if ip is not None and any(ipaddress.ip_address(ip) in network for network in self.excluded_ips):
                return Decision(log=False, reason="excluded ip")

        path = request.path
        statuses = settings.excluded_url_statuses
        if _matches(self.excluded_urls, path) and (not statuses or response.status_code in statuses):
            return Decision(log=False, reason="excluded url")

        excluded_paths, excluded_agents = excluded_flags.current()
        if excluded_paths and any(
            candidate is not None and sha256_hex(candidate) in excluded_paths
            for candidate in (route_of(request), path_of(request))
        ):
            return Decision(log=False, reason="path marked exclude")

        user_agent = user_agent_of(request)
        if excluded_agents and user_agent and sha256_hex(user_agent) in excluded_agents:
            return Decision(log=False, reason="user agent marked exclude")

        if settings.exclude_bots and user_agent and self.is_bot(user_agent):
            return Decision(log=False, reason="bot")

        return self._sample(path)

    @staticmethod
    def _parse_is_bot(user_agent: str) -> bool:
        return get_user_agent_parser().parse(user_agent).is_bot

    def _sample(self, path: str) -> Decision:
        rate = self.settings.sample_rate
        if _matches(self.always_log_urls, path):
            return Decision(log=True, reason="always log url", sample_rate=1.0)
        if self.sample_urls and not _matches(self.sample_urls, path):
            return Decision(log=False, reason="not a sampled url")
        if rate >= 1.0 or self.random() < rate:
            return Decision(log=True, reason="sampled in", sample_rate=rate)
        return Decision(log=False, reason="sampled out", sample_rate=rate)
