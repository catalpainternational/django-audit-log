"""What the audit log stores.

One ``AccessLog`` row per logged request, pointing at five lookup tables so each path,
user, session, IP and user agent is stored once:

- ``LogPath``: a route pattern (``/api/items/<int:pk>/``) or, when ``AUDIT_LOG_STORE_PATH``
  is on, a raw path;
- ``LogUser``: the user's primary key (the id Sentry gets) and, optionally, the username;
- ``LogSessionKey``: an HMAC of the session key, never the key itself;
- ``LogIpAddress``: a client IP, only when ``AUDIT_LOG_STORE_IP`` is on;
- ``LogUserAgent``: a user agent string, parsed once into browser, OS and device.

Every lookup value is unique, so ``get_or_create`` is safe when two requests insert the
same value at once: Django retries the read when the insert hits the constraint. Long text
(paths, user agents) is made unique through a SHA-256 column, because a unique index on
the text itself fails on Postgres once a value passes about 2,700 bytes.

docs/what-is-stored.md describes the same thing for people deciding whether to install it.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, ClassVar, Self

from django.db import models
from django.utils import timezone
from django.utils.crypto import salted_hmac

if TYPE_CHECKING:
    from django.db.models.manager import Manager

SESSION_KEY_SALT = "django_audit_log.LogSessionKey"


def sha256_hex(text: str) -> str:
    """The lookup key for a long text value (not a security measure)."""
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass"), usedforsecurity=False).hexdigest()


class DeviceType(models.TextChoices):
    DESKTOP = "desktop", "Desktop"
    MOBILE = "mobile", "Mobile"
    TABLET = "tablet", "Tablet"
    BOT = "bot", "Bot"
    UNKNOWN = "unknown", "Unknown"


class LogPath(models.Model):
    """A route pattern or a raw path, stored once.

    The request's route goes in ``AccessLog.route``. Raw paths (request, referrer,
    redirect target) are stored only when ``AUDIT_LOG_STORE_PATH`` is on.
    """

    path = models.TextField(editable=False)
    sha256 = models.CharField(max_length=64, unique=True, editable=False)
    exclude_path = models.BooleanField(
        default=False,
        verbose_name="exclude this path",
        help_text="Requests to this path or route are not logged.",
    )

    objects: ClassVar[Manager[Self]]

    class Meta:
        verbose_name = "path"
        verbose_name_plural = "paths"

    def __str__(self) -> str:
        return self.path

    @classmethod
    def get_for(cls, path: str) -> Self:
        return cls.objects.get_or_create(sha256=sha256_hex(path), defaults={"path": path})[0]

    @classmethod
    async def aget_for(cls, path: str) -> Self:
        return (await cls.objects.aget_or_create(sha256=sha256_hex(path), defaults={"path": path}))[0]


class LogUser(models.Model):
    """A signed-in user, by primary key. Anonymous requests have no LogUser.

    ``user_pk`` is ``str(user.pk)``, the same id a site sends to Sentry. It is not a
    foreign key, so the log outlives the user; erasing a user's log is a management
    command.
    """

    user_pk = models.CharField(max_length=255, unique=True, editable=False)
    user_name = models.CharField(
        max_length=255,
        blank=True,
        editable=False,
        help_text="The username at the last logged request; empty when AUDIT_LOG_STORE_USERNAME is off.",
    )

    objects: ClassVar[Manager[Self]]

    class Meta:
        verbose_name = "user"
        verbose_name_plural = "users"

    def __str__(self) -> str:
        return f"{self.user_name} ({self.user_pk})" if self.user_name else self.user_pk


class LogSessionKey(models.Model):
    """A session, by an HMAC of its key.

    The session key is the login cookie, so it is never stored. The HMAC uses the site's
    SECRET_KEY, so rows from one session group together, and a leaked table cannot be
    turned back into cookies.
    """

    key_hash = models.CharField(max_length=64, unique=True, editable=False)

    objects: ClassVar[Manager[Self]]

    class Meta:
        verbose_name = "session"
        verbose_name_plural = "sessions"

    def __str__(self) -> str:
        return self.key_hash[:12]

    @staticmethod
    def hash_key(session_key: str) -> str:
        return salted_hmac(SESSION_KEY_SALT, session_key, algorithm="sha256").hexdigest()


class LogIpAddress(models.Model):
    """A client IP address. Stored only when AUDIT_LOG_STORE_IP is on."""

    address = models.GenericIPAddressField(unique=True, editable=False)

    objects: ClassVar[Manager[Self]]

    class Meta:
        verbose_name = "IP address"
        verbose_name_plural = "IP addresses"

    def __str__(self) -> str:
        return self.address


class LogUserAgent(models.Model):
    """A user agent string, parsed once when first seen.

    ``reimport_user_agents`` parses every row again, so a better parser fixes old rows.
    """

    user_agent = models.TextField(editable=False)
    sha256 = models.CharField(max_length=64, unique=True, editable=False)
    browser = models.CharField(max_length=100, blank=True, editable=False)
    browser_version = models.CharField(max_length=50, blank=True, editable=False)
    operating_system = models.CharField(max_length=100, blank=True, editable=False)
    operating_system_version = models.CharField(max_length=50, blank=True, editable=False)
    device_type = models.CharField(
        max_length=16, choices=DeviceType.choices, default=DeviceType.UNKNOWN, editable=False
    )
    device_brand = models.CharField(max_length=100, blank=True, editable=False)
    device_model = models.CharField(max_length=100, blank=True, editable=False)
    is_bot = models.BooleanField(default=False, editable=False)
    exclude_agent = models.BooleanField(
        default=False,
        verbose_name="exclude this user agent",
        help_text="Requests from this user agent are not logged.",
    )

    objects: ClassVar[Manager[Self]]

    class Meta:
        verbose_name = "user agent"
        verbose_name_plural = "user agents"
        indexes = [
            models.Index(fields=["browser", "browser_version"], name="dal_useragent_browser"),
            models.Index(fields=["operating_system", "operating_system_version"], name="dal_useragent_os"),
            models.Index(fields=["device_type"], name="dal_useragent_device"),
        ]

    def __str__(self) -> str:
        browser = f"{self.browser} {self.browser_version}".strip() or "Unknown browser"
        system = f"{self.operating_system} {self.operating_system_version}".strip() or "unknown OS"
        return f"{browser} on {system} ({self.get_device_type_display()})"


class AccessLog(models.Model):
    """One logged request.

    Deleting a LogUser deletes that user's rows. Deleting an IP or session row empties
    the column. Paths and user agents are reference data and cannot be deleted while a
    row uses them; ``purge_audit_log`` removes the unused ones.
    """

    timestamp = models.DateTimeField(default=timezone.now, editable=False)
    method = models.CharField(max_length=16, editable=False)
    status_code = models.PositiveSmallIntegerField(null=True, blank=True, editable=False)

    route = models.ForeignKey(
        LogPath,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
        editable=False,
        help_text="The URL pattern that matched, such as /api/items/<int:pk>/. Empty for a 404.",
    )
    path = models.ForeignKey(
        LogPath,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
        editable=False,
        help_text="The raw path. Only when AUDIT_LOG_STORE_PATH is on.",
    )
    referrer = models.ForeignKey(
        LogPath,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
        editable=False,
        help_text="The Referer header's path. Only when AUDIT_LOG_STORE_PATH is on.",
    )
    response_url = models.ForeignKey(
        LogPath,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="+",
        editable=False,
        help_text="Where a redirect sent the client. Only when AUDIT_LOG_STORE_PATH is on.",
    )

    user = models.ForeignKey(
        LogUser,
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="access_logs",
        editable=False,
        help_text="Empty for anonymous requests.",
    )
    session_key = models.ForeignKey(
        LogSessionKey,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="access_logs",
        editable=False,
    )
    ip = models.ForeignKey(
        LogIpAddress,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="access_logs",
        editable=False,
    )
    user_agent = models.ForeignKey(
        LogUserAgent,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="access_logs",
        editable=False,
    )

    data = models.JSONField(
        default=dict,
        blank=True,
        editable=False,
        help_text="GET and POST fields, scrubbed. Empty when AUDIT_LOG_STORE_DATA is off.",
    )
    headers = models.JSONField(
        default=dict,
        blank=True,
        editable=False,
        help_text="The request headers named in AUDIT_LOG_HEADERS.",
    )
    sample_rate = models.FloatField(
        default=1.0,
        editable=False,
        help_text="The chance this request had of being logged; 1 / sample_rate estimates the real count.",
    )

    objects: ClassVar[Manager[Self]]

    class Meta:
        verbose_name = "access log"
        verbose_name_plural = "access logs"
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["timestamp"], name="dal_accesslog_time"),
            models.Index(fields=["user", "timestamp"], name="dal_accesslog_user_time"),
            models.Index(fields=["route", "timestamp"], name="dal_accesslog_route_time"),
            models.Index(fields=["user_agent", "timestamp"], name="dal_accesslog_agent_time"),
        ]

    def __str__(self) -> str:
        status = f" [{self.status_code}]" if self.status_code else ""
        return f"{self.method}{status} at {self.timestamp:%Y-%m-%d %H:%M:%S}"
