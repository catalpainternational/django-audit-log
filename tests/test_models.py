import pytest
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import override_settings

from django_audit_log.models import (
    AccessLog,
    DeviceType,
    LogIpAddress,
    LogPath,
    LogSessionKey,
    LogUser,
    LogUserAgent,
    sha256_hex,
)

pytestmark = pytest.mark.django_db


def test_sha256_hex_is_stable_and_handles_lone_surrogates():
    assert sha256_hex("/a/") == sha256_hex("/a/")
    assert len(sha256_hex("\ud800")) == 64


def test_path_get_for_returns_one_row_per_path():
    first = LogPath.get_for("/api/items/<int:pk>/")
    assert LogPath.get_for("/api/items/<int:pk>/") == first
    assert LogPath.objects.count() == 1
    assert str(first) == "/api/items/<int:pk>/"


@pytest.mark.django_db(transaction=True)
async def test_path_aget_for_returns_one_row_per_path():
    # transaction=True: the async ORM uses asgiref's thread connection, outside the
    # test's rolled-back transaction, so only a flush removes its rows afterwards.
    first = await LogPath.aget_for("/async/")
    assert await LogPath.aget_for("/async/") == first
    assert await LogPath.objects.acount() == 1


def test_long_path_is_stored_whole():
    long_path = "/" + "x" * 10_000
    assert LogPath.get_for(long_path).path == long_path


@pytest.mark.parametrize(
    ("model", "values"),
    [
        (LogPath, {"path": "/a/", "sha256": sha256_hex("/a/")}),
        (LogUser, {"user_pk": "42"}),
        (LogSessionKey, {"key_hash": "f" * 64}),
        (LogIpAddress, {"address": "192.0.2.1"}),
        (LogUserAgent, {"user_agent": "curl/8", "sha256": sha256_hex("curl/8")}),
    ],
)
def test_lookup_values_are_unique(model, values):
    """Duplicates broke every later request to a path in 0.0.x."""
    model.objects.create(**values)
    with transaction.atomic(), pytest.raises(IntegrityError):
        model.objects.create(**values)


def test_session_key_hash_is_keyed_by_secret_key_and_hides_the_key():
    key = "abcdefghijklmnopqrstuvwxyz012345"
    hashed = LogSessionKey.hash_key(key)
    assert len(hashed) == 64
    assert key not in hashed
    assert hashed == LogSessionKey.hash_key(key)
    with override_settings(SECRET_KEY="another-secret"):
        assert LogSessionKey.hash_key(key) != hashed


def test_str():
    assert str(LogUser(user_pk="42", user_name="ana")) == "ana (42)"
    assert str(LogUser(user_pk="42")) == "42"
    assert str(LogSessionKey(key_hash="0123456789abcdef")) == "0123456789ab"
    assert str(LogIpAddress(address="192.0.2.1")) == "192.0.2.1"
    agent = LogUserAgent(
        browser="Firefox",
        browser_version="133",
        operating_system="Windows",
        operating_system_version="10",
        device_type=DeviceType.DESKTOP,
    )
    assert str(agent) == "Firefox 133 on Windows 10 (Desktop)"
    assert str(LogUserAgent()) == "Unknown browser on unknown OS (Unknown)"


def test_access_log_defaults_and_str():
    log = AccessLog.objects.create(method="GET", status_code=200)
    log.refresh_from_db()
    assert log.data == {}
    assert log.headers == {}
    assert log.sample_rate == 1.0
    assert log.timestamp is not None
    assert str(log).startswith("GET [200] at ")


def test_deleting_a_user_deletes_their_log():
    user = LogUser.objects.create(user_pk="7")
    AccessLog.objects.create(method="GET", user=user)
    AccessLog.objects.create(method="GET")
    user.delete()
    assert AccessLog.objects.count() == 1


def test_deleting_an_ip_or_session_empties_the_column():
    ip = LogIpAddress.objects.create(address="192.0.2.1")
    session = LogSessionKey.objects.create(key_hash="a" * 64)
    log = AccessLog.objects.create(method="GET", ip=ip, session_key=session)
    ip.delete()
    session.delete()
    log.refresh_from_db()
    assert log.ip is None
    assert log.session_key is None


def test_paths_and_user_agents_in_use_cannot_be_deleted():
    route = LogPath.get_for("/r/")
    agent = LogUserAgent.objects.create(user_agent="x", sha256=sha256_hex("x"))
    AccessLog.objects.create(method="GET", route=route, user_agent=agent)
    with pytest.raises(ProtectedError):
        route.delete()
    with pytest.raises(ProtectedError):
        agent.delete()


def test_newest_first():
    older = AccessLog.objects.create(method="GET")
    newer = AccessLog.objects.create(method="POST")
    assert list(AccessLog.objects.all()) == [newer, older]
