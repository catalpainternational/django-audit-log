from datetime import UTC, datetime

from django_audit_log.models import DeviceType
from django_audit_log.protocols import (
    Decision,
    LogWriter,
    ParsedUserAgent,
    RequestRecord,
    RequestRules,
    UserAgentParser,
)


def test_record_defaults_store_nothing_optional():
    record = RequestRecord(timestamp=datetime.now(UTC), method="GET", status_code=200, route=None)
    assert record.path is None
    assert record.ip is None
    assert record.session_key_hash is None
    assert record.user_pk is None
    assert record.data == {}
    assert record.headers == {}


def test_parsed_user_agent_defaults_to_unknown():
    assert ParsedUserAgent().device_type is DeviceType.UNKNOWN
    assert ParsedUserAgent().is_bot is False


def test_decision_default_sample_rate():
    assert Decision(log=True, reason="default").sample_rate == 1.0


class _Writer:
    def write(self, record: RequestRecord) -> None:
        pass

    async def awrite(self, record: RequestRecord) -> None:
        pass


class _Parser:
    def parse(self, user_agent: str) -> ParsedUserAgent:
        return ParsedUserAgent()


class _Rules:
    def decide(self, request, response) -> Decision:
        return Decision(log=True, reason="always")


def test_simple_classes_satisfy_the_protocols():
    assert isinstance(_Writer(), LogWriter)
    assert isinstance(_Parser(), UserAgentParser)
    assert isinstance(_Rules(), RequestRules)
    assert not isinstance(_Parser(), LogWriter)
