"""Counts into bar charts, before any template."""

from django_audit_log.admin.charts import chart


def test_chart_orders_largest_first_and_keeps_the_top():
    result = chart("Browsers", {"b": 1, "a": 6, "c": 3}, limit=2)
    assert [bar.label for bar in result.bars] == ["a", "c"]
    assert [bar.percent for bar in result.bars] == [60.0, 30.0]
    assert result.total == 10
    assert result.others == 1


def test_chart_of_nothing_is_empty():
    result = chart("Browsers", {})
    assert result.bars == ()
    assert result.total == 0
