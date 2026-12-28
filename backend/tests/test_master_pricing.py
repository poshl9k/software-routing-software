"""S5a: чистый расчёт заказа — цены, продление, зачёт и границы.

Модуль не touches БД, API и сеть: только детерминированные функции иcopies.
"""

from datetime import datetime, timedelta, timezone

import pytest

from vs_master.pricing import CATALOG, Offer, Period, quote

UTC = timezone.utc


def _at(day: int = 1, hour: int = 0) -> datetime:
    return datetime(2026, 12, day, hour, tzinfo=UTC)


# --- каталог и модель -------------------------------------------------------


def test_catalog_has_six_offers_with_planned_prices() -> None:
    """Шесть предложений: три тарифа по 30/90 дней, цены в копейках."""
    assert isinstance(CATALOG, tuple)
    assert len(CATALOG) == 6
    by_key = {(o.code, o.days): o for o in CATALOG}
    assert set(by_key) == {
        ("personal", 30), ("personal", 90),
        ("standard", 30), ("standard", 90),
        ("family", 30), ("family", 90),
    }
    assert (by_key[("personal", 30)].device_limit, by_key[("personal", 30)].price) == (2, 15000)
    assert (by_key[("personal", 90)].price) == 40500
    assert (by_key[("standard", 30)].device_limit, by_key[("standard", 30)].price) == (5, 30000)
    assert (by_key[("standard", 90)].price) == 81000
    assert (by_key[("family", 30)].device_limit, by_key[("family", 30)].price) == (10, 50000)
    assert (by_key[("family", 90)].price) == 135000


def test_model_types_are_immutable() -> None:
    """Offer, Period и Quote — неизменяемые контейнеры данных."""
    offer = Offer("personal", "Личный", 2, 30, 15000)
    period = Period(_at(1), _at(2), 100)
    with pytest.raises(AttributeError):
        offer.price = 1  # type: ignore[misc]
    with pytest.raises(AttributeError):
        period.value = 1  # type: ignore[misc]
    result = quote("personal", 30, now=_at(1))
    with pytest.raises(AttributeError):
        result.due = 1  # type: ignore[misc]


@pytest.mark.parametrize("bad_code,bad_days", [
    ("unknown", 30),
    ("personal", 60),
    ("", 30),
])
def test_unknown_offer(bad_code: str, bad_days: int) -> None:
    """Неизвестный код или срок — billing.unknown_offer."""
    with pytest.raises(ValueError, match="billing.unknown_offer"):
        quote(bad_code, bad_days, now=_at(1))


# --- покупка ----------------------------------------------------------------


def test_purchase_without_current_tariff() -> None:
    """Нет текущего тарифа — покупка с момента оплаты."""
    now = _at(1, 12)
    result = quote("standard", 30, now=now)
    assert result.action == "purchase"
    assert result.offer.code == "standard"
    assert result.start == now
    assert result.end == now + timedelta(days=30)
    assert result.credit == 0
    assert result.due == 30000


def test_purchase_when_current_tariff_expired() -> None:
    """Истёкший тариф приравнивается к отсутствующему."""
    now = _at(10)
    result = quote(
        "family", 90,
        now=now,
        current_code="personal",
        current_end=now - timedelta(seconds=1),
        periods=(Period(now - timedelta(days=90), now - timedelta(days=1), 15000),),
    )
    assert result.action == "purchase"
    assert result.start == now
    assert result.end == now + timedelta(days=90)
    assert result.credit == 0
    assert result.due == 135000


# --- продление --------------------------------------------------------------


def test_renew_same_active_code_extends_from_current_end() -> None:
    """Тот же активный тариф: срок добавляется к текущему концу."""
    now = _at(10)
    current_end = now + timedelta(days=15)
    result = quote("standard", 30, now=now, current_code="standard", current_end=current_end)
    assert result.action == "renew"
    assert result.start == current_end
    assert result.end == current_end + timedelta(days=30)
    assert result.credit == 0
    assert result.due == 30000


def test_renew_ignores_credit_and_changing_price() -> None:
    """Продление не consumes зачёт и не меняет сумму от истории."""
    now = _at(10)
    current_end = now + timedelta(days=15)
    periods = (Period(now - timedelta(days=15), current_end, 30000),)
    result = quote(
        "standard", 30, now=now,
        current_code="standard", current_end=current_end, periods=periods,
    )
    assert result.action == "renew"
    assert result.credit == 0
    assert result.due == 30000


# --- повышение и зачёт ------------------------------------------------------


def test_upgrade_credits_unused_remainder_of_active_period() -> None:
    """Пример S5a: 15 из 30 дней «Стандарта» → 150 ₽, доплата 350 ₽."""
    now = _at(16, 12)
    start = now - timedelta(days=15)
    end = now + timedelta(days=15)
    periods = (Period(start, end, 30000),)
    result = quote(
        "family", 30, now=now,
        current_code="standard", current_end=end, periods=periods,
    )
    assert result.action == "upgrade"
    assert result.start == now
    assert result.end == now + timedelta(days=30)
    assert result.credit == 15000
    assert result.due == 35000


def test_upgrade_subtracts_already_refunded_amount() -> None:
    """Возврат уменьшает остаток периода, а не увеличивает счёт."""
    now = _at(16, 12)
    periods = (Period(now - timedelta(days=15), now + timedelta(days=15), 30000, 5000),)
    result = quote(
        "family", 30, now=now,
        current_code="standard", current_end=now + timedelta(days=15), periods=periods,
    )
    assert result.credit == 10000
    assert result.due == 40000


def test_upgrade_counts_future_periods_in_full() -> None:
    """Будущие оплаченные периоды учитываются целиком."""
    now = _at(10)
    periods = (
        Period(now - timedelta(days=5), now + timedelta(days=5), 2000),
        Period(now + timedelta(days=5), now + timedelta(days=35), 10000, 1000),
    )
    result = quote(
        "family", 30, now=now,
        current_code="standard", current_end=now + timedelta(days=5), periods=periods,
    )
    assert result.credit == 1000 + 9000
    assert result.due == 40000


def test_upgrade_ignores_past_periods() -> None:
    """Прошедшие периоды не создают зачёт."""
    now = _at(10)
    periods = (Period(now - timedelta(days=60), now - timedelta(days=30), 30000),)
    result = quote(
        "family", 30, now=now,
        current_code="standard", current_end=now + timedelta(days=5), periods=periods,
    )
    assert result.credit == 0
    assert result.due == 50000


def test_upgrade_without_history_assumes_no_paid_remainder() -> None:
    """Без истории не предполагать оплаченный остаток."""
    now = _at(10)
    result = quote("family", 30, now=now, current_code="standard", current_end=now + timedelta(days=10))
    assert result.action == "upgrade"
    assert result.credit == 0
    assert result.due == 50000


def test_upgrade_rounds_half_up_once_on_the_sum() -> None:
    """Дробная копейка округляется half-up один раз по итоговой сумме."""
    now = _at(10)
    periods = (
        Period(now - timedelta(days=1), now + timedelta(days=1), 1),  # 0,5
        Period(now + timedelta(days=1), now + timedelta(days=3), 2),  # 2,0
    )
    result = quote(
        "family", 30, now=now,
        current_code="standard", current_end=now + timedelta(days=1), periods=periods,
    )
    assert result.credit == 3  # 2,5 → 3, а не 0 + 2
    assert result.due == 49997


def test_upgrade_90_day_discount_price_is_used() -> None:
    """Зачёт вычитается из цены 90 дней со скидкой."""
    now = _at(10)
    result = quote("family", 90, now=now, current_code="standard", current_end=now + timedelta(days=1))
    assert result.due == 135000
    assert result.end == now + timedelta(days=90)


# --- отказы -----------------------------------------------------------------


def test_downgrade_is_rejected() -> None:
    """Понижение тарифа не выполняется."""
    now = _at(10)
    with pytest.raises(ValueError, match="billing.downgrade"):
        quote("personal", 30, now=now, current_code="family", current_end=now + timedelta(days=10))


def test_due_below_minimum_is_rejected() -> None:
    """Доплата ниже минимума метода — billing.minimum, счёт не завышается."""
    now = _at(10)
    periods = (Period(now - timedelta(days=5), now + timedelta(days=5), 90000),)
    result_due = 50000 - 45000
    assert result_due < 10000
    with pytest.raises(ValueError, match="billing.minimum"):
        quote(
            "family", 30, now=now,
            current_code="standard", current_end=now + timedelta(days=5), periods=periods,
        )


def test_credit_covering_price_is_rejected() -> None:
    """Остаток, перекрывающий цену, не сжигается."""
    now = _at(10)
    periods = (Period(now - timedelta(days=5), now + timedelta(days=5), 120000),)
    with pytest.raises(ValueError, match="billing.minimum"):
        quote(
            "family", 30, now=now,
            current_code="standard", current_end=now + timedelta(days=5), periods=periods,
        )


def test_custom_minimum_is_respected() -> None:
    """Повышенный минимум отклоняет даже обычную покупку."""
    with pytest.raises(ValueError, match="billing.minimum"):
        quote("personal", 30, now=_at(1), minimum=20000)


@pytest.mark.parametrize("value,refunded", [(-1, 0), (100, -1)])
def test_negative_amounts_rejected(value: int, refunded: int) -> None:
    """Отрицательные суммы отвергаются."""
    now = _at(10)
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote(
            "family", 30, now=now,
            current_code="standard", current_end=now + timedelta(days=5),
            periods=(Period(now, now + timedelta(days=1), value, refunded),),
        )


def test_overlapping_periods_rejected() -> None:
    """Перекрывающиеся периоды — невалидная история."""
    now = _at(10)
    periods = (
        Period(now + timedelta(days=5), now + timedelta(days=10), 1000),
        Period(now + timedelta(days=9), now + timedelta(days=15), 1000),
    )
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote("family", 30, now=now, current_code="standard", current_end=now + timedelta(days=5), periods=periods)


def test_adjacent_periods_are_allowed() -> None:
    """Периоды, касающиеся границами, не считаются перекрытием."""
    now = _at(10)
    periods = (
        Period(now + timedelta(days=5), now + timedelta(days=10), 1000),
        Period(now + timedelta(days=10), now + timedelta(days=15), 1000),
    )
    result = quote(
        "family", 30, now=now,
        current_code="standard", current_end=now + timedelta(days=5), periods=periods,
    )
    assert result.credit == 2000


def test_invalid_period_dates_rejected() -> None:
    """Нулевая или отрицательная длительность периода отвергается."""
    now = _at(10)
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote(
            "family", 30, now=now,
            current_code="standard", current_end=now + timedelta(days=5),
            periods=(Period(now, now, 1000),),
        )


def test_naive_datetimes_rejected() -> None:
    """Время без timezone не допускается."""
    naive = datetime(2026, 12, 10)
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote("personal", 30, now=naive)
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote(
            "family", 30, now=_at(10),
            current_code="standard", current_end=naive,
        )


def test_current_code_without_end_rejected() -> None:
    """Неполное состояние текущего тарифа — невалидная история."""
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote("personal", 30, now=_at(1), current_code="standard")


def test_unknown_active_current_code_rejected() -> None:
    """Неизвестный активный тариф не позволяет сравнить уровни."""
    with pytest.raises(ValueError, match="billing.invalid_history"):
        quote("personal", 30, now=_at(1), current_code="ghost", current_end=_at(10))


def test_quote_is_deterministic() -> None:
    """Повторный расчёт того же состояния не меняет результат."""
    now = _at(10)
    periods = (Period(now - timedelta(days=5), now + timedelta(days=5), 30000),)
    kwargs = dict(
        now=now, current_code="standard", current_end=now + timedelta(days=5), periods=periods,
    )
    first = quote("family", 30, **kwargs)
    second = quote("family", 30, **kwargs)
    assert first == second
