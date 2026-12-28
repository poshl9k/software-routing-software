"""S5a: детерминированный расчёт заказа по тарифам vell-serv.

Только stdlib, чистые функции и неизменяемые данные: копейки, UTC,
никаких DAO, API, сети или записи в файлы. Денежные дроби считаются
рациональными числами и округляются half-up один раз по итоговой сумме.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from fractions import Fraction
from typing import NoReturn

ERR_UNKNOWN_OFFER = "billing.unknown_offer"
ERR_DOWNGRADE = "billing.downgrade"
ERR_MINIMUM = "billing.minimum"
ERR_INVALID_HISTORY = "billing.invalid_history"


@dataclass(frozen=True)
class Offer:
    """Неизменяемое предложение: цена в копейках за `days` дней."""

    code: str
    name: str
    device_limit: int
    days: int
    price: int


@dataclass(frozen=True)
class Period:
    """Оплаченный период; `value` включает перенесённый зачёт.

    `value` и `refunded` — копейки; `refunded` — уже сделанные возвраты.
    """

    start: datetime
    end: datetime
    value: int
    refunded: int = 0


@dataclass(frozen=True)
class Quote:
    """Результат расчёта: действие, зачёт, сумма к оплате и новые границы."""

    offer: Offer
    action: str
    credit: int
    due: int
    start: datetime
    end: datetime


# Проект S5a: скидка 90 дней уже включена в цену (−10% к месячной).
CATALOG: tuple[Offer, ...] = (
    Offer("personal", "Личный", 2, 30, 15000),
    Offer("personal", "Личный", 2, 90, 40500),
    Offer("standard", "Стандарт", 5, 30, 30000),
    Offer("standard", "Стандарт", 5, 90, 81000),
    Offer("family", "Семейный", 10, 30, 50000),
    Offer("family", "Семейный", 10, 90, 135000),
)

_BY_KEY = {(offer.code, offer.days): offer for offer in CATALOG}
_DEVICE_LIMIT = {offer.code: offer.device_limit for offer in CATALOG}


def _fail(reason: str) -> NoReturn:
    raise ValueError(reason)


def _require_aware(value: datetime) -> None:
    """Время обязано быть tz-aware; наивные значения отвергаются."""
    if value.tzinfo is None or value.utcoffset() is None:
        _fail(ERR_INVALID_HISTORY)


def _microseconds(delta: timedelta) -> int:
    """Точная целочисленная длительность timedelta в микросекундах."""
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _round_half_up(value: Fraction) -> int:
    """Одно округление половины вверх; значение неотрицательно."""
    numerator = value.numerator
    denominator = value.denominator
    return (2 * numerator + denominator) // (2 * denominator)


def _validate_periods(periods: tuple[Period, ...]) -> list[Period]:
    """Проверить суммы и даты, вернуть периоды в порядке начала."""
    for period in periods:
        _require_aware(period.start)
        _require_aware(period.end)
        if period.start >= period.end:
            _fail(ERR_INVALID_HISTORY)
        if period.value < 0 or period.refunded < 0:
            _fail(ERR_INVALID_HISTORY)
    ordered = sorted(periods, key=lambda item: item.start)
    for previous, current in zip(ordered, ordered[1:]):
        if current.start < previous.end:
            _fail(ERR_INVALID_HISTORY)
    return ordered


def _credit(now: datetime, periods: tuple[Period, ...]) -> int:
    """Неиспользованная стоимость оплаченных периодов в копейках.

    Активный период берётся пропорционально оставшимся секундам,
    будущие — целиком, прошедшие не учитываются. Возвраты вычитаются,
    отрицательный остаток периода обнуляется. Итог округляется один раз.
    """
    total = Fraction(0)
    for period in _validate_periods(periods):
        if period.end <= now:
            continue
        if period.start >= now:
            remainder = Fraction(1)
        else:
            whole = _microseconds(period.end - period.start)
            left = _microseconds(period.end - now)
            remainder = Fraction(left, whole)
        part = Fraction(period.value) * remainder - Fraction(period.refunded)
        if part < 0:
            part = Fraction(0)
        total += part
    return _round_half_up(total)


def _charge(offer: Offer, credit: int, minimum: int) -> int:
    """К оплате; слишком малый или неположительный платёж отвергается."""
    due = offer.price - credit
    if due < minimum:
        _fail(ERR_MINIMUM)
    return due


def quote(
    code: str,
    days: int,
    *,
    now: datetime,
    current_code: str | None = None,
    current_end: datetime | None = None,
    periods: tuple[Period, ...] = (),
    minimum: int = 10000,
) -> Quote:
    """Рассчитать заказ: покупка, продление или повышение тарифа."""
    offer = _BY_KEY.get((code, days))
    if offer is None:
        _fail(ERR_UNKNOWN_OFFER)
    _require_aware(now)

    active_code = ""
    active_end: datetime | None = None
    if current_code is not None:
        if current_end is None:
            _fail(ERR_INVALID_HISTORY)
        _require_aware(current_end)
        if current_end > now:
            active_code = current_code
            active_end = current_end

    term = timedelta(days=days)

    if active_end is None:
        # Нет тарифа или он истёк: покупка с момента оплаты, зачёт не тратится.
        return Quote(offer, "purchase", 0, _charge(offer, 0, minimum), now, now + term)

    if active_code == code:
        # Продление: купленные дни добавляются к текущему концу.
        start = active_end
        return Quote(offer, "renew", 0, _charge(offer, 0, minimum), start, start + term)

    limit = _DEVICE_LIMIT.get(active_code)
    if limit is None:
        _fail(ERR_INVALID_HISTORY)
    if offer.device_limit <= limit:
        _fail(ERR_DOWNGRADE)

    credit = _credit(now, periods)
    return Quote(offer, "upgrade", credit, _charge(offer, credit, minimum), now, now + term)
