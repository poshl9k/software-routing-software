"""Изолированный адаптер создания счёта 1Plat (только выставление, без кассы).

Контракт: явная инъекция ``httpx.AsyncBaseTransport``, фиксированный URL,
никаких редиректов/прокси/повторов, конечный таймаут. Ответ разбирается
жёстко и возвращает только ``Invoice(payment_id, guid)``; реквизиты из ответа
не разбираются и никуда не попадают. Ошибки никогда не содержат тело ответа,
секрет или детали транспортного исключения и не пишутся в логи.

Сетевая ошибка, таймаут или не-2xx означают, что судьба счёта неизвестна
(``invoice_uncertain``). 2xx с невалидным телом — ``invoice_invalid``.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import NoReturn

import httpx

URL = "https://1plat.cash/api/merchant/order/create/by-api"
PAY_URL = "https://pay.1plat.cash/pay/"
MAX_BODY = 64 * 1024
MAX_AMOUNT = 1_000_000
_MAX_ID = 2**63 - 1
_TIMEOUT = httpx.Timeout(15.0, connect=5.0)

UNCERTAIN = "invoice_uncertain"
INVALID = "invoice_invalid"


class InvoiceError(Exception):
    """Ошибка выставления счёта: только код, без деталей и тела ответа."""


@dataclass(frozen=True)
class Invoice:
    payment_id: str
    guid: str


class _Invalid(Exception):
    """Внутренний маркер невалидного, но полученного ответа."""


def _reject() -> NoReturn:
    raise _Invalid


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def _constant(_value: str) -> NoReturn:
    _reject()


def _integer(value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _reject()
    if not low <= value <= high:
        _reject()
    return value


def _canonical_uuid(value: object) -> str:
    """Та же каноническая форма, что в ``oneplat_signature``: build-строка uuid."""
    if not isinstance(value, str):
        _reject()
    try:
        canonical = str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError):
        _reject()
    if canonical != value:
        _reject()
    return value


def _rub_currency(value: object) -> None:
    if not isinstance(value, str) or value != "RUB":
        _reject()


def _validate_request(ref: str, account_id: int, amount_rub: int, email: str) -> None:
    if not isinstance(ref, str) or not ref or any(ord(c) < 0x20 for c in ref):
        raise ValueError("oneplat.invalid_request")
    if isinstance(account_id, bool) or not isinstance(account_id, int) or not 0 < account_id <= _MAX_ID:
        raise ValueError("oneplat.invalid_request")
    if isinstance(amount_rub, bool) or not isinstance(amount_rub, int) or not 0 < amount_rub <= MAX_AMOUNT:
        raise ValueError("oneplat.invalid_request")
    if not isinstance(email, str) or not email or any(ord(c) < 0x20 for c in email):
        raise ValueError("oneplat.invalid_request")


def _parse_response(raw: bytes, *, ref: str, account_id: int, amount_rub: int) -> Invoice:
    top = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    if not isinstance(top, dict):
        _reject()

    _integer(top.get("success"), 1, 1)
    guid = _canonical_uuid(top.get("guid"))
    url = top.get("url")
    if not isinstance(url, str) or url != PAY_URL + guid:
        _reject()

    payment = top.get("payment")
    if not isinstance(payment, dict):
        _reject()

    # id в wire — положительное целое до signed 64; наружу уходит строка.
    payment_id = _integer(payment.get("id"), 1, _MAX_ID)
    if _canonical_uuid(payment.get("guid")) != guid:
        _reject()
    merchant_id = payment.get("merchant_id")
    if not isinstance(merchant_id, str) or merchant_id != ref:
        _reject()
    _integer(payment.get("status"), -1, 0)
    if _integer(payment.get("amount"), 1, MAX_AMOUNT) != amount_rub:
        _reject()
    if "user_id" in payment and _integer(payment["user_id"], 1, _MAX_ID) != account_id:
        _reject()
    if "user_id" in top and _integer(top["user_id"], 1, _MAX_ID) != account_id:
        _reject()
    if "currency" in payment:
        _rub_currency(payment["currency"])
    if "currency" in top:
        _rub_currency(top["currency"])

    # Остальные поля payment (в том числе реквизиты) намеренно не разбираем.
    return Invoice(payment_id=str(payment_id), guid=guid)


class OnePlatClient:
    """Асинхронный клиент выставления счёта с инъекцией транспорта.

    ``transport`` обязателен и передаётся только keyword — случайный реальный
    сетевой доступ исключён. ``secret`` доступен как bytes для callback HMAC,
    но не раскрывается в ``repr``.
    """

    def __init__(self, shop_id: str, secret: bytes, *, transport: httpx.AsyncBaseTransport) -> None:
        if not isinstance(shop_id, str) or not shop_id:
            raise ValueError("oneplat.invalid_shop")
        if not isinstance(secret, (bytes, bytearray)) or not secret:
            raise ValueError("oneplat.invalid_secret")
        self._shop_id = shop_id
        self._secret = bytes(secret)
        self._transport = transport

    @property
    def secret(self) -> bytes:
        return self._secret

    def __repr__(self) -> str:
        return f"{type(self).__name__}(shop_id={self._shop_id!r})"

    async def create(self, *, ref: str, account_id: int, amount_rub: int, email: str) -> Invoice:
        _validate_request(ref, account_id, amount_rub, email)
        payload = {
            "merchant_order_id": ref,
            "user_id": account_id,
            "amount": amount_rub,
            "email": email,
        }
        # method намеренно не отправляем: черновик -1 выбирается на странице оплаты.
        headers = {"x-shop": self._shop_id, "x-secret": self._secret}
        body = bytearray()
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=_TIMEOUT,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                async with client.stream("POST", URL, json=payload, headers=headers) as response:
                    if not 200 <= response.status_code < 300:
                        raise InvoiceError(UNCERTAIN)
                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > MAX_BODY:
                            raise InvoiceError(INVALID)
                        body.extend(chunk)
        except httpx.RequestError:
            raise InvoiceError(UNCERTAIN) from None

        try:
            return _parse_response(
                bytes(body), ref=ref, account_id=account_id, amount_rub=amount_rub,
            )
        except (_Invalid, ValueError, TypeError, RecursionError):
            raise InvoiceError(INVALID) from None
