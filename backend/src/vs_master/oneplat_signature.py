"""Строгий декодер подписанного callback 1Plat (S5c).

Чистая функция: только stdlib, никаких I/O, БД, сети и логов. wire-формат —
плоский JSON либо обёртка ``{signature, signature_v2, payload: {...}}``.
Подпись ``signature`` — HMAC-SHA256 hex по ``JSON.stringify(payload)``,
где payload не содержит обоих полей подписи и сохраняет порядок ключей wire.
Поле ``signature_v2`` (MD5) принимается только как форматно корректное поле,
но для решения не используется. Все ошибки — ``ValueError`` без данных.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import uuid
from dataclasses import dataclass
from decimal import Decimal
from typing import NoReturn

_ERR = "invalid 1plat callback"

_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_DIGITS = re.compile(r"[1-9][0-9]*\Z")

MAX_AMOUNT = 1_000_000
_MAX_ID = 2**63 - 1

_ALLOWED = frozenset(
    {
        "payment_id",
        "guid",
        "merchant_id",
        "user_id",
        "status",
        "amount",
        "amount_to_pay",
        "amount_to_shop",
        "expired",
        "currency",
    }
)
_REQUIRED = frozenset({"payment_id", "guid", "merchant_id", "user_id", "status", "amount"})

_JSON_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


@dataclass(frozen=True)
class Payment:
    """Проверенные данные платежа: ``amount`` — целые рубли как в wire."""

    ref: str
    payment_id: str
    guid: str
    account_id: int
    amount: int
    status: int


def _reject() -> NoReturn:
    raise ValueError(_ERR)


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def _constant(_value: str) -> None:
    _reject()


def _js_string(value: str) -> str:
    out = ['"']
    for char in value:
        escaped = _JSON_ESCAPES.get(char)
        if escaped is not None:
            out.append(escaped)
        elif ord(char) < 0x20 or 0xD800 <= ord(char) <= 0xDFFF:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _js_number(value: Decimal) -> str:
    if not value.is_finite():
        _reject()
    try:
        as_float = float(value)
    except (OverflowError, ValueError):
        _reject()
    if not math.isfinite(as_float) or value != Decimal(repr(as_float)):
        _reject()
    return str(int(as_float)) if as_float.is_integer() else repr(as_float)


def _js_value(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _js_string(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        return _js_number(value)
    _reject()
    return ""  # unreachable


def _stringify(payload: dict) -> bytes:
    parts = []
    for key, value in payload.items():
        if not isinstance(key, str):
            _reject()
        parts.append(f"{_js_string(key)}:{_js_value(value)}")
    return ("{" + ",".join(parts) + "}").encode("utf-8")


def _signature(top: dict) -> str:
    signature = top.get("signature")
    if not isinstance(signature, str) or not _HEX64.fullmatch(signature):
        _reject()
    legacy = top.get("signature_v2")
    if "signature_v2" in top and (not isinstance(legacy, str) or not _HEX32.fullmatch(legacy)):
        _reject()
    return signature


def _signed_payload(top: dict) -> dict:
    if "payload" not in top:
        payload = {k: v for k, v in top.items() if k not in ("signature", "signature_v2")}
    else:
        if not set(top).issubset({"signature", "signature_v2", "payload"}):
            _reject()
        payload = top["payload"]
        if not isinstance(payload, dict) or "signature" in payload or "signature_v2" in payload:
            _reject()
    if not payload or not set(payload).issubset(_ALLOWED) or not _REQUIRED.issubset(payload):
        _reject()
    return payload


def _positive_id(value: object) -> str:
    if isinstance(value, bool):
        _reject()
    if isinstance(value, int):
        if not 0 < value <= _MAX_ID:
            _reject()
        return str(value)
    if isinstance(value, str) and _DIGITS.fullmatch(value):
        if int(value) > _MAX_ID:
            _reject()
        return value
    _reject()
    return ""  # unreachable


def _rubles(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_AMOUNT:
        _reject()
    return value


def _commission(value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, Decimal)):
        _reject()
    if value < 0:
        _reject()
    _js_number(Decimal(value))


def _parse(payload: dict) -> Payment:
    payment_id = _positive_id(payload["payment_id"])
    account_id = int(_positive_id(payload["user_id"]))

    ref = payload["merchant_id"]
    if not isinstance(ref, str) or not _HEX32.fullmatch(ref):
        _reject()

    guid = payload["guid"]
    if not isinstance(guid, str):
        _reject()
    try:
        canonical = str(uuid.UUID(guid))
    except (ValueError, AttributeError, TypeError):
        _reject()
    if canonical != guid:
        _reject()

    status = payload["status"]
    if isinstance(status, bool) or not isinstance(status, int) or not -2 <= status <= 2:
        _reject()

    amount = _rubles(payload["amount"])
    if "amount_to_pay" in payload:
        _rubles(payload["amount_to_pay"])
    if "amount_to_shop" in payload:
        _commission(payload["amount_to_shop"])
    if "expired" in payload and not isinstance(payload["expired"], str):
        _reject()
    if "currency" in payload and payload["currency"] != "RUB":
        _reject()

    return Payment(
        ref=ref,
        payment_id=payment_id,
        guid=guid,
        account_id=account_id,
        amount=amount,
        status=status,
    )


def verify(raw: bytes, secret: bytes) -> Payment:
    """Проверить HMAC и вернуть ``Payment``; любая ошибка — ``ValueError``."""
    try:
        if not isinstance(raw, (bytes, bytearray)) or not isinstance(secret, (bytes, bytearray)):
            _reject()
        if not raw or not secret:
            _reject()
        top = json.loads(
            bytes(raw).decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=Decimal,
        )
        if not isinstance(top, dict):
            _reject()
        signature = _signature(top)
        payload = _signed_payload(top)
        expected = hmac.new(bytes(secret), _stringify(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            _reject()
        return _parse(payload)
    except Exception:
        raise ValueError(_ERR) from None
