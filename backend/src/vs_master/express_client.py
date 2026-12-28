"""Изолированный асинхронный адаптер ExpressOplata API v1 (E1).

Контракт: фиксированный адрес ``https://oplata.express/v1``, Bearer-токен,
JSON UTF-8, явная инъекция транспорта, никаких редиректов, прокси из окружения,
повторов и логирования. Ответы возвращаются как объекты провайдера без обёрток;
наружу уходят только безопасные коды ошибок (без тела, сообщений, токена и
``request_id``). Модуль не знает о БД, подписках и реальных деньгах.

Проверено по первоисточнику https://oplata.express/docs.md и
docs/vell-serv-expressoplata.md (28.12.2026).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, NoReturn
from urllib.parse import parse_qs, urlsplit

import httpx

BASE_URL = "https://oplata.express/v1"
SBP_HOST = "oplata.express"

UNAVAILABLE = "express.unavailable"
INVALID = "express.invalid_response"
UNAUTHORIZED = "express.unauthorized"
TEST_ONLY = "express.test_only"
NOT_FOUND = "express.not_found"
CONFLICT = "express.conflict"
EXPIRED = "express.expired"
LIMIT_EXCEEDED = "express.limit_exceeded"
RATE_LIMITED = "express.rate_limited"
BAD_REQUEST = "express.bad_request"
PROVIDER_ERROR = "express.provider_error"

_MAX_BODY = 64 * 1024
_TIMEOUT = httpx.Timeout(15.0, connect=5.0)
_MAX_SKEW = 300
_MIN_KOPECKS = 100          # "1.00"
_MAX_KOPECKS = 200_000_000  # "2000000.00"
_MIN_TTL = 5
_MAX_TTL = 43_200
_MAX_ORDER_ID = 64
_MAX_RETURN_URL = 500
_INVOICE_ID = re.compile(r"^EO-[A-Z0-9]{4,32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_STATUSES = frozenset({"open", "paid", "expired"})

_CODE_MAP = {
    "unauthorized": UNAUTHORIZED,
    "test_only": TEST_ONLY,
    "not_found": NOT_FOUND,
    "conflict": CONFLICT,
    "invoice_expired": EXPIRED,
    "limit_exceeded": LIMIT_EXCEEDED,
    "rate_limited": RATE_LIMITED,
    "bad_json": BAD_REQUEST,
    "bad_currency": BAD_REQUEST,
    "bad_amount": BAD_REQUEST,
    "bad_order_id": BAD_REQUEST,
    "bad_description": BAD_REQUEST,
    "bad_ttl": BAD_REQUEST,
    "bad_return_url": BAD_REQUEST,
    "bad_metadata": BAD_REQUEST,
    "bad_request": BAD_REQUEST,
    "too_large": BAD_REQUEST,
    "method": BAD_REQUEST,
}
_STATUS_MAP = {
    400: BAD_REQUEST,
    401: UNAUTHORIZED,
    404: NOT_FOUND,
    405: BAD_REQUEST,
    409: CONFLICT,
    413: BAD_REQUEST,
    422: LIMIT_EXCEEDED,
    429: RATE_LIMITED,
}


class ExpressError(Exception):
    """Безопасная ошибка: один фиксированный код, без деталей провайдера."""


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


def _loads(raw: bytes) -> dict:
    try:
        obj = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant,
        )
    except (_Invalid, UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise ExpressError(INVALID) from None
    if not isinstance(obj, dict):
        raise ExpressError(INVALID)
    return obj


def _error_code(status: int, raw: bytes) -> str:
    """Не-2xx: только код из жёсткого списка или код по статусу."""
    try:
        err = _loads(raw).get("error")
        if isinstance(err, dict):
            code = err.get("code")
            if isinstance(code, str) and code in _CODE_MAP:
                return _CODE_MAP[code]
    except ExpressError:
        pass
    return _STATUS_MAP.get(status, PROVIDER_ERROR)


def _clean_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
    )


def _validate_token(token: str, test: bool) -> None:
    if not _clean_text(token):
        raise ValueError("express.invalid_token")
    prefix = "eo_test_" if test else "eo_live_"
    if not token.startswith(prefix):
        raise ValueError("express.token_mode_mismatch")


def _validate_order_id(value: object) -> None:
    if not _clean_text(value) or len(value) > _MAX_ORDER_ID:  # type: ignore[arg-type]
        raise ValueError("express.invalid_order_id")
    if value.lower().startswith("test:"):  # type: ignore[union-attr]
        raise ValueError("express.invalid_order_id")


def _validate_amount(value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("express.invalid_amount")
    if not _MIN_KOPECKS <= value <= _MAX_KOPECKS:
        raise ValueError("express.invalid_amount")


def _validate_ttl(value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("express.invalid_ttl")
    if not _MIN_TTL <= value <= _MAX_TTL:
        raise ValueError("express.invalid_ttl")


def _validate_return_url(value: object) -> None:
    if not _clean_text(value) or len(value) > _MAX_RETURN_URL or "\\" in value:  # type: ignore[operator]
        raise ValueError("express.invalid_return_url")
    try:
        parts = urlsplit(value)  # type: ignore[arg-type]
        port = parts.port
    except ValueError:
        raise ValueError("express.invalid_return_url") from None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or port not in (None, 443)
        or parts.fragment
    ):
        raise ValueError("express.invalid_return_url")


def _validate_invoice_id(value: object) -> None:
    if not isinstance(value, str) or not _INVOICE_ID.fullmatch(value):
        raise ValueError("express.invalid_invoice_id")


def _validate_invoice(
    obj: dict, *, order_id: str | None = None, amount: str | None = None,
    status: str | None = None,
) -> None:
    invoice_id = obj.get("id")
    if not isinstance(invoice_id, str) or not _INVOICE_ID.fullmatch(invoice_id):
        raise ExpressError(INVALID)
    if order_id is not None and obj.get("order_id") != order_id:
        raise ExpressError(INVALID)
    if amount is not None and obj.get("amount") != amount:
        raise ExpressError(INVALID)
    if "currency" in obj and obj["currency"] != "RUB":
        raise ExpressError(INVALID)
    expires = obj.get("expires_at")
    if isinstance(expires, bool) or not isinstance(expires, int) or expires <= 0:
        raise ExpressError(INVALID)
    actual_status = obj.get("status")
    if not isinstance(actual_status, str) or actual_status not in _STATUSES:
        raise ExpressError(INVALID)
    if status is not None and actual_status != status:
        raise ExpressError(INVALID)


def verify_signature(token: str, header: str, body: bytes, now: int) -> bool:
    """Проверка ExpressOplata-Signature; ``now`` передаётся вызывающим.

    Ключ — SHA-256(токена), HMAC-SHA256 от ``t + '.' + сырое тело``; сравнение
    со всеми ``v1`` за постоянное время; отклонение времени >300 с, дубли,
    неизвестные поля и не-hex подписи. Возвращает False, не исключение.
    """
    try:
        if not _clean_text(token) or not isinstance(header, str):
            return False
        if not isinstance(body, (bytes, bytearray, memoryview)):
            return False
        if isinstance(now, bool) or not isinstance(now, int):
            return False
        raw = bytes(body)
        timestamp = ""
        signatures: list[str] = []
        seen_time = False
        for part in header.split(","):
            name, sep, value = part.strip().partition("=")
            if not sep:
                return False
            if name == "t":
                if seen_time:
                    return False
                seen_time = True
                timestamp = value
            elif name == "v1":
                signatures.append(value)
            else:
                return False
        if (
            not seen_time
            or not signatures
            or not timestamp.isascii()
            or not timestamp.isdigit()
            or len(timestamp) > 20
        ):
            return False
        if abs(now - int(timestamp)) > _MAX_SKEW:
            return False
        if any(not _HEX64.fullmatch(sig) for sig in signatures):
            return False

        key = hashlib.sha256(token.encode("utf-8")).digest()
        want = hmac.new(
            key, timestamp.encode("ascii") + b"." + raw, hashlib.sha256,
        ).hexdigest()
        matched = 0
        for sig in signatures:
            matched |= int(hmac.compare_digest(want, sig))
        return matched == 1
    except (ValueError, TypeError, UnicodeError):
        return False


def safe_sbp_url(invoice: dict) -> str | None:
    """Только проверенная HTTPS-ссылка СБП на oplata.express, иначе None.

    Отвергает другой хост, порт, userinfo, другой путь, метод не ``sbp``,
    дубли ``method``, фрагмент, control-символы и нестроковые значения.
    """
    try:
        pay_urls = invoice.get("pay_urls")
        if not isinstance(pay_urls, dict):
            return None
        url = pay_urls.get("sbp")
        if (
            not _clean_text(url)
            or len(url) > _MAX_RETURN_URL
            or "\\" in url
        ):
            return None
        parts = urlsplit(url)  # type: ignore[arg-type]
        port = parts.port
        if (
            parts.scheme != "https"
            or parts.hostname != SBP_HOST
            or parts.username is not None
            or parts.password is not None
            or port not in (None, 443)
            or parts.path != "/pay/"
            or parts.fragment
            or parse_qs(parts.query, keep_blank_values=True).get("method") != ["sbp"]
        ):
            return None
        return url  # type: ignore[return-value]
    except (AttributeError, TypeError, ValueError):
        return None


class ExpressClient:
    """Асинхронный клиент изолированного теста/интеграции ExpressOplata.

    ``transport`` передаётся явно (keyword); без него используется обычный
    ``httpx.AsyncHTTPTransport``, но только с этим фиксированным адресом, без
    редиректов и прокси из окружения. Режим ``test`` проверяется по префиксу
    токена: тестовый ключ нельзя использовать как боевой и наоборот.
    """

    def __init__(
        self, token: str, *, test: bool, transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not isinstance(test, bool):
            raise TypeError("express.invalid_mode")
        _validate_token(token, test)
        if transport is not None and not isinstance(transport, httpx.AsyncBaseTransport):
            raise TypeError("express.invalid_transport")
        self._token = token
        self.test = test
        self._transport: httpx.AsyncBaseTransport = (
            transport if transport is not None else httpx.AsyncHTTPTransport()
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}(test={self.test!r})"

    async def _call(
        self, method: str, path: str, payload: dict[str, Any] | None = None,
    ) -> dict:
        headers = {
            "Authorization": "Bearer " + self._token,
            "Accept": "application/json",
        }
        kwargs: dict[str, Any] = {}
        if payload is not None:
            headers["Content-Type"] = "application/json"
            kwargs["json"] = payload
        body = bytearray()
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=_TIMEOUT,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                async with client.stream(
                    method, BASE_URL + path, headers=headers, **kwargs,
                ) as response:
                    status = response.status_code
                    async for chunk in response.aiter_bytes():
                        if len(body) + len(chunk) > _MAX_BODY:
                            raise ExpressError(INVALID)
                        body.extend(chunk)
        except httpx.RequestError:
            raise ExpressError(UNAVAILABLE) from None

        if not 200 <= status < 300:
            raise ExpressError(_error_code(status, bytes(body)))
        return _loads(bytes(body))

    def _require_mode(self, obj: dict) -> None:
        value = obj.get("test")
        if not isinstance(value, bool) or value is not self.test:
            raise ExpressError(INVALID)

    async def me(self) -> dict:
        """GET /v1/me — объект проекта провайдера без обёрток."""
        obj = await self._call("GET", "/me")
        self._require_mode(obj)
        return obj

    async def create(
        self, *, order_id: str, amount: int, ttl_minutes: int, return_url: str,
    ) -> dict:
        """POST /v1/invoices; ``amount`` — целые копейки, без float."""
        _validate_order_id(order_id)
        _validate_amount(amount)
        _validate_ttl(ttl_minutes)
        _validate_return_url(return_url)
        amount_str = f"{amount // 100}.{amount % 100:02d}"
        payload = {
            "amount": amount_str,
            "currency": "RUB",
            "order_id": order_id,
            "ttl_minutes": ttl_minutes,
            "return_url": return_url,
        }
        obj = await self._call("POST", "/invoices", payload)
        self._require_mode(obj)
        _validate_invoice(obj, order_id=order_id, amount=amount_str)
        return obj

    async def get(self, invoice_id: str) -> dict:
        """GET /v1/invoices/{id} — тот же объект, что при создании."""
        _validate_invoice_id(invoice_id)
        obj = await self._call("GET", f"/invoices/{invoice_id}")
        self._require_mode(obj)
        _validate_invoice(obj)
        if obj["id"] != invoice_id:
            raise ExpressError(INVALID)
        return obj

    async def simulate(self, invoice_id: str, result: str) -> dict:
        """POST /v1/invoices/{id}/simulate — только для тестового токена."""
        if not self.test:
            raise ExpressError(TEST_ONLY)
        _validate_invoice_id(invoice_id)
        if not isinstance(result, str) or result not in ("success", "fail"):
            raise ValueError("express.invalid_result")
        obj = await self._call(
            "POST", f"/invoices/{invoice_id}/simulate", {"result": result},
        )
        self._require_mode(obj)
        _validate_invoice(obj, status="paid" if result == "success" else "open")
        if obj["id"] != invoice_id:
            raise ExpressError(INVALID)
        return obj

    def verify(self, header: str, body: bytes, now: int) -> bool:
        return verify_signature(self._token, header, body, now)
