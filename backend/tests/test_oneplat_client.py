"""Изолированная проверка адаптера создания счёта 1Plat.

Никаких реальных запросов: transports — только httpx.MockTransport, секрет
и реквизиты — синтетические. Проверяем контракт, жёсткий разбор ответа и то,
что ошибки не утекают деталями в текст исключения или логи.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import FrozenInstanceError

import httpx
import pytest

from vs_master.oneplat_client import MAX_BODY, Invoice, InvoiceError, OnePlatClient, URL

pytestmark = pytest.mark.anyio

# Синтетические значения. Настоящий ключ в тесты не попадает.
SECRET = hashlib.sha256(b"oneplat-synthetic-create-key").digest()
SHOP = "1234"
REF = "0123456789abcdef0123456789abcdef"
GUID = "123e4567-e89b-12d3-a456-426614174000"
OTHER_GUID = "123e4567-e89b-12d3-a456-426614174001"
ACCOUNT = 42
AMOUNT = 300
EMAIL = "buyer@example.org"
PAY_URL = "https://pay.1plat.cash/pay/"


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _payment(**changes: object) -> dict:
    # bank_account — «реквизиты»: они приходят в ответе, но не разбираются
    # и не возвращаются адаптером.
    data = {
        "id": 777,
        "guid": GUID,
        "merchant_id": REF,
        "status": -1,
        "amount": AMOUNT,
        "user_id": ACCOUNT,
        "currency": "RUB",
        "bank_account": "0000000000000000",
    }
    data.update(changes)
    return data


def _body(**payment_changes: object) -> bytes:
    top = {
        "success": 1,
        "guid": GUID,
        "payment": _payment(**payment_changes),
        "url": PAY_URL + GUID,
    }
    return json.dumps(top, separators=(",", ":")).encode("utf-8")


def _replace(raw: bytes, old: bytes, new: bytes) -> bytes:
    assert old in raw, (old, raw)
    return raw.replace(old, new, 1)


def _transport(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def _client(handler):
    return OnePlatClient(SHOP, SECRET, transport=_transport(handler))


def _ok(monkeypatch=None):
    """Безопасный обработчик: возвращает валидный success-ответ и считает вызовы."""
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(201, content=_body())

    return seen, handler


# --- контракт и исходящий запрос -------------------------------------------


async def test_create_returns_frozen_invoice_and_sends_exact_request() -> None:
    seen, handler = _ok()
    client = _client(handler)

    invoice = await client.create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)

    assert invoice == Invoice(payment_id="777", guid=GUID)
    with pytest.raises(FrozenInstanceError):
        invoice.guid = OTHER_GUID  # type: ignore[misc]

    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == URL
    assert dict(request.headers.raw)[b"x-shop"] == SHOP.encode()
    assert dict(request.headers.raw)[b"x-secret"] == SECRET
    assert json.loads(request.content) == {
        "merchant_order_id": REF,
        "user_id": ACCOUNT,
        "amount": AMOUNT,
        "email": EMAIL,
    }
    assert "method" not in json.loads(request.content)


async def test_secret_property_is_bytes_and_repr_does_not_leak_key() -> None:
    _, handler = _ok()
    client = _client(handler)

    assert client.secret == SECRET
    text = repr(client)
    assert SECRET.hex() not in text
    assert SECRET not in text.encode("utf-8")
    assert repr(SECRET) not in text
    assert SHOP in text


def test_transport_is_explicit_and_keyword_only() -> None:
    _, handler = _ok()
    with pytest.raises(TypeError):
        OnePlatClient(SHOP, SECRET)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        OnePlatClient(SHOP, SECRET, _transport(handler))  # type: ignore[misc]
    with pytest.raises(ValueError):
        OnePlatClient(SHOP, b"", transport=_transport(handler))


@pytest.mark.parametrize("bad", [
    {"ref": ""},
    {"account_id": True},
    {"account_id": 0},
    {"account_id": 1.5},
    {"amount_rub": True},
    {"amount_rub": 0},
    {"amount_rub": 300.0},
    {"email": ""},
])
async def test_invalid_request_arguments_fail_before_network(bad) -> None:
    seen, handler = _ok()
    client = _client(handler)
    args = dict(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    args.update(bad)

    with pytest.raises(ValueError):
        await client.create(**args)  # type: ignore[arg-type]
    assert seen == []


# --- позитивные варианты ответа --------------------------------------------


async def test_status_zero_is_accepted() -> None:
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, content=_body(status=0))

    invoice = await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert invoice == Invoice(payment_id="777", guid=GUID)


async def test_optional_user_id_and_currency_may_be_absent() -> None:
    top = {"success": 1, "guid": GUID, "payment": {
        "id": 777, "guid": GUID, "merchant_id": REF, "status": 0, "amount": AMOUNT,
    }, "url": PAY_URL + GUID}

    def handler(request):
        return httpx.Response(200, content=json.dumps(top).encode())

    invoice = await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert invoice == Invoice(payment_id="777", guid=GUID)


# --- сетевые ошибки, таймауты, не-2xx: uncertain ---------------------------


@pytest.mark.parametrize("error", [
    httpx.ConnectError("boom"),
    httpx.ReadTimeout("slow"),
    httpx.RemoteProtocolError("broken"),
])
async def test_transport_failures_are_uncertain_and_not_retried(error) -> None:
    calls = []

    def handler(request):
        calls.append(request)
        raise error

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_uncertain"
    assert len(calls) == 1


@pytest.mark.parametrize("status", [301, 302, 400, 409, 429, 500, 503])
async def test_non_2xx_is_uncertain_and_redirect_is_not_followed(status) -> None:
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(status, headers={"Location": "https://evil.example/steal"},
                              content=b"secret-body-must-not-leak")

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_uncertain"
    assert len(seen) == 1


# --- плохой ответ: invalid ---------------------------------------------------


@pytest.mark.parametrize("raw", [
    b"not json",
    b"[]",
    b"{}",
    _replace(_body(), b'"success":1', b'"success":0'),
    _replace(_body(), b'"success":1', b'"success":true'),
    _replace(_body(), b'"success":1', b'"success":"1"'),
    _replace(_body(), b'"success":1', b'"success":null'),
    _replace(_body(), b'"amount":300', b'"amount":NaN'),
    _replace(_body(), b'"amount":300', b'"amount":1e999'),
    _replace(_body(), b'"success":1', b'"success":1,"success":1'),
    _replace(_body(), b'"id":777', b'"id":777,"id":777'),
    b"[" * 2000 + b"]" * 2000,
    b"x" * (MAX_BODY + 1),
])
async def test_malformed_or_oversized_response_is_invalid(raw) -> None:
    def handler(request):
        return httpx.Response(200, content=raw)

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("guid", [
    GUID.upper(),
    GUID.replace("-", ""),
    "not-a-uuid",
    "",
])
async def test_bad_top_guid_is_invalid(guid) -> None:
    data = json.loads(_body())
    data["guid"] = guid

    def handler(request):
        return httpx.Response(200, content=json.dumps(data).encode())

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("guid", [OTHER_GUID.upper(), OTHER_GUID.replace("-", ""), "bad", 777])
async def test_bad_or_mismatched_payment_guid_is_invalid(guid) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(guid=guid))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("value", [0, -1, True, "777", 2**63, 2**63 + 1, 10**40])
async def test_bad_payment_id_is_invalid(value) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(id=value))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("value", [299, 301, 300.0, "300", True, 0, -300])
async def test_amount_must_match_request_in_whole_rubles(value) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(amount=value))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("value", [-2, 1, 2, True, 0.0, "0"])
async def test_status_outside_draft_or_pending_is_invalid(value) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(status=value))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("value", ["", "other-ref", True, None])
async def test_merchant_id_must_match_ref(value) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(merchant_id=value))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("value", [0, 43, True, "42", 2**63])
async def test_user_id_when_present_must_match_account(value) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(user_id=value))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("value", ["USD", "rub", "RUR", True, None])
async def test_currency_when_present_must_be_rub(value) -> None:
    def handler(request):
        return httpx.Response(200, content=_body(currency=value))

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


@pytest.mark.parametrize("url", [
    "https://evil.example/pay/" + GUID,
    "http://pay.1plat.cash/pay/" + GUID,
    PAY_URL + OTHER_GUID,
    PAY_URL + GUID + "/extra",
    PAY_URL + GUID + "?x=1",
    "//pay.1plat.cash/pay/" + GUID,
    "https://PAY.1PLAT.CASH/pay/" + GUID,
    "",
])
async def test_link_substitution_is_invalid(url) -> None:
    def handler(request):
        data = json.loads(_body())
        data["url"] = url
        return httpx.Response(200, content=json.dumps(data).encode())

    with pytest.raises(InvoiceError) as caught:
        await _client(handler).create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)
    assert str(caught.value) == "invoice_invalid"


async def test_errors_have_no_details_and_emit_no_logs(caplog) -> None:
    # Невалидный ответ несёт секрет и реквизиты в теле — они не должны
    # попасть ни в текст исключения, ни в логи.
    def bad_handler(request):
        raw = _body(id=777).replace(
            b'"success":1', b'"success":0,"leaked_secret":"' + SECRET.hex().encode() + b'"')
        return httpx.Response(200, content=raw.replace(
            b'"bank_account":"0000000000000000"', b'"bank_account":"4111111111111111"'))

    client = _client(bad_handler)
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(InvoiceError) as caught:
            await client.create(ref=REF, account_id=ACCOUNT, amount_rub=AMOUNT, email=EMAIL)

    assert str(caught.value) == "invoice_invalid"
    assert caught.value.args == ("invoice_invalid",)
    message = str(caught.value) + repr(caught.value)
    encoded = message.encode("utf-8")
    for needle in (SECRET.hex(), REF, "4111111111111111", "leaked_secret"):
        assert needle not in message
    assert SECRET not in encoded
    # httpx сам пишет INFO о методе/URL/статусе; важно, что ни секрет, ни тело,
    # ни реквизиты в логи не попадают.
    for record in caplog.records:
        text = record.getMessage()
        assert SECRET.hex() not in text
        assert REF not in text
        assert "4111111111111111" not in text
        assert "leaked_secret" not in text
        assert SECRET not in text.encode("utf-8")
