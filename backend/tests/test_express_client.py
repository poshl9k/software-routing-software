"""Изолированная проверка адаптера ExpressOplata (E1).

Никаких реальных запросов и секретов: только httpx.MockTransport и
синтетические токены. Проверяем контракт, жёсткий разбор ответа, подпись
вебхука, безопасную ссылку СБП и то, что ошибки не утекают деталями.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging

import httpx
import pytest

from vs_master.express_client import (
    BAD_REQUEST,
    CONFLICT,
    EXPIRED,
    INVALID,
    LIMIT_EXCEEDED,
    NOT_FOUND,
    PROVIDER_ERROR,
    RATE_LIMITED,
    TEST_ONLY,
    UNAUTHORIZED,
    UNAVAILABLE,
    ExpressClient,
    ExpressError,
    safe_sbp_url,
    verify_signature,
)

pytestmark = pytest.mark.anyio

TOKEN = "eo_test_synthetic_token"
LIVE_TOKEN = "eo_live_synthetic_token"
OTHER_TOKEN = "eo_test_other_synthetic_token"
ORDER = "A-17"
AMOUNT = 300  # 3.00 ₽
AMOUNT_STR = "3.00"
TTL = 15
RETURN = "https://my.vell-serv.xyz/portal/billing"
INVOICE_ID = "EO-TEST1234"
SBP = "https://oplata.express/pay/?order=Zk3abc&method=sbp"


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _invoice(**changes: object) -> dict:
    data = {
        "id": INVOICE_ID,
        "order_id": ORDER,
        "status": "open",
        "amount": AMOUNT_STR,
        "amount_to_pay": AMOUNT_STR,
        "currency": "RUB",
        "pay_url": "https://oplata.express/pay/?order=Zk3abc",
        "pay_urls": {"sbp": SBP, "cryptobot": "https://oplata.express/pay/?order=Zk3abc&method=cryptobot"},
        "return_url": RETURN,
        "test": True,
        "created_at": 1800000000,
        "expires_at": 1800000900,
        "paid_at": None,
        "refund": None,
        "server_internal_note": "do-not-leak-to-client",
    }
    data.update(changes)
    return data


def _body(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def _ok(obj: object | None = None, status: int = 200):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, content=_body(_invoice() if obj is None else obj))

    return seen, handler


def _client(handler, *, test: bool = True, token: str = TOKEN, transport=None) -> ExpressClient:
    return ExpressClient(
        token,
        test=test,
        transport=transport if transport is not None else httpx.MockTransport(handler),
    )


def _signature(token: str, t: str, body: bytes) -> str:
    key = hashlib.sha256(token.encode("utf-8")).digest()
    return hmac.new(key, t.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def _header(t: str, *sigs: str) -> str:
    return "t=" + t + "," + ",".join("v1=" + s for s in sigs)


# --- конструктор и исходящий запрос ----------------------------------------


async def test_contract_and_outgoing_me_request() -> None:
    seen, handler = _ok({"id": "prj_1", "test": True, "status": "draft", "extra": [1, 2]})
    client = _client(handler)

    assert client.test is True
    project = await client.me()

    assert project == {"id": "prj_1", "test": True, "status": "draft", "extra": [1, 2]}
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "GET"
    assert str(request.url) == "https://oplata.express/v1/me"
    assert request.headers.get("Authorization") == "Bearer " + TOKEN
    assert request.headers.get("Accept") == "application/json"


def test_token_mode_is_strict_and_repr_does_not_leak() -> None:
    with pytest.raises(ValueError):
        ExpressClient(LIVE_TOKEN, test=True)
    with pytest.raises(ValueError):
        ExpressClient(TOKEN, test=False)
    with pytest.raises(ValueError):
        ExpressClient("", test=True)
    with pytest.raises(TypeError):
        ExpressClient(TOKEN, True)  # type: ignore[misc]

    client = _client(lambda request: httpx.Response(200, content=_body({})))
    text = repr(client)
    assert TOKEN not in text
    assert TOKEN.encode().hex() not in text
    assert "test=True" in text


def test_default_transport_is_injected_not_a_positional_argument() -> None:
    with pytest.raises(TypeError):
        ExpressClient(TOKEN, test=True, transport="not-a-transport")  # type: ignore[arg-type]


# --- ошибки: безопасные коды, без тела и секретов ---------------------------


@pytest.mark.parametrize("status,code,expected", [
    (401, "unauthorized", UNAUTHORIZED),
    (403, "test_only", TEST_ONLY),
    (404, "not_found", NOT_FOUND),
    (409, "conflict", CONFLICT),
    (409, "invoice_expired", EXPIRED),
    (422, "limit_exceeded", LIMIT_EXCEEDED),
    (429, "rate_limited", RATE_LIMITED),
    (400, "bad_amount", BAD_REQUEST),
    (500, "internal", PROVIDER_ERROR),
    (503, "rate_unavailable", PROVIDER_ERROR),
])
async def test_provider_errors_are_safe_codes(status, code, expected) -> None:
    raw = _body({"error": {"code": code, "message": TOKEN, "request_id": "req_1"}})

    def handler(request):
        return httpx.Response(status, content=raw)

    with pytest.raises(ExpressError) as caught:
        await _client(handler).me()
    assert str(caught.value) == expected
    assert caught.value.args == (expected,)
    assert TOKEN not in str(caught.value)


async def test_error_body_never_leaks_secret_into_logs(caplog) -> None:
    raw = _body({"error": {"code": "unauthorized", "message": TOKEN, "request_id": "req_1"}})

    def handler(request):
        return httpx.Response(401, content=raw)

    with caplog.at_level(logging.DEBUG):
        with pytest.raises(ExpressError):
            await _client(handler).me()
    for record in caplog.records:
        assert TOKEN not in record.getMessage()


@pytest.mark.parametrize("error", [
    httpx.ConnectError("boom"),
    httpx.ReadTimeout("slow"),
    httpx.RemoteProtocolError("broken"),
])
async def test_transport_failures_are_unavailable_without_retry(error) -> None:
    calls = []

    def handler(request):
        calls.append(request)
        raise error

    with pytest.raises(ExpressError) as caught:
        await _client(handler).me()
    assert str(caught.value) == UNAVAILABLE
    assert len(calls) == 1


async def test_redirect_is_not_followed() -> None:
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    with pytest.raises(ExpressError) as caught:
        await _client(handler).me()
    assert str(caught.value) == PROVIDER_ERROR
    assert len(calls) == 1


@pytest.mark.parametrize("raw", [
    b"not json",
    b"[]",
    b"{}",
    b'{"test":true,"test":true}',
    b'{"test":true,"x":NaN}',
])
async def test_malformed_or_wrong_mode_response_is_invalid(raw) -> None:
    def handler(request):
        return httpx.Response(200, content=raw)

    with pytest.raises(ExpressError) as caught:
        await _client(handler).me()
    assert str(caught.value) == INVALID


async def test_mode_mismatch_in_response_is_rejected() -> None:
    seen, handler = _ok({"id": "prj_1", "test": False})
    with pytest.raises(ExpressError) as caught:
        await _client(handler).me()
    assert str(caught.value) == INVALID
    assert len(seen) == 1


async def test_oversized_response_is_invalid() -> None:
    def handler(request):
        return httpx.Response(200, content=b"x" * (70 * 1024))

    with pytest.raises(ExpressError) as caught:
        await _client(handler).me()
    assert str(caught.value) == INVALID


# --- создание счёта ---------------------------------------------------------


async def test_create_sends_exact_payload_and_returns_raw_provider_object() -> None:
    seen, handler = _ok(status=201)
    client = _client(handler)

    invoice = await client.create(
        order_id=ORDER, amount=AMOUNT, ttl_minutes=TTL, return_url=RETURN,
    )

    assert invoice == _invoice()
    assert invoice["server_internal_note"] == "do-not-leak-to-client"
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == "https://oplata.express/v1/invoices"
    assert request.headers.get("Content-Type") == "application/json"
    assert json.loads(request.content) == {
        "amount": AMOUNT_STR,
        "currency": "RUB",
        "order_id": ORDER,
        "ttl_minutes": TTL,
        "return_url": RETURN,
    }


async def test_create_accepts_idempotent_200() -> None:
    seen, handler = _ok(status=200)
    assert (await _client(handler).create(
        order_id=ORDER, amount=AMOUNT, ttl_minutes=TTL, return_url=RETURN,
    ))["id"] == INVOICE_ID
    assert len(seen) == 1


@pytest.mark.parametrize("bad", [
    {"order_id": ""},
    {"order_id": "x" * 65},
    {"order_id": "TEST:1"},
    {"order_id": "test:1"},
    {"order_id": "A\n17"},
    {"amount": True},
    {"amount": 0},
    {"amount": 99},
    {"amount": 200_000_001},
    {"amount": 3.0},
    {"ttl_minutes": True},
    {"ttl_minutes": 4},
    {"ttl_minutes": 43_201},
    {"ttl_minutes": 15.0},
    {"return_url": "http://my.vell-serv.xyz/pay"},
    {"return_url": "https://user:pass@my.vell-serv.xyz/pay"},
    {"return_url": "https://my.vell-serv.xyz:444/pay"},
    {"return_url": "https://my.vell-serv.xyz/pay#frag"},
    {"return_url": "https://my.vell-serv.xyz\\@evil.example/pay"},
    {"return_url": ""},
])
async def test_invalid_create_arguments_fail_before_network(bad) -> None:
    seen, handler = _ok(status=201)
    args = dict(order_id=ORDER, amount=AMOUNT, ttl_minutes=TTL, return_url=RETURN)
    args.update(bad)

    with pytest.raises(ValueError):
        await _client(handler).create(**args)  # type: ignore[arg-type]
    assert seen == []


@pytest.mark.parametrize("changes", [
    {"order_id": "another"},
    {"amount": "3.01"},
    {"currency": "USD"},
    {"test": False},
    {"id": "bad id"},
    {"expires_at": 0},
    {"status": "unknown"},
])
async def test_create_rejects_inconsistent_invoice(changes) -> None:
    _, handler = _ok(_invoice(**changes), status=201)
    with pytest.raises(ExpressError) as caught:
        await _client(handler).create(
            order_id=ORDER, amount=AMOUNT, ttl_minutes=TTL, return_url=RETURN,
        )
    assert str(caught.value) == INVALID


# --- чтение и имитация ------------------------------------------------------


async def test_get_uses_exact_path_and_returns_raw_object() -> None:
    seen, handler = _ok(_invoice(status="paid", paid_at=1800000100))
    invoice = await _client(handler).get(INVOICE_ID)
    assert invoice["status"] == "paid"
    assert invoice["paid_at"] == 1800000100
    assert str(seen[0].url) == "https://oplata.express/v1/invoices/" + INVOICE_ID
    assert seen[0].method == "GET"


@pytest.mark.parametrize("bad", ["", "../me", "EO-1/2", "EO-1?x=1", "eo-test1234", 123])
async def test_invoice_id_is_strict(bad) -> None:
    seen, handler = _ok()
    with pytest.raises(ValueError):
        await _client(handler).get(bad)  # type: ignore[arg-type]
    assert seen == []


async def test_get_rejects_wrong_invoice_id_and_mode() -> None:
    _, handler = _ok(_invoice(id="EO-OTHER"))
    with pytest.raises(ExpressError) as caught:
        await _client(handler).get(INVOICE_ID)
    assert str(caught.value) == INVALID

    _, handler = _ok(_invoice(test=False))
    with pytest.raises(ExpressError) as caught:
        await _client(handler).get(INVOICE_ID)
    assert str(caught.value) == INVALID


@pytest.mark.parametrize("result,status", [("success", "paid"), ("fail", "open")])
async def test_simulate_sends_result_and_returns_provider_object(result, status) -> None:
    seen, handler = _ok(_invoice(status=status, paid_at=1800000123 if status == "paid" else None))
    client = _client(handler)

    invoice = await client.simulate(INVOICE_ID, result)
    assert invoice["status"] == status
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == f"https://oplata.express/v1/invoices/{INVOICE_ID}/simulate"
    assert json.loads(request.content) == {"result": result}


@pytest.mark.parametrize("result", ["", "SUCCESS", "paid", True, None, {"result": "success"}])
async def test_simulate_rejects_bad_result_before_network(result) -> None:
    seen, handler = _ok()
    with pytest.raises(ValueError):
        await _client(handler).simulate(INVOICE_ID, result)  # type: ignore[arg-type]
    assert seen == []


async def test_simulate_is_test_only() -> None:
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, content=_body(_invoice(test=False)))

    client = _client(handler, test=False, token=LIVE_TOKEN)
    with pytest.raises(ExpressError) as caught:
        await client.simulate("EO-LIVE1234", "success")
    assert str(caught.value) == TEST_ONLY
    assert seen == []


async def test_simulate_expired_invoice_is_expired() -> None:
    raw = _body({"error": {"code": "invoice_expired", "message": "old", "retryable": False}})

    def handler(request):
        return httpx.Response(409, content=raw)

    with pytest.raises(ExpressError) as caught:
        await _client(handler).simulate(INVOICE_ID, "success")
    assert str(caught.value) == EXPIRED


async def test_simulate_rejects_wrong_status() -> None:
    _, handler = _ok(_invoice(status="open"))
    with pytest.raises(ExpressError) as caught:
        await _client(handler).simulate(INVOICE_ID, "success")
    assert str(caught.value) == INVALID


# --- подпись вебхука --------------------------------------------------------


BODY = _body({"id": "evt_1", "type": "invoice.paid", "test": True})
T = "1800000123"


async def test_verify_signature_accepts_provider_vector_and_client_delegates() -> None:
    sig = _signature(TOKEN, T, BODY)
    assert verify_signature(TOKEN, _header(T, sig), BODY, 1800000123) is True

    seen, handler = _ok()
    client = _client(handler)
    assert client.verify(_header(T, sig), BODY, 1800000123) is True
    assert seen == []  # проверка локальная, без сети


async def test_verify_signature_accepts_second_v1_after_key_rotation() -> None:
    old = _signature(OTHER_TOKEN, T, BODY)
    new = _signature(TOKEN, T, BODY)
    assert verify_signature(TOKEN, _header(T, old, new), BODY, int(T)) is True


@pytest.mark.parametrize("header,body,now,token", [
    (_header(T, "0" * 64), BODY, int(T), TOKEN),
    (_header(T, _signature(OTHER_TOKEN, T, BODY)), BODY, int(T), TOKEN),
    (_header(T, _signature(TOKEN, T, BODY)), BODY + b" ", int(T), TOKEN),
    (_header(T, _signature(TOKEN, T, BODY)), BODY, int(T) + 301, TOKEN),
    (_header(T, _signature(TOKEN, T, BODY)), BODY, int(T) - 301, TOKEN),
    (_header("not-digits", "0" * 64), BODY, int(T), TOKEN),
    (_header(T, "ABC"), BODY, int(T), TOKEN),
    ("t=" + T, BODY, int(T), TOKEN),
    (_header(T, _signature(TOKEN, T, BODY)) + ",v2=x", BODY, int(T), TOKEN),
    (f"t={T},t={T},v1=" + _signature(TOKEN, T, BODY), BODY, int(T), TOKEN),
    (f"v1={_signature(TOKEN, T, BODY)},t={T},", BODY, int(T), TOKEN),
    ("", BODY, int(T), TOKEN),
])
async def test_bad_signature_is_rejected(header, body, now, token) -> None:
    assert verify_signature(token, header, body, now) is False


@pytest.mark.parametrize("token,header,body,now", [
    (TOKEN, _header(T, "0" * 64), BODY, True),
    (TOKEN, _header(T, "0" * 64), BODY, float(T)),
    (TOKEN, _header(T, "0" * 64), "text", int(T)),
    ("", _header(T, "0" * 64), BODY, int(T)),
    (TOKEN, None, BODY, int(T)),  # type: ignore[arg-type]
])
async def test_signature_malformed_inputs_return_false(token, header, body, now) -> None:
    assert verify_signature(token, header, body, now) is False


async def test_signature_boundary_of_five_minutes_is_inclusive() -> None:
    sig = _signature(TOKEN, T, BODY)
    assert verify_signature(TOKEN, _header(T, sig), BODY, int(T) + 300) is True
    assert verify_signature(TOKEN, _header(T, sig), BODY, int(T) - 300) is True


# --- безопасная ссылка СБП --------------------------------------------------


async def test_safe_sbp_url_returns_only_verified_link() -> None:
    assert safe_sbp_url(_invoice()) == SBP
    assert safe_sbp_url({"pay_urls": {"sbp": SBP}, "ignored": 1}) == SBP


@pytest.mark.parametrize("url", [
    "http://oplata.express/pay/?order=1&method=sbp",
    "https://evil.example/pay/?order=1&method=sbp",
    "https://oplata.express.evil.example/pay/?order=1&method=sbp",
    "https://user@oplata.express/pay/?order=1&method=sbp",
    "https://oplata.express:8443/pay/?order=1&method=sbp",
    "https://oplata.express/other/?order=1&method=sbp",
    "https://oplata.express/pay/?order=1&method=crypto",
    "https://oplata.express/pay/?order=1",
    "https://oplata.express/pay/?method=sbp&method=sbp",
    "https://oplata.express/pay/?order=1&method=sbp#x",
    "https://oplata.express\\@evil.example/pay/?method=sbp",
    "https://oplata.express/pay/?order=1&method=sbp\r\nX: y",
    "",
])
async def test_unsafe_sbp_url_is_none(url) -> None:
    assert safe_sbp_url({"pay_urls": {"sbp": url}}) is None


@pytest.mark.parametrize("invoice", [
    {},
    None,
    [],
    {"pay_urls": None},
    {"pay_urls": {"crypto": SBP}},
    {"pay_urls": {"sbp": 42}},
])
async def test_sbp_url_without_valid_structure_is_none(invoice) -> None:
    assert safe_sbp_url(invoice) is None  # type: ignore[arg-type]
