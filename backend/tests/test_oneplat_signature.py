"""Офлайн-проверка подписанного callback 1Plat (S5c).

Секреты только синтетические. Проверяем и плоский JSON, и обёртку
{signature, signature_v2, payload: {...}}, а также отказ на всех неоднозначных
и опасных значениях. Подпись — HMAC-SHA256 hex по JSON.stringify(payload)
без обоих полей подписи, в исходном порядке ключей; MD5 не принимается.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import FrozenInstanceError

import pytest

from vs_master.oneplat_signature import Payment, verify

# Только синтетический ключ.
SECRET = hashlib.sha256(b"oneplat-synthetic-test-key-only").digest()

GUID = "123e4567-e89b-12d3-a456-426614174000"
REF = "0123456789abcdef0123456789abcdef"


def _js(value: object) -> bytes:
    """Компактная serialisation, совпадающая с JSON.stringify на наших данных."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _signed(payload: dict, secret: bytes = SECRET) -> str:
    return hmac.new(secret, _js(payload), hashlib.sha256).hexdigest()


def _data(**overrides: object) -> dict:
    payload = {
        "payment_id": "123",
        "guid": GUID,
        "merchant_id": REF,
        "user_id": "1111",
        "status": 0,
        "amount": 100,
        "amount_to_pay": 100,
        "amount_to_shop": 85.5,
        "expired": "2026-12-31T00:00:00Z",
        "currency": "RUB",
    }
    payload.update(overrides)
    return payload


def _flat(**overrides: object) -> bytes:
    payload = _data(**overrides)
    body = {"signature": _signed(payload), "signature_v2": "f" * 32, **payload}
    return _js(body)


def _wrapped(**overrides: object) -> bytes:
    payload = _data(**overrides)
    body = {"signature": _signed(payload), "signature_v2": "f" * 32, "payload": payload}
    return _js(body)


def _replace(raw: bytes, old: bytes, new: bytes) -> bytes:
    assert old in raw, (old, raw)
    return raw.replace(old, new, 1)


# --- позитивные пути --------------------------------------------------------


def test_flat_callback_yields_frozen_payment_with_rubles() -> None:
    payment = verify(_flat(), SECRET)

    assert isinstance(payment, Payment)
    assert payment == Payment(
        ref=REF,
        payment_id="123",
        guid=GUID,
        account_id=1111,
        amount=100,
        status=0,
    )
    # 100 рублей в wire — не 100 копеек, и комиссия в цену не попала.
    assert payment.amount == 100
    with pytest.raises(FrozenInstanceError):
        payment.amount = 1  # type: ignore[misc]


def test_wrapped_callback_is_verified_identically() -> None:
    assert verify(_wrapped(), SECRET) == verify(_flat(), SECRET)


def test_node_crypto_hmac_vector() -> None:
    # Node.js crypto.createHmac('sha256', SECRET).update(JSON.stringify(payload)).digest('hex')
    value = 'd1939ba3f8445acfcd161810b561f0b417150ffe37e2192c31af7eaba674a888'
    body = dict(signature=value, **_data(status=1))
    assert verify(_js(body), SECRET).status == 1


def test_integer_ids_are_normalized_to_contract_types() -> None:
    payment = verify(_flat(payment_id=987, user_id=42), SECRET)
    assert payment.payment_id == "987"
    assert payment.account_id == 42


def test_commission_fraction_is_accepted_but_never_used_as_price() -> None:
    payment = verify(_flat(amount_to_shop=85.125), SECRET)
    assert payment.amount == 100


def test_status_bounds_are_inclusive() -> None:
    for status in (-2, -1, 0, 1, 2):
        assert verify(_flat(status=status), SECRET).status == status


def test_optional_currency_rub_is_accepted() -> None:
    assert verify(_flat(currency="RUB"), SECRET).amount == 100


# --- подпись ---------------------------------------------------------------


def test_bad_signature_is_rejected() -> None:
    raw = _replace(_flat(), b'"signature":"', b'"signature":"0')
    with pytest.raises(ValueError):
        verify(raw, SECRET)


def test_missing_hmac_is_rejected() -> None:
    body = json.loads(_flat())
    body.pop("signature")
    with pytest.raises(ValueError):
        verify(_js(body), SECRET)


def test_md5_only_is_rejected() -> None:
    """signature_v2 does not authenticate status and cannot replace signature."""
    body = json.loads(_flat())
    body.pop("signature")
    body["signature_v2"] = hashlib.md5(_js(_data()), usedforsecurity=False).hexdigest()
    with pytest.raises(ValueError):
        verify(_js(body), SECRET)


def test_reversed_signature_fields_are_rejected() -> None:
    body = json.loads(_flat())
    body['signature'], body['signature_v2'] = body['signature_v2'], body['signature']
    with pytest.raises(ValueError):
        verify(_js(body), SECRET)


@pytest.mark.parametrize('bad', [{'status': True}, {'user_id': False}, {'amount': 100.5},
                                  {'amount': '100'}, {'currency': 'USD'}, {'status': 3},
                                  {'amount_to_shop': -1}, {'merchant_id': 'bad'}, {'guid': 'bad'}])
def test_valid_hmac_does_not_replace_validation(bad):
    with pytest.raises(ValueError):
        verify(_flat(**bad), SECRET)


def test_wrong_secret_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify(_flat(), b"another-synthetic-key")


def test_tampered_status_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify(_replace(_flat(), b'"status":0', b'"status":1'), SECRET)


def test_wrapped_payload_outside_keys_are_rejected() -> None:
    raw = _replace(_wrapped(), b'"payload":{', b'"status":0,"payload":{')
    with pytest.raises(ValueError):
        verify(raw, SECRET)


# --- жёсткий разбор --------------------------------------------------------


def test_duplicate_keys_are_rejected() -> None:
    with pytest.raises(ValueError):
        verify(_replace(_flat(), b'"status":0', b'"status":0,"status":0'), SECRET)


def test_nan_and_overflow_are_rejected() -> None:
    with pytest.raises(ValueError):
        verify(_replace(_flat(), b'"amount":100', b'"amount":NaN'), SECRET)
    with pytest.raises(ValueError):
        verify(_replace(_flat(), b'"amount":100', b'"amount":1e999'), SECRET)


def test_bool_cannot_mask_integer_fields() -> None:
    for old, new in (
        (b'"status":0', b'"status":true'),
        (b'"amount":100', b'"amount":true'),
        (b'"user_id":"1111"', b'"user_id":true'),
    ):
        with pytest.raises(ValueError):
            verify(_replace(_flat(), old, new), SECRET)


def test_non_numeric_ids_are_rejected() -> None:
    for old, new in (
        (b'"payment_id":"123"', b'"payment_id":"12a"'),
        (b'"payment_id":"123"', b'"payment_id":"0"'),
        (b'"payment_id":"123"', b'"payment_id":"-5"'),
        (b'"user_id":"1111"', b'"user_id":"1.5"'),
        (b'"user_id":"1111"', b'"user_id":0'),
    ):
        with pytest.raises(ValueError):
            verify(_replace(_flat(), old, new), SECRET)


def test_bad_or_huge_amounts_are_rejected() -> None:
    for old, new in (
        (b'"amount":100', b'"amount":100.5'),
        (b'"amount":100', b'"amount":1000000000000000000'),
        (b'"amount":100', b'"amount":"100"'),
    ):
        with pytest.raises(ValueError):
            verify(_replace(_flat(), old, new), SECRET)


def test_bad_ref_guid_and_status_are_rejected() -> None:
    for old, new in (
        (b'"merchant_id":"' + REF.encode() + b'"', b'"merchant_id":"' + REF.upper().encode() + b'"'),
        (b'"merchant_id":"' + REF.encode() + b'"', b'"merchant_id":"abc"'),
        (b'"guid":"' + GUID.encode() + b'"', b'"guid":"' + GUID.upper().encode() + b'"'),
        (b'"guid":"' + GUID.encode() + b'"', b'"guid":"123e4567e89b12d3a456426614174000"'),
        (b'"status":0', b'"status":3'),
    ):
        with pytest.raises(ValueError):
            verify(_replace(_flat(), old, new), SECRET)


def test_wrong_currency_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify(_replace(_flat(), b'"currency":"RUB"', b'"currency":"USD"'), SECRET)


def test_errors_are_valueerror_without_leaking_data() -> None:
    for args in ((b"not json", SECRET), (_flat(), SECRET + b"-wrong"), ("text", SECRET)):
        with pytest.raises(ValueError) as caught:
            verify(*args)  # type: ignore[arg-type]
        message = str(caught.value)
        assert SECRET.hex() not in message
        assert SECRET not in message.encode("utf-8")
        assert "123" not in message
        assert REF not in message
