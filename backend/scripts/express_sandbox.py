"""Изолированный тестовый цикл ExpressOplata: fail → success → GET.

Токен подаётся только через getpass и только тестовый (``eo_test_…``):
ни аргументов, ни переменных окружения, ни файлов, ни вывода значения.
Реального вызова нет, пока явно не запущен ``main()``; режим ``--selfcheck``
прогоняет тот же цикл на httpx.MockTransport без сети и без токена.

Никаких подписок, БД, балансов и денег: скрипт только выставляет тестовый
счёт и проверяет, что симуляции меняют его статус предсказуемо.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import hmac
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import httpx  # noqa: E402

from vs_master.express_client import (  # noqa: E402
    ExpressClient,
    ExpressError,
    safe_sbp_url,
)

AMOUNT_KOPECKS = 100_000           # 1000.00 ₽: синтетика, не тариф проекта
TTL_MINUTES = 10                   # минимум провайдера — 5 минут
RETURN_URL = "https://my.vell-serv.xyz/portal/billing"  # постоянный, без id
MAX_SKEW = 300
_TEST_TOKEN = "eo_test_selfcheck_synthetic"


class SandboxError(Exception):
    """Безопасная ошибка стенда: фиксированная строка без деталей."""


def build_client(token: str, *, transport: httpx.AsyncBaseTransport | None = None) -> ExpressClient:
    """Только тестовый токен; transporting задаётся явно для локальных проверок."""
    if not isinstance(token, str) or not token.startswith("eo_test_"):
        raise SandboxError("sandbox.test_token_required")
    return ExpressClient(token, test=True, transport=transport)


def _signature(token: str, t: str, body: bytes) -> str:
    key = hashlib.sha256(token.encode("utf-8")).digest()
    return hmac.new(key, t.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


async def run_cycle(
    token: str,
    client: ExpressClient,
    *,
    order_id: str | None = None,
    amount_kopecks: int = AMOUNT_KOPECKS,
    ttl_minutes: int = TTL_MINUTES,
    return_url: str = RETURN_URL,
) -> dict[str, Any]:
    """Один полный тестовый цикл; наружу — только безопасные скаляры."""
    if not client.test:
        raise SandboxError("sandbox.test_mode_required")
    if not isinstance(token, str) or not token.startswith("eo_test_"):
        raise SandboxError("sandbox.test_token_required")
    order = order_id or f"eo-sandbox-{uuid.uuid4().hex[:16]}"

    project = await client.me()
    if project.get("test") is not True:
        raise SandboxError("sandbox.project_mode_mismatch")
    if project.get("status") not in ("draft", "moderation", "active"):
        raise SandboxError("sandbox.project_status_unexpected")
    # Без адреса вебхука оплата не создаёт события — симуляция бессмысленна.
    if project.get("webhook_enabled") is not True:
        raise SandboxError("sandbox.webhook_required")

    invoice = await client.create(
        order_id=order, amount=amount_kopecks, ttl_minutes=ttl_minutes,
        return_url=return_url,
    )
    invoice_id = invoice["id"]
    if invoice.get("status") != "open":
        raise SandboxError("sandbox.invoice_not_open")
    if not isinstance(invoice.get("expires_at"), int) or invoice["expires_at"] <= time.time():
        raise SandboxError("sandbox.invoice_expired")
    has_sbp = safe_sbp_url(invoice) is not None  # сам URL в вывод не попадает

    failed = await client.simulate(invoice_id, "fail")
    if failed.get("status") != "open" or "payment_method" in failed:
        raise SandboxError("sandbox.fail_status_mismatch")

    paid = await client.simulate(invoice_id, "success")
    if paid.get("status") != "paid" or paid.get("test") is not True:
        raise SandboxError("sandbox.success_status_mismatch")
    if not isinstance(paid.get("paid_at"), int):
        raise SandboxError("sandbox.paid_at_missing")

    checked = await client.get(invoice_id)
    if checked.get("status") != "paid" or checked.get("id") != invoice_id:
        raise SandboxError("sandbox.get_status_mismatch")

    # Подпись проверяется локально тем же ключом тестового токена; ничего
    # из подписи, тела и токена не печатается.
    now = int(time.time())
    body = json.dumps({
        "id": "evt_sandbox", "type": "invoice.paid", "created": now,
        "test": True, "data": {"id": invoice_id, "status": "paid"},
    }, separators=(",", ":")).encode("utf-8")
    t = str(now)
    header = "t=" + t + ",v1=" + _signature(token, t, body)
    if not client.verify(header, body, now) or client.verify(header, body + b" ", now):
        raise SandboxError("sandbox.signature_check_failed")

    print("проект: тестовый, вебхук включён")
    print(f"счёт: {invoice_id}, статус create={invoice['status']}, СБП-ссылка проверена={has_sbp}")
    print(f"fail: {failed['status']} (без события), success: {paid['status']}, GET: {checked['status']}")
    print("подпись вебхука: локальная проверка пройдена")
    print("тест=true: подписка не выдаётся, баланс и реальные деньги не затрагиваются")
    return {
        "project_test": project["test"],
        "invoice_id": invoice_id,
        "create_status": invoice["status"],
        "fail_status": failed["status"],
        "success_status": paid["status"],
        "get_status": checked["status"],
        "has_sbp": has_sbp,
        "signature_ok": True,
    }


async def _selfcheck() -> None:
    """Тот же цикл на MockTransport: без сети, без getpass и без реального ключа."""
    state: dict[str, Any] = {}
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        path = request.url.path
        if path == "/v1/me":
            return httpx.Response(200, json={
                "id": "prj_selfcheck", "status": "active", "test": True,
                "webhook_enabled": True,
            })
        if path == "/v1/invoices" and request.method == "POST":
            payload = json.loads(request.content)
            state.update({
                "id": "EO-TEST1234", "order_id": payload["order_id"],
                "amount": payload["amount"], "status": "open", "test": True,
                "expires_at": int(time.time()) + payload["ttl_minutes"] * 60,
                "paid_at": None,
                "pay_urls": {
                    "sbp": "https://oplata.express/pay/?order=Zk3abc&method=sbp",
                },
            })
            return httpx.Response(201, json=dict(state))
        if path.startswith("/v1/invoices/") and request.method == "POST":
            result = json.loads(request.content)["result"]
            state["status"] = "paid" if result == "success" else "open"
            if result == "success":
                state["paid_at"] = int(time.time())
                state["payment_method"] = "sbp"
            return httpx.Response(200, json=dict(state))
        if path.startswith("/v1/invoices/") and request.method == "GET":
            return httpx.Response(200, json=dict(state))
        return httpx.Response(404, json={"error": {"code": "not_found"}})

    client = build_client(_TEST_TOKEN, transport=httpx.MockTransport(handler))
    result = await run_cycle(_TEST_TOKEN, client)
    assert result == {
        "project_test": True,
        "invoice_id": "EO-TEST1234",
        "create_status": "open",
        "fail_status": "open",
        "success_status": "paid",
        "get_status": "paid",
        "has_sbp": True,  # заглушка отдаёт проверенную ссылку oplata.express
        "signature_ok": True,
    }
    assert len(calls) == 5
    assert all(r.headers.get("Authorization") == "Bearer " + _TEST_TOKEN for r in calls)
    print("selfcheck OK: 5 запросов, fail → open, success → paid, GET → paid, без сети")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selfcheck", action="store_true",
        help="локальный цикл на MockTransport: без сети и без токена",
    )
    args = parser.parse_args()
    if args.selfcheck:
        asyncio.run(_selfcheck())
        return 0

    token = getpass.getpass("Тестовый токен ExpressOplata (eo_test_…): ")
    try:
        client = build_client(token)
        asyncio.run(run_cycle(token, client))
    except (SandboxError, ExpressError) as exc:
        print("ошибка стенда: " + str(exc))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
