"""Run master telemetry, expiry, and durable device-op retries off the web loop."""
import asyncio
import logging

from . import express
from .models import make_engine
from .worker import process_pending
from .mail import process_email_outbox
from .support_delivery import process_support_deliveries

logger = logging.getLogger(__name__)


async def serve(engine, interval=45, sleep=asyncio.sleep, express_state=None):
    while True:
        try:
            await asyncio.to_thread(process_pending, engine)
        except Exception as exc:
            # Bridge failures can contain URLs or credentials; log only the type.
            logger.error('Master worker pass failed (%s)', type(exc).__name__)
        try:
            await asyncio.to_thread(process_email_outbox, engine)
        except Exception as exc:
            logger.error('Master mail pass failed (%s)', type(exc).__name__)
        try:
            await asyncio.to_thread(process_support_deliveries, engine)
        except Exception as exc:
            logger.error('Master support delivery pass failed (%s)', type(exc).__name__)
        if express_state is not None:
            try:
                await express.reconcile_once(express_state)
            except Exception as exc:
                logger.error('Master Express reconciliation pass failed (%s)', type(exc).__name__)
        await sleep(interval)


def main():
    engine = make_engine()
    try:
        asyncio.run(serve(engine))
    finally:
        engine.dispose()


if __name__ == '__main__':
    main()
