"""Hourly source-update entry point. All mutations use the typed agent RPC."""
import os
import time
import logging

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from ..db import ConfigurationRow
from .catalog_prefetch import PrefetchConfig
from .catalog_prefetch import run as run_catalog_prefetch
from .daemon import SOCKET_PATH, UnixSocketTransport
from .rpc import AgentClient, AgentRPCError
from .source_schedule import SourceSchedule, is_due, state_from_history

log = logging.getLogger(__name__)


def confirmed_sources(database):
    """Read only the last confirmed snapshot; a draft never authorizes fetches."""
    with Session(database) as session:
        row = session.scalars(select(ConfigurationRow)
                              .where(ConfigurationRow.status == 'confirmed')
                              .order_by(ConfigurationRow.id.desc())).first()
        if row is None:
            return None, ()
        configuration = row.snapshot().configuration
        return SourceSchedule.from_contract(configuration.tproxy.update_schedule,
                                            timezone=os.environ.get('TZ', 'UTC')), configuration.rule_sets


def run(client, schedule, sources, *, now, prefetch: PrefetchConfig | None = None,
        catalog=None, exists=None):
    """Attempt each due source once; the agent rechecks apply state atomically.

    Opt-in catalog prefetch runs only *after* every declared/active source has
    had its turn, with its own batch/time budget, so it cannot starve the
    sources that are actually in force. It never targets a declared name.
    """
    marker = client.call('status')
    if marker and marker.get('status') not in ('confirmed', 'rolled_back'):
        return 0
    history = client.call('source_status') or []
    count = 0
    attempted: list[str] = []
    for source in sources:
        # A local list has no URL, no history and no activation to refresh: its
        # rows are part of the snapshot the engine already runs. Never send it
        # through the downloader RPC, and never spend a prefetch slot on it.
        if getattr(source, 'format', None) == 'local':
            continue
        if not is_due(schedule, now=now, state=state_from_history(history, source.name)):
            continue
        attempted.append(source.name)
        try:
            client.call('update_source', {
                'name': source.name, 'url': source.url, 'kind': 'rule_set',
                'format': source.format, 'authorized': True, 'scheduled': True,
                'max_bytes': source.max_bytes, 'max_records': source.max_records,
                'via_tunnels': bool(getattr(source, 'tunnel_fallback', False)),
            })
        except AgentRPCError as exc:
            if exc.error.message == 'agent.apply_pending':
                break
            log.warning('source update failed for %s: %s', source.name, exc.error.message)
            continue
        count += 1
    # Prefetch must not claim a local name even if a catalog tag happens to
    # match it: the inline rows are authoritative and a downloaded file with
    # that tag would be a stale copy nobody references.
    attempted.extend(source.name for source in sources
                     if getattr(source, 'format', None) == 'local')
    config = PrefetchConfig.from_env() if prefetch is None else prefetch
    if config.enabled:
        count += run_catalog_prefetch(client, config=config, now=now, history=history,
                                      catalog=catalog, exists=exists,
                                      declared=sources, attempted=attempted)
    return count


def main():
    logging.basicConfig(level=logging.INFO)
    database = create_engine(os.environ.get('VS_ROUTER_DATABASE_URL', 'sqlite:///vs-router.db'))
    schedule, sources = confirmed_sources(database)
    config = PrefetchConfig.from_env()
    # Prefetch is useful even before the first declaration: that is exactly
    # "before first reference". Without a confirmed snapshot the agent has no
    # tunnel fallback binds and a fetch simply fails closed on the direct path.
    if schedule is None and not config.enabled:
        return
    client = AgentClient(UnixSocketTransport(os.environ.get('VS_ROUTER_AGENT_SOCKET', SOCKET_PATH)))
    run(client, SourceSchedule() if schedule is None else schedule, sources,
        now=time.time(), prefetch=config)


if __name__ == '__main__':
    main()
