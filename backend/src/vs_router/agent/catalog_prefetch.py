"""Opt-in prefetch of bundled SRS catalog sets for the periodic source job.

Why this exists
---------------
A new draft can reference any of the ~80 binary sets in the bundled public
catalog. Apply materializes only *referenced* sets and fails closed when a
referenced set has no local file, so a never-fetched set blocks an otherwise
valid apply. This module fills that gap **before** the first reference: the
existing hourly source-update service also walks the catalog and fetches a
small, bounded batch of sets that have no active file. A successful history
record never substitutes for a missing file — disk loss must be repaired.

It is a pure client of the existing typed ``update_source`` RPC:

* no daemon edits, no new RPC method, no shell and no network in the web
  process — the agent keeps its SSRF/TLS/format/engine checks and atomic
  activation;
* URLs come only from the bundled catalog data, never from user input;
* the default path and every per-source ``tunnel_fallback`` decision elsewhere
  are untouched. Tunnel fallback is enabled **only** for prefetch, and only by
  an explicit host environment variable (see ``TUNNELS_ENV``);
* work is bounded per tick (batch, timeout, one attempt per source, exponential
  retry backoff and a retry cap), so a full catalog cannot monopolize the
  agent's serial RPC dispatch or crowd out declared/active sources.

The job is opt-in: without ``VS_ROUTER_CATALOG_PREFETCH=1`` nothing here runs.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from ..ruleset_paths import active_rule_set_path, rule_set_kind
from .presets import load_catalog
from .rpc import AgentRPCError
from .source_schedule import SourceSchedule, backoff_delay_seconds, state_from_history

log = logging.getLogger(__name__)

ENABLE_ENV = 'VS_ROUTER_CATALOG_PREFETCH'
TUNNELS_ENV = 'VS_ROUTER_CATALOG_PREFETCH_VIA_TUNNELS'
BATCH_ENV = 'VS_ROUTER_CATALOG_PREFETCH_BATCH'
TIMEOUT_ENV = 'VS_ROUTER_CATALOG_PREFETCH_TIMEOUT'
MAX_RETRIES_ENV = 'VS_ROUTER_CATALOG_PREFETCH_MAX_RETRIES'

DEFAULT_BATCH = 4
MAX_BATCH = 8
DEFAULT_TIMEOUT = 5              # seconds per bind attempt; RPC allows 1..120
MAX_TIMEOUT = 20
DEFAULT_MAX_RETRIES = 5
MAX_RETRIES = 50

# Only these values are valid RPC source names (mirrors rpc.UpdateSourceParams
# and schema.EngineTag). Catalog tags outside this set cannot be declared in a
# draft either, so they are skipped rather than sent to a failing RPC.
_NAME = re.compile(r'^[a-zA-Z][a-zA-Z0-9_-]{0,30}$')

# Retry policy for a failed prefetch: 5 min, 10 min, 20 min ... capped at 24 h.
# No jitter here: the timer itself already spreads host fleet starts.
RETRY_SCHEDULE = SourceSchedule(mode='interval', interval_hours=1, timezone='UTC',
                                jitter_seconds=0, backoff_base_seconds=300,
                                backoff_max_seconds=86_400)


def _flag(value: str | None) -> bool:
    return str(value or '').strip().lower() in ('1', 'true', 'yes', 'on')


def _bounded_int(value: str | None, default: int, low: int, high: int) -> int:
    """Clamp operator tuning; a typo must never widen work or blocking."""
    try:
        return min(max(int(str(value).strip()), low), high)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class PrefetchConfig:
    """Host opt-in and bounded-work knobs, read once per timer tick."""

    enabled: bool = False
    via_tunnels: bool = False
    batch: int = DEFAULT_BATCH
    timeout: int = DEFAULT_TIMEOUT
    max_retries: int = DEFAULT_MAX_RETRIES

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> 'PrefetchConfig':
        source = os.environ if env is None else env
        enabled = _flag(source.get(ENABLE_ENV))
        return cls(
            enabled=enabled,
            # Tunnel fallback is a *separate* explicit opt-in and applies only
            # to prefetch; declared sources keep their own flag in daemon.py.
            via_tunnels=enabled and _flag(source.get(TUNNELS_ENV)),
            batch=_bounded_int(source.get(BATCH_ENV), DEFAULT_BATCH, 1, MAX_BATCH),
            timeout=_bounded_int(source.get(TIMEOUT_ENV), DEFAULT_TIMEOUT, 1, MAX_TIMEOUT),
            max_retries=_bounded_int(source.get(MAX_RETRIES_ENV), DEFAULT_MAX_RETRIES,
                                     1, MAX_RETRIES),
        )


@dataclass(frozen=True)
class CatalogSrsSource:
    """One prefetch target: a name/URL pair taken verbatim from the catalog."""

    name: str
    url: str
    format: str = 'srs'


def catalog_srs_sources(catalog: Sequence | None = None) -> tuple[CatalogSrsSource, ...]:
    """All catalog entries that are public, binary ``.srs`` and RPC-addressable.

    A catalog tag that is not a valid source name is skipped: it cannot be
    declared in a draft either. Unknown suffixes are skipped (not guessed) so a
    future catalog addition cannot turn prefetch into a text-format fetch.
    """
    result = []
    for preset in (load_catalog() if catalog is None else catalog):
        entries = (preset.rule_sets if not isinstance(preset, CatalogSrsSource)
                   else (preset,))
        for entry in entries:
            if isinstance(entry, CatalogSrsSource):
                url, tag = entry.url, entry.name
            else:
                url, tag = entry.url, entry.tag
            if not url.lower().startswith('https://'):
                continue
            if not urlsplit(url).path.lower().endswith('.srs'):
                continue
            if not _NAME.fullmatch(tag):
                log.debug('catalog prefetch skips invalid tag %s', tag)
                continue
            if any(entry.name == tag for entry in result):
                continue
            result.append(CatalogSrsSource(name=tag, url=url))
    return tuple(result)


def _conflicting_declared(declared: Iterable, catalog_by_name: dict) -> set[str]:
    """Names whose declaration disagrees with the bundled catalog entry.

    An exact (name, url, format) match is *not* a conflict: on hosts whose
    schedule is manual/off the active loop will never fetch those lists, so
    prefetch must be allowed to materialize them. A different URL or format is
    a conflict — fetching the catalog payload under that name would put the
    wrong bytes in the apply path.
    """
    conflicts: set[str] = set()
    for item in declared:
        if isinstance(item, str):
            name = item
            if name in catalog_by_name:
                conflicts.add(name)
            continue
        name = getattr(item, 'name', None)
        if not isinstance(name, str):
            continue
        if getattr(item, 'format', None) == 'local':
            # A local list owns its tag outright: it has no URL to compare and
            # its inline rows are the only authoritative content for the tag.
            conflicts.add(name)
            continue
        entry = catalog_by_name.get(name)
        if entry is None:
            continue
        if (getattr(item, 'url', None) != entry.url
                or getattr(item, 'format', None) != entry.format):
            conflicts.add(name)
    return conflicts


def select_missing(*, catalog: Iterable[CatalogSrsSource], history: list[dict],
                   config: PrefetchConfig, declared: Iterable = (),
                   attempted: Iterable[str] = (),
                   exists: Callable[[str], bool] | None = None,
                   now: float) -> tuple[CatalogSrsSource, ...]:
    """Pick at most ``config.batch`` missing, eligible catalog sets.

    Skipped: names with a conflicting declaration, names already attempted by
    the active loop in this tick (no two fetches of a due source), sets with an
    active file, sets whose consecutive failures reached the cap, and sets
    still inside their exponential backoff. A past successful history entry
    does *not* replace an active file: a set whose file is gone is missing and
    must be fetched again. Catalog order is stable, so successive ticks walk
    the whole catalog instead of hammering the same entry.
    """
    if not config.enabled:
        return ()
    targets = tuple(catalog)
    conflicts = _conflicting_declared(declared, {s.name: s for s in targets})
    skip = conflicts | set(attempted)
    active_exists = (lambda name: active_rule_set_path(
        name, rule_set_kind('srs')).is_file()) if exists is None else exists
    selected: list[CatalogSrsSource] = []
    for source in targets:
        if source.name in skip or active_exists(source.name):
            continue
        state = state_from_history(history, source.name)
        if state.consecutive_failures >= config.max_retries:
            continue
        if state.consecutive_failures and state.last_attempt is not None:
            delay = backoff_delay_seconds(RETRY_SCHEDULE, state.consecutive_failures)
            if now < state.last_attempt + delay:
                continue
        selected.append(source)
        if len(selected) >= config.batch:
            break
    return tuple(selected)


def update_params(source: CatalogSrsSource, config: PrefetchConfig) -> dict:
    """Typed RPC payload. Only catalog data and bounded knobs cross the wire."""
    return {
        'name': source.name, 'url': source.url, 'kind': 'rule_set',
        'format': source.format, 'authorized': True, 'scheduled': True,
        'max_bytes': 5_000_000, 'max_records': 200_000,
        'timeout': config.timeout, 'via_tunnels': config.via_tunnels,
    }


def run(client, *, config: PrefetchConfig, now: float,
        history: list[dict] | None = None, catalog: Sequence | None = None,
        declared: Iterable = (), attempted: Iterable[str] = (),
        exists: Callable[[str], bool] | None = None) -> int:
    """Fetch a bounded batch of missing catalog sets; return success count.

    ``history`` is the snapshot already read by the active-source loop, so
    prefetch adds no extra ``source_status`` round trip. ``attempted`` carries
    the names that loop already fetched this tick, so a due source is never
    attempted twice. ``scheduled=True`` makes the agent recheck apply state
    atomically before each fetch; the cheap status pre-check keeps a fresh
    apply from waiting behind a queued prefetch call.
    """
    if not config.enabled:
        return 0
    if history is not None:
        records = history
    else:
        records = client.call('source_status') or []
    targets = select_missing(catalog=catalog_srs_sources(catalog), history=records,
                             config=config, declared=declared, attempted=attempted,
                             exists=exists, now=now)
    count = 0
    for target in targets:
        marker = client.call('status')
        if marker and marker.get('status') not in ('confirmed', 'rolled_back'):
            break
        try:
            client.call('update_source', update_params(target, config))
        except AgentRPCError as exc:
            if exc.error.message == 'agent.apply_pending':
                break
            log.warning('catalog prefetch failed for %s: %s',
                        target.name, exc.error.message)
            continue
        count += 1
    return count
