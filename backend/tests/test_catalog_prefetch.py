"""Opt-in SRS catalog prefetch: bounded, opt-in, and separate from source policy.

All transports are fake; no network and no host state are touched.
"""
from types import SimpleNamespace

from vs_router.agent import catalog_prefetch as prefetch
from vs_router.agent.rpc import AgentRPCError, RPCError
from vs_router.agent.source_schedule import SourceSchedule
from vs_router.agent.source_update_job import run as run_job

NOW = 1_000.0


def preset(tag, url='https://repo.hoaxisr.ru/rulesets/srs/a.srs'):
    return SimpleNamespace(rule_sets=(SimpleNamespace(tag=tag, url=url),))


def catalog(*names):
    return tuple(prefetch.CatalogSrsSource(
        name=name, url=f'https://repo.example/rulesets/{name}.srs') for name in names)


def declared(name, *, tunnel_fallback=False):
    # A source outside the bundled catalog (used to prove per-source policy).
    return SimpleNamespace(name=name, url=f'https://example.org/{name}',
                           format='srs', max_bytes=4096, max_records=200_000,
                           tunnel_fallback=tunnel_fallback)


def declared_catalog(name, *, url=None, format='srs', tunnel_fallback=False):
    """A declaration that matches the bundled catalog entry exactly by default."""
    return SimpleNamespace(
        name=name, url=url or f'https://repo.example/rulesets/{name}.srs',
        format=format, max_bytes=5_000_000, max_records=200_000,
        tunnel_fallback=tunnel_fallback)


class FakeClient:
    def __init__(self, history=None, marker=None, fail=(), active=None):
        self.history = list(history or [])
        self.marker = {'status': 'confirmed'} if marker is None else marker
        self.fail = set(fail)
        self.active = set() if active is None else active
        self.calls = []

    def call(self, method, params=None):
        self.calls.append((method, params))
        if method == 'status':
            return self.marker
        if method == 'source_status':
            return self.history
        if method == 'update_source':
            if params['name'] in self.fail:
                self.history.append({'name': params['name'], 'url': params['url'],
                                     'format': params['format'], 'at': NOW,
                                     'status': 'failed'})
                raise AgentRPCError(RPCError(code=-32000, message='download.transport_failed'))
            self.history.append({'name': params['name'], 'url': params['url'],
                                 'format': params['format'], 'at': NOW, 'status': 'ok'})
            self.active.add(params['name'])  # activation created the local file
            return {'status': 'ok'}
        raise AssertionError(method)


def updates(client, method='update_source'):
    return [params for called, params in client.calls if called == method]


def exists_for(client):
    return lambda name: name in client.active


def test_config_is_explicit_opt_in_with_separate_tunnel_switch():
    assert prefetch.PrefetchConfig.from_env({}).enabled is False
    tunnels_only = prefetch.PrefetchConfig.from_env({prefetch.TUNNELS_ENV: '1'})
    assert tunnels_only.enabled is False and tunnels_only.via_tunnels is False
    enabled = prefetch.PrefetchConfig.from_env({prefetch.ENABLE_ENV: 'true'})
    assert enabled.enabled and not enabled.via_tunnels
    both = prefetch.PrefetchConfig.from_env({prefetch.ENABLE_ENV: '1',
                                             prefetch.TUNNELS_ENV: 'yes'})
    assert both.enabled and both.via_tunnels
    # Operator typos must not widen work or RPC blocking.
    clamped = prefetch.PrefetchConfig.from_env({prefetch.ENABLE_ENV: '1',
                                                prefetch.BATCH_ENV: '999',
                                                prefetch.TIMEOUT_ENV: 'bad',
                                                prefetch.MAX_RETRIES_ENV: '0'})
    assert clamped.batch == prefetch.MAX_BATCH
    assert clamped.timeout == prefetch.DEFAULT_TIMEOUT
    assert clamped.max_retries == 1


def test_catalog_filters_to_public_binary_srs_with_rpc_safe_names():
    entries = (preset('ok_one'), preset('bad-name!'),
               preset('http_one', 'http://repo.example/a.srs'),
               preset('json_one', 'https://repo.example/a.json'),
               preset('ok_two', 'https://raw.githubusercontent.com/x/b.srs'))
    result = prefetch.catalog_srs_sources(entries)
    assert [source.name for source in result] == ['ok_one', 'ok_two']
    assert all(source.format == 'srs' for source in result)


def test_exact_declarations_are_eligible_but_conflicts_and_active_are_skipped():
    """Declared lists with the catalog URL/format need prefetch when unscheduled."""
    config = prefetch.PrefetchConfig(enabled=True)
    chosen = prefetch.select_missing(
        catalog=catalog('declared_ok', 'conflict', 'on_disk', 'other'),
        history=[], config=config,
        declared=[declared_catalog('declared_ok'),
                  declared_catalog('conflict', url='https://other.example/x.srs')],
        exists=lambda name: name == 'on_disk', now=NOW)
    assert [source.name for source in chosen] == ['declared_ok', 'other']


def test_history_success_does_not_replace_a_missing_active_file():
    config = prefetch.PrefetchConfig(enabled=True)
    history = [{'name': 'lost', 'url': 'https://repo.example/rulesets/lost.srs',
                'at': NOW, 'status': 'ok'}]
    assert [s.name for s in prefetch.select_missing(
        catalog=catalog('lost'), history=history, config=config,
        exists=lambda n: False, now=NOW)] == ['lost']
    assert prefetch.select_missing(catalog=catalog('lost'), history=history,
                                   config=config, exists=lambda n: True, now=NOW) == ()


def test_names_already_attempted_by_active_loop_are_not_selected_again():
    config = prefetch.PrefetchConfig(enabled=True)
    assert [s.name for s in prefetch.select_missing(
        catalog=catalog('due', 'other'), history=[], config=config,
        attempted=['due'], exists=lambda n: False, now=NOW)] == ['other']


def test_selection_backs_off_failures_and_caps_retries():
    config = prefetch.PrefetchConfig(enabled=True)
    failed = [{'name': 'flaky', 'at': NOW - 60, 'status': 'failed'}]
    assert prefetch.select_missing(catalog=catalog('flaky'), history=failed,
                                   config=config, exists=lambda n: False, now=NOW) == ()
    assert [s.name for s in prefetch.select_missing(
        catalog=catalog('flaky'), history=failed, config=config,
        exists=lambda n: False, now=NOW + 301)] == ['flaky']
    capped = prefetch.PrefetchConfig(enabled=True, max_retries=1)
    assert prefetch.select_missing(catalog=catalog('flaky'), history=failed,
                                   config=capped, exists=lambda n: False,
                                   now=NOW + 100_000) == ()


def test_disabled_job_leaves_declared_source_policy_untouched(monkeypatch):
    for name in (prefetch.ENABLE_ENV, prefetch.TUNNELS_ENV, prefetch.BATCH_ENV):
        monkeypatch.delenv(name, raising=False)
    client = FakeClient()
    count = run_job(client, SourceSchedule(), [declared('active', tunnel_fallback=True)],
                    now=NOW, catalog=catalog('catalog_one'))
    assert count == 1
    assert [params['name'] for params in updates(client)] == ['active']
    assert updates(client)[0]['via_tunnels'] is True  # per-source flag unchanged


def test_prefetch_uses_host_tunnel_switch_only_for_catalog_sets():
    config = prefetch.PrefetchConfig(enabled=True, via_tunnels=True, batch=2, timeout=7)
    client = FakeClient()
    count = run_job(client, SourceSchedule(),
                    [declared('active', tunnel_fallback=False)],
                    now=NOW, prefetch=config,
                    catalog=catalog('one', 'two', 'three'),
                    exists=exists_for(client))
    assert count == 3
    active, first, second = updates(client)
    assert active['name'] == 'active' and active['via_tunnels'] is False
    assert [first['name'], second['name']] == ['one', 'two']
    for params in (first, second):
        assert params['format'] == 'srs' and params['kind'] == 'rule_set'
        assert params['authorized'] is True and params['scheduled'] is True
        assert params['via_tunnels'] is True and params['timeout'] == 7
        assert params['url'].endswith('.srs')
    assert 'three' not in [params['name'] for params in updates(client)]


def test_due_declared_catalog_source_is_attempted_once_not_prefetched_again():
    config = prefetch.PrefetchConfig(enabled=True)
    client = FakeClient()
    # No history => the declared source is due; the active loop fetches it.
    count = run_job(client, SourceSchedule(), [declared_catalog('one')],
                    now=NOW, prefetch=config, catalog=catalog('one', 'two'),
                    exists=exists_for(client))
    assert count == 2
    assert [p['name'] for p in updates(client)] == ['one', 'two']


def test_unscheduled_exact_declaration_is_prefetched():
    """Manual/off-like schedule: declared but not due lists still get filled."""
    config = prefetch.PrefetchConfig(enabled=True, via_tunnels=True, batch=2)
    history = [{'name': 'one', 'at': NOW - 60, 'status': 'ok'}]
    schedule = SourceSchedule(mode='interval', interval_hours=168)
    client = FakeClient(history=history)
    count = run_job(client, schedule, [declared_catalog('one')], now=NOW,
                    prefetch=config, catalog=catalog('one', 'two'),
                    exists=exists_for(client))
    assert count == 2
    params = updates(client)
    assert [p['name'] for p in params] == ['one', 'two']
    assert all(p['via_tunnels'] is True for p in params)


def test_next_tick_continues_where_batch_stopped():
    config = prefetch.PrefetchConfig(enabled=True, batch=2)
    client = FakeClient()
    run_job(client, SourceSchedule(), [], now=NOW, prefetch=config,
            catalog=catalog('one', 'two', 'three'), exists=exists_for(client))
    assert [p['name'] for p in updates(client)] == ['one', 'two']
    count = run_job(client, SourceSchedule(), [], now=NOW, prefetch=config,
                    catalog=catalog('one', 'two', 'three'), exists=exists_for(client))
    assert count == 1
    assert [p['name'] for p in updates(client)][-1] == 'three'


def test_failed_prefetch_does_not_block_next_set_and_backs_off():
    config = prefetch.PrefetchConfig(enabled=True)
    client = FakeClient(fail=('one',))
    assert run_job(client, SourceSchedule(), [], now=NOW, prefetch=config,
                   catalog=catalog('one', 'two'), exists=exists_for(client)) == 1
    assert [p['name'] for p in updates(client)] == ['one', 'two']
    client.calls.clear()
    assert run_job(client, SourceSchedule(), [], now=NOW, prefetch=config,
                   catalog=catalog('one', 'two'), exists=exists_for(client)) == 0
    assert updates(client) == []


def test_pending_apply_stops_prefetch_before_any_catalog_fetch():
    config = prefetch.PrefetchConfig(enabled=True, via_tunnels=True)
    client = FakeClient(marker={'status': 'pending'})
    assert run_job(client, SourceSchedule(), [], now=NOW, prefetch=config,
                   catalog=catalog('one'), exists=lambda n: False) == 0
    assert client.calls == [('status', None)]


def test_apply_pending_between_prefetches_stops_the_batch():
    config = prefetch.PrefetchConfig(enabled=True)

    class Flip(FakeClient):
        def call(self, method, params=None):
            result = super().call(method, params)
            if method == 'update_source':
                self.marker = {'status': 'pending'}
            return result

    flip = Flip()
    assert run_job(flip, SourceSchedule(), [], now=NOW, prefetch=config,
                   catalog=catalog('one', 'two'), exists=lambda n: False) == 1
    assert [p['name'] for p in updates(flip)] == ['one']


def test_main_prefetches_even_without_a_confirmed_snapshot(monkeypatch):
    """The 'before first reference' case: no declarations yet, opt-in only."""
    import vs_router.agent.source_update_job as job

    monkeypatch.setenv(prefetch.ENABLE_ENV, '1')
    monkeypatch.setattr(job, 'create_engine', lambda url: object())
    monkeypatch.setattr(job, 'confirmed_sources', lambda db: (None, ()))
    monkeypatch.setattr(job, 'UnixSocketTransport', lambda path: object())
    client = FakeClient()
    monkeypatch.setattr(job, 'AgentClient', lambda transport: client)
    monkeypatch.setattr(prefetch, 'load_catalog', lambda: catalog('one', 'two'))
    monkeypatch.setattr(prefetch, 'active_rule_set_path',
                        lambda *a, **k: SimpleNamespace(is_file=lambda: False))

    job.main()
    assert [p['name'] for p in updates(client)] == ['one', 'two']
