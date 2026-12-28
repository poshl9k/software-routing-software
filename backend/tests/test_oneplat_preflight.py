"""Exercise the local read-only store probe without credentials or network."""
import httpx
import pytest
from secrets import token_hex


def probe(responses):
    from vs_master import oneplat_preflight
    paths = []
    secret = token_hex(24)

    def reply(request):
        assert request.method == 'GET' and request.url.host == '1plat.cash'
        assert request.url.scheme == 'https' and not request.url.query and not request.content
        assert request.headers['x-secret'] == secret and request.headers['x-shop'] == '111'
        paths.append(request.url.path)
        status, data = responses[len(paths) - 1]
        return httpx.Response(status, json=data, headers={'location': 'https://other.invalid'})

    result = oneplat_preflight.check('111', secret, transport=httpx.MockTransport(reply))
    assert secret not in str(result)
    return paths, result


def test_read_only_probe_discloses_only_known_methods_and_limits():
    paths, result = probe([(200, {'success': True, 'shop': {'id': 111, 'status': 1, 'balance': 400}}),
                           (200, {'success': 1, 'systems': [{'system_group': 'sbp', 'min': 100, 'max': 2000,
                                                            'other': 'private'}]})])
    assert paths == ['/api/shop/info/by-api', '/api/merchant/payments/methods/by-api']
    assert result == {'status': 'active', 'methods': [{'system_group': 'sbp', 'min': 100, 'max': 2000}]}


@pytest.mark.parametrize('status,data,reason', [
    (423, {'error': 'Merchant is not active'}, 'merchant_inactive'),
    (423, {'error': 'private'}, 'http_error'),
    (302, {}, 'http_error'),
    (200, {'success': True, 'shop': {'id': 222, 'status': 1}}, 'invalid_response'),
    (200, {'success': True, 'shop': {'id': 111, 'status': 0}}, 'verification_pending'),
    (200, {'success': True, 'shop': {'id': 111, 'status': -1}}, 'blocked'),
    (200, {'success': True, 'shop': {'id': 111, 'status': True}}, 'invalid_response'),
])
def test_probe_stops_on_failure_and_redacts_provider_response(status, data, reason):
    paths, result = probe([(status, data)])
    assert paths == ['/api/shop/info/by-api']
    assert result == {'status': reason, 'http': status, 'stage': 'shop'}


@pytest.mark.parametrize('bad', [{'system_group': 'sbp', 'min': True, 'max': 100},
                                 {'system_group': 'card', 'min': 200, 'max': 100},
                                 {'system_group': 'private', 'min': 1, 'max': 100}])
def test_invalid_method_does_not_confirm_readiness(bad):
    _, result = probe([(200, {'success': True, 'shop': {'id': 111, 'status': 1}}),
                       (200, {'success': 1, 'systems': [bad]})])
    assert result == {'status': 'invalid_response', 'stage': 'methods', 'http': 200}
