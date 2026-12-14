"""Audit probe; run explicitly with backend dependencies and backend/src on PYTHONPATH."""
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

from vs_master.exports import _conf_text as master_conf
from vs_portal.devices import _conf_text as portal_conf
from vs_router.secrets import encrypt_secret


@pytest.mark.parametrize('render', [master_conf, portal_conf], ids=['master', 'portal'])
@pytest.mark.parametrize('mtu', [None, 1280, 1380])
def test_wg_interface_mtu(render, mtu):
    key = Fernet.generate_key()
    device = SimpleNamespace(private_key=encrypt_secret('fixture', key),
                             allowed_ips=['192.0.2.2/32'], preshared_key=None)
    tunnel = dict(protocol='wg', public_key='fixture', endpoint='node.invalid',
                  listen_port=51820, dns_servers=['192.0.2.53'], allowed_ips=['0.0.0.0/0'])
    if mtu is not None:
        tunnel['mtu'] = mtu
    lines = render(device, tunnel, key).splitlines()
    interface = lines[lines.index('[Interface]') + 1:lines.index('[Peer]')]
    actual = [line for line in interface if line.startswith('MTU = ')]
    assert actual == ([] if mtu is None else [f'MTU = {mtu}'])
