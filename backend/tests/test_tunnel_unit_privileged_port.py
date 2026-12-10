"""A server tunnel must be able to listen on a privileged UDP port.

Observed live on a fresh Debian 13 panel (21bbf9a): a server AWG tunnel with
``listen_port: 443`` made ``vs-router-awg@awg9.service`` die with

    IPC error -98: failed to set listen_port: listen udp4 :443: bind: permission denied

because the unit granted only ``CAP_NET_ADMIN``. The apply then failed at the
wireguard phase after nftables/networkd had already landed, leaving a
half-applied host. udp/443 is a normal stealth choice for a tunnel server, so
the capability belongs to the unit, not to an operator workaround.
"""
from pathlib import Path

PACKAGING = Path(__file__).resolve().parents[1] / "packaging"
UNITS = ("vs-router-awg@.service", "vs-router-wg@.service")


def test_tunnel_units_can_bind_a_privileged_port():
    for unit in UNITS:
        text = (PACKAGING / unit).read_text(encoding="utf-8")
        assert "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE" in text, unit
        assert "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE" in text, unit


def test_tunnel_units_keep_no_new_privileges():
    for unit in UNITS:
        text = (PACKAGING / unit).read_text(encoding="utf-8")
        assert "NoNewPrivileges=yes" in text, unit
