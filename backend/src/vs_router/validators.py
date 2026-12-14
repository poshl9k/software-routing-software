"""Domain validation; errors are stable codes suitable for UI localization.

DNS/routing domain intersection is case-insensitive: suffixes overlap when their
label-boundary subtrees overlap, and an exact name overlaps a DNS suffix only
when it belongs to that subtree (a leading suffix dot excludes the apex).
"""
from ipaddress import ip_address, ip_interface, ip_network
from typing import NoReturn
import re
import warnings


def fail(code) -> NoReturn:
    raise ValueError(code)


_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def port_range(value):
    if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", value):
        fail("port.invalid")
    parts = value.split("-")
    start, end = int(parts[0]), int(parts[-1])
    if not 1 <= start <= end <= 65535:
        fail("port.invalid")
    return start, end


def address(value):
    if "-" in value:
        a, b = map(ip_address, value.split("-"))
        if a.version != b.version or int(a) > int(b):
            fail("address.invalid_range")
        return a.version
    return ip_network(value).version


def expand_aliases(aliases):
    by_name = {a.name: a for a in aliases}
    if len(by_name) != len(aliases):
        fail("alias.duplicate")
    expanded, visiting = {}, set()

    def visit(name):
        if name in visiting:
            fail("alias.cycle")
        if name in expanded:
            return expanded[name]
        if name not in by_name:
            fail("alias.missing")
        visiting.add(name)
        alias = by_name[name]
        values = list(alias.elements)
        for value in values:
            if alias.type == "address":
                address(value)
            else:
                protocol, sep, ports = value.partition("/")
                if not sep or protocol not in ("tcp", "udp"):
                    fail("alias.port_protocol")
                port_range(ports)
        for child in alias.includes:
            if child not in by_name:
                fail("alias.missing")
            if by_name[child].type != alias.type:
                fail("alias.incompatible_type")
            values.extend(visit(child))
            if len(values) > 100000:
                fail("alias.too_large")
        if len(values) > 100000:
            fail("alias.too_large")
        if len(values) > 10000:
            warnings.warn("alias.large", UserWarning, stacklevel=2)
        visiting.remove(name)
        expanded[name] = tuple(dict.fromkeys(values))
        return expanded[name]

    for name in by_name:
        visit(name)
    return expanded


def routing_group_key(rule):
    """The group a rule belongs to: one segment, one device, one inbound, or the server."""
    if rule.subject.kind == "interface":
        return ("interface", rule.subject.interface or "")
    if rule.subject.kind == "device":
        return ("device", rule.subject.subscriber or "", rule.subject.peer or "")
    if rule.subject.kind == "inbound":
        return ("inbound", rule.subject.inbound or "")
    return ("server",)


def ordered_routing_rules(configuration):
    """Keep each group's rules contiguous, in the order the operator sees.

    Segments follow ``interfaces[]``; device groups keep their own order; the
    catch-all "server" group goes last because its rules carry no source
    matcher and would shadow every group after them. Within a group the
    operator's order is untouched — first match wins. In particular a broad
    RU/RF rule placed first really does intercept before an explicit domain
    rule placed later; do not "helpfully" reorder by specificity.
    """
    buckets, order = {}, []
    for rule in configuration.routing_rules:
        key = routing_group_key(rule)
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(rule)
    names = [item.name for item in configuration.interfaces]

    def rank(key):
        if key[0] == "interface":
            position = names.index(key[1]) if key[1] in names else len(names)
            return (0, position, key[1])
        if key[0] in ("device", "inbound"):
            # Device and inbound groups both carry a real matcher; the plain
            # "server" group does not, so it always stays last.
            return (1 if key[0] == "device" else 2, 0, "")
        return (3, 0, "")

    return tuple(rule for key in sorted(order, key=rank) for rule in buckets[key])


def validate_configuration(c):
    expand_aliases(c.aliases)
    aliases = {a.name: a for a in c.aliases}
    interfaces = {i.name: i for i in c.interfaces}
    if len(interfaces) != len(c.interfaces):
        fail("interface.duplicate")
    for route in c.static_routes:
        if route.interface not in interfaces:
            fail("route.interface")
        # Unassigned links remain fail-closed: networkd deliberately ignores
        # addresses and L2 attachments there, so never accept an active route.
        if route.enabled and interfaces[route.interface].zone is None:
            fail("route.interface_unassigned")
        try:
            destination = ip_network(route.destination, strict=True)
        except ValueError:
            fail("route.destination")
        if route.gateway is not None:
            try:
                gateway = ip_address(route.gateway)
            except ValueError:
                fail("route.gateway")
            if gateway.version != destination.version:
                fail("route.gateway_family")
    ingress = c.tproxy.ingress_interfaces
    if len({r.name for r in c.tproxy.rules}) != len(c.tproxy.rules):
        fail("tproxy.duplicate_rule")
    if len(set(ingress)) != len(ingress) or any(
        name not in interfaces or interfaces[name].zone in (None, "wan")
        for name in ingress
    ):
        fail("tproxy.ingress_interface")
    # Capture still needs an explicit ingress. Product routing rules rendered by
    # sing-box are also a real policy; requiring a dummy legacy rule would make
    # the routing master unable to activate its own rules on a router host.
    if c.tproxy.enabled and (not ingress or not (c.tproxy.rules or c.routing_rules)):
        fail("tproxy.enabled_incomplete")
    # A routing rule may only target an outbound that the generator actually
    # renders: a declared proxy outbound/group tag, and only while the proxies
    # section is enabled (otherwise it is not emitted).
    outbound_tags = ({o.tag for o in c.proxies.outbounds} | {g.tag for g in c.proxies.groups}
                     if c.proxies.enabled else set())
    if any(r.action == "route" and r.outbound not in outbound_tags for r in c.tproxy.rules):
        fail("tproxy.outbound_unavailable")
    # TProxy final action: a named route target must exist in the rendered
    # outbound set; setting it while final is not "route" is meaningless.
    final = c.tproxy.final
    if final == "route":
        if not c.tproxy.final_outbound:
            fail("tproxy.final_outbound_required")
        if c.tproxy.final_outbound not in outbound_tags:
            fail("tproxy.final_outbound_unavailable")
    elif c.tproxy.final_outbound is not None:
        fail("tproxy.final_outbound_unexpected")
    rule_set_names = {s.name for s in c.rule_sets}
    if any(name not in rule_set_names for rule in c.tproxy.rules
           for part in (rule, *rule.logical_rules) for name in part.rule_sets):
        fail("tproxy.ruleset_unavailable")
    # Product routing rules reference the same declared sources (ADR-0031).
    # Line-oriented sources are materialized by the agent into a local sing-box
    # rule-set before apply; `local` rows are rendered inline from the
    # snapshot by the generator. Both are valid references — neither reaches
    # the downloader, so neither adds a network dependency to apply.
    engine_formats = {s.name: s.format for s in c.rule_sets}
    usable_formats = ('srs', 'json', 'text-domain', 'text-cidr', 'geosite',
                      'geoip', 'local')
    groups = {group.name: group for group in c.rule_groups}
    if len(groups) != len(c.rule_groups):
        fail('routing.rule_group_duplicate')
    for group in c.rule_groups:
        if not group.sources:
            fail('routing.rule_group_empty')
        for name in group.sources:
            if name not in rule_set_names:
                fail('routing.rule_group_source_unavailable')
            if engine_formats[name] not in usable_formats:
                fail('routing.rule_group_source_format')
    for rule in c.routing_rules:
        for name in rule.rule_groups:
            if name not in groups:
                fail('routing.rule_group_unavailable')
        # A group is expanded into the same rule_set matcher, so its members
        # must pass exactly the same declaration/format gate as direct tags.
        for name in (*rule.rule_sets,
                     *(source for group in rule.rule_groups for source in groups[group].sources)):
            if name not in rule_set_names:
                fail('routing.ruleset_unavailable')
            if engine_formats[name] not in usable_formats:
                fail('routing.ruleset_format')
    # A segment whose capture is off keeps its rules as staged policy: the
    # engine never receives that ingress, so nothing routes, and the segments
    # page says so. Refusing it here would make multi-segment staging
    # impossible (turning capture on for one segment while another still
    # waits) and would reject a document the operator can explain.
    zones = {i.zone for i in c.interfaces if i.zone}
    members = {m for i in c.interfaces for m in i.members}
    # A parent link that carries an assigned VLAN is a trunk: it must not also run
    # its own DHCP client (two clients on one port).
    stacked_parents = {i.parent for i in c.interfaces
                       if i.type in ("vlan", "virtualip", "virtualmac") and i.zone and i.parent}
    # networkd keys a netdev by (parent, VID): two VLANs claiming the same tag
    # on one trunk make reload fail with "Failed to create netdev: File exists"
    # and roll the whole apply back. Refuse the document before touching host.
    vlan_keys = [(i.parent, i.vlan_id) for i in c.interfaces
                 if i.type == "vlan" and i.parent and i.vlan_id is not None]
    if len(vlan_keys) != len(set(vlan_keys)):
        fail("interface.vlan_duplicate_id")
    if len({i.pppoe_username for i in c.interfaces if i.addressing == "pppoe"}) != sum(
            i.addressing == "pppoe" for i in c.interfaces):
        fail("interface.pppoe_duplicate_username")
    for i in c.interfaces:
        if i.addressing == "pppoe":
            if i.type != "physical" or i.zone != "wan":
                fail("interface.pppoe_physical_wan_required")
            if not i.pppoe_username or not i.pppoe_username.strip() or i.pppoe_password is None:
                fail("interface.pppoe_credentials_required")
            if i.addresses:
                fail("interface.pppoe_with_addresses")
            if i.name in members or i.members:
                fail("interface.pppoe_on_bridge")
            if i.name in stacked_parents:
                fail("interface.pppoe_on_trunk")
            if any(s.interface == i.name for s in c.dhcp_subnets):
                fail("interface.pppoe_kea_conflict")
        elif i.pppoe_username is not None or i.pppoe_password is not None:
            fail("interface.pppoe_credentials_unexpected")
        if i.zone == "router":
            fail("interface.router_zone_reserved")
        for addr in i.addresses:
            parsed = ip_interface(addr)
            # A network/broadcast address cannot be a host address on an
            # interface. With no host bits (/31, /32, /127, /128) both ends of
            # the block are usable and there is nothing to reject.
            if (parsed.network.prefixlen < parsed.max_prefixlen - 1
                    and parsed.ip in (parsed.network.network_address,
                                      parsed.network.broadcast_address)):
                fail("interface.address_host_required")
        if i.type == "vlan" and (i.parent not in interfaces or i.vlan_id is None or i.parent == i.name):
            fail("interface.vlan_parent")
        if i.type in ("virtualip", "virtualmac"):
            parent = interfaces.get(i.parent) if i.parent else None
            if parent is None or parent is i or parent.type != "physical":
                fail("interface.virtualip_parent")
            elif not parent.zone:
                fail("interface.virtualip_parent_unassigned")
        if any(m not in interfaces or m == i.name for m in i.members):
            fail("interface.bridge_member")
        if i.addressing == "dhcp":
            if i.addresses:
                fail("interface.dhcp_with_addresses")
            if i.zone is None:
                fail("interface.dhcp_unassigned")
            if i.name in members:
                fail("interface.dhcp_on_member")
            if i.name in stacked_parents:
                fail("interface.dhcp_on_trunk")
    selected = set(c.ssh.interfaces)
    confirmed = set(c.ssh.wan_confirmed_interfaces)
    if len(selected) != len(c.ssh.interfaces) or len(confirmed) != len(c.ssh.wan_confirmed_interfaces):
        fail("ssh.duplicate_interface")
    for name in selected:
        if name not in interfaces or not interfaces[name].zone or name in members:
            fail("ssh.interface_binding_required")
    wan = {name for name in selected if interfaces[name].zone == "wan"}
    if confirmed != wan:
        fail("ssh.wan_confirmation_required")
    if c.panel_port == 22:
        fail("ssh.port_reserved")
    def selector(value, kind="address"):
        if value.startswith("@"):
            if value[1:] not in aliases or aliases[value[1:]].type != kind:
                fail("rule.alias_type_or_reference")
        elif kind == "port":
            port_range(value)
        elif value.startswith("zone:"):
            if value[5:] not in zones | {"router"}:
                fail("rule.zone_reference")
        elif value != "any":
            address(value)
    for r in c.firewall_rules:
        ingress = interfaces.get(r.ingress_interface)
        if ingress is None or not ingress.zone:
            fail("rule.ingress_interface")
        selector(r.src)
        selector(r.dst)
        if r.src == "zone:router":
            fail("rule.router_source")
        if r.destination_ports:
            selector(r.destination_ports, "port")
            if r.protocol not in ("tcp", "udp", "tcp_udp"):
                fail("rule.port_protocol")
            # Port aliases contain protocol-specific entries. Treating their union
            # as a shared TCP/UDP port set would silently open extra traffic.
            if r.protocol == "tcp_udp" and r.destination_ports.startswith("@"):
                fail("rule.port_protocol")
    for group in (c.firewall_rules, c.port_forwards, c.outbound_nat, c.tunnels, c.sites):
        if len({x.name for x in group}) != len(group):
            fail("object.duplicate_name")
    for r in c.port_forwards:
        if r.interface not in interfaces or interfaces[r.interface].zone is None:
            fail("nat.interface")
        if ip_address(r.target).version != 4:
            fail("nat.ipv4_required")
        if r.wan_address and r.wan_address not in [str(ip_interface(a).ip) for a in interfaces[r.interface].addresses]:
            fail("nat.wan_address")
    for r in c.outbound_nat:
        if r.egress_zone not in zones:
            fail("nat.egress_zone")
        selector(r.src)
        selector(r.dst)
        if r.src.startswith("zone:") or r.dst.startswith("zone:"):
            fail("nat.address_selector_required")
        if r.translation != "primary" and ip_address(r.translation).version != 4:
            fail("nat.ipv4_required")
    subnet_ids = set()
    networks = []
    for s in c.dhcp_subnets:
        if s.id in subnet_ids or s.interface not in interfaces:
            fail("dhcp.id_or_interface")
        if not interfaces[s.interface].zone:
            # networkd deliberately leaves unassigned interfaces fail-closed:
            # no virtual device, address or L2 attachment is created. Kea cannot
            # serve such an interface, so reject it before native validation.
            fail("dhcp.interface_unassigned")
        if interfaces[s.interface].addressing == "dhcp":
            # A Kea server interface must not also be a DHCP client: the router
            # would request the address it serves (lockout / ownership conflict).
            fail("dhcp.client_conflict")
        subnet_ids.add(s.id)
        network = ip_network(s.subnet)
        if network.version != 4:
            fail("dhcp.ipv4_required")
        if any(network.overlaps(other) for other in networks):
            fail("dhcp.subnet_overlap")
        networks.append(network)
        own = {ip_interface(a).ip for a in interfaces[s.interface].addresses}
        def usable(value):
            ip = ip_address(value)
            if ip not in network or ip in (network.network_address, network.broadcast_address) or ip in own:
                fail("dhcp.unusable_address")
            return int(ip)
        pools = []
        for p in s.pools:
            start, end = usable(p.start), usable(p.end)
            if start > end or any(start <= b and a <= end for a, b in pools):
                fail("dhcp.pool_overlap_or_range")
            if any(start <= int(a) <= end for a in own if a.version == 4):
                fail("dhcp.pool_interface_address")
            pools.append((start, end))
        ips, macs = set(), set()
        for r in s.reservations:
            ip, mac = usable(r.ip_address), r.hw_address.lower()
            if ip in ips or mac in macs:
                fail("dhcp.duplicate_reservation")
            ips.add(ip)
            macs.add(mac)
        for ip in (*s.routers, *s.dns_servers):
            if ip_address(ip).version != 4:
                fail("dhcp.ipv4_required")
    note_macs = [item.mac.lower() for item in c.dhcp_client_notes]
    if len(set(note_macs)) != len(note_macs):
        fail("dhcp.duplicate_client_note")
    for name in c.dns.interfaces:
        if name not in interfaces or not interfaces[name].addresses:
            fail("dns.interface_address_required")
    for network in c.dns.access_control:
        ip_network(network)
    if len({f.domain for f in c.dns.forwards}) != len(c.dns.forwards):
        fail("dns.duplicate_forward")
    if c.dns.upstreams and any(f.domain == "." for f in c.dns.forwards):
        fail("dns.duplicate_root_forward")
    for upstream in (*c.dns.upstreams, *(u for f in c.dns.forwards for u in f.upstreams)):
        if upstream.mode == "https":
            continue  # DoH is realized by the local dnscrypt-proxy, not a forward-addr
        try:
            ip_address(upstream.address)
        except ValueError:
            fail("dns.upstream_invalid")
    for r in c.dns.records:
        if any(ord(ch) < 32 for ch in r.value):
            fail("dns.invalid_record")
        if r.type in ("A", "AAAA") and ip_address(r.value).version != (4 if r.type == "A" else 6):
            fail("dns.record_family")
    subscribers = {s.name for s in c.subscribers}
    if len(subscribers) != len(c.subscribers):
        fail("subscriber.duplicate_name")
    transports: dict = {}
    for t in c.tunnels:
        if t.interface not in interfaces:
            fail("tunnel.interface")
        for peer in t.peers:
            if peer.subscriber is not None and peer.subscriber not in subscribers:
                fail("peer.subscriber_reference")
        for value in (*t.allowed_ips, *(a for p in t.peers for a in p.allowed_ips)):
            ip_network(value)
        if t.uplink is not None:
            validate_tunnel_uplink(c, t)
            endpoint_ip = _endpoint_host(t.endpoint)
            if endpoint_ip is not None:
                # Two tunnels on one endpoint share one /32 host route; a
                # different transport per tunnel on the same endpoint cannot
                # exist without policy marks, so refuse the ambiguity up front.
                chosen = (t.uplink.gateway, t.uplink.source)
                if transports.setdefault(endpoint_ip, chosen) != chosen:
                    fail("tunnel.uplink_endpoint_conflict")
    wan_addresses = {str(ip_interface(a).ip) for i in c.interfaces if i.zone == "wan" for a in i.addresses}
    for s in c.sites:
        if s.wan_address and s.wan_address not in wan_addresses:
            fail("caddy.wan_address")
    if len({r.name for r in c.rule_sets}) != len(c.rule_sets):
        fail("ruleset.duplicate_name")
    validate_proxies(c)
    validate_routing(c)
    derive_dns_detours(c)
    validate_inbounds(c)


def _endpoint_host(endpoint):
    """A tunnel endpoint as a literal IP, or None for a hostname."""
    if not endpoint:
        return None
    host = endpoint[1:].split("]", 1)[0] if endpoint.startswith("[") else endpoint.rsplit(":", 1)[0]
    try:
        return ip_address(host)
    except ValueError:
        return None


def validate_tunnel_uplink(c, tunnel):
    """A transport gateway is a promise about a WAN link.

    The generated route is ``via <gateway> dev <interface>``, so a hop outside
    every subnet of that link is unreachable and the tunnel never handshakes;
    a source that is not an address of the link is rewritten by masquerade
    instead of leaving as declared. Transport is IPv4 today, like the whole
    capture/exit machinery.
    """
    uplink = tunnel.uplink
    assert uplink is not None
    link = next((i for i in c.interfaces if i.name == uplink.interface), None)
    if link is None or not link.addresses:
        fail("tunnel.uplink_interface")
    addresses = [ip_interface(a) for a in link.addresses]
    gateway = ip_address(uplink.gateway)
    if gateway.version != 4 or not any(gateway in a.network for a in addresses):
        fail("tunnel.uplink_gateway_unreachable")
    if uplink.source is not None and ip_address(uplink.source) not in {a.ip for a in addresses}:
        fail("tunnel.uplink_source_not_on_interface")
    endpoint = _endpoint_host(tunnel.endpoint)
    if endpoint is not None and endpoint.version != 4:
        fail("tunnel.uplink_gateway_family")


def routing_exit_tag(target):
    """One product-exit mapping for traffic routing and DNS; direct needs no detour."""
    if target.kind == "tunnel":
        assert target.name is not None  # Guaranteed by Exit validation.
        # ':' is forbidden in contract Name tags, avoiding proxy/group collisions.
        return f"routing-tunnel:{target.name}"
    if target.kind in ("outbound", "group"):
        return target.tag
    if target.kind == "interface":
        assert target.interface is not None  # Guaranteed by Exit validation.
        tag = "exit_" + re.sub(r"[^a-zA-Z0-9_]", "_", target.interface)
        # Two exits may share a link and differ only by source address (two
        # upstream routers, one LAN). Keying them by interface alone would give
        # both segments the first exit's outbound, silently sending every segment
        # through one provider.
        if target.source:
            tag += "_" + re.sub(r"[^a-zA-Z0-9_]", "_", target.source)
        return tag
    return None


def referenced_rule_sets(c):
    """Every rule-set tag the engine will actually match, in stable form.

    A declared source that nothing references is not part of the rendered
    policy: apply must not fetch it (80 declarations may share one host, most
    unused), and the generator must not declare it. All reference surfaces are
    included: product rules (direct tags and expanded ``rule_groups``), legacy
    TProxy rules including their ``logical_rules`` parts, and DNS rules.
    Validation still rejects dangling tags before generation.
    """
    names = {name for rule in c.routing_rules for name in rule.rule_sets}
    groups = {group.name: group.sources for group in c.rule_groups}
    names |= {source for rule in c.routing_rules
              for group in rule.rule_groups for source in groups[group]}
    names |= {name for rule in c.tproxy.rules
              for part in (rule, *rule.logical_rules) for name in part.rule_sets}
    names |= {name for rule in c.tproxy.dns.rules for name in rule.rule_sets}
    return names


def routing_referenced_tags(c):
    """Resolve product proxy/group exits, including every transitive group member.

    Do not enable legacy proxies or tolerate an incomplete referenced group.
    Legacy validation remains responsible for empty groups and cycles.
    """
    groups = {group.tag: group for group in c.proxies.groups}
    outbounds = {outbound.tag for outbound in c.proxies.outbounds}
    referenced = {rule.exit.tag for rule in c.routing_rules if rule.exit.kind == 'outbound'}
    pending = []
    for rule in c.routing_rules:
        if rule.exit.kind == 'group':
            if rule.exit.tag not in groups:
                fail('routing.exit_group_reference')
            pending.append(rule.exit.tag)
    visited = set()
    while pending:
        tag = pending.pop()
        if tag in visited:
            continue
        visited.add(tag)
        referenced.add(tag)
        group = groups[tag]
        for member in group.outbounds:
            if member not in groups and member not in outbounds:
                fail('routing.exit_group_member_missing')
            referenced.add(member)
            if member in groups:
                pending.append(member)
        for member in group.exits:
            if member.kind == 'outbound':
                referenced.add(member.tag)
    return referenced


def routing_subject_interface_cidrs(c, name):
    """Resolve interface sources without I/O; tunnel subscriber peers take priority.

    A tunnel interface is also declared in interfaces, but its local address is
    not its devices' source range. Physical/configured interfaces use IPv4
    network CIDRs; tunnel interfaces use subscriber peers' IPv4 AllowedIPs.
    A tunnel interface with no subscriber peers resolves to no sources: that is
    a normal transient state (the subscriber's last device is gone), the rule
    matches nothing and generation drops it — an empty source list must never
    reach sing-box, where an absent condition matches ALL traffic.
    A physical interface without addresses still fails closed: the rule cannot
    be honoured and the operator must fix the interface or the rule.
    """
    tunnels = [tunnel for tunnel in c.tunnels if tunnel.interface == name]
    if tunnels:
        networks = [ip_network(cidr) for tunnel in tunnels for peer in tunnel.peers
                    if peer.subscriber is not None for cidr in peer.allowed_ips]
    else:
        interface = next((item for item in c.interfaces if item.name == name), None)
        if interface is None:
            fail('routing.subject_interface_reference')
        networks = [ip_interface(address).network for address in interface.addresses]
    sources = tuple(dict.fromkeys(str(network) for network in networks if network.version == 4))
    if not sources and not tunnels:
        fail('routing.subject_interface_no_address')
    return sources


def _domain_in_suffix(domain, suffix):
    domain, suffix = domain.lower(), suffix.lower()
    if suffix.startswith("."):
        return domain.endswith(suffix)
    return domain == suffix or domain.endswith("." + suffix)


def derive_dns_detours(c):
    """Derive only omitted detours; reject conflicting exits before rendering.

    Inspect explicit domain text only, never expand rule sets or resolve IPs.
    All matching rules contribute, regardless of order or routing subject, since
    a DNS server has one shared detour rather than a per-device/per-query exit.
    """
    derived = {}
    for server in c.tproxy.dns.servers:
        if server.detour is not None:
            continue
        suffixes = [suffix for rule in c.tproxy.dns.rules if rule.server == server.tag
                    for suffix in rule.domain_suffix]
        tags = set()
        for rule in c.routing_rules:
            overlaps = any(
                _domain_in_suffix(suffix.lstrip("."), other.lstrip("."))
                or _domain_in_suffix(other.lstrip("."), suffix.lstrip("."))
                for suffix in suffixes for other in rule.domain_suffix
            ) or any(_domain_in_suffix(domain, suffix)
                     for suffix in suffixes for domain in rule.domain_exact)
            if overlaps and (tag := routing_exit_tag(rule.exit)) is not None:
                tags.add(tag)
        if len(tags) > 1:
            fail("tproxy.dns_detour_ambiguous")
        if tags:
            derived[server.tag] = next(iter(tags))
    return derived



def validate_inbounds(c):
    """Reject inbounds that could not be rendered as one coherent public face.

    ADR-0034: a subscriber inbound is the host's public listener, so a duplicate
    tag, a second owner of the same port, or credentials nobody can revoke are
    contract errors rather than a warning the panel hides.
    """
    if len({inbound.tag for inbound in c.inbounds}) != len(c.inbounds):
        fail("inbound.duplicate_tag")
    ports = [inbound.listen_port for inbound in c.inbounds]
    if len(set(ports)) != len(ports):
        fail("inbound.port_conflict")
    for inbound in c.inbounds:
        if inbound.listen_port == c.panel_port:
            host = inbound.handshake_dest.rpartition(":")[0].strip("[]")
            if host in ("", "::", "0.0.0.0") or not _is_loopback(host):
                # The panel already owns this port; fronting works only when
                # non-Reality TLS is handed back to it on loopback.
                fail("inbound.panel_port_conflict")
        # UUIDs live encrypted in the contract, so their shape is checked when
        # the credential is minted (API/agent), not by re-reading the blob here.


def _is_loopback(host):
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def validate_routing_exit(target, tunnels, interfaces, outbound_tags):
    """Validate a bound/proxy exit independently of where it is referenced."""
    if target.kind == 'outbound' and target.tag not in outbound_tags:
        fail('routing.outbound_reference')
    if target.kind == 'tunnel':
        tunnel = tunnels.get(target.name)
        if tunnel is None:
            fail('routing.tunnel_reference')
        elif tunnel.role != 'client':
            fail('routing.tunnel_client_required')
    if target.kind == 'interface' and target.interface not in interfaces:
        fail('routing.exit_interface_reference')


def validate_routing(c):
    """Resolve routing data only; capture and egress generation are separate."""
    if len({rule.name for rule in c.routing_rules}) != len(c.routing_rules):
        fail('routing.duplicate_name')
    outbound_tags = {outbound.tag for outbound in c.proxies.outbounds}
    group_tags = {group.tag for group in c.proxies.groups}
    interfaces = {interface.name for interface in c.interfaces}
    routing_referenced_tags(c)
    generated_tags = {}
    tunnels = {tunnel.name: tunnel for tunnel in c.tunnels}
    subscribers = {subscriber.name for subscriber in c.subscribers}
    devices = {}
    for tunnel in c.tunnels:
        for peer in tunnel.peers:
            if peer.subscriber is not None:
                devices.setdefault((peer.subscriber, peer.name), []).append(peer)
    exits = [rule.exit for rule in c.routing_rules]
    for group in c.proxies.groups:
        for member in group.exits:
            if (member.kind == 'interface' and
                    any(t.role == 'server' and t.interface == member.interface
                        for t in c.tunnels)):
                fail('routing.tunnel_client_required')
            exits.append(member)
    addresses = {interface.name: {ip_interface(a).ip for a in interface.addresses}
                 for interface in c.interfaces}
    subnets = {interface.name: [ip_interface(a).network for a in interface.addresses]
               for interface in c.interfaces}
    pinned: dict = {}
    for target in exits:
        validate_routing_exit(target, tunnels, interfaces, outbound_tags)
        if target.source is not None:
            # A bound source is a promise about the host: it must be an address the
            # exit link actually has, otherwise sing-box fails the dial or the peer
            # drops the packet under cryptokey routing.
            link = (tunnels[target.name].interface if target.kind == 'tunnel'
                    else target.interface)
            if ip_address(target.source) not in addresses.get(link, set()):
                fail('routing.exit_source_not_on_interface')
        if target.gateway is not None:
            # Two gateways on one link can only be chosen by source, so a gateway
            # without a source has no selector; and a hop outside every subnet of
            # the link is unreachable, which would blackhole the segment silently.
            if target.source is None:
                fail('routing.exit_gateway_without_source')
            gateway = ip_address(target.gateway)
            if not any(gateway in subnet for subnet in subnets.get(target.interface, [])):
                fail('routing.exit_gateway_unreachable')
            key = (target.interface, target.source)
            if pinned.setdefault(key, target.gateway) != target.gateway:
                fail('routing.exit_source_conflict')
        if target.kind in ('interface', 'tunnel'):
            tag = routing_exit_tag(target)
            # Distinct interfaces can sanitize to the same generated tag.
            source = (target.kind,
                      target.interface if target.kind == 'interface' else target.name,
                      target.source)
            if tag in outbound_tags | group_tags or (
                    tag in generated_tags and generated_tags[tag] != source):
                fail('proxy.tag_collision')
            generated_tags[tag] = source
    for rule in c.routing_rules:
        if rule.subject.kind == 'interface':
            routing_subject_interface_cidrs(c, rule.subject.interface)
        if rule.subject.kind == 'inbound':
            # A public subscriber inbound is declared in the same contract: a
            # rule that names an unknown tag would render an ``inbound`` matcher
            # no engine path can ever match.
            if rule.subject.inbound not in {inbound.tag for inbound in c.inbounds}:
                fail('routing.inbound_reference')
        if rule.subject.kind == 'device':
            if rule.subject.subscriber not in subscribers:
                fail('routing.subscriber_reference')
            matches = devices.get((rule.subject.subscriber, rule.subject.peer), ())
            if not matches:
                fail('routing.device_reference')
            # Peer names are not globally unique. A rule must resolve one device,
            # without tightening the legacy contract for unrelated peers.
            if len(matches) != 1:
                fail('routing.device_ambiguous')
            if matches[0].dns_mode == 'own' and (rule.domain_suffix or rule.domain_exact):
                fail('routing.domain_rule_own_resolvers')


IMPLICIT_DIRECT_TAG = "direct"
IMPLICIT_BLOCK_TAG = "block"


def validate_proxies(c):
    """Disabled-by-default sing-box outbound/subscription/group contract.

    Mirrors the plan's stage-1 semantics without any fetch, apply or UI:
    unique tags, https-only subscriptions, no open administrative inbound, and
    no recursive or self-addressed outbound. Secrets stay encrypted/redacted
    (enforced by the schema type, not here)."""
    proxies = c.proxies
    tags = [o.tag for o in proxies.outbounds]
    if len(set(tags)) != len(tags):
        fail("proxy.duplicate_tag")
    group_tags = [g.tag for g in proxies.groups]
    if len(set(group_tags)) != len(group_tags):
        fail("proxy.duplicate_group_tag")
    # The generator always emits its own local ``direct`` outbound and a local ``block`` outbound;
    # a contract object must not shadow those tags or the route target would be ambiguous.
    if IMPLICIT_DIRECT_TAG in tags or IMPLICIT_DIRECT_TAG in group_tags or \
       IMPLICIT_BLOCK_TAG in tags or IMPLICIT_BLOCK_TAG in group_tags:
        fail("proxy.tag_reserved")
    known_tags = set(tags) | set(group_tags)
    if len(known_tags) != len(tags) + len(group_tags):
        fail("proxy.tag_collision")
    if len({s.name for s in proxies.subscriptions}) != len(proxies.subscriptions):
        fail("proxy.duplicate_subscription")
    for s in proxies.subscriptions:
        if not s.inline and not s.url.lower().startswith("https://"):
            fail("proxy.subscription_https_required")
    own_addresses = {str(ip_interface(a).ip) for i in c.interfaces for a in i.addresses}
    for o in proxies.outbounds:
        if o.server:
            host = o.server.strip()
            if host.lower() == "localhost":
                fail("proxy.outbound_self_reference")
            try:
                ip = ip_address(host)
            except ValueError:
                ip = None
            if ip is not None and (ip.is_loopback or ip.is_unspecified or str(ip) in own_addresses):
                fail("proxy.outbound_self_reference")
        if o.admin_listen:
            try:
                listen = ip_address(o.admin_listen)
            except ValueError:
                fail("proxy.admin_inbound_open")
            else:
                if not listen.is_loopback:
                    fail("proxy.admin_inbound_open")
    group_refs = {g.tag: tuple(g.outbounds) for g in proxies.groups}
    composite_tags = {g.tag for g in proxies.groups if g.exits}
    # This validator runs before validate_routing: give product-referenced
    # incomplete groups their own error, leaving unrelated legacy errors intact.
    routing_referenced_tags(c)

    def visit(tag, stack):
        if tag in stack:
            fail("proxy.group_recursive")
        for ref in group_refs.get(tag, ()):
            if ref in group_refs:
                visit(ref, stack | {tag})

    for tag, refs in group_refs.items():
        if not refs and tag not in composite_tags:
            fail("proxy.group_empty")
        if tag in refs:
            fail("proxy.group_recursive")
        for ref in refs:
            if ref not in known_tags:
                fail("proxy.group_reference")
        visit(tag, set())
