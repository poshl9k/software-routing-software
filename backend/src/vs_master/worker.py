"""Synchronous master DeviceOp replay and node telemetry worker (ADR-0035)."""
import base64
import json
import secrets
from types import SimpleNamespace

from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vs_portal.security import get_secret_key
from vs_router.secrets import decrypt_secret, encrypt_secret

from . import demo
from .bridge import BridgeClient, BridgeError
from .models import (Account, Audit, Device, DeviceOp, Node, Setting, Subscription, Tariff,
                     TrafficUsage, utcnow)
from .notifications import enqueue_subscription


_RETRYABLE_STATUS = {401, 403, 502, 503, 504}


def _default_node_client(node):
    token = decrypt_secret(node.bridge_token, get_secret_key())
    return BridgeClient(node.bridge_url, token)


def _client(factory, node):
    return (factory or _default_node_client)(node)


def _actor(account):
    return account.telegram_chat_id if account and account.telegram_chat_id else 'master'


def _clear_material(device):
    device.public_key = None
    device.private_key = None
    device.preshared_key = None
    device.allowed_ips = []


def _stored_secret(value, key):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError('invalid secret material')
    return encrypt_secret(value, key)


def _apply_material(device, fields, key):
    if not isinstance(fields, dict):
        return
    for field in ('name', 'public_key', 'allowed_ips'):
        if field in fields and fields[field] is not None:
            setattr(device, field, fields[field])
    if 'tunnel' in fields and fields['tunnel'] is not None:
        device.tunnel_name = fields['tunnel']
    for field in ('private_key', 'preshared_key'):
        if field in fields and fields[field] is not None:
            setattr(device, field, _stored_secret(fields[field], key))


def _payload(op, device, key):
    keys = {'private_key': None, 'public_key': None, 'preshared_key': None,
            'allowed_ips': []}
    if device:
        try:
            keys = {
                'private_key': decrypt_secret(device.private_key, key)
                if device.private_key else None,
                'public_key': device.public_key,
                'preshared_key': decrypt_secret(device.preshared_key, key)
                if device.preshared_key else None,
                'allowed_ips': device.allowed_ips,
            }
        except (InvalidToken, ValueError):
            raise BridgeError(503, 'secret.decryption_failed') from None
    payload = {'op': op.op, 'operation_id': getattr(op, 'id', None),
               'device_id': device.id if device else None,
               'name': device.name if device else None,
               'label': op.label if op.op == 'create' else None,
               'tunnel': device.tunnel_name if device else None, 'keys': keys}
    return payload


def _valid_create(device):
    return bool(device and device.name and device.public_key and device.private_key
                and device.allowed_ips and device.tunnel_name)


def _hard_failure(db, op, device, account, code, now):
    op.status = 'failed'
    op.detail = str(code or 'node.operation_failed')[:128]
    if device and op.op == 'create':
        device.status = 'removed'
        _clear_material(device)
    db.add(Audit(actor=_actor(account), action=f'device.{op.op}.failed',
                 detail=op.detail, at=now))
    db.commit()


def _entitlement(db, account_id, now):
    # Serialize the durable revision with other worker instances. A timestamp
    # is not a revision: NTP adjustment must not strand expiry/renewal retries.
    db.execute(text('BEGIN IMMEDIATE'))
    subscription = db.scalar(select(Subscription).where(
        Subscription.account_id == account_id).order_by(Subscription.id.desc()))
    account = db.get(Account, account_id)
    if subscription is None or account is None:
        raise BridgeError(403, 'portal.subscription_expired')
    if subscription.kind == 'demo':
        # Demo is terminal: an exhausted grant must never be renewed by the
        # ordinary expiry/renewal reconciliation below.
        view, active = demo.entitlement(db, account_id, now)
        value = {'status': 'active' if active else 'expired',
                 'expires_at': (view['expires_at'] or subscription.expires_at).isoformat()}
    else:
        active = (account.status == 'active' and subscription.status == 'active'
                  and subscription.expires_at > now)
        value = {'status': 'active' if active else 'expired',
                 'expires_at': subscription.expires_at.isoformat()}
    setting = db.get(Setting, f'bridge_entitlement:{account_id}')
    previous = json.loads(setting.value) if setting is not None else {}
    if all(previous.get(k) == v for k, v in value.items()):
        db.commit()
        return previous
    value['version'] = int(previous.get('version', 0)) + 1
    if setting is None:
        db.add(Setting(key=f'bridge_entitlement:{account_id}', value=json.dumps(value)))
    else:
        setting.value = json.dumps(value)
    db.commit()  # Persist the version BEFORE a possibly successful remote call.
    return value


def _ensure_create_material(db, device, key):
    db.execute(text('BEGIN IMMEDIATE'))
    db.refresh(device)
    if not device.name:
        device.name = f'master_{device.id}'
    if not device.private_key:
        private = X25519PrivateKey.generate()
        device.private_key = encrypt_secret(base64.b64encode(private.private_bytes_raw()).decode(), key)
        device.public_key = base64.b64encode(private.public_key().public_bytes_raw()).decode()
        # No preshared key: mihomo's AmneziaWG implementation fails the handshake
        # against an amneziawg-go peer that has a PSK ("invalid response message",
        # reproduced with identical parameters and both directions of the PSK).
        # Peers without a PSK handshake fine, so Clash/Meta clients get a working
        # profile; the field stays for imported devices.
        device.preshared_key = None
    # Commit BEFORE the request: a timeout must not change identity or keys.
    db.commit()


def _process_op(engine, node_client_factory, op_id, now):
    with Session(engine, expire_on_commit=False) as db:
        op = db.get(DeviceOp, op_id)
        if not op or op.status != 'pending':
            return op
        device = db.get(Device, op.device_id) if op.device_id else None
        node = db.get(Node, op.node_id)
        account = db.get(Account, op.account_id)
        if node is None or account is None or (op.op != 'expire' and device is None):
            _hard_failure(db, op, device, account, 'master.operation_invalid', now)
            return op
        try:
            client = _client(node_client_factory, node)
            grant = _entitlement(db, account.id, now)
            renewing = False
            if op.op == 'create' and grant['status'] != 'active':
                # A lost response may already have installed this peer. Keep
                # its identity/material until expiry reconciles the node; a
                # later renewal can replay the original create safely.
                return op
            if op.op == 'expire':
                mappings = list(db.scalars(select(Device.node_subscriber).where(
                    Device.account_id == op.account_id, Device.node_id == op.node_id,
                    Device.status != 'removed').distinct()))
                renewing = grant['status'] == 'active'
                method = client.renew if renewing else client.expire
                results = []
                for subscriber in mappings:
                    material = []
                    for remote in db.scalars(select(Device).where(
                            Device.account_id == account.id, Device.node_id == node.id,
                            Device.node_subscriber == subscriber, Device.status != 'removed')):
                        if not remote.public_key or not remote.private_key:
                            if remote.status == 'active':
                                raise BridgeError(503, 'master.device_material_missing')
                            continue  # Never-provisioned queued create has nothing to adopt.
                        # Device.status only advances after ACK. A lost ACK can
                        # leave the node ahead; the snapshot must carry the
                        # last ACKed operation, never a still-pending one.
                        applied_id = db.scalar(select(DeviceOp.id).where(
                            DeviceOp.device_id == remote.id, DeviceOp.status == 'applied',
                            DeviceOp.op != 'expire').order_by(DeviceOp.id.desc())) or 0
                        desired = SimpleNamespace(op='activate' if remote.status == 'active' else 'deactivate',
                                                  id=applied_id, label=None)
                        material.append(_payload(desired, remote, get_secret_key()) | {'entitlement': grant})
                    results.append(method(subscriber, {'entitlement': grant, 'devices': material}))
            else:
                assert device is not None
                if op.op in ('activate', 'deactivate', 'delete') and (
                        not device.tunnel_name or not device.private_key
                        or not device.public_key or not device.allowed_ips):
                    raise BridgeError(409, 'master.device_material_missing')
                key = get_secret_key()
                if op.op == 'create':
                    _ensure_create_material(db, device, key)
                payload = _payload(op, device, key) | {'entitlement': grant}
                if op.op == 'create':
                    reservations = {}
                    for other in db.scalars(select(Device).where(
                            Device.node_id == node.id, Device.id != device.id, Device.status != 'removed')):
                        if other.tunnel_name and other.allowed_ips:
                            reservations.setdefault(other.tunnel_name, []).extend(other.allowed_ips)
                    payload['reservations'] = reservations
                results = [client.device_op(device.node_subscriber, payload)]
            if any(not isinstance(result, dict)
                   or result.get('status') not in ('applied', 'pending') for result in results):
                return op
            if any(result['status'] == 'pending' for result in results):
                return op
            if device and op.op != 'expire':
                key = get_secret_key()
                for result in results:
                    _apply_material(device, result.get('device'), key)
                if op.op == 'create' and not _valid_create(device):
                    db.commit()
                    return op
                if op.op == 'delete':
                    device.status = 'removed'
                    _clear_material(device)
                elif op.op in ('create', 'activate'):
                    device.status = 'active'
                elif op.op == 'deactivate':
                    device.status = 'inactive'
            op.status = 'applied'
            # Keep both the daily-quota marker and the terminal demo marker:
            # the reactivator must distinguish automatic enforcement from a
            # user's manual block.
            marker = op.detail if isinstance(op.detail, str) and (
                op.detail.startswith('daily_limit_') or op.detail.startswith('demo_')) else None
            op.detail = 'renewed' if renewing else marker
            op.applied_at = now
            db.add(Audit(actor=_actor(account), action=f'device.{op.op}.applied',
                         detail=str(op.id), at=now))
            db.commit()
            return op
        except BridgeError as exc:
            db.rollback()
            op = db.get(DeviceOp, op_id)
            device = db.get(Device, op.device_id) if op and op.device_id else None
            account = db.get(Account, op.account_id) if op else None
            if op is None:
                return None
            if exc.code == 'portal.tunnel_unavailable':
                # A node that cannot host the peer must not remain a placement
                # candidate for the next subscriber. The worker's telemetry
                # pass can promote it again once a server tunnel appears.
                failed_node = db.get(Node, op.node_id)
                if failed_node is not None:
                    failed_node.state = 'down'
                db.add(Audit(actor=_actor(account), action='node.unavailable',
                             detail=f'{op.node_id}:{exc.code}', at=now))
            if (op.op == 'expire' or exc.code in ('apply.busy', 'apply.failed',
                                                'master.entitlement_stale', 'master.operation_stale')
                    or exc.status in _RETRYABLE_STATUS):
                return op
            _hard_failure(db, op, device, account, exc.code, now)
            return op
        except Exception:
            db.rollback()
            return db.get(DeviceOp, op_id)


def process_op(engine, node_client_factory, op_id, now):
    """Replay one persisted operation; no failure escapes this function."""
    try:
        return _process_op(engine, node_client_factory, op_id, now)
    except Exception:
        try:
            with Session(engine, expire_on_commit=False) as db:
                return db.get(DeviceOp, op_id)
        except Exception:
            return None


def _mappings(db, account_id, node_id=None, active_only=False):
    query = select(Device.node_id, Device.node_subscriber).where(
        Device.account_id == account_id, Device.status != 'removed')
    if node_id is not None:
        query = query.where(Device.node_id == node_id)
    if active_only:
        query = query.where(Device.status == 'active')
    return list(db.execute(query.distinct()))


MIB = 1024 * 1024
LIMIT_DEACTIVATE = 'daily_limit_deactivate'
LIMIT_ACTIVATE = 'daily_limit_activate'


def _daily_limit(db, account_id, now):
    subscription = db.scalar(select(Subscription).where(
        Subscription.account_id == account_id).order_by(Subscription.id.desc()))
    if (subscription is None or subscription.status != 'active'
            or subscription.expires_at <= now):
        return None
    if subscription.kind != 'paid':
        # Demo has one terminal account-wide cap (3 GiB); the daily quota and
        # its next-UTC-day reactivation belong to paid tariffs only.
        return None
    tariff = db.get(Tariff, subscription.tariff_id)
    return tariff.daily_traffic_limit_mb if tariff is not None else None


def _has_op(db, device_id, op, detail):
    return db.scalar(select(DeviceOp.id).where(
        DeviceOp.device_id == device_id, DeviceOp.op == op, DeviceOp.detail == detail,
        DeviceOp.status.in_(('pending', 'applied')))) is not None


def sync_traffic_usage(db, node, tunnels, now):
    """Save daily byte deltas from node WireGuard counters and enforce the cap.

    Counters are cumulative per peer; the first observation is a baseline, so
    traffic that happened before the master started watching is not charged.
    A device over its tariff limit is deactivated through the normal DeviceOp
    path and is reactivated on a later pass once the next day is below the cap.
    """
    if not isinstance(tunnels, dict):
        return
    counters = {}
    for peers in tunnels.values():
        if not isinstance(peers, list):
            continue
        for peer in peers:
            if not isinstance(peer, dict) or not isinstance(peer.get('public_key'), str):
                continue
            try:
                pair = (max(0, int(peer.get('rx_bytes') or 0)),
                        max(0, int(peer.get('tx_bytes') or 0)))
            except (TypeError, ValueError):
                continue
            key = peer['public_key']
            previous = counters.get(key)
            if previous is None or sum(pair) > sum(previous):
                counters[key] = pair

    devices = list(db.scalars(select(Device).where(
        Device.node_id == node.id, Device.status != 'removed',
        Device.public_key.is_not(None))))
    demo_accounts = set()
    for device in devices:
        limit = _daily_limit(db, device.account_id, now)
        if limit is None:
            grant = db.get(demo.DemoGrant, device.account_id)
            if grant is not None and grant.state == 'active':
                demo_accounts.add(device.account_id)
        row = db.scalar(select(TrafficUsage).where(
            TrafficUsage.device_id == device.id, TrafficUsage.day == now.date()))
        current = counters.get(device.public_key)
        if current is not None:
            rx, tx = current
            if row is None:
                # New UTC day: carry the last persisted cumulative baseline
                # forward so traffic seen at the first poll of the new day is
                # charged once instead of silently forgiven. A counter drop
                # (peer recreated) is a new baseline, never a negative delta.
                previous = db.scalar(select(TrafficUsage).where(
                    TrafficUsage.device_id == device.id, TrafficUsage.day < now.date()
                ).order_by(TrafficUsage.day.desc()))
                base_rx = previous.rx_total if previous is not None else rx
                base_tx = previous.tx_total if previous is not None else tx
                delta = max(0, rx - base_rx) + max(0, tx - base_tx)
                row = TrafficUsage(account_id=device.account_id, device_id=device.id,
                                   day=now.date(), bytes=delta, rx_total=rx, tx_total=tx,
                                   updated_at=now)
                db.add(row)
            else:
                delta = max(0, rx - row.rx_total) + max(0, tx - row.tx_total)
                row.bytes += delta
                row.rx_total, row.tx_total = rx, tx
                row.updated_at = now

        if device.status == 'active' and limit is not None and row is not None \
                and row.bytes >= limit * MIB \
                and not _has_op(db, device.id, 'deactivate', LIMIT_DEACTIVATE):
            db.add(DeviceOp(account_id=device.account_id, node_id=device.node_id,
                            device_id=device.id, op='deactivate', status='pending',
                            detail=LIMIT_DEACTIVATE, created_at=now))
        elif device.status == 'inactive' and limit is not None:
            last = db.scalar(select(DeviceOp).where(
                DeviceOp.device_id == device.id, DeviceOp.op == 'deactivate',
                DeviceOp.detail == LIMIT_DEACTIVATE).order_by(DeviceOp.id.desc()))
            if (last is not None and last.status == 'applied'
                    and not _has_op(db, device.id, 'activate', LIMIT_ACTIVATE)
                    and (row is None or row.bytes < limit * MIB)):
                db.add(DeviceOp(account_id=device.account_id, node_id=device.node_id,
                                device_id=device.id, op='activate', status='pending',
                                detail=LIMIT_ACTIVATE, created_at=now))
    for account_id in demo_accounts:
        # Soft enforcement: the cap/TTL is noticed on the next telemetry poll,
        # and a spent demo is never restored by a later UTC day.
        demo.entitlement(db, account_id, now)
    db.commit()


def process_pending(engine, node_client_factory=None, now=None):
    """Run one expiry, renewal, telemetry, and pending-op replay pass."""
    now = now or utcnow()
    with Session(engine) as db:
        if db.get_bind().dialect.name == 'sqlite':
            db.execute(text('BEGIN IMMEDIATE'))
        for subscription in db.scalars(select(Subscription).order_by(Subscription.id)).all():
            if subscription.kind == 'demo':
                # Only the demo domain may move this grant; no renewal, no
                # midnight resurrection of a consumed one-time right.
                demo.entitlement(db, subscription.account_id, now)
                continue
            if subscription.status == 'active' and subscription.expires_at <= now:
                subscription.status = 'expired'
                subscription.updated_at = now
                enqueue_subscription(db, subscription, 'expired', now)
            if subscription.status == 'expired':
                for node_id, _subscriber in _mappings(db, subscription.account_id):
                    pending = db.scalar(select(DeviceOp.id).where(
                        DeviceOp.account_id == subscription.account_id,
                        DeviceOp.node_id == node_id, DeviceOp.op == 'expire',
                        DeviceOp.status == 'pending'))
                    last = db.scalar(select(DeviceOp).where(
                        DeviceOp.account_id == subscription.account_id,
                        DeviceOp.node_id == node_id, DeviceOp.op == 'expire').order_by(
                            DeviceOp.id.desc()))
                    if pending is None and (last is None or last.detail == 'renewed'):
                        db.add(DeviceOp(account_id=subscription.account_id, node_id=node_id,
                                        op='expire', status='pending', created_at=now))
            elif subscription.status == 'active' and subscription.expires_at > now:
                expiring = list(db.scalars(select(DeviceOp).where(
                    DeviceOp.account_id == subscription.account_id, DeviceOp.op == 'expire',
                    ((DeviceOp.status == 'pending') | ((DeviceOp.status == 'applied') &
                                                      DeviceOp.detail.is_(None))))))
                if expiring:
                    # The expire row is the durable entitlement reconciliation
                    # ticket. Reuse it on renewal; only node ACK marks 'renewed'.
                    for queued in expiring:
                        queued.status = 'pending'
        # Commit entitlement + outbox BEFORE any remote telemetry or replay.
        db.commit()
        for node in db.scalars(select(Node).where(Node.enabled.is_(True)).order_by(Node.id)).all():
            try:
                result = _client(node_client_factory, node).node_state()
                if not isinstance(result, dict) or not isinstance(result.get('active_devices'), int):
                    continue
                tunnels = result.get('server_tunnels')
                # Old nodes do not report the field: keep their previous
                # behavior during rollout. A node that explicitly reports zero
                # server tunnels is reachable but must never receive peers.
                node.state = 'down' if isinstance(tunnels, int) and tunnels <= 0 else 'ok'
                node.active_peers = int(result['active_devices'])
                node.last_seen = now
                sync_traffic_usage(db, node, result.get('tunnels'), now)
            except BridgeError as exc:
                if exc.status == 503:
                    node.state = 'down'
            except Exception:
                pass
        db.commit()
        pending = list(db.scalars(select(DeviceOp.id).where(
            DeviceOp.status == 'pending').order_by(DeviceOp.id)))
    for op_id in pending:
        process_op(engine, node_client_factory, op_id, now)
    # Charges/master grants are not node ACKs; expose durable reconciliation
    # completion only after the existing bridge replay has actually succeeded.
    from .stars import refresh_fulfillments
    refresh_fulfillments(engine)
    # Upstream rule-set sources (the panel's built-in lists) refresh here: a
    # changed upstream publishes a new immutable version, never a rewrite.
    from .ruleset_import import refresh_due_sources
    try:
        refresh_due_sources(engine, now)
    except Exception:
        pass
