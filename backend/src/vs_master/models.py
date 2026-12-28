"""Master-owned subscriber database schema (ADR-0035).

Divergences from the per-node portal schema (`vs_portal.models`), per D3/D4/D5:

- ``Account`` carries a surrogate integer primary key; the Telegram ID is the
  unique identity; the display name is plain text without uniqueness (the node
  portal treats ``subscriber_name`` as the key — that contract ends here).
- ``Subscription`` belongs to an account (one active per account), not to a
  display name.
- ``Device`` and ``DeviceOp`` carry ``node_id``: the node is an attribute of the
  device, and the master worker executes device operations against the node's
  bridge.
- ``Node`` is the master-side registry: bridge base URL, bearer token
  (encrypted), admin-set capacity, telemetry cache.

``Tariff`` matches the portal model field-for-field, but it is redeclared on
this package's own declarative base: sharing the portal Base would drag the
whole per-node portal schema into the master database. Reuse stays at the
column-type helpers (`UTCDateTime`, `SecretJSON`), which are shared by import.
"""
from datetime import datetime
import os

from sqlalchemy import (JSON, BigInteger, Boolean, CheckConstraint, Date, DateTime, ForeignKey,
                        ForeignKeyConstraint, Integer, String, Text, Index, UniqueConstraint,
                        create_engine, event, text, true)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

from vs_portal.models import SecretJSON, UTCDateTime, utcnow
from vs_router.schema import EncryptedSecret


class Base(DeclarativeBase):
    pass


class Node(Base):
    """A registered vs-panel node; the master's only way to reach subscriber data."""
    __tablename__ = 'master_nodes'
    __table_args__ = (CheckConstraint("state IN ('ok', 'stale', 'down')", name='ck_master_node_state'),
                      UniqueConstraint('name', name='uq_master_node_name'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    # Base URL of the node's internal bridge (https://host/...).
    bridge_url: Mapped[str] = mapped_column(String(255), nullable=False)
    # Long-lived bearer token for (master, node); rotated via token-rotate.
    bridge_token: Mapped[EncryptedSecret] = mapped_column(SecretJSON(), nullable=False)
    # Admin-set capacity in active devices; the load-balancing metric (D4).
    capacity: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    enabled: Mapped[bool] = mapped_column(default=True, nullable=False)
    # Topology role: the node a subscriber connects to ("entry"), a foreign exit
    # ("egress"), or both. Existing installations default to "both" so device
    # placement keeps working until roles are assigned explicitly.
    role: Mapped[str] = mapped_column(String(6), nullable=False, default='both',
                                      server_default='both')
    # Client-facing address (host or host:port) when this node accepts entries.
    public_entry: Mapped[str | None] = mapped_column(String(255))
    # Telemetry cache (D7): master polls ~every 30-60 s.
    state: Mapped[str] = mapped_column(String(8), nullable=False, default='down')
    active_peers: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class Account(Base):
    """Subscriber identity: Telegram ID is the unique key, name is display text."""
    __tablename__ = 'master_accounts'
    __table_args__ = (CheckConstraint("status IN ('active', 'disabled')", name='ck_master_account_status'),
                      UniqueConstraint('telegram_chat_id', name='uq_master_account_tg'),
                      Index('uq_master_account_email', 'email', unique=True))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Display text only; uniqueness is NOT required (D4).
    display_name: Mapped[str] = mapped_column(String(64), nullable=False)
    telegram_chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # Only a verified private /start establishes notification consent/routing.
    telegram_linked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    telegram_linked_chat_id: Mapped[str | None] = mapped_column(String(64))
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Only confirmed addresses live here; pending changes live in EmailProof.
    email: Mapped[str | None] = mapped_column(String(254))
    password_revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default='0')
    # Bumped by a bot code login to revoke browser sessions in every worker.
    # Deliberately separate from password_revision: email proofs stay bound to
    # the password revision and must survive a Telegram login.
    session_revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default='0')
    status: Mapped[str] = mapped_column(String(8), nullable=False, default='active')
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    # Откуда зарегистрирован клиентский аккаунт: для дневного лимита на IP.
    registration_ip: Mapped[str | None] = mapped_column(String(64))


class EmailProof(Base):
    """One-use subscriber proof; no plaintext bearer token is stored.

    A ``register`` proof belongs to a pending registration (no account exists
    until its address has been confirmed); other kinds belong to an account.
    """
    __tablename__ = 'master_email_proofs'
    __table_args__ = (
        UniqueConstraint('account_id', 'kind', name='uq_master_email_proof_account_kind'),
        UniqueConstraint('pending_id', 'kind', name='uq_master_email_proof_pending_kind'),
        CheckConstraint("kind IN ('verify', 'reset', 'register')", name='ck_master_email_proof_kind'),
    )
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey('master_accounts.id', ondelete='CASCADE'))
    pending_id: Mapped[int | None] = mapped_column(
        ForeignKey('master_registration_pending.id', ondelete='CASCADE'))
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    password_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class PendingRegistration(Base):
    """Unverified email+password signup; never a login-capable account.

    ``Account.email`` is written only when a ``register`` proof is confirmed,
    so an address in this table is not verified and grants no entitlement and
    no access to paid orders. Expired or consumed rows are removed by the mail
    worker, cascading to their proof and encrypted outbox row.
    """
    __tablename__ = 'master_registration_pending'
    __table_args__ = (UniqueConstraint('email', name='uq_master_registration_email'),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    display_name: Mapped[str] = mapped_column(String(64), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class EmailOutbox(Base):
    """Encrypted mail payload, durable retries and expiring multi-worker claims."""
    __tablename__ = 'master_email_outbox'
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'delivered', 'suppressed')", name='ck_master_email_status'),
        CheckConstraint('attempts >= 0', name='ck_master_email_attempts'),
        Index('ix_master_email_due', 'status', 'next_attempt_at'),
    )
    token_hash: Mapped[str] = mapped_column(
        ForeignKey('master_email_proofs.token_hash', ondelete='CASCADE'), primary_key=True)
    body_secret: Mapped[EncryptedSecret | None] = mapped_column(SecretJSON())
    status: Mapped[str] = mapped_column(String(12), nullable=False, default='pending')
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    claim_token: Mapped[str | None] = mapped_column(String(64))
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class EmailRateLimit(Base):
    """Hashed IP/address/account buckets shared by all web workers."""
    __tablename__ = 'master_email_rate_limits'
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class MagicLogin(Base):
    """Short-lived, single-use proof sent only to the account's Telegram chat."""
    __tablename__ = 'master_magic_logins'
    __table_args__ = (Index('ix_master_magic_account', 'account_id'),)
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class TelegramLoginCode(Base):
    """One-use human-entered code issued privately by the master bot.

    Eight digits are easy to type, so only a keyed digest is stored: a plain
    SHA-256 would be trivial to reverse offline if the database leaked. The
    raw code exists only in the private Telegram message and the one request
    that consumes it. Issuing a new code rotates the older ones away.
    """
    __tablename__ = 'master_telegram_login_codes'
    __table_args__ = (
        CheckConstraint('attempts >= 0 AND attempts <= 5', name='ck_master_telegram_code_attempts'),
        Index('ix_master_telegram_code_account', 'account_id'),
    )
    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey('master_accounts.id', ondelete='CASCADE'), nullable=False)
    # Exact verified-link snapshot: a later relink must not carry this code over.
    linked_chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default='0')
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class PaymentReceipt(Base):
    """Unexpected Telegram charges; no entitlement until manual reconciliation."""
    __tablename__ = 'master_payment_receipts'
    __table_args__ = (CheckConstraint('amount > 0', name='ck_master_receipt_amount'),)
    telegram_charge_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    payer_chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    amount: Mapped[int] = mapped_column(Integer, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class StarsOrder(Base):
    """Two fixed pilot attempts; immutable first order, never a sale catalogue."""
    __tablename__ = 'master_stars_orders'
    __table_args__ = (
        UniqueConstraint('test_slot', name='uq_master_stars_slot'),
        UniqueConstraint('payload_hash', name='uq_master_stars_payload'),
        UniqueConstraint('paid_charge_id', name='uq_master_stars_charge'),
        CheckConstraint("test_slot IN ('super-30d-1xtr-v1', 'super-30d-1xtr-retry-v1')",
                        name='ck_master_stars_slot'),
        CheckConstraint("currency = 'XTR' AND amount = 1 AND term_days = 30 AND device_limit = 50 AND tariff_id = 3",
                        name='ck_master_stars_product'),
        CheckConstraint("state IN ('sending', 'sent', 'paid', 'review')", name='ck_master_stars_state'),
        CheckConstraint("fulfillment_status IN ('pending', 'applied', 'review')", name='ck_master_stars_fulfillment'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    test_slot: Mapped[str] = mapped_column(String(64), nullable=False)
    bot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    subscription_id: Mapped[int] = mapped_column(ForeignKey('master_subscriptions.id'), nullable=False)
    tariff_id: Mapped[int] = mapped_column(ForeignKey('master_tariffs.id'), nullable=False)
    tariff_name: Mapped[str] = mapped_column(String(128), nullable=False)
    device_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    payer_chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    amount: Mapped[int] = mapped_column(Integer, nullable=False)
    term_days: Mapped[int] = mapped_column(Integer, nullable=False)
    prior_expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    state: Mapped[str] = mapped_column(String(8), nullable=False, default='sending')
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    message_id: Mapped[int | None] = mapped_column(Integer)
    checkout_id: Mapped[str | None] = mapped_column(String(255))
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    paid_charge_id: Mapped[str | None] = mapped_column(ForeignKey('master_payment_receipts.telegram_charge_id'))
    paid_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    granted_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    fulfillment_status: Mapped[str] = mapped_column(String(8), nullable=False, default='pending')


class StarsPaymentEvent(Base):
    """Immutable observations, including altered replays retained for review."""
    __tablename__ = 'master_stars_payment_events'
    __table_args__ = (
        CheckConstraint("status IN ('granted', 'review', 'unmatched')", name='ck_master_stars_event_status'),
        CheckConstraint('amount > 0', name='ck_master_stars_event_amount'),
    )
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    telegram_charge_id: Mapped[str] = mapped_column(
        ForeignKey('master_payment_receipts.telegram_charge_id'), nullable=False)
    order_id: Mapped[int | None] = mapped_column(ForeignKey('master_stars_orders.id'))
    payer_chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    amount: Mapped[int] = mapped_column(Integer, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(9), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(64))
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class StarsFulfillment(Base):
    """Each paid order/node points at its durable existing worker reconcile ticket."""
    __tablename__ = 'master_stars_fulfillments'
    __table_args__ = (UniqueConstraint('op_id', name='uq_master_stars_fulfillment_op'),)
    order_id: Mapped[int] = mapped_column(ForeignKey('master_stars_orders.id'), primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey('master_nodes.id'), primary_key=True)
    op_id: Mapped[int] = mapped_column(ForeignKey('master_device_ops.id'), nullable=False)


class Tariff(Base):
    """Rule for issuing access: device limit and term. Same shape as the portal tariff."""
    __tablename__ = 'master_tariffs'
    __table_args__ = (CheckConstraint('device_limit >= 1', name='ck_master_tariff_device_limit'),
                      CheckConstraint('term_days >= 1', name='ck_master_tariff_term_days'),
                      CheckConstraint('daily_traffic_limit_mb IS NULL OR daily_traffic_limit_mb >= 1',
                                      name='ck_master_tariff_daily_traffic'),
                      CheckConstraint("kind IN ('paid', 'demo')", name='ck_master_tariff_kind'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    # Explicit, durable product identity. A tariff rename must not turn a paid
    # plan into a demo or vice versa (D6/O5).
    kind: Mapped[str] = mapped_column(String(8), nullable=False, default='paid',
                                      server_default='paid')
    device_limit: Mapped[int] = mapped_column(Integer, nullable=False)
    term_days: Mapped[int] = mapped_column(Integer, nullable=False)
    daily_traffic_limit_mb: Mapped[int | None] = mapped_column(Integer)
    price_amount: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class Subscription(Base):
    """Access grant belonging to the ACCOUNT; may cover devices on several nodes (D6)."""
    __tablename__ = 'master_subscriptions'
    __table_args__ = (CheckConstraint("status IN ('active', 'expired')", name='ck_master_subscription_status'),
                      CheckConstraint("kind IN ('paid', 'demo', 'legacy_demo')",
                                      name='ck_master_subscription_kind'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    tariff_id: Mapped[int] = mapped_column(ForeignKey('master_tariffs.id'), nullable=False)
    # Stamped at grant time. 'legacy_demo' rows are annulled history: they
    # neither entitle nor renew, but they consume the one-time demo right.
    kind: Mapped[str] = mapped_column(String(12), nullable=False, default='paid',
                                      server_default='paid')
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    status: Mapped[str] = mapped_column(String(8), nullable=False, default='active')
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    notification_revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default='0')


class BillingOrder(Base):
    """One fixed RUB quote. Never infer a payment from an order or browser redirect."""
    __tablename__ = 'master_billing_orders'
    __table_args__ = (
        UniqueConstraint('account_id', 'request_key', name='uq_billing_request'),
        Index('uq_billing_pending', 'account_id', unique=True, sqlite_where=text("state = 'pending'")),
        CheckConstraint("currency = 'RUB' AND price = credit + due AND credit >= 0 AND due > 0",
                        name='ck_billing_amount'),
        CheckConstraint('days > 0 AND device_limit > 0 AND valid_until > created_at', name='ck_billing_terms'),
        CheckConstraint("action IN ('purchase','renew','upgrade')", name='ck_billing_action'),
        CheckConstraint("state IN ('pending','expired','paid')", name='ck_billing_state'),
    )
    ref: Mapped[str] = mapped_column(String(32), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'))
    request_key: Mapped[str] = mapped_column(String(64))
    tariff_id: Mapped[int] = mapped_column(ForeignKey('master_tariffs.id'))
    code: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(128))
    device_limit: Mapped[int]
    days: Mapped[int]
    currency: Mapped[str] = mapped_column(String(3))
    price: Mapped[int]
    credit: Mapped[int]
    due: Mapped[int]
    action: Mapped[str] = mapped_column(String(12))
    basis: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(12))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime())
    valid_until: Mapped[datetime] = mapped_column(UTCDateTime())


class OnePlatAttempt(Base):
    """One durable reservation per order. A missing reply never permits a resend."""
    __tablename__ = 'master_oneplat_attempts'
    __table_args__ = (CheckConstraint("reason IN ('invoice_uncertain','invoice_invalid','invoice_timeout')",
                                      name='ck_oneplat_attempt_reason'),)
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_orders.ref'), primary_key=True)
    reason: Mapped[str | None] = mapped_column(String(32))


class OnePlatRelease(Base):
    """An operator confirmed no payable invoice remains. Never a grant or a refund."""
    __tablename__ = 'master_oneplat_releases'
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_oneplat_attempts.order_ref'), primary_key=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey('master_support_tickets.id'))
    at: Mapped[datetime] = mapped_column(UTCDateTime())


class OnePlatBinding(Base):
    """Written only by trusted invoice creation, never by the callback."""
    __tablename__ = 'master_oneplat_bindings'
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_orders.ref'), primary_key=True)
    payment_id: Mapped[str] = mapped_column(String(32), unique=True)
    guid: Mapped[str] = mapped_column(String(36), unique=True)


class OnePlatEvent(Base):
    """Redacted signed observations; unmatched orders must also be recordable."""
    __tablename__ = 'master_oneplat_events'
    __table_args__ = (
        CheckConstraint("outcome IN ('granted','confirmed','ignored','review')", name='ck_oneplat_outcome'),
        Index('ix_oneplat_review', 'outcome', 'received_at'),
        Index('ix_oneplat_event_order', 'order_ref', 'outcome', 'received_at'),
    )
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    order_ref: Mapped[str] = mapped_column(String(32))
    payment_id: Mapped[str] = mapped_column(String(32))
    status: Mapped[int]
    amount_rub: Mapped[int] = mapped_column(BigInteger)
    outcome: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(64))
    received_at: Mapped[datetime] = mapped_column(UTCDateTime())


class ExpressAttempt(Base):
    """One durable ExpressOplata reservation per order; never a second invoice."""
    __tablename__ = 'master_express_attempts'
    __table_args__ = (
        CheckConstraint("reason IS NULL OR reason IN ('invoice_timeout','invoice_invalid',"
                        "'invoice_uncertain','sbp_unavailable','ttl_short')",
                        name='ck_express_attempt_reason'),
    )
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_orders.ref'), primary_key=True)
    test: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # Immutable provider idempotency key: the local order ref.
    order_id: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class ExpressBinding(Base):
    """Invoice identity written only by a trusted create response or GET lookup."""
    __tablename__ = 'master_express_bindings'
    __table_args__ = (UniqueConstraint('invoice_id', name='uq_express_invoice'),)
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_orders.ref'), primary_key=True)
    invoice_id: Mapped[str] = mapped_column(String(64), nullable=False)
    test: Mapped[bool] = mapped_column(Boolean, nullable=False)
    pay_url: Mapped[str] = mapped_column(String(500), nullable=False)


class ExpressCheck(Base):
    """Durable GET reconciliation lease for one reserved invoice."""
    __tablename__ = 'master_express_checks'
    __table_args__ = (
        CheckConstraint("state IN ('pending','done','review')", name='ck_express_check_state'),
        Index('ix_express_check_due', 'state', 'next_attempt_at'),
    )
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_orders.ref'), primary_key=True)
    test: Mapped[bool] = mapped_column(Boolean, nullable=False)
    state: Mapped[str] = mapped_column(String(12), nullable=False, default='pending',
                                       server_default='pending')
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default='0')
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(64))


class ExpressEvent(Base):
    """Redacted durable webhook inbox; unmatched events are retained for review."""
    __tablename__ = 'master_express_events'
    __table_args__ = (
        CheckConstraint("outcome IN ('pending','granted','confirmed','ignored','review')",
                        name='ck_express_outcome'),
        CheckConstraint("status IN ('pending','done')", name='ck_express_event_status'),
        Index('ix_express_event_due', 'status', 'next_attempt_at'),
        Index('ix_express_event_order', 'order_ref', 'outcome', 'received_at'),
    )
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    test: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created: Mapped[int] = mapped_column(Integer, nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    # No FK: a signed event may name an order this master has never issued.
    order_ref: Mapped[str | None] = mapped_column(String(64))
    invoice_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(12), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default='0')
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class BillingFulfillment(Base):
    """A payment funds exactly one period, transferable to an upgrade only once."""
    __tablename__ = 'master_billing_fulfillments'
    __table_args__ = (
        Index('ix_billing_periods', 'subscription_id', 'end'),
        CheckConstraint('end > start AND start >= paid_at', name='ck_billing_period'),
    )
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_orders.ref'), primary_key=True)
    charge_id: Mapped[str] = mapped_column(String(128), unique=True)
    subscription_id: Mapped[int] = mapped_column(ForeignKey('master_subscriptions.id'))
    paid_at: Mapped[datetime] = mapped_column(UTCDateTime())
    start: Mapped[datetime] = mapped_column(UTCDateTime())
    end: Mapped[datetime] = mapped_column(UTCDateTime())
    transferred_to: Mapped[str | None] = mapped_column(ForeignKey('master_billing_orders.ref'))


class BillingRefund(Base):
    """Support ledger only: no money movement and no automatic access changes."""
    __tablename__ = 'master_billing_refunds'
    __table_args__ = (CheckConstraint('amount > 0', name='ck_billing_refund'),
                      Index('ix_billing_refunds_order', 'order_ref'))
    reference: Mapped[str] = mapped_column(String(128), primary_key=True)
    order_ref: Mapped[str] = mapped_column(ForeignKey('master_billing_fulfillments.order_ref'))
    amount: Mapped[int]
    actor: Mapped[str] = mapped_column(String(64))
    recorded_at: Mapped[datetime] = mapped_column(UTCDateTime())


class SubscriptionNotification(Base):
    """Transactional outbox; claims expire so a crashed sender cannot lose events."""
    __tablename__ = 'master_subscription_notifications'
    __table_args__ = (
        UniqueConstraint('subscription_id', 'revision', 'kind', name='uq_master_notification_event'),
        CheckConstraint("kind IN ('active', 'expired')", name='ck_master_notification_kind'),
        CheckConstraint("status IN ('pending', 'delivered', 'suppressed')", name='ck_master_notification_status'),
        CheckConstraint('revision >= 0 AND attempts >= 0', name='ck_master_notification_counters'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subscription_id: Mapped[int] = mapped_column(ForeignKey('master_subscriptions.id'), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    chat_id: Mapped[str] = mapped_column(String(64), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False, default='pending')
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    claim_token: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    message_id: Mapped[int | None] = mapped_column(Integer)


class Device(Base):
    """Subscriber device (peer) attached to exactly one node (D6); no auto-migration."""
    __tablename__ = 'master_devices'
    __table_args__ = (UniqueConstraint('account_id', 'name', name='uq_master_device_owner_name'),
                      CheckConstraint("status IN ('active', 'inactive', 'removed')", name='ck_master_device_status'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    node_id: Mapped[int] = mapped_column(ForeignKey('master_nodes.id'), nullable=False)
    # The subscriber NAME in the node's router configuration: the node bridge
    # addresses device operations by name, so the master carries the mapping.
    node_subscriber: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str | None] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    public_key: Mapped[str | None] = mapped_column(String(128))
    private_key: Mapped[EncryptedSecret | None] = mapped_column(SecretJSON())
    preshared_key: Mapped[EncryptedSecret | None] = mapped_column(SecretJSON())
    allowed_ips: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(8), nullable=False, default='inactive')
    # Preferred foreign exit for this device's chain; None keeps the node default.
    egress_node_id: Mapped[int | None] = mapped_column(ForeignKey('master_nodes.id'))
    tunnel_name: Mapped[str | None] = mapped_column(String(64))
    # Отпечаток системного ID первого приложения, которое начало использовать этот пир.
    client_fingerprint: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class DeviceOp(Base):
    """Pending device operation; the master worker executes it against Device.node_id's bridge."""
    __tablename__ = 'master_device_ops'
    __table_args__ = (CheckConstraint("op IN ('create', 'delete', 'activate', 'deactivate', 'expire')", name='ck_master_op_kind'),
                      CheckConstraint("status IN ('pending', 'applied', 'failed')", name='ck_master_op_status'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    node_id: Mapped[int] = mapped_column(ForeignKey('master_nodes.id'), nullable=False)
    op: Mapped[str] = mapped_column(String(12), nullable=False)
    device_id: Mapped[int | None] = mapped_column(ForeignKey('master_devices.id'))
    label: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(8), nullable=False, default='pending')
    detail: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    applied_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class Audit(Base):
    __tablename__ = 'master_audit'
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    detail: Mapped[str | None] = mapped_column(String(128))
    at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class Setting(Base):
    """Admin-editable master settings (key/value); e.g. the bot token (encrypted at the API layer)."""
    __tablename__ = 'master_settings'
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(256), nullable=False)


class PortalLink(Base):
    """Stable cabinet link for a Telegram-verified account (one per account).

    Unlike ``MagicLogin`` this is not single-use and has no TTL: it is the
    long-lived entry point sent by the bot, and it changes only when the user
    rotates it or the account is deleted. The token is stored hashed for lookup
    and encrypted so the bot can re-send the same link.
    """
    __tablename__ = 'master_portal_links'
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    token_secret: Mapped[EncryptedSecret] = mapped_column(SecretJSON(), nullable=False)
    # Отпечаток устройства, которое зарегистрировало аккаунт (для подсказки
    # «пир уже используется»); токен остаётся полным кабинетным.
    device_fingerprint: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class ClientInvite(Base):
    """Одноразовый код для регистрации абонента из нативного клиента.

    Сырой код не хранится: в БД только SHA-256 для поиска. Код гасится в момент
    создания аккаунта; аккаунт остаётся без подписки до выдачи её администратором.
    """
    __tablename__ = 'master_client_invites'
    __table_args__ = (Index('ix_master_client_invite_account', 'account_id'),)
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int | None] = mapped_column(ForeignKey('master_accounts.id'))
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default='admin')
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class ClientChallenge(Base):
    """Одноразовый proof-of-work вызов для открытой регистрации."""
    __tablename__ = 'master_client_challenges'
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    difficulty: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class TrafficUsage(Base):
    """Суточный счётчик байт по устройству; наполняется нодой воркером."""
    __tablename__ = 'master_traffic_usage'
    __table_args__ = (UniqueConstraint('device_id', 'day', name='uq_master_traffic_day'),
                      Index('ix_master_traffic_account_day', 'account_id', 'day'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    device_id: Mapped[int] = mapped_column(ForeignKey('master_devices.id'), nullable=False)
    day: Mapped[Date] = mapped_column(Date, nullable=False)
    bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    # Последние кумулятивные счётчики туннеля: дельта за день считается из них.
    rx_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tx_total: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class DemoGrant(Base):
    """S2a: durable, one-per-account Demo right (D6/O5).

    ``eligible`` means the right was claimed but no device exists yet, so there
    is deliberately NO deadline. ``active`` starts its 72h timer at the first
    device; ``exhausted``/``legacy`` are terminal and survive deletion of the
    device, expiry, a paid transition or a future account merge. Older Demo
    subscriptions are marked ``legacy`` by migration 0028 without deleting any
    subscription or traffic history.
    """
    __tablename__ = 'master_demo_grants'
    __table_args__ = (
        CheckConstraint("state IN ('eligible', 'active', 'exhausted', 'legacy')",
                        name='ck_master_demo_state'),
        CheckConstraint("reason IS NULL OR reason IN ('time', 'bytes')",
                        name='ck_master_demo_reason'),
    )
    account_id: Mapped[int] = mapped_column(
        ForeignKey('master_accounts.id', ondelete='CASCADE'), primary_key=True)
    state: Mapped[str] = mapped_column(String(10), nullable=False, default='eligible',
                                       server_default='eligible')
    reason: Mapped[str | None] = mapped_column(String(8))
    claimed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    first_device_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class RegistrationDevice(Base):
    """Учёт регистраций по локальному идентификатору устройства, а не по IP."""
    __tablename__ = 'master_registration_devices'
    __table_args__ = (UniqueConstraint('device_hash', 'day', name='uq_master_reg_device_day'),
                      Index('ix_master_reg_device_day', 'day'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    day: Mapped[Date] = mapped_column(Date, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class ScopedLink(Base):
    """Токен, выданный по share-коду: видит только один пир аккаунта."""
    __tablename__ = 'master_client_device_links'
    __table_args__ = (Index('ix_master_client_device_account', 'account_id'),)
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    device_id: Mapped[int] = mapped_column(ForeignKey('master_devices.id'), nullable=False)
    device_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    token_secret: Mapped[EncryptedSecret] = mapped_column(SecretJSON(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class ClientShare(Base):
    """Одноразовый код приглашения для подключения ещё одного устройства."""
    __tablename__ = 'master_client_shares'
    __table_args__ = (Index('ix_master_client_share_account', 'account_id'),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey('master_accounts.id'), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    token_secret: Mapped[EncryptedSecret] = mapped_column(SecretJSON(), nullable=False)
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    used_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class DeviceSubscription(Base):
    """Revocable per-device subscription link.

    The token is stored twice: as a SHA-256 hash for lookup and encrypted so the
    cabinet can re-display the same link and its QR on every visit instead of
    forcing a rotation. A link therefore stays valid until the user rotates it,
    removes the device, or the subscription expires.
    """
    __tablename__ = 'master_device_subscriptions'
    device_id: Mapped[int] = mapped_column(ForeignKey('master_devices.id'), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    token_secret: Mapped[EncryptedSecret | None] = mapped_column(SecretJSON())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class RuleSetSource(Base):
    """Auto-refreshing upstream list (e.g. the panel's built-in geoip/domain sources).

    The master keeps only the URL and interval; content lives in immutable
    ``RuleSet`` versions, so a refresh publishes a new version instead of
    rewriting history.
    """
    __tablename__ = 'master_rule_set_sources'
    __table_args__ = (UniqueConstraint('name', name='uq_master_ruleset_source_name'),
                      CheckConstraint("kind IN ('domain', 'ipcidr')",
                                      name='ck_master_ruleset_source_kind'),
                      CheckConstraint('interval_seconds >= 3600',
                                      name='ck_master_ruleset_source_interval'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=86400)
    version: Mapped[str | None] = mapped_column(String(32))
    last_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_error: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class RuleSet(Base):
    """Immutable rule-set version served to clients by exact version (ADR-0035 split rules).

    Clients fetch a pinned version through a `rule-provider`, so a published row
    must never change: a correction is a new version, and the served hash is
    verified on read.
    """
    __tablename__ = 'master_rule_sets'
    __table_args__ = (UniqueConstraint('kind', 'version', name='uq_master_ruleset_version'),
                      CheckConstraint("kind IN ('domain', 'ipcidr')", name='ck_master_ruleset_kind'),
                      CheckConstraint('entries > 0', name='ck_master_ruleset_entries'))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    # Which declared source produced this version ("ru-ips", "tg-domains", …);
    # the exporter resolves providers by source name, so several sets of one kind
    # can coexist (Russian traffic direct, Telegram forced through the tunnel).
    source: Mapped[str | None] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    entries: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class ContentDocument(Base):
    """Identity and the single atomic published pointer for a news/wiki document.

    ``published_revision`` is NULL while the document is a draft; publishing or
    unpublishing is one column update in one transaction. The composite FK to
    ``master_content_revisions(slug, revision)`` makes a dangling pointer
    impossible even if the API is bypassed. No account/CMS link is stored here.
    """
    __tablename__ = 'master_content_documents'
    __table_args__ = (
        CheckConstraint("kind IN ('news', 'wiki')", name='ck_master_content_kind'),
        ForeignKeyConstraint(
            ['slug', 'published_revision'],
            ['master_content_revisions.slug', 'master_content_revisions.revision'],
            name='fk_master_content_published'),
    )
    slug: Mapped[str] = mapped_column(String(96), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    published_revision: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class ContentRevision(Base):
    """Immutable numbered Markdown revision; the API never edits or deletes rows.

    A correction is a new revision, so history cannot be rewritten by an admin
    request. ``created_by`` is a plain label, not an account reference.
    """
    __tablename__ = 'master_content_revisions'
    __table_args__ = (
        UniqueConstraint('slug', 'revision', name='uq_master_content_revision'),
        CheckConstraint('revision >= 1', name='ck_master_content_revision_number'),
        Index('ix_master_content_revision_slug', 'slug', 'revision'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(String(96), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    created_by: Mapped[str] = mapped_column(String(16), nullable=False,
                                           default='admin', server_default='admin')


class SupportTicket(Base):
    """S4a: one support conversation from a guest, cabinet account or bot chat.

    The journal is owned by the master and survives delivery failures: no
    outbound message is required for a ticket or its first message to exist.
    A cabinet account link is nullable so the history also survives account
    deletion; the reply-channel snapshot belongs to the ticket, not to an
    audit row (audits store only numeric ticket IDs).
    """
    __tablename__ = 'master_support_tickets'
    __table_args__ = (
        CheckConstraint("source IN ('guest', 'portal', 'telegram')", name='ck_master_support_source'),
        CheckConstraint("status IN ('open', 'closed')", name='ck_master_support_status'),
        CheckConstraint("summary IS NULL OR length(summary) <= 200", name='ck_master_support_summary'),
        Index('ix_master_support_ticket_status', 'status', 'id'),
        Index('ix_master_support_ticket_account', 'account_id'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(8), nullable=False, default='open',
                                        server_default='open')
    summary: Mapped[str | None] = mapped_column(String(200))
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey('master_accounts.id', ondelete='SET NULL'))
    reply_email: Mapped[str | None] = mapped_column(String(254))
    reply_chat_id: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class SupportAlert(Base):
    """One operator signal per new ticket; no message or recipient copy."""
    __tablename__ = 'master_support_alerts'
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'delivered', 'failed', 'suppressed')",
                        name='ck_master_support_alert_status'),
        CheckConstraint('attempts BETWEEN 0 AND 5', name='ck_master_support_alert_attempts'),
        Index('ix_master_support_alert_due', 'status', 'next_attempt_at', 'ticket_id'),
    )
    ticket_id: Mapped[int] = mapped_column(ForeignKey('master_support_tickets.id'), primary_key=True)
    route_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False, server_default='pending')
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default='0')
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    claim_token: Mapped[str | None] = mapped_column(String(32))
    ack_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class SupportMessage(Base):
    """Immutable journal entry; operator replies are appended, never edited.

    ``reply_key`` is the client-owned idempotency key of S4b1. It is nullable so
    pre-existing user messages and older database rows remain valid.
    """
    __tablename__ = 'master_support_messages'
    __table_args__ = (
        CheckConstraint("author IN ('user', 'operator')", name='ck_master_support_author'),
        UniqueConstraint('reply_key', name='uq_master_support_reply_key'),
        Index('ix_master_support_message_ticket', 'ticket_id', 'id'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ticket_id: Mapped[int] = mapped_column(
        ForeignKey('master_support_tickets.id', ondelete='CASCADE'), nullable=False)
    author: Mapped[str] = mapped_column(String(8), nullable=False, default='user',
                                        server_default='user')
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    reply_key: Mapped[str | None] = mapped_column(String(128))


class SupportDelivery(Base):
    """S4b1 durable outbox for operator replies, independent of email proofs.

    The message row is the authoritative journal text; the delivery row stores
    an encrypted copy of the outbound body, a channel destination snapshot and
    a short lease. A worker claims under the DB lock, sends outside it, and ACKs
    only if its lease is still current. Telegram rows are queued in this slice
    but delivered by the next bot-owned slice.
    """
    __tablename__ = 'master_support_deliveries'
    __table_args__ = (
        CheckConstraint("channel IN ('email', 'telegram')",
                        name='ck_master_support_delivery_channel'),
        CheckConstraint("status IN ('pending', 'delivered', 'failed')",
                        name='ck_master_support_delivery_status'),
        CheckConstraint('attempts >= 0', name='ck_master_support_delivery_attempts'),
        UniqueConstraint('message_id', 'channel', name='uq_master_support_delivery_channel'),
        Index('ix_master_support_delivery_due', 'status', 'next_attempt_at'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    message_id: Mapped[int] = mapped_column(
        ForeignKey('master_support_messages.id', ondelete='CASCADE'), nullable=False)
    channel: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False, default='pending',
                                        server_default='pending')
    destination: Mapped[str] = mapped_column(String(254), nullable=False)
    body_secret: Mapped[EncryptedSecret | None] = mapped_column(SecretJSON())
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0,
                                          server_default='0')
    claim_token: Mapped[str | None] = mapped_column(String(64))
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    ack_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class SupportBotReceipt(Base):
    """Durable (bot, update_id) receipt: bot replay/restart cannot duplicate intake.

    ``origin`` marks the receipt that first created the ticket. Followups store
    durable dedup receipts too, but they never grant delivery rights to a bot
    that did not originate the conversation.
    """
    __tablename__ = 'master_support_bot_updates'
    bot_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    update_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ticket_id: Mapped[int] = mapped_column(
        ForeignKey('master_support_tickets.id', ondelete='CASCADE'), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    origin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True,
                                         server_default=true())


class SupportRateLimit(Base):
    """Hashed durable buckets shared by all web workers; no IP header is trusted."""
    __tablename__ = 'master_support_rate_limits'
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class DownloadRelease(Base):
    """S3b: one manually uploaded installer, immutable once stored.

    Bytes live outside the app tree; the database holds identity, the server
    computed SHA-256 and the operator's explicit confirmations. A digest is
    NOT a signature: publication requires a separate human signature/provenance
    confirmation with an external reference.
    """
    __tablename__ = 'master_download_releases'
    __table_args__ = (
        CheckConstraint("platform IN ('android', 'linux', 'windows', 'darwin')",
                        name='ck_download_release_platform'),
        CheckConstraint('size_bytes > 0', name='ck_download_release_size'),
        CheckConstraint('signature_at IS NULL OR provenance_url IS NOT NULL',
                        name='ck_download_release_provenance'),
        UniqueConstraint('platform', 'id', name='uq_download_release_platform_id'),
        UniqueConstraint('storage_key', name='uq_download_release_storage_key'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(String(128), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(64), nullable=False)
    media_type: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    github_url: Mapped[str | None] = mapped_column(String(2048))
    provenance_url: Mapped[str | None] = mapped_column(String(2048))
    tested_by: Mapped[str | None] = mapped_column(String(64))
    tested_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    signature_by: Mapped[str | None] = mapped_column(String(64))
    signature_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_by: Mapped[str] = mapped_column(String(64), nullable=False,
                                           default='admin', server_default='admin')
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False,
                                                default=utcnow)


class DownloadPlatform(Base):
    """D11/D12: one independent pair of pointers per platform.

    Publishing moves ``previous`` to the old ``current`` and installs the new
    release as ``current`` in one transaction. The composite FKs make a
    dangling pointer or a cross-platform release impossible; older files stay
    on disk but are no longer served.
    """
    __tablename__ = 'master_download_platforms'
    __table_args__ = (
        CheckConstraint('current_release_id IS NOT NULL OR previous_release_id IS NULL',
                        name='ck_download_platform_pointer'),
        ForeignKeyConstraint(
            ['platform', 'current_release_id'],
            ['master_download_releases.platform', 'master_download_releases.id'],
            name='fk_download_platform_current'),
        ForeignKeyConstraint(
            ['platform', 'previous_release_id'],
            ['master_download_releases.platform', 'master_download_releases.id'],
            name='fk_download_platform_previous'),
    )
    platform: Mapped[str] = mapped_column(String(16), primary_key=True)
    current_release_id: Mapped[int | None] = mapped_column(Integer)
    previous_release_id: Mapped[int | None] = mapped_column(Integer)


class MediaImage(Base):
    """S3b: validated raster asset for news/wiki; publish is a column update."""
    __tablename__ = 'master_media_images'
    __table_args__ = (
        CheckConstraint("media_type IN ('image/png', 'image/jpeg', 'image/webp')",
                        name='ck_media_image_type'),
        CheckConstraint('size_bytes > 0', name='ck_media_image_size'),
        UniqueConstraint('storage_key', name='uq_media_image_storage_key'),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(128), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(64), nullable=False)
    media_type: Mapped[str] = mapped_column(String(16), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    width: Mapped[int] = mapped_column(Integer, nullable=False)
    height: Mapped[int] = mapped_column(Integer, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_by: Mapped[str] = mapped_column(String(64), nullable=False,
                                           default='admin', server_default='admin')
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False,
                                                default=utcnow)

def make_engine(database_url=None):
    url = database_url or os.environ.get('VS_MASTER_DATABASE_URL', 'sqlite:///vs-master.db')
    sqlite = url.startswith('sqlite:')
    options = {'connect_args': {'check_same_thread': False}} if sqlite else {}
    if url in ('sqlite://', 'sqlite:///:memory:'):
        options['poolclass'] = StaticPool
    engine = create_engine(url, **options)
    if sqlite:
        @event.listens_for(engine, 'connect')
        def sqlite_pragmas(connection, record):
            cursor = connection.cursor()
            cursor.execute('PRAGMA foreign_keys=ON')
            # Shared in-memory databases cannot use WAL.
            if url not in ('sqlite://', 'sqlite:///:memory:'):
                cursor.execute('PRAGMA journal_mode=WAL')
            cursor.close()
    return engine
