"""S2a: durable demo identity, one-time grant and terminal 72h/3 GiB rules.

Prior Demo subscriptions are annulled without deleting history: their rows get
a ``legacy_demo`` marker and ``status='expired'`` (the original expiry and all
traffic rows remain). Every account with such history gets a consumed grant
marker, so no reissue — including after a future account merge. The downgrade
refuses to discard any marker silently.

Pre-0028 data has no identity column: only a tariff's mutable name/parameters
can hint at Demo. An operator must audit historical tariffs before running
this migration on an existing database; see ``docs/master-demo.md``.
"""
import os

from alembic import op
import sqlalchemy as sa

revision = '0028_master_demo_rules'
down_revision = '0027_master_release_uploads'
branch_labels = None
depends_on = None

LEGACY_TARIFF_IDS_ENV = 'VS_MASTER_LEGACY_DEMO_TARIFF_IDS'


def inferred_legacy_ids(connection):
    """Resolve historical Demo tariffs with an explicit operator decision.

    ``None`` means the operator did not answer the preflight question; an
    empty set is an explicit, audited "there were no legacy Demo tariffs".
    Subscription history always requires that answer: a tariff still named
    ``Demo`` is not proof, because another, older Demo may have been renamed
    and would otherwise silently stay paid. Device limit/term are diagnostic
    hints only — never proof of provenance.
    """
    declared = os.environ.get(LEGACY_TARIFF_IDS_ENV)
    named = {row[0] for row in connection.execute(sa.text(
        "SELECT id FROM master_tariffs WHERE name = 'Demo'"))}
    has_history = bool(connection.scalar(sa.text(
        'SELECT count(*) FROM master_subscriptions')))
    if declared is None:
        # Only a fresh database with no subscription history may infer the
        # seeded Demo name. With any history the audit is mandatory, even if
        # a tariff is still named Demo (no heuristic shortcut).
        if not has_history:
            return named
        candidates = [f'{row[0]}:{row[1]}' for row in connection.execute(sa.text(
            "SELECT id, name FROM master_tariffs WHERE device_limit = 1 "
            "AND term_days = 7 ORDER BY id"))]
        hint = ', '.join(candidates) if candidates else 'none'
        raise RuntimeError(
            '0028 cannot prove which historical tariffs were Demo from a name, '
            'a rename or parameters. Subscription history exists, so set '
            f'{LEGACY_TARIFF_IDS_ENV} to comma-separated legacy tariff ids '
            '(empty string = audited "none") before upgrading. '
            f'Tariffs currently named "Demo": {sorted(named) or "none"}. '
            'Heuristic candidates (device_limit = 1 AND term_days = 7) are NOT '
            f'proof: {hint}')

    parts = [part.strip() for part in declared.split(',') if part.strip()]
    ids = set()
    for part in parts:
        if not part.isdigit() or int(part) <= 0:
            raise RuntimeError(f'{LEGACY_TARIFF_IDS_ENV}: expected tariff ids, got {declared!r}')
        ids.add(int(part))
    existing = {row[0] for row in connection.execute(sa.text(
        'SELECT id FROM master_tariffs'))}
    unknown = ids - existing
    if unknown:
        raise RuntimeError(f'{LEGACY_TARIFF_IDS_ENV}: unknown tariff ids {sorted(unknown)}')
    omitted = named - ids
    if omitted:
        raise RuntimeError(
            f'{LEGACY_TARIFF_IDS_ENV} must include tariffs named "Demo" '
            f'({sorted(omitted)}); audit them before declaring other ids')
    return ids


def upgrade():
    connection = op.get_bind()
    legacy_ids = inferred_legacy_ids(connection)
    id_filter = ', '.join(str(value) for value in sorted(legacy_ids))
    with op.batch_alter_table('master_tariffs') as batch:
        batch.add_column(sa.Column('kind', sa.String(8), nullable=False,
                                   server_default='paid'))
        batch.create_check_constraint('ck_master_tariff_kind', "kind IN ('paid', 'demo')")
    if id_filter:
        op.execute(sa.text("UPDATE master_tariffs SET kind = 'demo', "
                           f"daily_traffic_limit_mb = NULL WHERE id IN ({id_filter})"))

    with op.batch_alter_table('master_subscriptions') as batch:
        batch.add_column(sa.Column('kind', sa.String(12), nullable=False,
                                   server_default='paid'))
        batch.create_check_constraint(
            'ck_master_subscription_kind', "kind IN ('paid', 'demo', 'legacy_demo')")
    # Owner decision O5: all previous demos are annulled, not grandfathered.
    op.execute(sa.text("UPDATE master_subscriptions SET kind = 'legacy_demo', "
                       "status = 'expired' WHERE tariff_id IN "
                       "(SELECT id FROM master_tariffs WHERE kind = 'demo')"))

    op.create_table(
        'master_demo_grants',
        sa.Column('account_id', sa.Integer(),
                  sa.ForeignKey('master_accounts.id', ondelete='CASCADE'),
                  primary_key=True, nullable=False),
        sa.Column('state', sa.String(10), nullable=False, server_default='eligible'),
        sa.Column('reason', sa.String(8)),
        sa.Column('claimed_at', sa.DateTime(), nullable=False),
        sa.Column('first_device_at', sa.DateTime()),
        sa.Column('expires_at', sa.DateTime()),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.CheckConstraint("state IN ('eligible', 'active', 'exhausted', 'legacy')",
                           name='ck_master_demo_state'),
        sa.CheckConstraint("reason IS NULL OR reason IN ('time', 'bytes')",
                           name='ck_master_demo_reason'),
    )
    op.execute(sa.text("""
        INSERT INTO master_demo_grants
            (account_id, state, reason, claimed_at, first_device_at, expires_at, updated_at)
        SELECT s.account_id, 'legacy', 'time', CURRENT_TIMESTAMP, NULL, MAX(s.expires_at),
               CURRENT_TIMESTAMP
          FROM master_subscriptions s
         WHERE s.kind = 'legacy_demo'
           AND NOT EXISTS (SELECT 1 FROM master_demo_grants g
                            WHERE g.account_id = s.account_id)
         GROUP BY s.account_id
    """))


def downgrade():
    connection = op.get_bind()
    markers = connection.execute(sa.text(
        'SELECT (SELECT count(*) FROM master_demo_grants) + '
        '(SELECT count(*) FROM master_subscriptions '
        "WHERE kind IN ('demo', 'legacy_demo'))")).scalar()
    if markers:
        raise RuntimeError(
            'refusing destructive downgrade with demo grants; back up first')
    op.drop_table('master_demo_grants')
    with op.batch_alter_table('master_subscriptions') as batch:
        batch.drop_constraint('ck_master_subscription_kind', type_='check')
        batch.drop_column('kind')
    with op.batch_alter_table('master_tariffs') as batch:
        batch.drop_constraint('ck_master_tariff_kind', type_='check')
        batch.drop_column('kind')
