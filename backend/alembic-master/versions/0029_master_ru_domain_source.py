"""Point the RU domain source at the aggregate list (`category-ru`).

Migration 0011 seeded `data/tld-ru`, which is 12 TLD labels (`ru`, `su`,
`moscow`, `xn--p1ai`, …). As a routing set that only matches the `.ru`/`.su`
suffixes and misses `vk.com`, `mail.ru`, `ozon.ru`-style services on foreign
CDNs — the reason the node's `ru-domains` set was effectively empty. The
upstream aggregate `category-ru` pulls the per-topic Russian lists through
`include:`, and the importer now resolves those (bounded, same guards).

Existing `domain` versions published from the TLD list are left in place: they
are immutable history. The source row is rewired and its check state cleared so
the worker publishes the real list on its next pass.
"""
from alembic import op
import sqlalchemy as sa

revision = '0029_master_ru_domain_source'
down_revision = '0028_master_demo_rules'
branch_labels = None
depends_on = None

OLD_URL = ('https://raw.githubusercontent.com/v2fly/domain-list-community/'
           'master/data/tld-ru')
NEW_URL = ('https://raw.githubusercontent.com/v2fly/domain-list-community/'
           'master/data/category-ru')


def upgrade():
    bind = op.get_bind()
    bind.execute(sa.text(
        'UPDATE master_rule_set_sources SET url = :new, version = NULL, '
        "last_checked_at = NULL, last_error = NULL WHERE name = 'ru-domains'"), {'new': NEW_URL})


def downgrade():
    bind = op.get_bind()
    bind.execute(sa.text(
        'UPDATE master_rule_set_sources SET url = :old, version = NULL, '
        "last_checked_at = NULL, last_error = NULL WHERE name = 'ru-domains'"), {'old': OLD_URL})
