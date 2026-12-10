#!/usr/bin/env bash
# Установка веб-контура мастера на 48.103.254.105.
# Идемпотентно: копирует Caddyfile и заглушку, делает бэкап, валидирует, reload.
# Запуск от root на мастере: bash install.sh
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE_ROOT="/var/www/vell-serv"
CADDYFILE="/etc/caddy/Caddyfile"
STAMP="$(date +%Y%m%d-%H%M%S)"

[ "$(id -u)" -eq 0 ] || { echo "нужен root" >&2; exit 1; }
command -v caddy >/dev/null || { echo "caddy не найден" >&2; exit 1; }

install -d -m 755 "$SITE_ROOT"
for asset in index.html site.js; do
    install -m 644 -o root -g root "$SRC_DIR/$asset" "$SITE_ROOT/$asset"
done

if [ -f "$CADDYFILE" ]; then
    cp -a "$CADDYFILE" "${CADDYFILE}.bak-${STAMP}"
fi
install -m 644 -o root -g root "$SRC_DIR/Caddyfile" "$CADDYFILE"

caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null
systemctl reload caddy

echo "OK: ${CADDYFILE} (бэкап ${CADDYFILE}.bak-${STAMP}), статика в ${SITE_ROOT}"
