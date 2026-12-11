#!/usr/bin/env bash
# Idempotent deploy of this checkout to a lab router over SSH.
#
# Copies only files whose normalized content differs, so a rerun is a no-op;
# restarts the web and agent units only when something actually changed and
# then verifies health. Every replaced file is backed up on the host first.
#
# Usage:
#   scripts/deploy-lab-router.sh <ssh-alias> [repo-root]
#
# The alias must already resolve in ~/.ssh/config with the host key pinned
# (see docs/deploy-ssh.md). Nothing here touches /etc or the applied config:
# only the installed Python package and the static UI bundle are replaced.
set -euo pipefail

HOST=${1:?usage: deploy-lab-router.sh <ssh-alias> [repo-root]}
ROOT=${2:-$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)}
PKG=${VS_ROUTER_PKG:-/usr/local/lib/python3.13/dist-packages/vs_router}
UI=${VS_ROUTER_UI:-/var/lib/vs-router/ui}
BACKUP="/root/deploy-$(date -u +%Y%m%dT%H%M%SZ)"

# Files installed as a package, in tree order. A file missing from the host is
# created; an unchanged file is skipped.
# Only files whose installed copy was verified against this tree. Extend the
# list deliberately: a module the host hot-patched would be overwritten here.
FILES=(schema.py validators.py local_rules.py ruleset_paths.py
       generators/singbox.py
       agent/apply.py agent/downloader.py agent/daemon.py agent/presets.py
       agent/rpc.py agent/source_update_job.py agent/catalog_prefetch.py
       api/rulesets.py)

ssh -o BatchMode=yes "$HOST" "mkdir -p '$BACKUP'"
changed=0
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

remote_sum() {
    ssh -o BatchMode=yes "$HOST" "python3 -c \"import hashlib,pathlib;p=pathlib.Path('$PKG/$1');print(hashlib.sha256(p.read_bytes().replace(b'\\\\r\\\\n',b'\\\\n')).hexdigest() if p.exists() else '-')\""
}

for f in "${FILES[@]}"; do
    [ -f "$ROOT/backend/src/vs_router/$f" ] || continue
    tr -d '\r' < "$ROOT/backend/src/vs_router/$f" > "$scratch/candidate"
    if [ "$(sha256sum "$scratch/candidate" | cut -d' ' -f1)" = "$(remote_sum "$f")" ]; then
        printf 'same  %s\n' "$f"
        continue
    fi
    printf 'COPY  %s\n' "$f"
    ssh -o BatchMode=yes "$HOST" "install -D -m 0644 '$PKG/$f' '$BACKUP/$f' 2>/dev/null || true"
    scp -q -o BatchMode=yes "$scratch/candidate" "$HOST:$PKG/$f"
    changed=1
done

# The panel bundle is replaced as a whole; compare its entry point only.
if [ -d "$ROOT/frontend/dist" ]; then
    if [ "$(sha256sum "$ROOT/frontend/dist/index.html" | cut -d' ' -f1)" \
         != "$(ssh -o BatchMode=yes "$HOST" "sha256sum '$UI/index.html' 2>/dev/null | cut -d' ' -f1")" ]; then
        echo 'COPY  frontend/dist'
        ssh -o BatchMode=yes "$HOST" "cp -a '$UI' '$BACKUP/ui'"
        scp -qr -o BatchMode=yes "$ROOT/frontend/dist/." "$HOST:$UI/"
        changed=1
    else
        echo 'same  frontend/dist'
    fi
fi

if [ "$changed" = 0 ]; then
    echo "NOTHING_CHANGED backup=$BACKUP"
    exit 0
fi

# Purge bytecode of replaced modules: a stale .pyc must not shadow the new code.
ssh -o BatchMode=yes "$HOST" "find '$PKG' -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true"
ssh -o BatchMode=yes "$HOST" "systemctl restart vs-router-web && systemctl try-restart vs-router-agent && sleep 3 \
    && systemctl is-active vs-router-web vs-router-agent vs-router-singbox \
    && curl -ks --max-time 5 https://127.0.0.1/health"
echo "APPLIED backup=$BACKUP"
