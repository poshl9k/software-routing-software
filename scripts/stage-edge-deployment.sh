#!/usr/bin/env bash
# Stage-only overlay for the authorized lab router edge-1921681010.
#
# Live host stays read-only: the ONLY remote writes are under the disposable
# /var/tmp/vs-router-stage-* directory. No service is restarted, no /etc file,
# no installed package file and no configuration is touched. Nothing here is an
# apply -- it builds and verifies a candidate overlay for later review.
set -euo pipefail

HOST_ALIAS='edge-1921681010'
HOST_IP='192.168.10.10'
BIND_IP='192.168.10.69'          # this workstation's lab address
EXPECTED_FP='SHA256:PN/msRrWXVb2kWz2zQADyfUPVuU2houwG6u76RVP34I'
PKG='/usr/local/lib/python3.13/dist-packages/vs_router'
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_PATCH="$HERE/patches/edge-10.10-agent.patch"
RULESETS_PATCH="$HERE/patches/edge-10.10-rulesets.patch"
VERIFIER="$HERE/verify_staged_ruleset.py"

sshx()  { ssh -b "$BIND_IP" -o BatchMode=yes "$HOST_ALIAS" "$@"; }
scpx()  { scp -o BindAddress="$BIND_IP" -o BatchMode=yes "$@"; }

echo '[1/7] local preconditions'
for file in "$AGENT_PATCH" "$RULESETS_PATCH" "$VERIFIER"; do
    [ -f "$file" ] || { echo "missing $file" >&2; exit 1; }
done

echo '[2/7] alias and host fingerprint (authorization scope)'
actual_host="$(ssh -G "$HOST_ALIAS" | awk '/^hostname /{print $2; exit}')"
if [ "$actual_host" != "$HOST_IP" ]; then
    echo "alias $HOST_ALIAS points at $actual_host, refusing" >&2; exit 1
fi
actual_fp="$(ssh-keyscan -t ed25519 "$HOST_IP" 2>/dev/null | ssh-keygen -lf - | awk '{print $2}')"
if [ "$actual_fp" != "$EXPECTED_FP" ]; then
    echo "fingerprint mismatch: $actual_fp" >&2; exit 1
fi
echo "host $HOST_IP $actual_fp OK"

STAGE="/var/tmp/vs-router-stage-$(date -u +%Y%m%dT%H%M%SZ)-$$"
echo "[3/7] copying installed package into $STAGE/pkg (host source untouched)"
sshx "mkdir -p '$STAGE/pkg' && cp -a '$PKG' '$STAGE/pkg/' && \
      find '$STAGE/pkg/vs_router' -name '*.py' -exec sed -i 's/\r$//' {} +"

echo '[4/7] verifying installed source hashes before overlaying (host-specific code guard)'
# Normalized SHA256 of the *installed* files observed on this host. A mismatch
# means the host drifted since the patches were prepared: stop rather than
# silently overwriting a hotfix (e.g. the sing-box 1.14.2 matcher shape or the
# older rulesets.py). Schema/validators are deliberately NOT in this set.
sshx "python3 - <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path('$STAGE/pkg/vs_router')
expected = {
    'agent/daemon.py': '561934f84212f206a4f25ed4d633d3410733d53748b5eac40c15319a02bc0df1',
    'agent/tunnel_policy.py': 'c0853843ecb5e8ac49aec636e0b91311391df95e4ecfc858705d1180bfe6ac05',
    'agent/apply.py': 'db945e4e06e80dd8b05c2567b342d8a2e4eb320b99a39255f747a3760f9dd7d1',
    'agent/downloader.py': 'ef96d83694f79e07f987c6fa4845e7c95c149cbd18c301a86c807d9c769ce967',
    'agent/rulesets.py': '8242e089065103792bcd4b164f1e51ad979730d407aff8dc9420d6485dbb151e',
    'generators/singbox.py': '1a58cf25d8bfaeca4f84fdc255b499fe1b00a8192d6639ff3c30e1eab5a87345',
    'ruleset_paths.py': 'd8e8b3fd325866189355a263a9e7a7dd92d30090fa02be92f6880b912feba800',
}
bad = [name for name, digest in expected.items()
       if hashlib.sha256((root / name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() != digest]
print('HASH_GUARD', 'FAIL' if bad else 'OK', ' '.join(bad))
sys.exit(1 if bad else 0)
PY"

echo '[5/7] applying both patches to the private stage copy only'
scpx "$AGENT_PATCH" "edge-1921681010:$STAGE/agent.patch"
scpx "$RULESETS_PATCH" "edge-1921681010:$STAGE/rulesets.patch"
scpx "$VERIFIER" "edge-1921681010:$STAGE/verify_staged_ruleset.py"
sshx "cd '$STAGE/pkg' && \
      patch -p3 --batch --dry-run < '$STAGE/agent.patch' && \
      patch -p3 --batch          < '$STAGE/agent.patch' && \
      patch -p3 --batch --dry-run < '$STAGE/rulesets.patch' && \
      patch -p3 --batch          < '$STAGE/rulesets.patch'"

echo '[6/7] imports + generation on the applied snapshot (no secrets printed)'
sshx "PYTHONPATH='$STAGE/pkg' python3 '$STAGE/verify_staged_ruleset.py' '$STAGE/pkg'"

echo '[7/7] done'
echo "STAGE=$STAGE"
echo 'Live host unchanged: no service, config or installed code was modified.'
