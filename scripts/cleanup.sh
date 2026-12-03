#!/bin/sh
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec python3 "$here/../tools/netguard_policy.py" \
    --config "${NETGUARD_CONFIG:-/etc/netguard/policy.json}" \
    --state-dir "${NETGUARD_STATE_DIR:-/var/lib/netguard}" "$@" expire
