#!/bin/sh
# V2: no flat-file transaction or direct INPUT rule mutation.
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec python3 "$here/../tools/netguard_policy.py" \
    --config "${NETGUARD_CONFIG:-/etc/netguard/policy.json}" \
    --state-dir "${NETGUARD_STATE_DIR:-/var/lib/netguard}" \
    "$@" ingest --alerts "${ALERT_LOG:-/var/log/net_guard/alert.log}"
