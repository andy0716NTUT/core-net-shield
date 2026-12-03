#!/bin/sh
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
[ "$#" -ge 1 ] || { echo 'Usage: unban.sh <ip>|--all [--apply] [--confirm]' >&2; exit 2; }
target="$1"
shift
apply=
confirm=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --apply) apply=--apply ;;
        --confirm) confirm=--confirm ;;
        *) echo 'Unsupported unban option' >&2; exit 2 ;;
    esac
    shift
done
# Only fixed flags undergo intentional word splitting, never an address/path.
if [ "$target" = --all ]; then
    exec python3 "$here/../tools/netguard_policy.py" \
        --config "${NETGUARD_CONFIG:-/etc/netguard/policy.json}" \
        --state-dir "${NETGUARD_STATE_DIR:-/var/lib/netguard}" $apply rollback $confirm
fi
[ -z "$confirm" ] || { echo '--confirm is for --all only' >&2; exit 2; }
exec python3 "$here/../tools/netguard_policy.py" \
    --config "${NETGUARD_CONFIG:-/etc/netguard/policy.json}" \
    --state-dir "${NETGUARD_STATE_DIR:-/var/lib/netguard}" $apply unban "$target"
