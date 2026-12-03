#!/bin/sh
# One state store and one rule engine for every supported V2 operation.
set -eu
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
case "${1:-help}" in
    load|unload|reload|install-cron|remove-cron|reset-logs|ban|violations|blocks|banned|alerts|logs|cron)
        echo 'Legacy command retired. Use V2 --help and the reviewed deployment/signing SOP; no action taken.' >&2
        exit 2 ;;
    help|-h|--help)
        exec python3 "$here/../tools/netguard_policy.py" --help ;;
    run-autoblock)
        shift; exec sh "$here/autoblock.sh" "$@" ;;
    run-cleanup)
        shift; exec sh "$here/cleanup.sh" "$@" ;;
    unban-all)
        shift; exec sh "$here/unban.sh" --all "$@" ;;
esac
exec python3 "$here/../tools/netguard_policy.py" \
    --config "${NETGUARD_CONFIG:-/etc/netguard/policy.json}" \
    --state-dir "${NETGUARD_STATE_DIR:-/var/lib/netguard}" "$@"
