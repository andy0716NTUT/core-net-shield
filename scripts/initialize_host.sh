#!/bin/sh
# Bounded, idempotent prerequisites only; never loads a module or edits rules.
set -eu

role=
apply=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --role) [ "$#" -ge 2 ] || exit 2; role="$2"; shift 2 ;;
        --apply) apply=yes; shift ;;
        *) echo 'Usage: initialize_host.sh --role server|client [--apply]' >&2; exit 2 ;;
    esac
done
case "$role" in server|client) ;; *) echo 'Explicit server/client role required' >&2; exit 2 ;; esac
[ "$(uname -s)" = Linux ] || { echo 'Linux required' >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo 'Run as the ordinary SSH account, not root' >&2; exit 2; }

kernel="$(uname -r)"
case "$kernel" in ''|*[!a-zA-Z0-9._+-]*) echo 'Unsupported kernel name' >&2; exit 2 ;; esac
printf 'ROLE=%s\nKERNEL=%s\nARCH=%s\n' "$role" "$kernel" "$(uname -m)"
printf 'MATCHING_HEADERS='
if [ -e "/lib/modules/$kernel/build/Makefile" ]; then printf 'PRESENT\n'; else printf 'MISSING\n'; fi
for tool in python3 gcc make git iptables nft mokutil; do
    if command -v "$tool" >/dev/null 2>&1; then printf '%s=PRESENT\n' "$tool";
    else printf '%s=MISSING\n' "$tool"; fi
done
printf 'MODULE_PRESENT='
if [ -d /sys/module/net_guard ]; then printf 'YES\n'; else printf 'NO\n'; fi
if command -v mokutil >/dev/null 2>&1; then mokutil --sb-state || true; fi

[ "$apply" = yes ] || { echo 'CHECK_ONLY: no files or packages changed'; exit 0; }
command -v timeout >/dev/null 2>&1 || { echo 'timeout required before apply' >&2; exit 2; }
command -v apt-get >/dev/null 2>&1 || { echo 'Only apt-based hosts supported for apply' >&2; exit 2; }
sudo -n true || { echo 'BLOCKED: passwordless permission for required sudo operation unavailable' >&2; exit 2; }

# Only packages actually absent are requested; never upgrade the OS/kernel.
packages=
command -v python3 >/dev/null 2>&1 || packages="$packages python3"
if [ "$role" = server ]; then
    command -v gcc >/dev/null 2>&1 || packages="$packages gcc"
    command -v make >/dev/null 2>&1 || packages="$packages make"
    command -v git >/dev/null 2>&1 || packages="$packages git"
    command -v iptables >/dev/null 2>&1 || packages="$packages iptables"
    if [ ! -e "/lib/modules/$kernel/build/Makefile" ]; then
        packages="$packages linux-headers-$kernel"
    fi
fi
if [ -n "$packages" ]; then
    # Whitespace splitting is intentional: only hard-coded package tokens and
    # the validated kernel release can enter this list.
    timeout -k 10s 180s sudo -n apt-get -o DPkg::Lock::Timeout=15 -o Acquire::Retries=1 \
        -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 update
    for package in $packages; do
        apt-cache show "$package" >/dev/null 2>&1 || {
            echo "BLOCKED: required exact package unavailable: $package" >&2; exit 2;
        }
    done
    timeout -k 10s 240s sudo -n env DEBIAN_FRONTEND=noninteractive apt-get \
        -o DPkg::Lock::Timeout=15 -o Acquire::Retries=1 \
        -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 \
        install --yes --no-install-recommends --no-upgrade $packages
fi

# New user-owned workspace only. Never migrate or overwrite an existing repo.
workspace="$HOME/netguard-work"
if [ -L "$workspace" ]; then echo 'BLOCKED: workspace is a symlink' >&2; exit 2; fi
umask 077
mkdir -p "$workspace/releases" "$workspace/results"
printf 'INITIALIZED: role=%s workspace=~/netguard-work\n' "$role"
echo 'No module loaded; no cron/service enabled; firewall and Secure Boot unchanged.'
