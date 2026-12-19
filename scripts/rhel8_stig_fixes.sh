#!/usr/bin/env bash
# Simple RHEL 8 STIG fix runner.
# Usage: sudo bash rhel8_stig_fixes.sh V-230264 [V-230265 ...]
# List supported IDs: bash rhel8_stig_fixes.sh --list
#
# To add a fix:
#   1. Copy a function below and rename it to the real STIG ID.
#   2. Replace the placeholder with your tested commands.
#   3. Add its name to STIG_IDS near the bottom of this file.
# Use "|| return 1" after commands that must succeed.
# This script does NOT reboot automatically.

set -u

# --- STIG FIX FUNCTIONS ---
# Both functions below are EXAMPLES ONLY. They make no changes.

V-000001() {
    # command_one || return 1
    echo "V-000001 is a placeholder; no fix has been implemented." >&2
    return 1
}

V-000002() {
    # command_one || return 1
    # command_two || return 1
    echo "V-000002 is a placeholder; no fix has been implemented." >&2
    return 1
}

# --- AVAILABLE STIG IDS ---
# Add each new function name here. Only listed functions can be run.
STIG_IDS=(V-000001 V-000002)

usage() {
    printf 'Usage: sudo bash %s V-xxxxxx [V-yyyyyy ...]\n' "$0"
    printf '       bash %s --list\n' "$0"
}

if (( $# == 0 )); then
    usage
    exit 2
fi

case "$1" in
    -h|--help) usage; exit 0 ;;
    -l|--list) printf '%s\n' "${STIG_IDS[@]}"; exit 0 ;;
esac

if (( EUID != 0 )); then
    echo 'Run as root (for example, with sudo) to apply STIG fixes.' >&2
    exit 1
fi

failures=0
for stig in "$@"; do
    listed=false
    for available in "${STIG_IDS[@]}"; do
        if [[ "$stig" == "$available" ]]; then
            listed=true
            break
        fi
    done

    if [[ "$listed" != true ]] || ! declare -F "$stig" >/dev/null; then
        printf '[SKIP] %s: not in STIG_IDS or no matching function\n' "$stig" >&2
        ((failures += 1))
        continue
    fi

    printf '\n[RUN] %s\n' "$stig"
    if "$stig"; then
        printf '[OK] %s\n' "$stig"
    else
        printf '[FAIL] %s\n' "$stig" >&2
        ((failures += 1))
    fi
done

(( failures == 0 ))
