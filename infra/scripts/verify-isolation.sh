#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# KacaBox — Single-NIC Anti-Leak Isolation Self-Test
# Verifies nftables RFC1918 block, primary NIC egress kill-switch & Libvirt bridge
# =============================================================================

PASS=0
FAIL=0

check_ok()   { echo -e "\033[0;32m[PASS]\033[0m $*"; PASS=$((PASS + 1)); }
check_fail() { echo -e "\033[0;31m[FAIL]\033[0m $*"; FAIL=$((FAIL + 1)); }

echo "=== KacaBox Network Isolation Self-Test ==="

if ip link show virbr-kacabox >/dev/null 2>&1; then
  check_ok "Isolated bridge 'virbr-kacabox' exists."
else
  check_fail "Isolated bridge 'virbr-kacabox' NOT found."
fi

if command -v nft >/dev/null 2>&1; then
  RULESET="$(nft list table inet kacabox_isolation 2>/dev/null || true)"
  if echo "${RULESET}" | grep -q "rfc1918_private.*drop"; then
    check_ok "nftables blocks RFC1918 corporate LAN traffic from detonation bridge."
  else
    check_fail "nftables RFC1918 drop rule missing in inet kacabox_isolation."
  fi
  if echo "${RULESET}" | grep -q "oifname.*counter.*drop"; then
    check_ok "nftables primary NIC egress kill-switch rule present."
  else
    check_fail "nftables primary NIC kill-switch rule missing."
  fi
else
  check_fail "nftables (nft) is not installed."
fi

if grep -Eq 'vmx|svm' /proc/cpuinfo; then
  check_ok "CPU hardware virtualization (VT-x / AMD-V) enabled."
else
  check_fail "CPU virtualization not detected."
fi

echo "Summary: ${PASS} passed, ${FAIL} failed."
[[ "${FAIL}" -eq 0 ]]
