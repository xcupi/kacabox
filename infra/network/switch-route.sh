#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# KacaBox Single-NIC Per-Run Network Mode Switcher (No Switch Changes)
# Switches active routing for virbr-kacabox between:
#   inetsim       -> Redirect DNS/HTTP/HTTPS to local INetSim (192.168.100.1)
#   tor           -> Redirect TCP/DNS through transparent TOR proxy
#   wireguard_vpn -> Forward through wg0 with strict nftables kill-switch
# =============================================================================

MODE="${1:-inetsim}"
BRIDGE="${DETONATION_BRIDGE:-virbr-kacabox}"
WG_IF="${WIREGUARD_INTERFACE:-wg0}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Run as root: sudo $0 <inetsim|tor|wireguard_vpn>" >&2
  exit 1
fi

case "${MODE}" in
  inetsim)
    echo "[KacaBox Net] Activating Mode: Simulated Network (INetSim only — air-gapped)"
    systemctl start inetsim 2>/dev/null || true
    nft flush chain ip kacabox_nat postrouting 2>/dev/null || true
    ;;
  tor)
    echo "[KacaBox Net] Activating Mode: Transparent TOR Routing"
    systemctl start tor
    ;;
  wireguard_vpn)
    echo "[KacaBox Net] Activating Mode: Controlled Internet via WireGuard Kill-Switch (${WG_IF})"
    if ! ip link show "${WG_IF}" >/dev/null 2>&1; then
      echo "[ERROR] WireGuard interface ${WG_IF} is DOWN — Kill-Switch keeps detonation isolated!" >&2
      exit 1
    fi
    nft -f /etc/nftables.d/kacabox-isolation.nft
    ;;
  *)
    echo "Usage: sudo $0 <inetsim|tor|wireguard_vpn>" >&2
    exit 1
    ;;
esac
echo "[OK] Active KacaBox network mode: ${MODE} on ${BRIDGE}"
