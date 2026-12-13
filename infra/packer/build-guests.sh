#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# KacaBox — Automated Golden Guest VM Builder (Packer + Hardened KVM/QEMU)
# Builds Windows 10/11 Enterprise Evaluation & Ubuntu 24.04 clean snapshots
# =============================================================================
# Usage:
#   sudo ./infra/packer/build-guests.sh win10 /path/to/Win10_Enterprise_Eval.iso
#   sudo ./infra/packer/build-guests.sh ubuntu24 /path/to/ubuntu-24.04-live-server-amd64.iso
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-}"
ISO_PATH="${2:-}"

if [[ -z "${TARGET}" || -z "${ISO_PATH}" ]]; then
  echo "Usage: $0 <win10|ubuntu24> <path-to-iso>"
  exit 1
fi

if [[ ! -f "${ISO_PATH}" ]]; then
  echo "[ERROR] ISO file not found: ${ISO_PATH}" >&2
  exit 1
fi

command -v packer >/dev/null 2>&1 || {
  echo "[ERROR] Packer is not installed. Install HashiCorp Packer first." >&2
  exit 1
}

case "${TARGET}" in
  win10)
    echo "[KacaBox] Building hardened Windows 10/11 Enterprise Evaluation golden image..."
    packer init "${SCRIPT_DIR}/win10-eval.pkr.hcl"
    packer build -var "iso_url=${ISO_PATH}" "${SCRIPT_DIR}/win10-eval.pkr.hcl"
    echo "[OK] Windows golden image built. Define in Libvirt & take live snapshot 'kacabox-clean'."
    ;;
  ubuntu24)
    echo "[KacaBox] Building hardened Ubuntu 24.04 LTS golden image (auditd/eBPF ready)..."
    packer init "${SCRIPT_DIR}/ubuntu24.pkr.hcl"
    packer build -var "iso_url=${ISO_PATH}" "${SCRIPT_DIR}/ubuntu24.pkr.hcl"
    echo "[OK] Ubuntu 24.04 golden image built. Define in Libvirt & take live snapshot 'kacabox-clean'."
    ;;
  *)
    echo "[ERROR] Unknown target '${TARGET}'. Use 'win10' or 'ubuntu24'." >&2
    exit 1
    ;;
esac
