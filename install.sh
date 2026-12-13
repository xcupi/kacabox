#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# KacaBox — Automated Bare-Metal Installer (Ubuntu 24.04 LTS Tier 1, Single NIC)
# =============================================================================
# Usage:
#   sudo ./install.sh                  # Interactive first-time installation
#   sudo ./install.sh --upgrade        # Pull/rebuild containers without resetting data
#   sudo ./install.sh --check          # Verify VT-x/AMD-V, NIC, firewall & services
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/.env"
ANSIBLE_DIR="${SCRIPT_DIR}/infra/ansible"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[KacaBox]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    log_err "Jalankan installer dengan sudo: sudo ./install.sh"
    exit 1
  fi
}

check_prereqs() {
  log_info "Memeriksa prasyarat Bare-Metal Tier 1..."

  if ! grep -Eq 'vmx|svm' /proc/cpuinfo; then
    log_err "CPU virtualization (Intel VT-x / AMD-V) tidak terdeteksi! Aktifkan di BIOS."
    exit 1
  fi
  log_ok "Hardware Virtualization (VT-x / AMD-V) aktif."

  local mem_gb
  mem_gb=$(awk '/MemTotal/ {printf "%.0f", $2/1024/1024}' /proc/meminfo)
  if (( mem_gb < 32 )); then
    log_warn "RAM terdeteksi ${mem_gb} GB (Rekomendasi Tier 1: 64 GB, minimum 32 GB)."
  else
    log_ok "RAM terdeteksi: ${mem_gb} GB."
  fi

  local primary_nic
  primary_nic=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
  if [[ -z "${primary_nic}" ]]; then
    log_err "Tidak menemukan default network interface (NIC)."
    exit 1
  fi
  log_ok "Single NIC utama terdeteksi: ${primary_nic}"
  export KACABOX_PRIMARY_NIC="${primary_nic}"
}

generate_secret() {
  openssl rand -hex 32
}

configure_env_interactive() {
  if [[ -f "${ENV_FILE}" ]]; then
    log_info "File .env sudah ada di ${ENV_FILE}, menggunakan konfigurasi yang ada."
    return
  fi

  log_info "Membuat konfigurasi awal KacaBox (.env)..."
  cp "${SCRIPT_DIR}/.env.example" "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"

  local secret_key db_pass minio_pass admin_email admin_pass
  secret_key="$(generate_secret)"
  db_pass="$(generate_secret | cut -c1-24)"
  minio_pass="$(generate_secret | cut -c1-24)"

  read -rp "Email Admin SOC awal [admin@soc.local]: " admin_email
  admin_email="${admin_email:-admin@soc.local}"
  read -rsp "Password Admin SOC awal (kosongkan untuk auto-generate): " admin_pass
  echo ""
  if [[ -z "${admin_pass}" ]]; then
    admin_pass="$(generate_secret | cut -c1-16)"
    log_warn "Password Admin auto-generated: ${admin_pass} (simpan baik-baik!)"
  fi

  echo ""
  echo "Pilih mode isolasi jaringan Single-NIC (tanpa ubah switch):"
  echo "  1) wireguard_killswitch  - INetSim + TOR + WireGuard VPN dengan nftables kill-switch (Recommended)"
  echo "  2) tor_and_inetsim       - INetSim + Transparent TOR saja"
  echo "  3) inetsim_only          - Offline penuh (INetSim saja)"
  read -rp "Pilihan [1]: " net_choice
  local net_mode="wireguard_killswitch"
  case "${net_choice:-1}" in
    2) net_mode="tor_and_inetsim" ;;
    3) net_mode="inetsim_only" ;;
    *) net_mode="wireguard_killswitch" ;;
  esac

  sed -i "s|^SECRET_KEY=.*|SECRET_KEY=${secret_key}|" "${ENV_FILE}"
  sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${db_pass}|" "${ENV_FILE}"
  sed -i "s|^DATABASE_URL=.*|DATABASE_URL=postgresql+psycopg://kacabox:${db_pass}@postgres:5432/kacabox|" "${ENV_FILE}"
  sed -i "s|^MINIO_SECRET_KEY=.*|MINIO_SECRET_KEY=${minio_pass}|" "${ENV_FILE}"
  sed -i "s|^BOOTSTRAP_ADMIN_EMAIL=.*|BOOTSTRAP_ADMIN_EMAIL=${admin_email}|" "${ENV_FILE}"
  sed -i "s|^BOOTSTRAP_ADMIN_PASSWORD=.*|BOOTSTRAP_ADMIN_PASSWORD=${admin_pass}|" "${ENV_FILE}"
  sed -i "s|^NETWORK_EGRESS_MODE=.*|NETWORK_EGRESS_MODE=${net_mode}|" "${ENV_FILE}"

  read -rp "URL OpenCTI (opsional, kosongkan untuk nanti): " opencti_url
  if [[ -n "${opencti_url}" ]]; then
    read -rsp "OpenCTI API Token: " opencti_token
    echo ""
    sed -i "s|^OPENCTI_ENABLED=.*|OPENCTI_ENABLED=true|" "${ENV_FILE}"
    sed -i "s|^OPENCTI_URL=.*|OPENCTI_URL=${opencti_url}|" "${ENV_FILE}"
    sed -i "s|^OPENCTI_TOKEN=.*|OPENCTI_TOKEN=${opencti_token}|" "${ENV_FILE}"
  fi

  read -rp "URL MISP (opsional, kosongkan untuk nanti): " misp_url
  if [[ -n "${misp_url}" ]]; then
    read -rsp "MISP API Key: " misp_key
    echo ""
    sed -i "s|^MISP_ENABLED=.*|MISP_ENABLED=true|" "${ENV_FILE}"
    sed -i "s|^MISP_URL=.*|MISP_URL=${misp_url}|" "${ENV_FILE}"
    sed -i "s|^MISP_API_KEY=.*|MISP_API_KEY=${misp_key}|" "${ENV_FILE}"
  fi

  read -rp "URL ELK Elasticsearch (opsional, kosongkan untuk nanti): " elk_url
  if [[ -n "${elk_url}" ]]; then
    read -rsp "ELK API Key: " elk_key
    echo ""
    sed -i "s|^ELK_ENABLED=.*|ELK_ENABLED=true|" "${ENV_FILE}"
    sed -i "s|^ELK_URL=.*|ELK_URL=${elk_url}|" "${ENV_FILE}"
    sed -i "s|^ELK_API_KEY=.*|ELK_API_KEY=${elk_key}|" "${ENV_FILE}"
  fi

  log_ok "Konfigurasi disimpan ke ${ENV_FILE}."
}

run_ansible_provisioning() {
  log_info "Menginstal Ansible & menjalankan provisioning host bare-metal (KVM, Docker, nftables, isolasi Single-NIC)..."
  apt-get update -qq
  apt-get install -y -qq ansible-core curl gnupg ca-certificates openssl
  ansible-playbook \
    -i "${ANSIBLE_DIR}/inventory.ini" \
    "${ANSIBLE_DIR}/site.yml" \
    -e "kacabox_primary_nic=${KACABOX_PRIMARY_NIC}" \
    -e "kacabox_env_file=${ENV_FILE}"
  log_ok "Provisioning host bare-metal selesai."
}

deploy_control_plane() {
  log_info "Membangun & menjalankan KacaBox Control Plane (Docker Compose)..."
  cd "${SCRIPT_DIR}"
  docker compose up -d --build
  log_ok "KacaBox Control Plane aktif!"
  echo ""
  echo -e "${GREEN}================================================================${NC}"
  echo -e " KacaBox Dashboard : http://$(hostname -I | awk '{print $1}'):3000"
  echo -e " KacaBox API Docs  : http://$(hostname -I | awk '{print $1}'):8080/docs"
  echo -e "${GREEN}================================================================${NC}"
}

case "${1:-install}" in
  --check)
    check_prereqs
    ;;
  --verify-isolation)
    require_root
    bash "${SCRIPT_DIR}/infra/scripts/verify-isolation.sh"
    ;;
  --sync-rules)
    bash "${SCRIPT_DIR}/infra/scripts/sync-rules.sh"
    ;;
  --upgrade)
    require_root
    deploy_control_plane
    ;;
  install)
    require_root
    check_prereqs
    configure_env_interactive
    run_ansible_provisioning
    deploy_control_plane
    bash "${SCRIPT_DIR}/infra/scripts/verify-isolation.sh" || true
    ;;
  *)
    echo "Usage: sudo ./install.sh [install | --upgrade | --check | --verify-isolation | --sync-rules]"
    exit 1
    ;;
esac
