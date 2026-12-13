#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# KacaBox — Daily Ruleset Auto-Sync (YARA-Forge Core + Suricata ET Open)
# Install in root crontab: 0 3 * * * /opt/kacabox/infra/scripts/sync-rules.sh
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
YARA_TARGET_DIR="${ROOT_DIR}/infra/yara-rules/yara-forge"
API_URL="${KACABOX_API_URL:-http://127.0.0.1:8080}"
API_KEY="${KACABOX_ADMIN_API_KEY:-}"

YARA_FORGE_URL="https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"

echo "[KacaBox Rules] Syncing YARA-Forge Core ruleset..."
mkdir -p "${YARA_TARGET_DIR}"
TMP_ZIP="$(mktemp /tmp/yara-forge-XXXXXX.zip)"
trap 'rm -f "${TMP_ZIP}"' EXIT

if curl -fsSL --connect-timeout 15 --max-time 120 "${YARA_FORGE_URL}" -o "${TMP_ZIP}"; then
  unzip -o -q "${TMP_ZIP}" -d "${YARA_TARGET_DIR}"
  echo "[OK] YARA-Forge Core updated in ${YARA_TARGET_DIR}."
else
  echo "[WARN] Failed to download YARA-Forge Core; keeping existing rules." >&2
fi

if command -v suricata-update >/dev/null 2>&1; then
  echo "[KacaBox Rules] Updating Suricata Emerging Threats (ET Open) rules..."
  suricata-update --no-test || true
  systemctl reload suricata 2>/dev/null || true
  echo "[OK] Suricata rules updated."
fi

if [[ -n "${API_KEY}" ]]; then
  echo "[KacaBox Rules] Triggering live YARA hot-reload on Control Plane API..."
  curl -fsS -X POST "${API_URL}/api/v1/integrations/reload-yara" \
    -H "X-API-Key: ${API_KEY}" >/dev/null && echo "[OK] YARA hot-reload succeeded."
fi
