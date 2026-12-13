#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# KacaBox — Storage Retention Auto-Cleanup Cron
# Keeps lightweight JSON/metadata/IOCs long-term while pruning heavy MP4/PCAP/dumps
# Default retention: 60 days (override via KACABOX_RETENTION_DAYS)
# =============================================================================

RETENTION_DAYS="${KACABOX_RETENTION_DAYS:-60}"
ARTIFACT_DIR="${KACABOX_STORAGE_DIR:-/data/kacabox-storage}/artifacts"

if [[ ! -d "${ARTIFACT_DIR}" ]]; then
  echo "[KacaBox Retention] Artifact dir ${ARTIFACT_DIR} does not exist; nothing to prune."
  exit 0
fi

echo "[KacaBox Retention] Pruning heavy artifacts (*.mp4, *.pcap, *.dmp, *.ppm) older than ${RETENTION_DAYS} days..."
find "${ARTIFACT_DIR}" -type f \( -name "*.mp4" -o -name "*.pcap" -o -name "*.dmp" -o -name "*.ppm" \) -mtime "+${RETENTION_DAYS}" -print -delete
find "${ARTIFACT_DIR}" -type d -empty -delete
echo "[OK] Retention cleanup completed."
