from typing import Any

import httpx
from fastapi import APIRouter, Depends

from app.api.v1.deps import get_current_user, require_admin
from app.core.config import get_settings
from app.db.models import User
from app.services.clamav_client import ping_clamav
from app.services.kvm_orchestrator import kvm_orchestrator
from app.services.yara_manager import yara_manager

router = APIRouter(prefix="/integrations", tags=["SOC Integrations & System Health"])


def _probe_http(url: str, headers: dict[str, str], verify: bool) -> dict[str, Any]:
    try:
        resp = httpx.get(url, headers=headers, verify=verify, timeout=5.0)
        return {"ok": resp.status_code < 500, "http_status": resp.status_code}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@router.get("/health")
def check_integrations_health(_: User = Depends(get_current_user)) -> dict[str, Any]:
    """Verify connectivity to OpenCTI, MISP, ELK (Public CA), ClamAV, CAPEv2, and YARA rulesets."""
    settings = get_settings()

    opencti_status: dict[str, Any] = {"enabled": settings.OPENCTI_ENABLED}
    if settings.OPENCTI_ENABLED and settings.OPENCTI_URL:
        opencti_status.update(
            _probe_http(
                f"{settings.OPENCTI_URL.rstrip('/')}/health",
                {"Authorization": f"Bearer {settings.OPENCTI_TOKEN}"} if settings.OPENCTI_TOKEN else {},
                settings.OPENCTI_VERIFY_SSL,
            )
        )

    misp_status: dict[str, Any] = {"enabled": settings.MISP_ENABLED}
    if settings.MISP_ENABLED and settings.MISP_URL:
        misp_status.update(
            _probe_http(
                f"{settings.MISP_URL.rstrip('/')}/servers/getVersion",
                {"Authorization": settings.MISP_API_KEY, "Accept": "application/json"},
                settings.MISP_VERIFY_SSL,
            )
        )

    elk_status: dict[str, Any] = {"enabled": settings.ELK_ENABLED}
    if settings.ELK_ENABLED and settings.ELK_URL:
        headers = {"Authorization": f"ApiKey {settings.ELK_API_KEY}"} if settings.ELK_API_KEY else {}
        elk_status.update(_probe_http(f"{settings.ELK_URL.rstrip('/')}/_cluster/health", headers, settings.ELK_VERIFY_SSL))

    cape_status: dict[str, Any] = {"enabled": settings.CAPE_ENABLED}
    if settings.CAPE_ENABLED and settings.CAPE_API_URL:
        headers = {"Authorization": f"Token {settings.CAPE_API_TOKEN}"} if settings.CAPE_API_TOKEN else {}
        cape_status.update(_probe_http(f"{settings.CAPE_API_URL.rstrip('/')}/cuckoo/status/", headers, False))

    return {
        "opencti": opencti_status,
        "misp": misp_status,
        "elk": elk_status,
        "cape": cape_status,
        "kvm": kvm_orchestrator.health_check(),
        "clamav": ping_clamav(),
        "yara": yara_manager.stats(),
    }


@router.post("/reload-yara")
def reload_yara_rules(_: User = Depends(require_admin)) -> dict[str, Any]:
    """Hot-reload all YARA rules (including newly synced YARA-Forge & custom SOC rules)."""
    return yara_manager.reload()
