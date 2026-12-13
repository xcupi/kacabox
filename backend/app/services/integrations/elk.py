from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import get_settings
from app.db.models import Sample


def build_ecs_document(sample: Sample, event_action: str = "sandbox-quickscan") -> dict[str, Any]:
    """Format KacaBox analysis verdict & IOCs as an Elastic Common Schema (ECS) document."""
    now = datetime.now(timezone.utc).isoformat()
    mitre_techniques = sorted({ind.mitre_technique for ind in sample.indicators if ind.mitre_technique})
    mitre_tactics = sorted({ind.mitre_tactic for ind in sample.indicators if ind.mitre_tactic})
    iocs = sample.extracted_iocs or {}

    return {
        "@timestamp": now,
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert" if sample.verdict in {"malicious", "suspicious"} else "event",
            "category": ["malware", "file"],
            "type": ["info"],
            "action": event_action,
            "module": "kacabox",
            "risk_score": sample.threat_score,
            "outcome": "success",
        },
        "file": {
            "name": sample.filename,
            "size": sample.file_size,
            "mime_type": sample.mime_type,
            "hash": {
                "sha256": sample.sha256,
                "sha1": sample.sha1,
                "md5": sample.md5,
            },
        },
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": {"name": mitre_tactics},
            "technique": {"id": mitre_techniques},
            "indicator": {
                "type": "file",
                "file": {"hash": {"sha256": sample.sha256}},
            },
        },
        "kacabox": {
            "verdict": sample.verdict,
            "threat_score": sample.threat_score,
            "malware_family": sample.malware_family,
            "file_type": sample.file_type,
            "entropy": sample.entropy,
            "tags": sample.tags or [],
            "extracted_domains": iocs.get("domains", [])[:50],
            "extracted_ips": iocs.get("ips", [])[:50],
            "extracted_urls": iocs.get("urls", [])[:50],
            "indicator_count": len(sample.indicators),
        },
    }


def publish_to_elk(sample: Sample, event_action: str = "sandbox-quickscan") -> dict[str, Any]:
    """Push ECS-formatted sandbox verdict/IOC document to internal ELK Elasticsearch."""
    settings = get_settings()
    doc = build_ecs_document(sample, event_action=event_action)
    if not settings.ELK_ENABLED or not settings.ELK_URL:
        return {
            "pushed": False,
            "reason": "ELK_ENABLED is false (configure ELK_URL and ELK_API_KEY in .env)",
            "ecs_preview": doc,
        }

    index_name = f"{settings.ELK_INDEX_PREFIX}-verdicts-{datetime.now(timezone.utc).strftime('%Y.%m')}"
    headers: dict[str, str] = {"Content-Type": "application/json"}
    auth = None
    if settings.ELK_API_KEY:
        headers["Authorization"] = f"ApiKey {settings.ELK_API_KEY}"
    elif settings.ELK_USERNAME and settings.ELK_PASSWORD:
        auth = (settings.ELK_USERNAME, settings.ELK_PASSWORD)

    resp = httpx.post(
        f"{settings.ELK_URL.rstrip('/')}/{index_name}/_doc",
        json=doc,
        headers=headers,
        auth=auth,
        verify=settings.ELK_VERIFY_SSL,
        timeout=10.0,
    )
    resp.raise_for_status()
    return {"pushed": True, "index": index_name, "elk_response": resp.json()}
