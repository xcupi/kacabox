from typing import Any

import httpx

from app.core.config import get_settings
from app.db.models import Sample


def enrich_from_misp(sha256: str) -> dict[str, Any]:
    """Query internal MISP instance for matching SHA-256 attributes."""
    settings = get_settings()
    if not settings.MISP_ENABLED or not settings.MISP_URL or not settings.MISP_API_KEY:
        return {"enabled": False, "matches": []}

    try:
        resp = httpx.post(
            f"{settings.MISP_URL.rstrip('/')}/attributes/restSearch",
            json={"returnFormat": "json", "value": sha256, "limit": 10},
            headers={
                "Authorization": settings.MISP_API_KEY,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            verify=settings.MISP_VERIFY_SSL,
            timeout=8.0,
        )
        resp.raise_for_status()
        attrs = resp.json().get("response", {}).get("Attribute", [])
        return {
            "enabled": True,
            "matches": [
                {
                    "event_id": a.get("event_id"),
                    "category": a.get("category"),
                    "type": a.get("type"),
                    "comment": a.get("comment"),
                }
                for a in attrs
            ],
        }
    except Exception as exc:
        return {"enabled": True, "error": str(exc), "matches": []}


def build_misp_event_payload(sample: Sample, tlp: str = "TLP:AMBER", ticket_ref: str | None = None) -> dict[str, Any]:
    """Construct MISP Event payload containing sample hashes, extracted IOCs, and TLP tag."""
    attributes: list[dict[str, Any]] = [
        {"type": "sha256", "category": "Payload delivery", "value": sample.sha256, "to_ids": sample.verdict == "malicious"},
        {"type": "sha1", "category": "Payload delivery", "value": sample.sha1, "to_ids": sample.verdict == "malicious"},
        {"type": "md5", "category": "Payload delivery", "value": sample.md5, "to_ids": sample.verdict == "malicious"},
        {"type": "filename", "category": "Payload delivery", "value": sample.filename, "to_ids": False},
    ]
    if sample.imphash:
        attributes.append({"type": "imphash", "category": "Artifacts dropped", "value": sample.imphash, "to_ids": False})

    iocs = sample.extracted_iocs or {}
    for dom in iocs.get("domains", [])[:30]:
        attributes.append({"type": "domain", "category": "Network activity", "value": dom, "to_ids": sample.verdict == "malicious"})
    for ip in iocs.get("ips", [])[:30]:
        attributes.append({"type": "ip-dst", "category": "Network activity", "value": ip, "to_ids": sample.verdict == "malicious"})
    for url in iocs.get("urls", [])[:20]:
        attributes.append({"type": "url", "category": "Network activity", "value": url, "to_ids": sample.verdict == "malicious"})

    tags = [{"name": tlp.lower()}, {"name": "source:kacabox"}, {"name": f"verdict:{sample.verdict}"}]
    if sample.malware_family:
        tags.append({"name": f"malware:{sample.malware_family}"})

    info = f"[KacaBox] {sample.filename} ({sample.verdict.upper()} {sample.threat_score}/100)"
    if ticket_ref:
        info = f"{info} [{ticket_ref}]"

    return {
        "Event": {
            "info": info,
            "threat_level_id": "1" if sample.verdict == "malicious" else ("2" if sample.verdict == "suspicious" else "4"),
            "analysis": "2",
            "distribution": "0",  # Your organisation only
            "Attribute": attributes,
            "Tag": tags,
        }
    }


def push_to_misp(sample: Sample, tlp: str = "TLP:AMBER", ticket_ref: str | None = None) -> dict[str, Any]:
    settings = get_settings()
    payload = build_misp_event_payload(sample, tlp=tlp, ticket_ref=ticket_ref)
    if not settings.MISP_ENABLED or not settings.MISP_URL or not settings.MISP_API_KEY:
        return {
            "pushed": False,
            "reason": "MISP_ENABLED is false (configure MISP_URL and MISP_API_KEY in .env)",
            "event_preview": payload,
        }

    resp = httpx.post(
        f"{settings.MISP_URL.rstrip('/')}/events/add",
        json=payload,
        headers={
            "Authorization": settings.MISP_API_KEY,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        verify=settings.MISP_VERIFY_SSL,
        timeout=15.0,
    )
    resp.raise_for_status()
    return {"pushed": True, "misp_response": resp.json()}
