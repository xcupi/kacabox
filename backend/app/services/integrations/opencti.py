import uuid
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import get_settings
from app.db.models import Sample

TLP_MARKING_IDS = {
    "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "TLP:AMBER+STRICT": "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",
    "TLP:RED": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def build_stix_bundle(sample: Sample, tlp: str = "TLP:AMBER") -> dict[str, Any]:
    """Convert KacaBox sample & IOCs into a valid STIX 2.1 Bundle for OpenCTI."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    marking_ref = TLP_MARKING_IDS.get(tlp, TLP_MARKING_IDS["TLP:AMBER"])
    objects: list[dict[str, Any]] = []

    file_id = f"file--{uuid.uuid5(uuid.NAMESPACE_URL, f'kacabox:file:{sample.sha256}')}"
    file_obj: dict[str, Any] = {
        "type": "file",
        "spec_version": "2.1",
        "id": file_id,
        "name": sample.filename,
        "size": sample.file_size,
        "mime_type": sample.mime_type,
        "hashes": {
            "SHA-256": sample.sha256,
            "SHA-1": sample.sha1,
            "MD5": sample.md5,
        },
        "object_marking_refs": [marking_ref],
    }
    objects.append(file_obj)

    object_refs = [file_id]

    if sample.malware_family:
        mal_id = f"malware--{uuid.uuid5(uuid.NAMESPACE_URL, f'kacabox:malware:{sample.malware_family}')}"
        objects.append(
            {
                "type": "malware",
                "spec_version": "2.1",
                "id": mal_id,
                "created": now,
                "modified": now,
                "name": sample.malware_family,
                "is_family": True,
                "object_marking_refs": [marking_ref],
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "relationship_type": "related-to",
                "source_ref": file_id,
                "target_ref": mal_id,
                "object_marking_refs": [marking_ref],
            }
        )
        object_refs.append(mal_id)

    iocs = sample.extracted_iocs or {}
    for dom in iocs.get("domains", [])[:30]:
        dom_id = f"domain-name--{uuid.uuid5(uuid.NAMESPACE_DNS, dom)}"
        objects.append(
            {
                "type": "domain-name",
                "spec_version": "2.1",
                "id": dom_id,
                "value": dom,
                "object_marking_refs": [marking_ref],
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "relationship_type": "communicates-with",
                "source_ref": file_id,
                "target_ref": dom_id,
                "object_marking_refs": [marking_ref],
            }
        )
        object_refs.append(dom_id)

    for ip in iocs.get("ips", [])[:30]:
        ip_id = f"ipv4-addr--{uuid.uuid5(uuid.NAMESPACE_URL, f'ip:{ip}')}"
        objects.append(
            {
                "type": "ipv4-addr",
                "spec_version": "2.1",
                "id": ip_id,
                "value": ip,
                "object_marking_refs": [marking_ref],
            }
        )
        object_refs.append(ip_id)

    report_id = f"report--{uuid.uuid4()}"
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": now,
            "modified": now,
            "name": f"KacaBox Analysis: {sample.filename} ({sample.verdict.upper()} {sample.threat_score}/100)",
            "description": f"Automated SOC sandbox analysis report for SHA-256 {sample.sha256}",
            "report_types": ["malware"],
            "published": now,
            "object_refs": object_refs,
            "labels": list(set(["kacabox", sample.verdict, *(sample.tags or [])])),
            "object_marking_refs": [marking_ref],
        }
    )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def enrich_from_opencti(sha256: str) -> dict[str, Any]:
    """Query OpenCTI GraphQL API (Public CA TLS verified) for existing observable matches."""
    settings = get_settings()
    if not settings.OPENCTI_ENABLED or not settings.OPENCTI_URL or not settings.OPENCTI_TOKEN:
        return {"enabled": False, "matches": []}

    query = """
    query LookupHash($search: String) {
      stixCyberObservables(search: $search, first: 5) {
        edges {
          node {
            id
            entity_type
            observable_value
            x_opencti_score
            objectLabel { value }
          }
        }
      }
    }
    """
    try:
        resp = httpx.post(
            f"{settings.OPENCTI_URL.rstrip('/')}/graphql",
            json={"query": query, "variables": {"search": sha256}},
            headers={"Authorization": f"Bearer {settings.OPENCTI_TOKEN}"},
            verify=settings.OPENCTI_VERIFY_SSL,
            timeout=8.0,
        )
        resp.raise_for_status()
        edges = resp.json().get("data", {}).get("stixCyberObservables", {}).get("edges", [])
        return {"enabled": True, "matches": [e["node"] for e in edges]}
    except Exception as exc:
        return {"enabled": True, "error": str(exc), "matches": []}


def push_to_opencti(sample: Sample, tlp: str = "TLP:AMBER") -> dict[str, Any]:
    """Push STIX 2.1 Bundle to OpenCTI via GraphQL stixBundleImport mutation."""
    settings = get_settings()
    bundle = build_stix_bundle(sample, tlp=tlp)
    if not settings.OPENCTI_ENABLED or not settings.OPENCTI_URL or not settings.OPENCTI_TOKEN:
        return {
            "pushed": False,
            "reason": "OPENCTI_ENABLED is false (configure OPENCTI_URL and OPENCTI_TOKEN in .env)",
            "bundle_preview": bundle,
        }

    import json as _json

    mutation = """
    mutation ImportBundle($bundle: String!) {
      stixBundleImport(bundle: $bundle)
    }
    """
    resp = httpx.post(
        f"{settings.OPENCTI_URL.rstrip('/')}/graphql",
        json={"query": mutation, "variables": {"bundle": _json.dumps(bundle)}},
        headers={"Authorization": f"Bearer {settings.OPENCTI_TOKEN}"},
        verify=settings.OPENCTI_VERIFY_SSL,
        timeout=15.0,
    )
    resp.raise_for_status()
    return {"pushed": True, "opencti_response": resp.json(), "object_count": len(bundle["objects"])}
