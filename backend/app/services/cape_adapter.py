from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AnalysisRun, Indicator, LiveTelemetryEvent, Sample
from app.services.integrations.elk import publish_to_elk
from app.services.intel_graph import sync_sample_relations
from app.services.interactive_session import classify_event_importance
from app.services.scoring import compute_verdict_and_score


def build_cape_submission_options(config: dict[str, Any]) -> dict[str, Any]:
    """Translate KacaBox Pro Detonation options (Hybrid Analysis + ANY.RUN) into CAPEv2 options."""
    opts: list[str] = []
    if config.get("auto_confirm_uac"):
        opts.append("auto-uac=1")
    if config.get("elevate_privileges"):
        opts.append("elevate=1")
    if config.get("enable_script_logging"):
        opts.append("amsi=1")
    if config.get("enable_ssl_mitm"):
        opts.append("mitm=1")
    if config.get("action_script") == "heavy_anti_evasion":
        opts.append("human=1")
        opts.append("anti-evasion=1")
    if config.get("start_directory"):
        opts.append(f"start-dir={config['start_directory']}")
    if config.get("os_locale"):
        opts.append(f"locale={config['os_locale']}")
    if config.get("custom_cmdline"):
        opts.append(f"arguments={config['custom_cmdline']}")

    route_map = {
        "inetsim": "inetsim",
        "tor": "tor",
        "wireguard_vpn": "wg0",
    }
    return {
        "machine": config.get("os_profile", "win10_x64"),
        "timeout": int(config.get("duration_sec", 180)),
        "route": route_map.get(config.get("network_mode", "inetsim"), "inetsim"),
        "memory": bool(config.get("capture_memory_dump", False)),
        "options": ",".join(opts),
    }


def submit_to_cape(sample_bytes: bytes, filename: str, config: dict[str, Any]) -> dict[str, Any]:
    """Submit a sample to CAPEv2 REST API v2."""
    settings = get_settings()
    if not settings.CAPE_ENABLED:
        return {"submitted": False, "reason": "CAPE_ENABLED is false"}

    cape_opts = build_cape_submission_options(config)
    headers = {}
    if settings.CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {settings.CAPE_API_TOKEN}"

    resp = httpx.post(
        f"{settings.CAPE_API_URL.rstrip('/')}/tasks/create/file/",
        files={"file": (filename, sample_bytes)},
        data={
            "timeout": str(cape_opts["timeout"]),
            "route": cape_opts["route"],
            "memory": "1" if cape_opts["memory"] else "0",
            "options": cape_opts["options"],
            "tags": cape_opts["machine"],
        },
        headers=headers,
        timeout=20.0,
    )
    resp.raise_for_status()
    return {"submitted": True, "response": resp.json()}


def ingest_cape_report(db: Session, run: AnalysisRun, report: dict[str, Any]) -> dict[str, Any]:
    """Normalize CAPEv2 report.json (signatures, processes, network, Suricata, CAPE configs) into KacaBox."""
    sample: Sample = run.sample
    new_indicators: list[dict[str, Any]] = []
    added_events = 0

    # 1. Signatures & MITRE ATT&CK
    for sig in report.get("signatures", []):
        sev_num = int(sig.get("severity", 1))
        severity = "malicious" if sev_num >= 3 else ("suspicious" if sev_num == 2 else "informative")
        weight = 35 if sev_num >= 3 else (20 if sev_num == 2 else 5)
        ttps = sig.get("ttp") or []
        technique = ttps[0] if isinstance(ttps, list) and ttps else None
        ind = {
            "severity": severity,
            "category": sig.get("categories", ["Behavior"])[0] if sig.get("categories") else "Behavior",
            "title": sig.get("name", "CAPE Behavior Signature"),
            "description": sig.get("description", ""),
            "mitre_tactic": sig.get("tactic") or ("Execution" if technique else None),
            "mitre_technique": technique,
            "score_weight": weight,
            "source": "cape",
            "evidence": {"markcount": sig.get("markcount", 0), "ttps": ttps},
        }
        new_indicators.append(ind)
        db.add(
            Indicator(
                sample_sha256=sample.sha256,
                run_id=run.id,
                **ind,
            )
        )
        if severity in {"malicious", "suspicious"}:
            db.add(
                LiveTelemetryEvent(
                    run_id=run.id,
                    event_type="alert",
                    timeshift_ms=0,
                    severity=severity,
                    is_important=True,
                    payload={"title": ind["title"], "description": ind["description"], "source": "cape"},
                )
            )
            added_events += 1

    # 2. Behavior Process Tree -> LiveTelemetryEvent(event_type="process")
    processes = report.get("behavior", {}).get("processes", [])
    for idx, proc in enumerate(processes[:100]):
        pid = proc.get("process_id")
        ppid = proc.get("parent_id")
        name = proc.get("process_name", "unknown.exe")
        cmdline = proc.get("command_line", "")
        is_imp = classify_event_importance("process", name, "info", {})
        db.add(
            LiveTelemetryEvent(
                run_id=run.id,
                event_type="process",
                timeshift_ms=idx * 1000,
                pid=pid,
                ppid=ppid,
                process_name=name,
                severity="info",
                is_important=is_imp,
                payload={
                    "name": name,
                    "cmdline": cmdline,
                    "badges": ["PE"] if name.lower().endswith(".exe") else [],
                },
            )
        )
        added_events += 1

    # 3. Network (DNS, HTTP, Suricata alerts) -> IOCs + Cockpit Telemetry
    network = report.get("network", {})
    extracted_iocs = dict(sample.extracted_iocs or {})
    domains = set(extracted_iocs.get("domains", []))
    ips = set(extracted_iocs.get("ips", []))
    urls = set(extracted_iocs.get("urls", []))

    for dns in network.get("dns", [])[:100]:
        req = dns.get("request")
        if req:
            domains.add(req.lower())
        is_imp = classify_event_importance("dns", None, "info", {"domain": req})
        db.add(
            LiveTelemetryEvent(
                run_id=run.id,
                event_type="dns",
                timeshift_ms=0,
                severity="info",
                is_important=is_imp,
                payload={"domain": req, "answers": dns.get("answers", [])},
            )
        )
        added_events += 1

    for http in network.get("http", [])[:100]:
        uri = http.get("uri") or http.get("url") or ""
        host = http.get("host", "")
        if uri:
            urls.add(uri)
        if host:
            domains.add(host.lower())
        is_imp = classify_event_importance("http", None, "info", {"url": uri, "host": host})
        db.add(
            LiveTelemetryEvent(
                run_id=run.id,
                event_type="http",
                timeshift_ms=0,
                severity="info",
                is_important=is_imp,
                payload={
                    "method": http.get("method", "GET"),
                    "host": host,
                    "url": uri,
                    "status": http.get("status", 200),
                    "user_agent": http.get("user-agent", ""),
                },
            )
        )
        added_events += 1

    for alert in report.get("suricata", {}).get("alerts", [])[:50]:
        sig_msg = alert.get("signature", "Suricata Network Threat")
        dst_ip = alert.get("dstip")
        if dst_ip:
            ips.add(dst_ip)
        db.add(
            Indicator(
                sample_sha256=sample.sha256,
                run_id=run.id,
                severity="malicious",
                category="Network Related",
                title=f"Suricata Alert: {sig_msg}",
                description=f"SID {alert.get('sid')} — {alert.get('category', 'Network Threat')} -> {dst_ip}",
                mitre_tactic="Command and Control",
                mitre_technique="T1071",
                score_weight=40,
                source="suricata",
                evidence=alert,
            )
        )
        db.add(
            LiveTelemetryEvent(
                run_id=run.id,
                event_type="threat",
                timeshift_ms=0,
                severity="malicious",
                is_important=True,
                payload=alert,
            )
        )
        added_events += 1

    # 4. CAPE Extracted Malware Configs
    cape_configs = report.get("CAPE", {}).get("configs", [])
    if cape_configs:
        first_cfg = cape_configs[0]
        family = next(iter(first_cfg.keys()), None) if isinstance(first_cfg, dict) else None
        if family:
            sample.malware_family = family
            tags = set(sample.tags or [])
            tags.add("config-extracted")
            sample.tags = sorted(tags)
        db.add(
            Indicator(
                sample_sha256=sample.sha256,
                run_id=run.id,
                severity="malicious",
                category="Malware Configuration",
                title=f"Extracted Malware Config: {family or 'Unknown'}",
                description="CAPEv2 dynamically unpacked and extracted C2 malware configuration from memory.",
                mitre_tactic="Command and Control",
                mitre_technique="T1071",
                score_weight=60,
                source="cape",
                evidence={"configs": cape_configs[:3]},
            )
        )

    extracted_iocs["domains"] = sorted(domains)[:100]
    extracted_iocs["ips"] = sorted(ips)[:100]
    extracted_iocs["urls"] = sorted(urls)[:100]
    sample.extracted_iocs = extracted_iocs

    db.flush()
    db.refresh(sample)

    # Recompute unified Threat Score & Verdict across Stage 1 + Stage 2 indicators
    all_ind_dicts = [
        {"severity": i.severity, "score_weight": i.score_weight}
        for i in sample.indicators
    ]
    verdict, score = compute_verdict_and_score(all_ind_dicts)
    sample.verdict = verdict
    sample.threat_score = score
    sample.last_analyzed = datetime.now(timezone.utc)

    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    run.summary_json = {
        **(run.summary_json or {}),
        "cape_signatures": len(report.get("signatures", [])),
        "suricata_alerts": len(report.get("suricata", {}).get("alerts", [])),
        "processes_ingested": len(processes),
        "verdict": verdict,
        "threat_score": score,
    }

    sync_sample_relations(db, sample)
    db.commit()

    if get_settings().ELK_ENABLED:
        try:
            publish_to_elk(sample, event_action="sandbox-dynamic-complete")
        except Exception:
            pass

    return {
        "run_id": run.id,
        "status": run.status,
        "verdict": verdict,
        "threat_score": score,
        "events_added": added_events,
    }
