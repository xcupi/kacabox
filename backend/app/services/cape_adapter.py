from datetime import datetime, timezone
import ipaddress
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AnalysisRun, Indicator, LiveTelemetryEvent, Sample, SampleRelation
from app.services.integrations.elk import publish_to_elk
from app.services.intel_graph import sync_sample_relations
from app.services.interactive_session import classify_event_importance
from app.services.scoring import compute_verdict_and_score


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return False
        if ip.version == 4 and any(ip in net for net in _RFC1918_NETS):
            return False
        if ip.version == 6 and ip.is_private:
            return False
        return True
    except ValueError:
        return False


def _cape_headers() -> dict[str, str]:
    settings = get_settings()
    return {"Authorization": f"Token {settings.CAPE_API_TOKEN}"} if settings.CAPE_API_TOKEN else {}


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
    try:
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
            headers=_cape_headers(),
            timeout=20.0,
        )
        resp.raise_for_status()
        body = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        return {"submitted": False, "error": str(exc)}

    task_id = None
    data_obj = body.get("data") if isinstance(body, dict) else None
    if isinstance(data_obj, dict):
        tids = data_obj.get("task_ids")
        if isinstance(tids, list) and tids:
            task_id = tids[0]
        elif data_obj.get("task_id") is not None:
            task_id = data_obj.get("task_id")
    elif isinstance(body, dict) and body.get("task_id") is not None:
        task_id = body.get("task_id")

    return {"submitted": True, "cape_task_id": task_id, "response": body}


def fetch_cape_task_status(task_id: int | str) -> dict[str, Any]:
    """Poll CAPEv2 REST API v2 for task execution status."""
    settings = get_settings()
    if not settings.CAPE_ENABLED:
        return {"ok": False, "reason": "CAPE_ENABLED is false"}
    try:
        resp = httpx.get(
            f"{settings.CAPE_API_URL.rstrip('/')}/tasks/status/{task_id}/",
            headers=_cape_headers(),
            timeout=10.0,
        )
        resp.raise_for_status()
        body = resp.json()
        return {"ok": True, "status": body.get("data") if isinstance(body, dict) else body, "raw": body}
    except (httpx.HTTPError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}


def fetch_cape_report(task_id: int | str) -> dict[str, Any] | None:
    """Fetch full JSON behavioral report from CAPEv2 for a completed task."""
    settings = get_settings()
    if not settings.CAPE_ENABLED:
        return None
    try:
        resp = httpx.get(
            f"{settings.CAPE_API_URL.rstrip('/')}/tasks/get/report/{task_id}/",
            headers=_cape_headers(),
            timeout=30.0,
        )
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else None
    except (httpx.HTTPError, ValueError):
        return None


def ingest_cape_report(db: Session, run: AnalysisRun, report: dict[str, Any]) -> dict[str, Any]:
    """Normalize CAPEv2 report.json (signatures, processes, files, registry, network, Suricata, CAPE configs) into KacaBox."""
    sample: Sample = run.sample
    new_indicators: list[dict[str, Any]] = []
    added_events = 0

    # Idempotency: replace prior CAPE/Suricata indicators & dynamic events for this run if re-ingested
    db.query(Indicator).filter(
        Indicator.run_id == run.id,
        Indicator.source.in_(["cape", "suricata"]),
    ).delete(synchronize_session=False)
    db.query(LiveTelemetryEvent).filter(
        LiveTelemetryEvent.run_id == run.id,
        LiveTelemetryEvent.event_type != "control",
    ).delete(synchronize_session=False)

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
    behavior = report.get("behavior", {}) or {}
    processes = behavior.get("processes", [])
    primary_pid = processes[0].get("process_id") if processes else None
    primary_proc_name = processes[0].get("process_name") if processes else None
    for idx, proc in enumerate(processes[:100]):
        pid = proc.get("process_id")
        ppid = proc.get("parent_id")
        name = proc.get("process_name", "unknown.exe")
        cmdline = proc.get("command_line", "")
        is_imp = classify_event_importance("process", name, "info", {"cmdline": cmdline})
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

    # 2b. Behavior Summary: Files Modified, Registry Keys, Mutexes & Executed Commands
    summary = behavior.get("summary", {}) or {}
    files_ingested = 0
    seen_files: set[tuple[str, str]] = set()
    for action_key, action_label in (
        ("write_files", "write"),
        ("delete_files", "delete"),
        ("files", "access"),
    ):
        for fpath in (summary.get(action_key) or [])[:50]:
            if not isinstance(fpath, str) or (action_label, fpath) in seen_files:
                continue
            seen_files.add((action_label, fpath))
            sev = "suspicious" if action_label == "delete" else "info"
            db.add(
                LiveTelemetryEvent(
                    run_id=run.id,
                    event_type="file",
                    timeshift_ms=0,
                    pid=primary_pid,
                    process_name=primary_proc_name,
                    severity=sev,
                    is_important=True if action_label in ("write", "delete") else False,
                    payload={"action": action_label, "path": fpath},
                )
            )
            added_events += 1
            files_ingested += 1

    reg_ingested = 0
    seen_keys: set[tuple[str, str]] = set()
    for reg_key, reg_action in (
        ("write_keys", "write"),
        ("delete_keys", "delete"),
        ("keys", "read"),
    ):
        for rpath in (summary.get(reg_key) or [])[:50]:
            if not isinstance(rpath, str) or (reg_action, rpath) in seen_keys:
                continue
            seen_keys.add((reg_action, rpath))
            is_persist = any(
                tok in rpath.lower()
                for tok in ("\\run", "\\runonce", "\\services\\", "\\winlogon", "\\image file execution")
            )
            sev = "suspicious" if (reg_action in ("write", "delete") and is_persist) else "info"
            db.add(
                LiveTelemetryEvent(
                    run_id=run.id,
                    event_type="registry",
                    timeshift_ms=0,
                    pid=primary_pid,
                    process_name=primary_proc_name,
                    severity=sev,
                    is_important=True if reg_action in ("write", "delete") or is_persist else False,
                    payload={"action": reg_action, "key": rpath},
                )
            )
            added_events += 1
            reg_ingested += 1

    mutexes = [m for m in (summary.get("mutexes") or [])[:50] if isinstance(m, str)]
    executed_cmds = [c for c in (summary.get("executed_commands") or [])[:50] if isinstance(c, str)]

    # 3. Network (DNS, HTTP, TCP/UDP Connections, Suricata alerts) -> IOCs + Cockpit Telemetry
    network = report.get("network", {}) or {}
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

    conns_ingested = 0
    seen_conns: set[tuple[str, str, int]] = set()
    for proto in ("tcp", "udp"):
        for flow in (network.get(proto) or [])[:100]:
            if not isinstance(flow, dict):
                continue
            dst = str(flow.get("dst") or flow.get("dstip") or "").strip()
            dport = int(flow.get("dport") or flow.get("dst_port") or 0)
            if not dst or (proto, dst, dport) in seen_conns:
                continue
            seen_conns.add((proto, dst, dport))
            pub = _is_public_ip(dst)
            if pub:
                ips.add(dst)
            db.add(
                LiveTelemetryEvent(
                    run_id=run.id,
                    event_type="connection",
                    timeshift_ms=0,
                    pid=primary_pid,
                    process_name=primary_proc_name,
                    severity="info",
                    is_important=pub,
                    payload={
                        "protocol": proto.upper(),
                        "src": flow.get("src", ""),
                        "sport": flow.get("sport", 0),
                        "dst": dst,
                        "dport": dport,
                    },
                )
            )
            added_events += 1
            conns_ingested += 1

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

    # 3b. Dropped Files & CAPE Memory Payloads
    dropped_summary: list[dict[str, Any]] = []
    for item_src, raw_items in (
        ("dropped", report.get("dropped") or []),
        ("cape_payload", (report.get("CAPE") or {}).get("payloads") or []),
    ):
        for item in raw_items[:30]:
            if not isinstance(item, dict):
                continue
            d_sha = item.get("sha256")
            d_name = item.get("name") or item.get("filepath") or "dropped.bin"
            d_size = item.get("size", 0)
            d_type = item.get("type", "")
            dropped_summary.append(
                {"source": item_src, "name": d_name, "sha256": d_sha, "size": d_size, "type": d_type}
            )
            db.add(
                LiveTelemetryEvent(
                    run_id=run.id,
                    event_type="file",
                    timeshift_ms=0,
                    pid=primary_pid,
                    process_name=primary_proc_name,
                    severity="suspicious",
                    is_important=True,
                    payload={"action": item_src, "name": d_name, "sha256": d_sha, "size": d_size, "type": d_type},
                )
            )
            added_events += 1
            if d_sha and isinstance(d_sha, str) and len(d_sha) == 64:
                db.add(
                    SampleRelation(
                        sample_sha256=sample.sha256,
                        target_type="file",
                        target_value=d_sha,
                        relation_type="dropped_file",
                        metadata_json={"filename": d_name, "source": item_src, "size": d_size},
                    )
                )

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
        "files_ingested": files_ingested,
        "registry_ingested": reg_ingested,
        "connections_ingested": conns_ingested,
        "dropped_files": dropped_summary[:20],
        "mutexes": mutexes[:20],
        "executed_commands": executed_cmds[:20],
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
        "files_ingested": files_ingested,
        "registry_ingested": reg_ingested,
        "connections_ingested": conns_ingested,
        "dropped_count": len(dropped_summary),
    }
