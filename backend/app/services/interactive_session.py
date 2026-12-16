import asyncio
from collections import defaultdict
from typing import Any

from fastapi import WebSocket
from sqlalchemy import asc, select
from sqlalchemy.orm import Session

from app.db.models import AnalysisRun, LiveTelemetryEvent, Sample
from app.schemas.sample import CockpitProcessNode, CockpitSnapshotOut, LiveEventOut

NOISY_PROCESSES = {
    "svchost.exe",
    "searchindexer.exe",
    "msmpeng.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "conhost.exe",
    "dwm.exe",
    "backgroundtaskhost.exe",
}

NOISY_DOMAINS = (
    "windowsupdate.com",
    "microsoft.com",
    "msftconnecttest.com",
    "digicert.com",
    "sectigo.com",
    "bing.com",
)

SUSPICIOUS_CMD_TOKENS = (
    "powershell",
    "pwsh",
    "-enc",
    "-encodedcommand",
    "mshta",
    "certutil",
    "rundll32",
    "regsvr32",
    "wmic",
    "bitsadmin",
    "vssadmin",
    "bcdedit",
    "wbadmin",
    "curl ",
    "wget ",
    "/dev/tcp/",
    "bash -i",
)


def classify_event_importance(
    event_type: str,
    process_name: str | None,
    severity: str,
    payload: dict[str, Any],
) -> bool:
    """ANY.RUN-style 'Only important' filter: hides benign OS/OCSP/Update background chatter."""
    if severity in {"suspicious", "malicious"} or event_type in {"threat", "alert", "control", "metric"}:
        return True

    cmdline = str(payload.get("cmdline") or payload.get("command") or "").lower()
    if cmdline and any(tok in cmdline for tok in SUSPICIOUS_CMD_TOKENS):
        return True

    proc = (process_name or "").lower()
    if proc in NOISY_PROCESSES:
        return False

    domain_or_url = str(payload.get("domain") or payload.get("url") or payload.get("host") or "").lower()
    if domain_or_url and any(nd in domain_or_url for nd in NOISY_DOMAINS):
        return False

    return True


class CockpitHub:
    """In-memory async pub/sub hub streaming live telemetry events to WebSocket Cockpit clients."""

    def __init__(self) -> None:
        self._clients: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(self, run_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._clients[run_id].add(websocket)

    async def disconnect(self, run_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            self._clients[run_id].discard(websocket)
            if not self._clients[run_id]:
                self._clients.pop(run_id, None)

    async def broadcast(self, run_id: str, message: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._clients.get(run_id, set()))
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._clients[run_id].discard(ws)


cockpit_hub = CockpitHub()


def build_cockpit_snapshot(db: Session, run: AnalysisRun, only_important: bool = True) -> CockpitSnapshotOut:
    """Aggregate live & post-mortem telemetry into the 4-Pane ANY.RUN-style SOC Cockpit view."""
    sample: Sample = run.sample
    stmt = (
        select(LiveTelemetryEvent)
        .where(LiveTelemetryEvent.run_id == run.id)
        .order_by(asc(LiveTelemetryEvent.timeshift_ms), asc(LiveTelemetryEvent.created_at))
    )
    events = list(db.execute(stmt).scalars().all())

    processes: dict[int, CockpitProcessNode] = {}
    metrics: list[dict[str, Any]] = []
    http_requests: list[LiveEventOut] = []
    connections: list[LiveEventOut] = []
    dns_requests: list[LiveEventOut] = []
    network_threats: list[LiveEventOut] = []
    files_modified: list[LiveEventOut] = []
    registry_events: list[LiveEventOut] = []
    debug_output: list[LiveEventOut] = []
    alerts: list[LiveEventOut] = []

    sev_rank = {"info": 0, "suspicious": 1, "malicious": 2}

    # Pass 1: build all process nodes so out-of-order telemetry events still attribute per-PID counters
    for ev in events:
        if ev.event_type == "process" and ev.pid is not None:
            p = ev.payload or {}
            node = processes.get(ev.pid)
            if node is None:
                node = CockpitProcessNode(
                    pid=ev.pid,
                    ppid=ev.ppid,
                    name=ev.process_name or p.get("name") or f"pid_{ev.pid}",
                    cmdline=p.get("cmdline", ""),
                    username=p.get("username", "Analyst"),
                    integrity_level=p.get("integrity_level", "MEDIUM"),
                    start_ms=ev.timeshift_ms,
                    exit_ms=p.get("exit_ms"),
                    severity=ev.severity,
                    threat_score=int(p.get("threat_score", 0)),
                    badges=list(p.get("badges", [])),
                    is_important=ev.is_important,
                )
                processes[ev.pid] = node
            else:
                if p.get("exit_ms") is not None:
                    node.exit_ms = int(p["exit_ms"])
                if p.get("badges"):
                    node.badges = sorted(set(node.badges) | set(p["badges"]))
                if sev_rank.get(ev.severity, 0) > sev_rank.get(node.severity, 0):
                    node.severity = ev.severity
                if p.get("threat_score"):
                    node.threat_score = max(node.threat_score, int(p["threat_score"]))
                if ev.is_important:
                    node.is_important = True

    # Pass 2: increment per-PID counters and bucket events into Cockpit panes
    for ev in events:
        if ev.pid is not None and ev.pid in processes:
            if ev.event_type == "file":
                processes[ev.pid].counts["files"] += 1
            elif ev.event_type == "registry":
                processes[ev.pid].counts["registry"] += 1
            elif ev.event_type in {"http", "connection", "dns", "threat"}:
                processes[ev.pid].counts["network"] += 1
            if sev_rank.get(ev.severity, 0) > sev_rank.get(processes[ev.pid].severity, 0):
                processes[ev.pid].severity = ev.severity

        if ev.event_type == "metric":
            metrics.append(
                {
                    "timeshift_ms": ev.timeshift_ms,
                    "cpu_percent": (ev.payload or {}).get("cpu_percent", 0),
                    "ram_percent": (ev.payload or {}).get("ram_percent", 0),
                }
            )
            continue

        if only_important and not ev.is_important:
            continue

        out = LiveEventOut.model_validate(ev)
        if ev.event_type == "http":
            http_requests.append(out)
        elif ev.event_type == "connection":
            connections.append(out)
        elif ev.event_type == "dns":
            dns_requests.append(out)
        elif ev.event_type == "threat":
            network_threats.append(out)
            alerts.append(out)
        elif ev.event_type == "file":
            files_modified.append(out)
        elif ev.event_type == "registry":
            registry_events.append(out)
        elif ev.event_type == "debug":
            debug_output.append(out)
        elif ev.event_type == "alert":
            alerts.append(out)

    proc_list = [p for p in processes.values() if not only_important or p.is_important]
    proc_list.sort(key=lambda x: (x.start_ms, x.pid))

    vnc_ws_path = f"/api/v1/runs/{run.id}/ws/vnc" if run.execution_mode == "interactive" else None

    return CockpitSnapshotOut(
        run=run,
        sample_sha256=sample.sha256,
        sample_filename=sample.filename,
        verdict=sample.verdict,
        threat_score=sample.threat_score,
        malware_family=sample.malware_family,
        tags=sample.tags or [],
        vnc_ws_path=vnc_ws_path,
        telemetry_ws_path=f"/api/v1/runs/{run.id}/ws/telemetry",
        only_important=only_important,
        metrics=metrics[-120:],
        processes=proc_list,
        http_requests=http_requests,
        connections=connections,
        dns_requests=dns_requests,
        network_threats=network_threats,
        files_modified=files_modified,
        registry_events=registry_events,
        debug_output=debug_output,
        alerts=alerts,
    )
