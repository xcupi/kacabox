import asyncio
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Response, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.v1.deps import get_current_user, require_analyst
from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db.base import SessionLocal, get_db
from app.db.models import AnalysisRun, LiveTelemetryEvent, User
from app.schemas.sample import (
    AnalysisRunOut,
    CockpitSnapshotOut,
    LiveEventIn,
    LiveEventOut,
    SessionExtendRequest,
)
from app.services.cape_adapter import ingest_cape_report
from app.services.integrations.opencti import build_stix_bundle
from app.services.interactive_session import (
    build_cockpit_snapshot,
    classify_event_importance,
    cockpit_hub,
)
from app.services.kvm_orchestrator import kvm_orchestrator

router = APIRouter(prefix="/runs", tags=["Interactive Cockpit & Dynamic Runs"])


@router.get("/{run_id}/cockpit", response_model=CockpitSnapshotOut)
def get_cockpit_snapshot(
    run_id: str,
    only_important: bool = Query(default=True),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> CockpitSnapshotOut:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")
    return build_cockpit_snapshot(db, run, only_important=only_important)


@router.post("/{run_id}/events", response_model=LiveEventOut, status_code=status.HTTP_201_CREATED)
async def push_live_event(
    run_id: str,
    payload: LiveEventIn,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> LiveTelemetryEvent:
    """Ingest a real-time telemetry event (guest agent, mitmproxy, Suricata, or libvirt metrics) and broadcast via WS."""
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    is_imp = (
        payload.is_important
        if payload.is_important is not None
        else classify_event_importance(payload.event_type, payload.process_name, payload.severity, payload.payload)
    )
    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type=payload.event_type,
        timeshift_ms=payload.timeshift_ms,
        pid=payload.pid,
        ppid=payload.ppid,
        process_name=payload.process_name,
        severity=payload.severity,
        is_important=is_imp,
        payload=payload.payload,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    await cockpit_hub.broadcast(run_id, LiveEventOut.model_validate(ev).model_dump(mode="json"))
    return ev


@router.post("/{run_id}/extend", response_model=AnalysisRunOut)
async def extend_session(
    run_id: str,
    payload: SessionExtendRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AnalysisRun:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    run.duration_sec += payload.extra_seconds
    base_expiry = run.expires_at or datetime.now(timezone.utc)
    run.expires_at = base_expiry + timedelta(seconds=payload.extra_seconds)
    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type="control",
        timeshift_ms=0,
        severity="info",
        is_important=True,
        payload={
            "action": "extend_timer",
            "extra_seconds": payload.extra_seconds,
            "by": current_user.email,
        },
    )
    db.add(ev)
    db.commit()
    db.refresh(run)
    await cockpit_hub.broadcast(run_id, LiveEventOut.model_validate(ev).model_dump(mode="json"))
    return run


@router.post("/{run_id}/reboot", response_model=AnalysisRunOut)
async def reboot_guest_vm(
    run_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AnalysisRun:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    kvm_res = kvm_orchestrator.reboot_vm(run.os_profile)
    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type="control",
        timeshift_ms=0,
        severity="info",
        is_important=True,
        payload={"action": "vm_reboot_requested", "by": current_user.email, "kvm": kvm_res},
    )
    db.add(ev)
    db.commit()
    db.refresh(run)
    await cockpit_hub.broadcast(run_id, LiveEventOut.model_validate(ev).model_dump(mode="json"))
    return run


@router.post("/{run_id}/screenshot")
async def capture_manual_screenshot(
    run_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> dict[str, Any]:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    ts = int(datetime.now(timezone.utc).timestamp())
    out_path = Path(get_settings().LOCAL_STORAGE_DIR) / "artifacts" / run_id / f"manual_{ts}.ppm"
    kvm_res = kvm_orchestrator.capture_screenshot(run.os_profile, out_path)
    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type="control",
        timeshift_ms=0,
        severity="info",
        is_important=True,
        payload={"action": "manual_screenshot", "by": current_user.email, "path": str(out_path)},
    )
    db.add(ev)
    db.commit()
    await cockpit_hub.broadcast(run_id, LiveEventOut.model_validate(ev).model_dump(mode="json"))
    return {"captured": True, "kvm": kvm_res}


@router.post("/{run_id}/stop", response_model=AnalysisRunOut)
async def stop_session(
    run_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AnalysisRun:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    kvm_res = kvm_orchestrator.stop_and_revert_vm(run.os_profile)
    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type="control",
        timeshift_ms=0,
        severity="info",
        is_important=True,
        payload={"action": "session_stopped", "by": current_user.email, "kvm": kvm_res},
    )
    db.add(ev)
    db.commit()
    db.refresh(run)
    await cockpit_hub.broadcast(run_id, LiveEventOut.model_validate(ev).model_dump(mode="json"))
    return run


@router.get("/{run_id}/artifacts/video")
def stream_session_video(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> FileResponse:
    run = db.get(AnalysisRun, run_id)
    if not run or not run.video_uri or not Path(run.video_uri).exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session MP4 video not available")
    return FileResponse(path=run.video_uri, media_type="video/mp4", filename=f"kacabox_{run_id}.mp4")


@router.get("/{run_id}/export/bundle")
def export_run_bundle_zip(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> Response:
    """Download All Data (ZIP): Cockpit JSON snapshot, STIX 2.1 bundle, and IOCs summary."""
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    snapshot = build_cockpit_snapshot(db, run, only_important=False).model_dump(mode="json")
    stix = build_stix_bundle(run.sample)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("cockpit_report.json", json.dumps(snapshot, indent=2))
        zf.writestr("stix_bundle.json", json.dumps(stix, indent=2))
        zf.writestr("iocs.json", json.dumps(run.sample.extracted_iocs or {}, indent=2))
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="kacabox_run_{run_id[:8]}.zip"'},
    )


@router.post("/{run_id}/ingest-cape")
def ingest_cape_result(
    run_id: str,
    report: dict[str, Any],
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> dict[str, Any]:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")
    return ingest_cape_report(db, run, report)


def _validate_ws_token(token: str | None) -> bool:
    if not token:
        return False
    try:
        decode_access_token(token)
        return True
    except jwt.PyJWTError:
        return False


@router.websocket("/{run_id}/ws/telemetry")
async def ws_live_telemetry(websocket: WebSocket, run_id: str, token: str | None = Query(default=None)) -> None:
    if not _validate_ws_token(token):
        await websocket.close(code=4401)
        return

    await cockpit_hub.connect(run_id, websocket)
    try:
        while True:
            # Keepalive / optional client ping
            await websocket.receive_text()
    except WebSocketDisconnect:
        await cockpit_hub.disconnect(run_id, websocket)


@router.websocket("/{run_id}/ws/vnc")
async def ws_novnc_proxy(websocket: WebSocket, run_id: str, token: str | None = Query(default=None)) -> None:
    """Authenticated WebSocket-to-TCP VNC bridge for noVNC interactive QEMU/KVM desktop streaming."""
    if not _validate_ws_token(token):
        await websocket.close(code=4401)
        return

    db = SessionLocal()
    try:
        run = db.get(AnalysisRun, run_id)
        if not run or not run.vnc_port:
            await websocket.close(code=4404)
            return
        vnc_port = run.vnc_port
    finally:
        db.close()

    await websocket.accept(subprotocol="binary")
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", vnc_port)
    except OSError:
        await websocket.close(code=4503, reason="QEMU VNC backend not listening yet")
        return

    async def tcp_to_ws() -> None:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            await websocket.send_bytes(chunk)

    async def ws_to_tcp() -> None:
        while True:
            data = await websocket.receive_bytes()
            writer.write(data)
            await writer.drain()

    t1 = asyncio.create_task(tcp_to_ws())
    t2 = asyncio.create_task(ws_to_tcp())
    try:
        _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
    finally:
        writer.close()
        await websocket.close()
