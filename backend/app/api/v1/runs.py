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
from app.services.cape_adapter import fetch_cape_report, fetch_cape_task_status, ingest_cape_report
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


@router.post("/{run_id}/metrics/poll", response_model=LiveEventOut)
async def poll_live_vm_metrics(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> LiveTelemetryEvent:
    """Poll live KVM guest CPU/RAM utilization, record metric event, and stream to Cockpit clients."""
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")

    metrics = kvm_orchestrator.poll_vm_metrics(run.os_profile)
    elapsed_ms = 0
    if run.started_at:
        started = run.started_at if run.started_at.tzinfo else run.started_at.replace(tzinfo=timezone.utc)
        elapsed_ms = max(0, int((datetime.now(timezone.utc) - started).total_seconds() * 1000))

    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type="metric",
        timeshift_ms=elapsed_ms,
        severity="info",
        is_important=True,
        payload=metrics,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    await cockpit_hub.broadcast(run_id, LiveEventOut.model_validate(ev).model_dump(mode="json"))
    return ev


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
    artifacts_dir = Path(get_settings().LOCAL_STORAGE_DIR) / "artifacts" / run_id
    mp4_res: dict[str, Any] | None = None
    if artifacts_dir.exists() and any(artifacts_dir.glob("frame_*.ppm")):
        out_mp4 = artifacts_dir / "session.mp4"
        mp4_res = kvm_orchestrator.encode_mp4_from_frames(artifacts_dir, out_mp4)
        if mp4_res.get("ok") and out_mp4.exists():
            run.video_uri = str(out_mp4.resolve())

    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    ev = LiveTelemetryEvent(
        run_id=run_id,
        event_type="control",
        timeshift_ms=0,
        severity="info",
        is_important=True,
        payload={"action": "session_stopped", "by": current_user.email, "kvm": kvm_res, "video": mp4_res},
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
    if not run or not run.video_uri:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session MP4 video not available")
    storage_root = Path(get_settings().LOCAL_STORAGE_DIR).resolve()
    video_path = Path(run.video_uri).resolve()
    if not video_path.is_relative_to(storage_root) or not video_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session MP4 video not available")
    return FileResponse(path=str(video_path), media_type="video/mp4", filename=f"kacabox_{run_id}.mp4")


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


@router.post("/{run_id}/sync-cape")
def sync_cape_task_result(
    run_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Poll CAPEv2 for this run's task_id and auto-ingest the behavioral report once reported."""
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis run not found")
    task_id = (run.summary_json or {}).get("cape_task_id")
    if task_id is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Run has no associated CAPEv2 task_id")
    st = fetch_cape_task_status(task_id)
    if not st.get("ok"):
        return {"synced": False, "cape_task_id": task_id, **st}
    if str(st.get("status", "")).lower() != "reported":
        return {"synced": False, "cape_task_id": task_id, "cape_status": st.get("status")}
    report = fetch_cape_report(task_id)
    if not report:
        return {"synced": False, "cape_task_id": task_id, "error": "Failed to fetch CAPEv2 report"}
    ingested = ingest_cape_report(db, run, report)
    return {"synced": True, "cape_task_id": task_id, **ingested}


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
        if not run or not run.vnc_port or not (5900 <= int(run.vnc_port) <= 5999):
            await websocket.close(code=4404)
            return
        vnc_port = int(run.vnc_port)
    finally:
        db.close()

    subprotos = websocket.headers.get("sec-websocket-protocol", "")
    chosen_subproto = "binary" if "binary" in subprotos else None
    await websocket.accept(subprotocol=chosen_subproto)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", vnc_port), timeout=5.0)
    except (OSError, asyncio.TimeoutError):
        await websocket.close(code=4503, reason="QEMU VNC backend not listening yet")
        return

    async def tcp_to_ws() -> None:
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                await websocket.send_bytes(chunk)
        except (WebSocketDisconnect, RuntimeError, OSError):
            pass

    async def ws_to_tcp() -> None:
        try:
            while True:
                data = await websocket.receive_bytes()
                writer.write(data)
                await writer.drain()
        except (WebSocketDisconnect, RuntimeError, OSError):
            pass

    t1 = asyncio.create_task(tcp_to_ws())
    t2 = asyncio.create_task(ws_to_tcp())
    try:
        _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass
