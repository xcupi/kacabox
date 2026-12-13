import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from celery import Celery

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "kacabox",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_routes={
        "kacabox.quickscan": {"queue": "quickscan"},
        "kacabox.detonate_cape": {"queue": "detonation"},
        "kacabox.run_interactive_session": {"queue": "detonation"},
        "kacabox.publish_elk": {"queue": "integrations"},
    },
)


@celery_app.task(name="kacabox.detonate_cape")
def detonate_cape_task(run_id: str, sha256: str, config: dict) -> dict:
    """Stage 2 CAPEv2 Batch Detonation Worker: submit, poll status, fetch report.json, and normalize."""
    from app.core.storage import ArtifactStorage
    from app.db.base import SessionLocal
    from app.db.models import AnalysisRun
    from app.services.cape_adapter import ingest_cape_report, submit_to_cape

    db = SessionLocal()
    try:
        run = db.get(AnalysisRun, run_id)
        if not run:
            return {"status": "missing"}
        if not settings.CAPE_ENABLED:
            run.status = "queued"
            run.summary_json = {
                **(run.summary_json or {}),
                "note": "CAPEv2 dynamic detonation engine is disabled (set CAPE_ENABLED=true on Tier 1 host).",
            }
            db.commit()
            return {"status": "queued_awaiting_cape", "run_id": run_id}

        storage = ArtifactStorage()
        sample_bytes = storage.get_sample(sha256)
        run.status = "running"
        db.commit()

        sub = submit_to_cape(sample_bytes, run.sample.filename, config)
        cape_data = sub.get("response", {}).get("data", {})
        task_ids = cape_data.get("task_ids") or []
        cape_task_id = str(task_ids[0]) if task_ids else str(cape_data.get("task_id", ""))
        run.cape_task_id = cape_task_id
        db.commit()

        if not cape_task_id:
            run.status = "failed"
            run.error_message = f"CAPEv2 did not return a task_id: {sub}"
            db.commit()
            return {"status": "failed", "run_id": run_id}

        headers = {"Authorization": f"Token {settings.CAPE_API_TOKEN}"} if settings.CAPE_API_TOKEN else {}
        base = settings.CAPE_API_URL.rstrip("/")
        deadline = time.monotonic() + int(config.get("duration_sec", 180)) + 240

        while time.monotonic() < deadline:
            st = httpx.get(f"{base}/tasks/status/{cape_task_id}/", headers=headers, timeout=15.0)
            st.raise_for_status()
            state = st.json().get("data")
            if state == "reported":
                rep = httpx.get(f"{base}/tasks/get/report/{cape_task_id}/", headers=headers, timeout=60.0)
                rep.raise_for_status()
                return ingest_cape_report(db, run, rep.json())
            if state in {"failed_analysis", "failed_processing", "failed_reporting"}:
                run.status = "failed"
                run.error_message = f"CAPEv2 task {cape_task_id} ended with state {state}"
                run.finished_at = datetime.now(timezone.utc)
                db.commit()
                return {"status": "failed", "cape_state": state}
            time.sleep(5)

        run.status = "failed"
        run.error_message = f"Timed out waiting for CAPEv2 task {cape_task_id}"
        run.finished_at = datetime.now(timezone.utc)
        db.commit()
        return {"status": "timeout", "cape_task_id": cape_task_id}
    except Exception as exc:
        run = db.get(AnalysisRun, run_id)
        if run:
            run.status = "failed"
            run.error_message = str(exc)
            run.finished_at = datetime.now(timezone.utc)
            db.commit()
        return {"status": "error", "error": str(exc)}
    finally:
        db.close()


@celery_app.task(name="kacabox.run_interactive_session")
def run_interactive_session_task(run_id: str) -> dict:
    """Manage a live ANY.RUN-style KVM interactive session: boot snapshot, poll CPU/RAM, capture frames -> MP4."""
    from app.db.base import SessionLocal
    from app.db.models import AnalysisRun, LiveTelemetryEvent
    from app.services.kvm_orchestrator import kvm_orchestrator

    db = SessionLocal()
    try:
        run = db.get(AnalysisRun, run_id)
        if not run:
            return {"status": "missing"}

        kvm_orchestrator.revert_and_start_vm(run.os_profile)
        frames_dir = Path(settings.LOCAL_STORAGE_DIR) / "artifacts" / run_id / "frames"
        mp4_path = Path(settings.LOCAL_STORAGE_DIR) / "artifacts" / run_id / "session.mp4"
        start_ts = time.monotonic()
        frame_idx = 0

        while True:
            db.refresh(run)
            now = datetime.now(timezone.utc)
            if run.status in {"completed", "failed"}:
                break
            if run.expires_at and now >= run.expires_at:
                run.status = "completed"
                run.finished_at = now
                db.commit()
                break

            timeshift_ms = int((time.monotonic() - start_ts) * 1000)
            metrics = kvm_orchestrator.poll_vm_metrics(run.os_profile)
            db.add(
                LiveTelemetryEvent(
                    run_id=run_id,
                    event_type="metric",
                    timeshift_ms=timeshift_ms,
                    severity="info",
                    is_important=True,
                    payload=metrics,
                )
            )
            if (run.config_json or {}).get("record_video_mp4", True):
                kvm_orchestrator.capture_screenshot(run.os_profile, frames_dir / f"frame_{frame_idx:05d}.ppm")
                frame_idx += 1
            db.commit()
            if kvm_orchestrator.dry_run:
                break
            time.sleep(2)

        if (run.config_json or {}).get("record_video_mp4", True) and not kvm_orchestrator.dry_run:
            enc = kvm_orchestrator.encode_mp4_from_frames(frames_dir, mp4_path)
            if enc.get("ok"):
                run.video_uri = str(mp4_path)
        kvm_orchestrator.stop_and_revert_vm(run.os_profile)
        db.commit()
        return {"status": run.status, "run_id": run_id, "frames": frame_idx}
    finally:
        db.close()
