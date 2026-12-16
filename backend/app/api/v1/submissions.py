import hashlib
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.deps import require_analyst
from app.core.config import get_settings
from app.core.storage import ArtifactStorage
from app.db.base import get_db
from app.db.models import AnalysisRun, Indicator, Sample, SampleRelation, User
from app.schemas.sample import AnalysisRunOut, DetonationRequest, SubmissionResponse
from app.services.cape_adapter import submit_to_cape
from app.services.integrations.elk import publish_to_elk
from app.services.integrations.misp import enrich_from_misp
from app.services.integrations.opencti import enrich_from_opencti
from app.services.intel_graph import sync_sample_relations
from app.services.kvm_orchestrator import kvm_orchestrator
from app.services.quickscan import run_quickscan
from app.services.scoring import compute_verdict_and_score

router = APIRouter(prefix="/submissions", tags=["Submissions & Detonation"])


@router.post("/file", response_model=SubmissionResponse, status_code=status.HTTP_201_CREATED)
async def submit_file(
    file: UploadFile = File(...),
    reanalyze: bool = Form(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> SubmissionResponse:
    settings = get_settings()
    data = await file.read()
    if not data:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty")
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds max upload size of {settings.MAX_UPLOAD_SIZE_MB} MB",
        )

    filename = file.filename or "unknown.bin"
    sha256 = hashlib.sha256(data).hexdigest()

    existing = db.get(Sample, sha256)
    if existing and not reanalyze:
        latest_run_id = existing.runs[-1].id if existing.runs else "existing"
        return SubmissionResponse(
            sha256=existing.sha256,
            run_id=latest_run_id,
            status="completed",
            verdict=existing.verdict,
            threat_score=existing.threat_score,
            deduplicated=True,
            overview_url=f"/sample/{existing.sha256}",
        )

    storage = ArtifactStorage()
    storage_uri = storage.put_sample(sha256, data)

    # Stage 1: Instant QuickScan (Static + YARA + Strings/IOC + Internal TI Enrichment)
    qs = run_quickscan(data, filename)
    opencti_info = enrich_from_opencti(sha256)
    misp_info = enrich_from_misp(sha256)
    ti_enrichment = {"opencti": opencti_info, "misp": misp_info}

    indicators = list(qs["indicators"])
    if opencti_info.get("matches"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "External Systems",
                "title": "Known Observable in Internal OpenCTI",
                "description": f"Matched {len(opencti_info['matches'])} observable(s) in OpenCTI.",
                "mitre_tactic": None,
                "mitre_technique": None,
                "score_weight": 50,
                "source": "ti",
                "evidence": {"matches": opencti_info["matches"][:3]},
            }
        )
    if misp_info.get("matches"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "External Systems",
                "title": "Known Threat Attribute in Internal MISP",
                "description": f"Matched {len(misp_info['matches'])} attribute(s) in MISP.",
                "mitre_tactic": None,
                "mitre_technique": None,
                "score_weight": 50,
                "source": "ti",
                "evidence": {"matches": misp_info["matches"][:3]},
            }
        )

    verdict, threat_score = compute_verdict_and_score(indicators)
    now = datetime.now(timezone.utc)

    if existing:
        sample = existing
        sample.filename = filename
        sample.file_type = qs["file_type"]
        sample.mime_type = qs["mime_type"]
        sample.imphash = qs["imphash"]
        sample.entropy = qs["entropy"]
        sample.verdict = verdict
        sample.threat_score = threat_score
        sample.malware_family = qs["malware_family"]
        sample.tags = qs["tags"]
        sample.static_metadata = qs["static_metadata"]
        sample.extracted_iocs = qs["extracted_iocs"]
        sample.ti_enrichment = ti_enrichment
        sample.last_analyzed = now
        # Replace static indicators on reanalyze
        db.query(Indicator).filter(
            Indicator.sample_sha256 == sha256, Indicator.source.in_(["static", "yara", "ti"])
        ).delete()
    else:
        sample = Sample(
            sha256=sha256,
            sha1=qs["sha1"],
            md5=qs["md5"],
            imphash=qs["imphash"],
            filename=filename,
            file_size=qs["file_size"],
            file_type=qs["file_type"],
            mime_type=qs["mime_type"],
            entropy=qs["entropy"],
            storage_uri=storage_uri,
            verdict=verdict,
            threat_score=threat_score,
            malware_family=qs["malware_family"],
            tags=qs["tags"],
            static_metadata=qs["static_metadata"],
            extracted_iocs=qs["extracted_iocs"],
            ti_enrichment=ti_enrichment,
            first_seen=now,
            last_analyzed=now,
        )
        db.add(sample)
        try:
            db.flush()
        except IntegrityError:
            # Handle concurrent duplicate SHA-256 upload race gracefully
            db.rollback()
            concurrent = db.get(Sample, sha256)
            if concurrent:
                latest_run_id = concurrent.runs[-1].id if concurrent.runs else "existing"
                return SubmissionResponse(
                    sha256=concurrent.sha256,
                    run_id=latest_run_id,
                    status="completed",
                    verdict=concurrent.verdict,
                    threat_score=concurrent.threat_score,
                    deduplicated=True,
                    overview_url=f"/sample/{concurrent.sha256}",
                )
            raise

    run = AnalysisRun(
        sample_sha256=sha256,
        stage="quickscan",
        os_profile="static",
        network_mode="none",
        duration_sec=0,
        status="completed",
        submitted_by=current_user.email,
        started_at=now,
        finished_at=now,
        summary_json={
            "indicator_count": len(indicators),
            "verdict": verdict,
            "threat_score": threat_score,
        },
    )
    db.add(run)
    db.flush()

    for ind in indicators:
        db.add(
            Indicator(
                sample_sha256=sha256,
                run_id=run.id,
                severity=ind["severity"],
                category=ind["category"],
                title=ind["title"],
                description=ind.get("description", ""),
                mitre_tactic=ind.get("mitre_tactic"),
                mitre_technique=ind.get("mitre_technique"),
                score_weight=int(ind.get("score_weight", 0)),
                source=ind.get("source", "static"),
                evidence=ind.get("evidence", {}),
            )
        )
    db.flush()
    db.refresh(sample)
    sync_sample_relations(db, sample)

    # Auto-analyze extracted archive children (1 level deep) & link in Intel Graph
    unpacked_children = qs.get("unpacked_children") or []
    for child_name, child_bytes in unpacked_children:
        child_sha = hashlib.sha256(child_bytes).hexdigest()
        child_sample = db.get(Sample, child_sha)
        if not child_sample:
            child_uri = storage.put_sample(child_sha, child_bytes)
            child_qs = run_quickscan(child_bytes, child_name, extract_children=False)
            child_sample = Sample(
                sha256=child_sha,
                sha1=child_qs["sha1"],
                md5=child_qs["md5"],
                imphash=child_qs["imphash"],
                filename=child_name,
                file_size=child_qs["file_size"],
                file_type=child_qs["file_type"],
                mime_type=child_qs["mime_type"],
                entropy=child_qs["entropy"],
                storage_uri=child_uri,
                verdict=child_qs["verdict"],
                threat_score=child_qs["threat_score"],
                malware_family=child_qs["malware_family"],
                tags=child_qs["tags"],
                static_metadata=child_qs["static_metadata"],
                extracted_iocs=child_qs["extracted_iocs"],
                ti_enrichment={},
                first_seen=now,
                last_analyzed=now,
            )
            db.add(child_sample)
            db.flush()
            for c_ind in child_qs["indicators"]:
                db.add(
                    Indicator(
                        sample_sha256=child_sha,
                        run_id=run.id,
                        severity=c_ind["severity"],
                        category=c_ind["category"],
                        title=c_ind["title"],
                        description=c_ind.get("description", ""),
                        mitre_tactic=c_ind.get("mitre_tactic"),
                        mitre_technique=c_ind.get("mitre_technique"),
                        score_weight=int(c_ind.get("score_weight", 0)),
                        source=c_ind.get("source", "static"),
                        evidence=c_ind.get("evidence", {}),
                    )
                )
            db.flush()
            db.refresh(child_sample)
            sync_sample_relations(db, child_sample)

        # Link parent archive -> child file and elevate archive verdict if child is malicious
        db.add(
            SampleRelation(
                sample_sha256=sha256,
                target_type="file",
                target_value=child_sha,
                relation_type="extracted_file",
                metadata_json={"filename": child_name, "verdict": child_sample.verdict, "sha256": child_sha},
            )
        )
        if child_sample.threat_score > sample.threat_score:
            sample.threat_score = child_sample.threat_score
            sample.verdict = child_sample.verdict
            if child_sample.malware_family and not sample.malware_family:
                sample.malware_family = child_sample.malware_family

    db.commit()

    # Best-effort ECS telemetry export to internal ELK (non-blocking)
    if settings.ELK_ENABLED:
        try:
            publish_to_elk(sample, event_action="sandbox-quickscan")
        except Exception:
            pass

    return SubmissionResponse(
        sha256=sample.sha256,
        run_id=run.id,
        status=run.status,
        verdict=sample.verdict,
        threat_score=sample.threat_score,
        deduplicated=False,
        overview_url=f"/sample/{sample.sha256}",
    )


@router.post("/samples/{sha256}/detonate", response_model=AnalysisRunOut, status_code=status.HTTP_202_ACCEPTED)
def request_dynamic_detonation(
    sha256: str,
    payload: DetonationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AnalysisRun:
    """Queue Stage 2 On-Demand Dynamic Detonation (Hybrid Dual-Mode: Interactive Cockpit or Batch CAPEv2)."""
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")

    settings = get_settings()
    now = datetime.now(timezone.utc)
    vnc_port = None
    expires_at = None
    kvm_launch: dict | None = None
    cape_submission: dict | None = None
    run_status = "queued"

    if payload.execution_mode == "interactive":
        # Allocate first available local QEMU VNC port in 5901..5916
        used_ports = set(
            db.execute(
                select(AnalysisRun.vnc_port).where(
                    AnalysisRun.status.in_(["queued", "running"]),
                    AnalysisRun.vnc_port.is_not(None),
                )
            ).scalars().all()
        )
        for p in range(5901, 5917):
            if p not in used_ports:
                vnc_port = p
                break
        if vnc_port is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="All interactive VNC VM slots (5901-5916) are currently in use",
            )
        kvm_launch = kvm_orchestrator.revert_and_start_vm(payload.os_profile)
        live_port = kvm_orchestrator.get_vnc_port(payload.os_profile)
        if live_port is not None:
            vnc_port = live_port
        expires_at = now + timedelta(seconds=payload.duration_sec)
        run_status = "running" if kvm_launch.get("ok") else "failed"
    else:
        if settings.CAPE_ENABLED:
            try:
                sample_bytes = ArtifactStorage().get_sample(sample.sha256)
                cape_submission = submit_to_cape(sample_bytes, sample.filename, payload.model_dump())
                run_status = "running" if cape_submission.get("submitted") else "failed"
            except Exception as exc:
                cape_submission = {"submitted": False, "error": str(exc)}
                run_status = "failed"

    run = AnalysisRun(
        sample_sha256=sha256,
        stage="dynamic",
        execution_mode=payload.execution_mode,
        os_profile=payload.os_profile,
        network_mode=payload.network_mode,
        duration_sec=payload.duration_sec,
        vnc_port=vnc_port,
        config_json=payload.model_dump(),
        status=run_status,
        submitted_by=current_user.email,
        started_at=now,
        expires_at=expires_at,
        summary_json={
            "cape_enabled": settings.CAPE_ENABLED,
            "cape_task_id": cape_submission.get("cape_task_id") if cape_submission else None,
            "cape_submission": cape_submission,
            "kvm_launch": kvm_launch,
            "execution_mode": payload.execution_mode,
            "cockpit_url": f"/run/{{run_id}}/cockpit",
            "message": (
                "Interactive Live Cockpit session initialized."
                if payload.execution_mode == "interactive"
                else (
                    f"Submitted to CAPEv2 (task_id={cape_submission.get('cape_task_id')})."
                    if cape_submission and cape_submission.get("submitted")
                    else (
                        f"CAPEv2 submission failed: {cape_submission.get('error', 'unknown error')}"
                        if settings.CAPE_ENABLED
                        else "Batch detonation job recorded (set CAPE_ENABLED=true when KVM/CAPEv2 host is active)."
                    )
                )
            ),
        },
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    run.summary_json = {**(run.summary_json or {}), "cockpit_url": f"/run/{run.id}/cockpit"}
    db.commit()
    db.refresh(run)
    return run
