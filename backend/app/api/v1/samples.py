from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.v1.deps import get_current_user, require_analyst
from app.core.storage import ArtifactStorage
from app.db.base import get_db
from app.db.models import Sample, SocNote, User
from app.schemas.sample import (
    IntegrationPushRequest,
    SampleOverviewOut,
    SampleSummaryOut,
    SocNoteCreate,
    SocNoteOut,
)
from app.services.integrations.elk import publish_to_elk
from app.services.integrations.misp import push_to_misp
from app.services.integrations.opencti import build_stix_bundle, push_to_opencti
from app.services.intel_graph import build_intel_graph
from app.services.scoring import aggregate_mitre_attack

router = APIRouter(prefix="/samples", tags=["Samples & Unified Overview"])


@router.get("", response_model=list[SampleSummaryOut])
def list_samples(
    limit: int = 50,
    offset: int = 0,
    verdict: str | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[Sample]:
    stmt = select(Sample).order_by(desc(Sample.last_analyzed)).offset(offset).limit(min(limit, 200))
    if verdict:
        stmt = stmt.where(Sample.verdict == verdict.lower())
    return list(db.execute(stmt).scalars().all())


@router.get("/{sha256}/overview", response_model=SampleOverviewOut)
def get_sample_overview(
    sha256: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> SampleOverviewOut:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")

    counts = {"malicious": 0, "suspicious": 0, "informative": 0}
    ind_dicts = []
    for ind in sample.indicators:
        counts[ind.severity] = counts.get(ind.severity, 0) + 1
        ind_dicts.append(
            {
                "title": ind.title,
                "severity": ind.severity,
                "mitre_tactic": ind.mitre_tactic,
                "mitre_technique": ind.mitre_technique,
            }
        )

    intel_graph = build_intel_graph(db, sample)
    mitre = aggregate_mitre_attack(ind_dicts)

    return SampleOverviewOut(
        sha256=sample.sha256,
        sha1=sample.sha1,
        md5=sample.md5,
        imphash=sample.imphash,
        filename=sample.filename,
        file_size=sample.file_size,
        file_type=sample.file_type,
        mime_type=sample.mime_type,
        entropy=sample.entropy,
        verdict=sample.verdict,
        threat_score=sample.threat_score,
        malware_family=sample.malware_family,
        tags=sample.tags or [],
        first_seen=sample.first_seen,
        last_analyzed=sample.last_analyzed,
        static_metadata=sample.static_metadata or {},
        extracted_iocs=sample.extracted_iocs or {},
        ti_enrichment=sample.ti_enrichment or {},
        indicator_counts=counts,
        mitre_attack=mitre,
        indicators=sample.indicators,
        runs=sorted(sample.runs, key=lambda r: r.started_at, reverse=True),
        intel_graph=intel_graph,
        notes=sorted(sample.notes, key=lambda n: n.created_at, reverse=True),
    )


@router.post("/{sha256}/notes", response_model=SocNoteOut, status_code=status.HTTP_201_CREATED)
def add_soc_note(
    sha256: str,
    payload: SocNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> SocNote:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")

    note = SocNote(
        sample_sha256=sha256,
        author_email=current_user.email,
        tlp=payload.tlp,
        ticket_ref=payload.ticket_ref,
        content=payload.content,
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


@router.get("/{sha256}/download")
def download_safe_sample(
    sha256: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> Response:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")

    storage = ArtifactStorage()
    zip_bytes = storage.build_safe_download_zip(sample.sha256, sample.filename)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{sample.sha256[:16]}_quarantine.zip"'},
    )


@router.get("/{sha256}/export/stix")
def export_stix_bundle(
    sha256: str,
    tlp: str = "TLP:AMBER",
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")
    return build_stix_bundle(sample, tlp=tlp)


@router.post("/{sha256}/push/opencti")
def push_sample_to_opencti(
    sha256: str,
    payload: IntegrationPushRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> dict:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")
    return push_to_opencti(sample, tlp=payload.tlp)


@router.post("/{sha256}/push/misp")
def push_sample_to_misp(
    sha256: str,
    payload: IntegrationPushRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> dict:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")
    return push_to_misp(sample, tlp=payload.tlp, ticket_ref=payload.ticket_ref)


@router.post("/{sha256}/push/elk")
def push_sample_to_elk(
    sha256: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
) -> dict:
    sample = db.get(Sample, sha256)
    if not sample:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample not found")
    return publish_to_elk(sample, event_action="sandbox-manual-push")
