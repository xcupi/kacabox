from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session

from app.api.v1.deps import get_current_user
from app.db.base import get_db
from app.db.models import Sample, SampleRelation, User
from app.schemas.sample import SampleSummaryOut

router = APIRouter(prefix="/search", tags=["Search & IOC Pivoting"])


@router.get("", response_model=list[SampleSummaryOut])
def search_samples(
    q: str = Query(default="", description="Search by hash, filename, malware family, domain, IP, or YARA rule"),
    verdict: str | None = Query(default=None),
    min_score: int | None = Query(default=None, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> list[Sample]:
    stmt = select(Sample)
    term = q.strip()
    if term:
        like = f"%{term}%"
        related_sha256s = (
            select(SampleRelation.sample_sha256).where(SampleRelation.target_value.ilike(like))
        )
        stmt = stmt.where(
            or_(
                Sample.sha256.ilike(like),
                Sample.sha1.ilike(like),
                Sample.md5.ilike(like),
                Sample.filename.ilike(like),
                Sample.malware_family.ilike(like),
                Sample.file_type.ilike(like),
                Sample.sha256.in_(related_sha256s),
            )
        )
    if verdict:
        stmt = stmt.where(Sample.verdict == verdict.lower())
    if min_score is not None:
        stmt = stmt.where(Sample.threat_score >= min_score)

    stmt = stmt.order_by(desc(Sample.last_analyzed)).limit(limit)
    return list(db.execute(stmt).scalars().all())
