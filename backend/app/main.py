from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select

from app.api.v1 import auth, integrations, runs, samples, search, submissions
from app.core.config import get_settings
from app.core.security import hash_password
from app.db.base import SessionLocal, init_db
from app.db.models import AnalysisRun, Sample, User


def _bootstrap_admin() -> None:
    settings = get_settings()
    db = SessionLocal()
    try:
        email = settings.BOOTSTRAP_ADMIN_EMAIL.lower()
        existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if not existing:
            db.add(
                User(
                    email=email,
                    full_name="KacaBox SOC Admin",
                    password_hash=hash_password(settings.BOOTSTRAP_ADMIN_PASSWORD),
                    role="admin",
                )
            )
            db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    _bootstrap_admin()
    yield


settings = get_settings()
app = FastAPI(
    title="KacaBox SOC Malware Sandbox API",
    version="0.1.0",
    description="Internal SOC Malware Analysis Sandbox (Staged QuickScan -> On-Demand CAPEv2 Detonation + OpenCTI/MISP/ELK)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router, prefix="/api/v1")
app.include_router(submissions.router, prefix="/api/v1")
app.include_router(samples.router, prefix="/api/v1")
app.include_router(runs.router, prefix="/api/v1")
app.include_router(search.router, prefix="/api/v1")
app.include_router(integrations.router, prefix="/api/v1")


@app.get("/health", tags=["System"])
def health_check() -> dict:
    db = SessionLocal()
    try:
        total_samples = db.execute(select(func.count(Sample.sha256))).scalar_one()
        malicious_count = db.execute(
            select(func.count(Sample.sha256)).where(Sample.verdict == "malicious")
        ).scalar_one()
        queued_runs = db.execute(
            select(func.count(AnalysisRun.id)).where(AnalysisRun.status == "queued")
        ).scalar_one()
        return {
            "status": "ok",
            "app": settings.APP_NAME,
            "network_mode": settings.NETWORK_EGRESS_MODE,
            "cape_enabled": settings.CAPE_ENABLED,
            "integrations": {
                "opencti": settings.OPENCTI_ENABLED,
                "misp": settings.MISP_ENABLED,
                "elk": settings.ELK_ENABLED,
            },
            "stats": {
                "total_samples": total_samples,
                "malicious_samples": malicious_count,
                "queued_detonations": queued_runs,
            },
        }
    finally:
        db.close()
