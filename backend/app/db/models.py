import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), default="SOC Analyst")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst")  # admin | analyst | readonly
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    api_keys: Mapped[list["ApiKey"]] = relationship("ApiKey", back_populates="user", cascade="all, delete-orphan")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship("User", back_populates="api_keys")


class Sample(Base):
    __tablename__ = "samples"

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    sha1: Mapped[str] = mapped_column(String(40), index=True)
    md5: Mapped[str] = mapped_column(String(32), index=True)
    imphash: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    ssdeep: Mapped[str | None] = mapped_column(String(160), nullable=True)
    filename: Mapped[str] = mapped_column(String(255), index=True)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    file_type: Mapped[str] = mapped_column(String(120), default="unknown", index=True)
    mime_type: Mapped[str] = mapped_column(String(120), default="application/octet-stream")
    entropy: Mapped[float] = mapped_column(Float, default=0.0)
    storage_uri: Mapped[str] = mapped_column(String(512), nullable=False)

    verdict: Mapped[str] = mapped_column(String(32), default="pending", index=True)  # clean | suspicious | malicious
    threat_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    malware_family: Mapped[str | None] = mapped_column(String(120), index=True, nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)

    static_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    extracted_iocs: Mapped[dict] = mapped_column(JSON, default=dict)
    ti_enrichment: Mapped[dict] = mapped_column(JSON, default=dict)

    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_analyzed: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    runs: Mapped[list["AnalysisRun"]] = relationship(
        "AnalysisRun", back_populates="sample", cascade="all, delete-orphan"
    )
    indicators: Mapped[list["Indicator"]] = relationship(
        "Indicator", back_populates="sample", cascade="all, delete-orphan"
    )
    relations: Mapped[list["SampleRelation"]] = relationship(
        "SampleRelation", back_populates="sample", cascade="all, delete-orphan"
    )
    notes: Mapped[list["SocNote"]] = relationship(
        "SocNote", back_populates="sample", cascade="all, delete-orphan"
    )


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sample_sha256: Mapped[str] = mapped_column(String(64), ForeignKey("samples.sha256", ondelete="CASCADE"), index=True)
    stage: Mapped[str] = mapped_column(String(24), default="quickscan")  # quickscan | dynamic
    execution_mode: Mapped[str] = mapped_column(String(24), default="batch")  # batch | interactive
    os_profile: Mapped[str] = mapped_column(String(64), default="static")  # static | win10_x64 | win11_x64 | ubuntu24_x64
    network_mode: Mapped[str] = mapped_column(String(32), default="none")  # none | inetsim | tor | wireguard_vpn
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    vnc_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    video_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    config_json: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True)  # queued | running | completed | failed
    cape_task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    submitted_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    sample: Mapped[Sample] = relationship("Sample", back_populates="runs")
    live_events: Mapped[list["LiveTelemetryEvent"]] = relationship(
        "LiveTelemetryEvent", back_populates="run", cascade="all, delete-orphan"
    )


class LiveTelemetryEvent(Base):
    """Real-time telemetry event stream powering the ANY.RUN-style 4-Pane Live SOC Cockpit."""

    __tablename__ = "live_telemetry_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id: Mapped[str] = mapped_column(String(36), ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    # process | http | connection | dns | threat | file | registry | debug | metric | alert | control
    timeshift_ms: Mapped[int] = mapped_column(Integer, default=0, index=True)
    pid: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    severity: Mapped[str] = mapped_column(String(24), default="info")  # info | suspicious | malicious
    is_important: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    run: Mapped[AnalysisRun] = relationship("AnalysisRun", back_populates="live_events")


class Indicator(Base):
    __tablename__ = "indicators"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sample_sha256: Mapped[str] = mapped_column(String(64), ForeignKey("samples.sha256", ondelete="CASCADE"), index=True)
    run_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("analysis_runs.id", ondelete="SET NULL"), nullable=True)
    severity: Mapped[str] = mapped_column(String(24), index=True)  # malicious | suspicious | informative
    category: Mapped[str] = mapped_column(String(80), default="General")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    mitre_tactic: Mapped[str | None] = mapped_column(String(80), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    score_weight: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(40), default="static")  # static | yara | ti | cape | suricata
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)

    sample: Mapped[Sample] = relationship("Sample", back_populates="indicators")


class SampleRelation(Base):
    __tablename__ = "sample_relations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sample_sha256: Mapped[str] = mapped_column(String(64), ForeignKey("samples.sha256", ondelete="CASCADE"), index=True)
    target_type: Mapped[str] = mapped_column(String(40), index=True)  # domain | ip | url | file | family | yara_rule | mutex
    target_value: Mapped[str] = mapped_column(String(512), index=True)
    relation_type: Mapped[str] = mapped_column(String(40))  # extracted_ioc | contacted | dropped | classified_as | matched_rule
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)

    sample: Mapped[Sample] = relationship("Sample", back_populates="relations")


class SocNote(Base):
    __tablename__ = "soc_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sample_sha256: Mapped[str] = mapped_column(String(64), ForeignKey("samples.sha256", ondelete="CASCADE"), index=True)
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    tlp: Mapped[str] = mapped_column(String(24), default="TLP:AMBER")
    ticket_ref: Mapped[str | None] = mapped_column(String(120), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    sample: Mapped[Sample] = relationship("Sample", back_populates="notes")
