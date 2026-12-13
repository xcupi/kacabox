from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class IndicatorOut(BaseModel):
    id: str
    severity: str
    category: str
    title: str
    description: str
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    score_weight: int
    source: str
    evidence: dict[str, Any] = Field(default_factory=dict)

    model_config = {"from_attributes": True}


class AnalysisRunOut(BaseModel):
    id: str
    stage: str
    execution_mode: str = "batch"
    os_profile: str
    network_mode: str
    duration_sec: int
    vnc_port: int | None = None
    video_uri: str | None = None
    status: str
    cape_task_id: str | None = None
    config_json: dict[str, Any] = Field(default_factory=dict)
    summary_json: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
    submitted_by: str | None = None
    started_at: datetime
    expires_at: datetime | None = None
    finished_at: datetime | None = None

    model_config = {"from_attributes": True}


class SocNoteCreate(BaseModel):
    tlp: str = Field(default="TLP:AMBER", pattern="^TLP:(CLEAR|GREEN|AMBER|AMBER\\+STRICT|RED)$")
    ticket_ref: str | None = Field(default=None, max_length=120)
    content: str = Field(min_length=2, max_length=5000)


class SocNoteOut(BaseModel):
    id: str
    author_email: str
    tlp: str
    ticket_ref: str | None = None
    content: str
    created_at: datetime

    model_config = {"from_attributes": True}


class DetonationRequest(BaseModel):
    execution_mode: str = Field(default="interactive", pattern="^(interactive|batch)$")
    os_profile: str = Field(default="win10_x64", pattern="^(win10_x64|win11_x64|ubuntu24_x64)$")
    network_mode: str = Field(default="inetsim", pattern="^(inetsim|tor|wireguard_vpn)$")
    duration_sec: int = Field(default=180, ge=30, le=360)
    action_script: str = Field(
        default="default",
        pattern="^(default|heavy_anti_evasion|random_desktop_files|simulate_human)$",
    )
    # ANY.RUN-inspired Execution & Anti-Evasion Tweaks
    auto_confirm_uac: bool = True
    elevate_privileges: bool = False
    change_extension_to_valid: bool = True
    start_directory: str = Field(default="temp", pattern="^(temp|desktop|appdata)$")
    os_locale: str = Field(default="en-US", pattern="^(en-US|id-ID|ru-RU|zh-CN|ja-JP|de-DE)$")
    record_video_mp4: bool = True
    custom_cmdline: str | None = None
    custom_filename: str | None = None
    document_password: str | None = None
    custom_utc_datetime: str | None = None
    enable_script_logging: bool = True
    enable_ssl_mitm: bool = True
    capture_memory_dump: bool = False


class LiveEventIn(BaseModel):
    event_type: str = Field(
        pattern="^(process|http|connection|dns|threat|file|registry|debug|metric|alert|control)$"
    )
    timeshift_ms: int = Field(default=0, ge=0)
    pid: int | None = None
    ppid: int | None = None
    process_name: str | None = None
    severity: str = Field(default="info", pattern="^(info|suspicious|malicious)$")
    is_important: bool | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class LiveEventOut(BaseModel):
    id: str
    run_id: str
    event_type: str
    timeshift_ms: int
    pid: int | None = None
    ppid: int | None = None
    process_name: str | None = None
    severity: str
    is_important: bool
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    model_config = {"from_attributes": True}


class SessionExtendRequest(BaseModel):
    extra_seconds: int = Field(default=60, ge=30, le=300)


class CockpitProcessNode(BaseModel):
    pid: int
    ppid: int | None = None
    name: str
    cmdline: str = ""
    username: str = "SYSTEM"
    integrity_level: str = "MEDIUM"
    start_ms: int = 0
    exit_ms: int | None = None
    severity: str = "info"
    threat_score: int = 0
    badges: list[str] = Field(default_factory=list)  # PE, DMP, COM
    counts: dict[str, int] = Field(default_factory=lambda: {"files": 0, "registry": 0, "network": 0})
    is_important: bool = True


class CockpitSnapshotOut(BaseModel):
    run: AnalysisRunOut
    sample_sha256: str
    sample_filename: str
    verdict: str
    threat_score: int
    malware_family: str | None = None
    tags: list[str] = Field(default_factory=list)
    vnc_ws_path: str | None = None
    telemetry_ws_path: str
    only_important: bool = True
    metrics: list[dict[str, Any]] = Field(default_factory=list)  # CPU/RAM sparkline points
    processes: list[CockpitProcessNode] = Field(default_factory=list)
    http_requests: list[LiveEventOut] = Field(default_factory=list)
    connections: list[LiveEventOut] = Field(default_factory=list)
    dns_requests: list[LiveEventOut] = Field(default_factory=list)
    network_threats: list[LiveEventOut] = Field(default_factory=list)
    files_modified: list[LiveEventOut] = Field(default_factory=list)
    registry_events: list[LiveEventOut] = Field(default_factory=list)
    debug_output: list[LiveEventOut] = Field(default_factory=list)
    alerts: list[LiveEventOut] = Field(default_factory=list)


class GraphNode(BaseModel):
    id: str
    label: str
    node_type: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    label: str


class IntelGraphOut(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class SampleSummaryOut(BaseModel):
    sha256: str
    sha1: str
    md5: str
    imphash: str | None = None
    filename: str
    file_size: int
    file_type: str
    mime_type: str
    entropy: float
    verdict: str
    threat_score: int
    malware_family: str | None = None
    tags: list[str] = Field(default_factory=list)
    first_seen: datetime
    last_analyzed: datetime

    model_config = {"from_attributes": True}


class SampleOverviewOut(SampleSummaryOut):
    static_metadata: dict[str, Any] = Field(default_factory=dict)
    extracted_iocs: dict[str, Any] = Field(default_factory=dict)
    ti_enrichment: dict[str, Any] = Field(default_factory=dict)
    indicator_counts: dict[str, int] = Field(default_factory=dict)
    mitre_attack: list[dict[str, Any]] = Field(default_factory=list)
    indicators: list[IndicatorOut] = Field(default_factory=list)
    runs: list[AnalysisRunOut] = Field(default_factory=list)
    intel_graph: IntelGraphOut
    notes: list[SocNoteOut] = Field(default_factory=list)


class SubmissionResponse(BaseModel):
    sha256: str
    run_id: str
    status: str
    verdict: str
    threat_score: int
    deduplicated: bool = False
    overview_url: str


class IntegrationPushRequest(BaseModel):
    tlp: str = Field(default="TLP:AMBER", pattern="^TLP:(CLEAR|GREEN|AMBER|AMBER\\+STRICT|RED)$")
    ticket_ref: str | None = None
