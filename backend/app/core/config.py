from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "KacaBox"
    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"

    # Security & Local Auth (Fase 1)
    SECRET_KEY: str = "dev-insecure-secret-key-change-in-production-0123456789abcdef"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@soc.local"
    BOOTSTRAP_ADMIN_PASSWORD: str = "KacaBoxAdmin!2026"
    MAX_UPLOAD_SIZE_MB: int = 250
    SAMPLE_ZIP_PASSWORD: str = "infected"

    # Database
    DATABASE_URL: str = "sqlite:///./kacabox_dev.db"

    # Redis / Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    RUN_QUICKSCAN_INLINE: bool = True  # Synchronous Stage 1 (<10s) when worker not active

    # Storage (minio | local)
    STORAGE_BACKEND: str = "local"
    MINIO_ENDPOINT: str = "localhost:9000"
    MINIO_ACCESS_KEY: str = "kacabox-minio"
    MINIO_SECRET_KEY: str = "kacabox_minio_dev_pass"
    MINIO_BUCKET_SAMPLES: str = "kacabox-samples"
    MINIO_BUCKET_ARTIFACTS: str = "kacabox-artifacts"
    MINIO_SECURE: bool = False
    LOCAL_STORAGE_DIR: str = "./storage"

    # Search & YARA
    OPENSEARCH_URL: str = "http://localhost:9200"
    YARA_RULES_DIR: str = str(Path(__file__).resolve().parents[3] / "infra" / "yara-rules")

    # Stage 1 Deep Detection (ClamAV & Archive Auto-Unpack)
    CLAMAV_ENABLED: bool = False
    CLAMAV_HOST: str = "clamav"
    CLAMAV_PORT: int = 3310
    ARCHIVE_MAX_CHILDREN: int = 40
    ARCHIVE_MAX_CHILD_MB: int = 100

    # Network & Detonation (Fase 2 KVM/Libvirt & CAPEv2 bridge)
    NETWORK_EGRESS_MODE: str = "wireguard_killswitch"
    KVM_ENABLED: bool = False
    KVM_DRY_RUN: bool = True
    KVM_LIBVIRT_URI: str = "qemu:///system"
    KVM_VM_WIN10: str = "kacabox-win10-x64"
    KVM_VM_WIN11: str = "kacabox-win11-x64"
    KVM_VM_UBUNTU24: str = "kacabox-ubuntu24-x64"
    KVM_CLEAN_SNAPSHOT: str = "kacabox-clean"
    CAPE_ENABLED: bool = False
    CAPE_API_URL: str = "http://host.docker.internal:8000/apiv2"
    CAPE_API_TOKEN: str = ""

    # SOC Integrations (Public CA / Sectigo)
    OPENCTI_ENABLED: bool = False
    OPENCTI_URL: str = ""
    OPENCTI_TOKEN: str = ""
    OPENCTI_VERIFY_SSL: bool = True

    MISP_ENABLED: bool = False
    MISP_URL: str = ""
    MISP_API_KEY: str = ""
    MISP_VERIFY_SSL: bool = True

    ELK_ENABLED: bool = False
    ELK_URL: str = ""
    ELK_API_KEY: str = ""
    ELK_USERNAME: str = ""
    ELK_PASSWORD: str = ""
    ELK_INDEX_PREFIX: str = "soc-kacabox"
    ELK_VERIFY_SSL: bool = True


@lru_cache
def get_settings() -> Settings:
    return Settings()
