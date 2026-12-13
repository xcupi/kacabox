import io
import os
import zipfile
from pathlib import Path

from app.core.config import get_settings


class ArtifactStorage:
    """Safe, non-executable artifact & malware sample storage (MinIO S3 or local fallback)."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._minio_client = None
        if self.settings.STORAGE_BACKEND == "minio":
            try:
                from minio import Minio

                self._minio_client = Minio(
                    self.settings.MINIO_ENDPOINT,
                    access_key=self.settings.MINIO_ACCESS_KEY,
                    secret_key=self.settings.MINIO_SECRET_KEY,
                    secure=self.settings.MINIO_SECURE,
                )
                for bucket in (
                    self.settings.MINIO_BUCKET_SAMPLES,
                    self.settings.MINIO_BUCKET_ARTIFACTS,
                ):
                    if not self._minio_client.bucket_exists(bucket):
                        self._minio_client.make_bucket(bucket)
            except Exception:
                # Fallback to local storage if MinIO is unreachable during dev/testing
                self._minio_client = None

    def _local_path(self, bucket: str, key: str) -> Path:
        base = Path(self.settings.LOCAL_STORAGE_DIR) / bucket
        target = (base / key).resolve()
        if not str(target).startswith(str(base.resolve())):
            raise ValueError("Invalid storage key")
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def put_sample(self, sha256: str, data: bytes) -> str:
        """Store sample safely with .bin.quarantine suffix and 0600 permissions (never executable)."""
        key = f"samples/{sha256[:2]}/{sha256[2:4]}/{sha256}.quarantine"
        if self._minio_client is not None:
            self._minio_client.put_object(
                self.settings.MINIO_BUCKET_SAMPLES,
                key,
                io.BytesIO(data),
                length=len(data),
                content_type="application/octet-stream",
            )
            return f"s3://{self.settings.MINIO_BUCKET_SAMPLES}/{key}"

        path = self._local_path(self.settings.MINIO_BUCKET_SAMPLES, key)
        path.write_bytes(data)
        os.chmod(path, 0o600)
        return f"local://{self.settings.MINIO_BUCKET_SAMPLES}/{key}"

    def get_sample(self, sha256: str) -> bytes:
        key = f"samples/{sha256[:2]}/{sha256[2:4]}/{sha256}.quarantine"
        if self._minio_client is not None:
            resp = self._minio_client.get_object(self.settings.MINIO_BUCKET_SAMPLES, key)
            try:
                return resp.read()
            finally:
                resp.close()
                resp.release_conn()

        path = self._local_path(self.settings.MINIO_BUCKET_SAMPLES, key)
        if not path.exists():
            raise FileNotFoundError(f"Sample {sha256} not found in storage")
        return path.read_bytes()

    def build_safe_download_zip(self, sha256: str, filename: str) -> bytes:
        """Package sample inside a ZIP archive labeled safely for analyst download."""
        raw = self.get_sample(sha256)
        buf = io.BytesIO()
        safe_name = f"{sha256}_{Path(filename).name}.mal"
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(safe_name, raw)
            zf.writestr(
                "README_WARNING.txt",
                (
                    f"KacaBox Quarantined Sample\n"
                    f"SHA-256 : {sha256}\n"
                    f"Original: {filename}\n"
                    f"WARNING : Handle ONLY inside an isolated malware analysis environment.\n"
                ),
            )
        return buf.getvalue()
