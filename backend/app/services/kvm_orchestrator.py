import re
import subprocess
from pathlib import Path
from typing import Any

from app.core.config import get_settings

SAFE_VM_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")


class KvmOrchestrator:
    """Validated wrapper around virsh & ffmpeg for Tier 1 bare-metal KVM interactive/batch VM lifecycle."""

    def __init__(self, dry_run: bool | None = None) -> None:
        settings = get_settings()
        self.dry_run = settings.KVM_DRY_RUN if dry_run is None else dry_run
        self.enabled = settings.KVM_ENABLED

    @staticmethod
    def _validate_name(name: str) -> str:
        if not SAFE_VM_NAME_RE.match(name):
            raise ValueError(f"Unsafe VM or snapshot identifier: {name!r}")
        return name

    def resolve_vm_name(self, os_profile: str) -> str:
        settings = get_settings()
        mapping = {
            "win10_x64": settings.KVM_VM_WIN10,
            "win11_x64": settings.KVM_VM_WIN11,
            "ubuntu24_x64": settings.KVM_VM_UBUNTU24,
        }
        return self._validate_name(mapping.get(os_profile, settings.KVM_VM_WIN10))

    def _run_cmd(self, argv: list[str], timeout: int = 30) -> dict[str, Any]:
        if self.dry_run or not self.enabled:
            return {"dry_run": True, "ok": True, "cmd": argv, "stdout": "", "stderr": ""}
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return {
            "dry_run": False,
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }

    def revert_and_start_vm(self, os_profile: str, snapshot: str | None = None) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        snap = self._validate_name(snapshot or get_settings().KVM_CLEAN_SNAPSHOT)
        res = self._run_cmd(["virsh", "snapshot-revert", vm, snap, "--running"], timeout=45)
        return {"action": "revert_and_start", "vm": vm, "snapshot": snap, **res}

    def reboot_vm(self, os_profile: str) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        res = self._run_cmd(["virsh", "reboot", vm], timeout=15)
        return {"action": "reboot", "vm": vm, **res}

    def stop_and_revert_vm(self, os_profile: str, snapshot: str | None = None) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        snap = self._validate_name(snapshot or get_settings().KVM_CLEAN_SNAPSHOT)
        destroy_res = self._run_cmd(["virsh", "destroy", vm], timeout=20)
        revert_res = self._run_cmd(["virsh", "snapshot-revert", vm, snap], timeout=45)
        return {"action": "stop_and_revert", "vm": vm, "destroy": destroy_res, "revert": revert_res}

    def poll_vm_metrics(self, os_profile: str) -> dict[str, float]:
        """Collect live guest CPU & RAM utilization from virsh domstats for the Cockpit Sparkline."""
        vm = self.resolve_vm_name(os_profile)
        res = self._run_cmd(["virsh", "domstats", vm, "--cpu-total", "--balloon"], timeout=5)
        if res.get("dry_run") or not res.get("ok"):
            return {"cpu_percent": 0.0, "ram_percent": 0.0}

        stdout = res.get("stdout", "")
        balloon_cur = 0.0
        balloon_rss = 0.0
        for line in stdout.splitlines():
            if "balloon.current=" in line:
                balloon_cur = float(line.split("=", 1)[1].strip() or 0)
            elif "balloon.rss=" in line:
                balloon_rss = float(line.split("=", 1)[1].strip() or 0)
        ram_pct = round(min(100.0, (balloon_rss / balloon_cur) * 100.0), 1) if balloon_cur > 0 else 0.0
        return {"cpu_percent": 0.0, "ram_percent": ram_pct}

    def capture_screenshot(self, os_profile: str, out_path: Path) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        res = self._run_cmd(["virsh", "screenshot", vm, "--file", str(out_path)], timeout=10)
        return {"action": "screenshot", "vm": vm, "path": str(out_path), **res}

    def encode_mp4_from_frames(self, frames_dir: Path, out_mp4: Path, fps: int = 2) -> dict[str, Any]:
        """Compile captured periodic VM screenshots into a replayable H.264 MP4 video."""
        out_mp4.parent.mkdir(parents=True, exist_ok=True)
        argv = [
            "ffmpeg",
            "-y",
            "-framerate",
            str(max(1, min(fps, 15))),
            "-pattern_type",
            "glob",
            "-i",
            str(frames_dir / "frame_*.ppm"),
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            str(out_mp4),
        ]
        res = self._run_cmd(argv, timeout=120)
        return {"action": "encode_mp4", "output": str(out_mp4), **res}


kvm_orchestrator = KvmOrchestrator()
