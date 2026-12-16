import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from app.core.config import get_settings

SAFE_VM_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")
VNC_DISPLAY_RE = re.compile(r":(\d{1,3})\s*$")


class KvmOrchestrator:
    """Validated wrapper around virsh & ffmpeg for Tier 1 bare-metal KVM interactive/batch VM lifecycle."""

    def __init__(self, dry_run: bool | None = None) -> None:
        settings = get_settings()
        self.dry_run = settings.KVM_DRY_RUN if dry_run is None else dry_run
        self.enabled = settings.KVM_ENABLED
        self.uri = settings.KVM_LIBVIRT_URI
        # Track previous (monotonic_sec, cpu_time_ns) per VM for real live CPU % deltas
        self._prev_cpu_sample: dict[str, tuple[float, float]] = {}

    def _virsh(self, *args: str, timeout: int = 30) -> dict[str, Any]:
        return self._run_cmd(["virsh", "-c", self.uri, *args], timeout=timeout)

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
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
            return {
                "dry_run": False,
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }
        except FileNotFoundError:
            return {
                "dry_run": False,
                "ok": False,
                "returncode": 127,
                "stdout": "",
                "stderr": f"Command not found: {argv[0]}",
            }
        except subprocess.TimeoutExpired:
            return {
                "dry_run": False,
                "ok": False,
                "returncode": 124,
                "stdout": "",
                "stderr": f"Command timed out after {timeout}s: {argv[0]}",
            }

    def health_check(self) -> dict[str, Any]:
        """Inspect host KVM virtualization readiness (/dev/kvm, libvirt socket, qemu, virsh, ffmpeg)."""
        kvm_dev = Path("/dev/kvm")
        kvm_exists = kvm_dev.exists()
        kvm_rw = kvm_exists and os.access(kvm_dev, os.R_OK | os.W_OK)
        libvirt_sock = Path("/run/libvirt/libvirt-sock")
        if not libvirt_sock.exists():
            libvirt_sock = Path("/var/run/libvirt/libvirt-sock")
        libvirt_sock_rw = libvirt_sock.exists() and os.access(libvirt_sock, os.R_OK | os.W_OK)
        virsh_path = shutil.which("virsh")
        qemu_path = shutil.which("qemu-system-x86_64")
        ffmpeg_path = shutil.which("ffmpeg")
        ready = bool(kvm_rw and virsh_path and qemu_path)
        return {
            "enabled": self.enabled,
            "dry_run": self.dry_run,
            "libvirt_uri": self.uri,
            "ready_for_live_kvm": ready,
            "dev_kvm_exists": kvm_exists,
            "dev_kvm_accessible": kvm_rw,
            "libvirt_socket_accessible": libvirt_sock_rw,
            "virsh": virsh_path,
            "qemu_x86_64": qemu_path,
            "ffmpeg": ffmpeg_path,
        }

    def get_vnc_port(self, os_profile: str) -> int | None:
        """Query libvirt for the active QEMU VNC TCP port (`:1` -> 5901)."""
        vm = self.resolve_vm_name(os_profile)
        res = self._virsh("vncdisplay", vm, timeout=10)
        if res.get("dry_run") or not res.get("ok"):
            return None
        m = VNC_DISPLAY_RE.search(res.get("stdout", ""))
        if not m:
            return None
        port = 5900 + int(m.group(1))
        return port if 5900 <= port <= 5999 else None

    def revert_and_start_vm(self, os_profile: str, snapshot: str | None = None) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        snap = self._validate_name(snapshot or get_settings().KVM_CLEAN_SNAPSHOT)
        res = self._virsh("snapshot-revert", vm, snap, "--running", timeout=45)
        self._prev_cpu_sample.pop(vm, None)
        return {"action": "revert_and_start", "vm": vm, "snapshot": snap, **res}

    def reboot_vm(self, os_profile: str) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        res = self._virsh("reboot", vm, timeout=15)
        return {"action": "reboot", "vm": vm, **res}

    def stop_and_revert_vm(self, os_profile: str, snapshot: str | None = None) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        snap = self._validate_name(snapshot or get_settings().KVM_CLEAN_SNAPSHOT)
        destroy_res = self._virsh("destroy", vm, timeout=20)
        revert_res = self._virsh("snapshot-revert", vm, snap, timeout=45)
        self._prev_cpu_sample.pop(vm, None)
        return {"action": "stop_and_revert", "vm": vm, "destroy": destroy_res, "revert": revert_res}

    def poll_vm_metrics(self, os_profile: str) -> dict[str, float]:
        """Collect live guest CPU & RAM utilization from virsh domstats for the Cockpit Sparkline."""
        vm = self.resolve_vm_name(os_profile)
        res = self._virsh("domstats", vm, "--cpu-total", "--balloon", "--vcpu", timeout=5)
        if res.get("dry_run") or not res.get("ok"):
            return {"cpu_percent": 0.0, "ram_percent": 0.0}

        stdout = res.get("stdout", "")
        balloon_cur = 0.0
        balloon_rss = 0.0
        cpu_time_ns: float | None = None
        vcpu_count = 1
        for line in stdout.splitlines():
            line_s = line.strip()
            if line_s.startswith("balloon.current="):
                balloon_cur = float(line_s.split("=", 1)[1].strip() or 0)
            elif line_s.startswith("balloon.rss="):
                balloon_rss = float(line_s.split("=", 1)[1].strip() or 0)
            elif line_s.startswith("cpu.time="):
                cpu_time_ns = float(line_s.split("=", 1)[1].strip() or 0)
            elif line_s.startswith("vcpu.current="):
                try:
                    vcpu_count = max(1, int(line_s.split("=", 1)[1].strip() or 1))
                except ValueError:
                    pass

        cpu_pct = 0.0
        now_mono = time.monotonic()
        if cpu_time_ns is not None:
            prev = self._prev_cpu_sample.get(vm)
            self._prev_cpu_sample[vm] = (now_mono, cpu_time_ns)
            if prev is not None:
                dt_ns = (now_mono - prev[0]) * 1e9
                dcpu_ns = cpu_time_ns - prev[1]
                if dt_ns > 0 and dcpu_ns >= 0:
                    cpu_pct = round(min(100.0, (dcpu_ns / (dt_ns * vcpu_count)) * 100.0), 1)

        ram_pct = round(min(100.0, (balloon_rss / balloon_cur) * 100.0), 1) if balloon_cur > 0 else 0.0
        return {"cpu_percent": cpu_pct, "ram_percent": ram_pct}

    def capture_screenshot(self, os_profile: str, out_path: Path) -> dict[str, Any]:
        vm = self.resolve_vm_name(os_profile)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        res = self._virsh("screenshot", vm, "--file", str(out_path), timeout=10)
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
