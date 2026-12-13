#!/usr/bin/env python3
"""KacaBox Lightweight Guest Agent (Windows 10/11 & Ubuntu 24.04).

Handles ANY.RUN-inspired execution tweaks inside the isolated Guest VM:
- change_extension_to_valid (auto-fixes file extension from magic bytes)
- start_directory (temp | desktop | appdata)
- custom command-line arguments
- live process launch & basic telemetry reporting back to host 192.168.100.1:8080
"""

import argparse
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

MAGIC_EXTENSIONS = [
    (b"MZ", ".exe"),
    (b"\x7fELF", ".elf"),
    (b"%PDF-", ".pdf"),
    (b"PK\x03\x04", ".zip"),
    (b"\xd0\xcf\x11\xe0", ".doc"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", ".lnk"),
]


def detect_valid_extension(file_path: Path) -> str | None:
    header = file_path.read_bytes()[:16]
    for sig, ext in MAGIC_EXTENSIONS:
        if header.startswith(sig):
            return ext
    return None


def resolve_start_dir(mode: str) -> Path:
    home = Path.home()
    if mode == "desktop":
        target = home / "Desktop"
    elif mode == "appdata":
        target = Path(os.environ.get("APPDATA", str(home / ".local" / "share")))
    else:
        target = Path(tempfile.gettempdir())
    target.mkdir(parents=True, exist_ok=True)
    return target


def send_event(api_url: str, run_id: str, api_key: str, event: dict) -> None:
    req = urllib.request.Request(
        f"{api_url.rstrip('/')}/api/v1/runs/{run_id}/events",
        data=json.dumps(event).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=3.0)
    except Exception:
        pass


def stage_and_execute(
    sample_path: Path,
    start_dir_mode: str,
    fix_ext: bool,
    extra_args: list[str],
    api_url: str,
    run_id: str,
    api_key: str,
) -> int:
    start_ts = time.monotonic()
    dest_dir = resolve_start_dir(start_dir_mode)
    target_name = sample_path.name
    if fix_ext:
        valid_ext = detect_valid_extension(sample_path)
        if valid_ext and not target_name.lower().endswith(valid_ext):
            target_name = f"{sample_path.stem}{valid_ext}"

    staged = dest_dir / target_name
    shutil.copy2(sample_path, staged)
    if platform.system() != "Windows":
        os.chmod(staged, 0o755)

    cmd = [str(staged), *extra_args]
    proc = subprocess.Popen(cmd, cwd=str(dest_dir))
    send_event(
        api_url,
        run_id,
        api_key,
        {
            "event_type": "process",
            "timeshift_ms": int((time.monotonic() - start_ts) * 1000),
            "pid": proc.pid,
            "ppid": os.getpid(),
            "process_name": staged.name,
            "severity": "info",
            "is_important": True,
            "payload": {
                "name": staged.name,
                "cmdline": " ".join(cmd),
                "start_dir": str(dest_dir),
                "badges": ["PE"] if staged.suffix.lower() == ".exe" else [],
            },
        },
    )
    return proc.pid


def main() -> None:
    parser = argparse.ArgumentParser(description="KacaBox Guest Execution & Telemetry Agent")
    parser.add_argument("--sample", required=True)
    parser.add_argument("--start-dir", default="temp", choices=["temp", "desktop", "appdata"])
    parser.add_argument("--fix-ext", action="store_true")
    parser.add_argument("--api", default="http://192.168.100.1:8080")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--api-key", required=True)
    parser.add_argument("extra_args", nargs="*")
    args = parser.parse_args()
    stage_and_execute(
        Path(args.sample),
        args.start_dir,
        args.fix_ext,
        args.extra_args,
        args.api,
        args.run_id,
        args.api_key,
    )


if __name__ == "__main__":
    main()
