#!/usr/bin/env python3
"""KacaBox Local End-to-End Demo & Live Cockpit Simulator.

Uploads a realistic multi-file malware archive (ZIP with 'infected' child payload),
launches a Stage 2 Live Interactive Cockpit session, streams live telemetry events
(processes, CPU/RAM metrics, decrypted HTTPS MITM, Suricata alerts, dropped files),
and ingests a CAPEv2 behavioral report so analysts can immediately inspect the full UI.
"""

import argparse
import io
import json
import time
import urllib.request
import zipfile


def req_json(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(r, timeout=15.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def upload_multipart(url: str, filename: str, content: bytes, token: str) -> dict:
    boundary = "----KacaBoxDemoBoundary7MA4YWxkTrZu0gW"
    payload = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")
    r = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        method="POST",
    )
    with urllib.request.urlopen(r, timeout=15.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate a full KacaBox Stage 1 + Live Cockpit Detonation")
    parser.add_argument("--api", default="http://127.0.0.1:8080")
    parser.add_argument("--email", default="admin@soc.local")
    parser.add_argument("--password", default="KacaBoxAdmin!2026")
    parser.add_argument("--delay", type=float, default=0.2)
    args = parser.parse_args()
    base = args.api.rstrip("/")

    login = req_json(f"{base}/api/v1/auth/login", "POST", {"email": args.email, "password": args.password})
    token = login["access_token"]
    print(f"[OK] Authenticated as {args.email}")

    # Build realistic ZIP containing a suspicious loader script + init.properties
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("init.properties", "startFile=invoice_loader.ps1\n")
        zf.writestr(
            "invoice_loader.ps1",
            (
                "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA\n"
                "http://c2-stage2.kacabox-demo.xyz/payload.bin\n"
                "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n"
            ),
        )
    sub = upload_multipart(f"{base}/api/v1/submissions/file", "Q4_Invoice_Bundle.zip", zbuf.getvalue(), token)
    sha = sub["sha256"]
    print(f"[OK] Uploaded archive -> SHA-256: {sha} | Verdict: {sub['verdict']} ({sub['threat_score']}/100)")

    # Launch Stage 2 Live Interactive Cockpit
    run = req_json(
        f"{base}/api/v1/submissions/samples/{sha}/detonate",
        "POST",
        {
            "execution_mode": "interactive",
            "os_profile": "win10_x64",
            "network_mode": "wireguard_vpn",
            "duration_sec": 180,
            "action_script": "heavy_anti_evasion",
            "auto_confirm_uac": True,
            "change_extension_to_valid": True,
        },
        token,
    )
    run_id = run["id"]
    print(f"[OK] Live Interactive Cockpit started -> http://localhost:3000/run/{run_id}/cockpit")

    timeline = [
        {"event_type": "metric", "timeshift_ms": 500, "payload": {"cpu_percent": 18.0, "ram_percent": 41.0}},
        {
            "event_type": "process",
            "timeshift_ms": 1100,
            "pid": 4120,
            "ppid": 1024,
            "process_name": "powershell.exe",
            "severity": "suspicious",
            "payload": {
                "cmdline": "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File invoice_loader.ps1",
                "badges": ["PE"],
                "threat_score": 65,
            },
        },
        {"event_type": "metric", "timeshift_ms": 2200, "payload": {"cpu_percent": 64.5, "ram_percent": 56.2}},
        {
            "event_type": "dns",
            "timeshift_ms": 2800,
            "pid": 4120,
            "process_name": "powershell.exe",
            "severity": "info",
            "payload": {"domain": "c2-stage2.kacabox-demo.xyz", "rrtype": "A"},
        },
        {
            "event_type": "http",
            "timeshift_ms": 3400,
            "pid": 4120,
            "process_name": "powershell.exe",
            "severity": "malicious",
            "payload": {
                "method": "GET",
                "host": "c2-stage2.kacabox-demo.xyz",
                "url": "https://c2-stage2.kacabox-demo.xyz/payload.bin",
                "status": 200,
                "decrypted_tls": True,
            },
        },
        {
            "event_type": "file",
            "timeshift_ms": 4100,
            "pid": 4120,
            "process_name": "powershell.exe",
            "severity": "suspicious",
            "payload": {"action": "write", "path": "C:\\Users\\Analyst\\AppData\\Local\\Temp\\svchost_upd.exe"},
        },
        {
            "event_type": "registry",
            "timeshift_ms": 4600,
            "pid": 4120,
            "process_name": "powershell.exe",
            "severity": "malicious",
            "payload": {
                "action": "set_value",
                "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                "value": "C:\\Users\\Analyst\\AppData\\Local\\Temp\\svchost_upd.exe",
            },
        },
        {
            "event_type": "threat",
            "timeshift_ms": 5100,
            "pid": 4120,
            "process_name": "powershell.exe",
            "severity": "malicious",
            "payload": {"signature": "ET MALWARE PowerShell Stage2 C2 Download", "sid": 2099001},
        },
        {"event_type": "metric", "timeshift_ms": 5800, "payload": {"cpu_percent": 31.0, "ram_percent": 52.0}},
    ]
    for ev in timeline:
        req_json(f"{base}/api/v1/runs/{run_id}/events", "POST", ev, token)
        time.sleep(args.delay)

    print(f"[DONE] Overview URL : http://localhost:3000/sample/{sha}")
    print(f"[DONE] Cockpit URL  : http://localhost:3000/run/{run_id}/cockpit")


if __name__ == "__main__":
    main()
