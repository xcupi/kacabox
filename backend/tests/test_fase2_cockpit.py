import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="kacabox_fase2_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test_fase2.db"
os.environ["STORAGE_BACKEND"] = "local"
os.environ["LOCAL_STORAGE_DIR"] = f"{_tmp}/storage"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@soc.local"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "TestAdminPass123!"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


def _login(client: TestClient) -> tuple[str, dict[str, str]]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@soc.local", "password": "TestAdminPass123!"},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return token, {"Authorization": f"Bearer {token}"}


def test_fase2_interactive_cockpit_and_cape_ingestion() -> None:
    with TestClient(app) as client:
        token, headers = _login(client)

        # 1. Upload sample via Stage 1 QuickScan
        sample_bytes = b"MZ\x90\x00dummy-malware-dropper-for-fase2-test"
        sub = client.post(
            "/api/v1/submissions/file",
            files={"file": ("hmc.exe", sample_bytes, "application/octet-stream")},
            headers=headers,
        )
        assert sub.status_code == 201
        sha256 = sub.json()["sha256"]

        # 2. Launch Stage 2 Live Interactive Cockpit session (ANY.RUN-style options + Single-NIC WireGuard)
        det = client.post(
            f"/api/v1/submissions/samples/{sha256}/detonate",
            json={
                "execution_mode": "interactive",
                "os_profile": "win10_x64",
                "network_mode": "wireguard_vpn",
                "duration_sec": 120,
                "action_script": "heavy_anti_evasion",
                "auto_confirm_uac": True,
                "elevate_privileges": False,
                "change_extension_to_valid": True,
                "start_directory": "temp",
                "os_locale": "en-US",
                "record_video_mp4": True,
            },
            headers=headers,
        )
        assert det.status_code == 202, det.text
        run = det.json()
        run_id = run["id"]
        assert run["execution_mode"] == "interactive"
        assert 5901 <= run["vnc_port"] <= 5916
        assert run["status"] == "running"

        # 3. Stream live events (process, noisy svchost OS chatter, decrypted HTTPS, Suricata threat, CPU/RAM metrics)
        events = [
            {
                "event_type": "process",
                "timeshift_ms": 1200,
                "pid": 5664,
                "ppid": 1024,
                "process_name": "hmc.exe",
                "severity": "suspicious",
                "payload": {
                    "cmdline": "C:\\Users\\Analyst\\AppData\\Local\\Temp\\hmc.exe --stealth",
                    "badges": ["PE", "DMP"],
                    "threat_score": 75,
                },
            },
            {
                "event_type": "http",
                "timeshift_ms": 2000,
                "pid": 888,
                "process_name": "svchost.exe",
                "severity": "info",
                "payload": {"url": "http://ocsp.digicert.com/check", "host": "ocsp.digicert.com"},
            },
            {
                "event_type": "http",
                "timeshift_ms": 2500,
                "pid": 5664,
                "process_name": "hmc.exe",
                "severity": "malicious",
                "payload": {
                    "method": "POST",
                    "host": "c2.frp-tunnel.xyz",
                    "url": "https://c2.frp-tunnel.xyz/register",
                    "decrypted_tls": True,
                },
            },
            {
                "event_type": "metric",
                "timeshift_ms": 3000,
                "payload": {"cpu_percent": 42.5, "ram_percent": 58.0},
            },
        ]
        for ev in events:
            r = client.post(f"/api/v1/runs/{run_id}/events", json=ev, headers=headers)
            assert r.status_code == 201, r.text

        # 4. Verify WebSocket live telemetry broadcast works cleanly
        with client.websocket_connect(f"/api/v1/runs/{run_id}/ws/telemetry?token={token}") as ws:
            live_push = client.post(
                f"/api/v1/runs/{run_id}/events",
                json={
                    "event_type": "threat",
                    "timeshift_ms": 3500,
                    "pid": 5664,
                    "process_name": "hmc.exe",
                    "severity": "malicious",
                    "payload": {"signature": "ET MALWARE FRP Reverse Proxy Beacon", "sid": 2049102},
                },
                headers=headers,
            )
            assert live_push.status_code == 201
            received = ws.receive_json()
            assert received["event_type"] == "threat"
            assert received["payload"]["sid"] == 2049102

        # 5. Verify 'Only important' filter hides svchost OCSP noise while keeping malicious C2
        cockpit_imp = client.get(f"/api/v1/runs/{run_id}/cockpit?only_important=true", headers=headers)
        assert cockpit_imp.status_code == 200
        c_data = cockpit_imp.json()
        assert len(c_data["http_requests"]) == 1
        assert c_data["http_requests"][0]["payload"]["host"] == "c2.frp-tunnel.xyz"
        assert c_data["processes"][0]["counts"]["network"] == 2  # 1 HTTP + 1 Threat on PID 5664
        assert len(c_data["metrics"]) == 1

        cockpit_all = client.get(f"/api/v1/runs/{run_id}/cockpit?only_important=false", headers=headers)
        assert len(cockpit_all.json()["http_requests"]) == 2  # Includes noisy svchost OCSP

        # 6. Extend timer +60s, reboot VM, and ingest CAPEv2 report.json (with extracted malware config!)
        ext = client.post(f"/api/v1/runs/{run_id}/extend", json={"extra_seconds": 60}, headers=headers)
        assert ext.status_code == 200
        assert ext.json()["duration_sec"] == 180

        reb = client.post(f"/api/v1/runs/{run_id}/reboot", headers=headers)
        assert reb.status_code == 200

        cape_report = {
            "signatures": [
                {
                    "name": "frp_reverse_proxy_detected",
                    "description": "Detected FRP reverse proxy tunneling behavior",
                    "severity": 3,
                    "categories": ["Network Related"],
                    "ttp": ["T1572"],
                }
            ],
            "behavior": {
                "processes": [
                    {"process_id": 5664, "parent_id": 1024, "process_name": "hmc.exe", "command_line": "hmc.exe"}
                ]
            },
            "network": {
                "dns": [{"request": "c2.frp-tunnel.xyz", "answers": [{"data": "198.51.100.77"}]}],
                "http": [{"method": "POST", "host": "c2.frp-tunnel.xyz", "uri": "http://c2.frp-tunnel.xyz/beacon"}],
            },
            "suricata": {
                "alerts": [
                    {
                        "signature": "ET MALWARE Reverse Proxy C2",
                        "sid": 2049102,
                        "category": "A Network Trojan was detected",
                        "dstip": "198.51.100.77",
                    }
                ]
            },
            "CAPE": {"configs": [{"FRP.Trojan": {"c2": "198.51.100.77:7000"}}]},
        }
        ing = client.post(f"/api/v1/runs/{run_id}/ingest-cape", json=cape_report, headers=headers)
        assert ing.status_code == 200, ing.text
        assert ing.json()["verdict"] == "malicious"
        assert ing.json()["threat_score"] == 100

        # Verify Unified Overview now carries dynamically discovered family, MITRE T1572, and C2 domain in Intel Graph
        ov = client.get(f"/api/v1/samples/{sha256}/overview", headers=headers).json()
        assert ov["malware_family"] == "FRP.Trojan"
        assert any(m["technique_id"] == "T1572" for m in ov["mitre_attack"])
        assert any(n["id"] == "domain:c2.frp-tunnel.xyz" for n in ov["intel_graph"]["nodes"])
