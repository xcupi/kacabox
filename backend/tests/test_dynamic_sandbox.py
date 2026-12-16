import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.base import SessionLocal
from app.db.models import AnalysisRun
from app.main import app
from app.services.interactive_session import classify_event_importance
from app.services.kvm_orchestrator import KvmOrchestrator


def _login(client: TestClient) -> tuple[str, dict[str, str]]:
    settings = get_settings()
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "email": settings.BOOTSTRAP_ADMIN_EMAIL,
            "password": settings.BOOTSTRAP_ADMIN_PASSWORD,
        },
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return token, {"Authorization": f"Bearer {token}"}


def test_kvm_orchestrator_metrics_delta_vnc_port_and_resilience(monkeypatch) -> None:
    orch = KvmOrchestrator(dry_run=False)
    orch.enabled = True

    # 1. Unsafe VM identifiers are rejected
    with pytest.raises(ValueError):
        orch._validate_name("vm; rm -rf /")

    # 2. VNC display parsing (`:1` -> 5901, `127.0.0.1:4` -> 5904)
    monkeypatch.setattr(orch, "_run_cmd", lambda argv, timeout=30: {"dry_run": False, "ok": True, "stdout": "127.0.0.1:4"})
    assert orch.get_vnc_port("win10_x64") == 5904

    # 3. Real live CPU % delta calculation across two virsh domstats polls
    polls = iter(
        [
            "Domain: 'kacabox-win10-x64'\n  cpu.time=1000000000\n  vcpu.current=2\n  balloon.current=4194304\n  balloon.rss=2097152\n",
            "Domain: 'kacabox-win10-x64'\n  cpu.time=2000000000\n  vcpu.current=2\n  balloon.current=4194304\n  balloon.rss=3145728\n",
        ]
    )
    times = iter([100.0, 101.0])
    monkeypatch.setattr(orch, "_run_cmd", lambda argv, timeout=30: {"dry_run": False, "ok": True, "stdout": next(polls)})
    monkeypatch.setattr("app.services.kvm_orchestrator.time.monotonic", lambda: next(times))

    m1 = orch.poll_vm_metrics("win10_x64")
    assert m1["cpu_percent"] == 0.0
    assert m1["ram_percent"] == 50.0

    m2 = orch.poll_vm_metrics("win10_x64")
    # 1.0s CPU time across 2 vCPUs over 1.0s wall time = 50.0%
    assert m2["cpu_percent"] == 50.0
    assert m2["ram_percent"] == 75.0

    # 4. Graceful handling of missing binaries & timeouts in _run_cmd
    orch2 = KvmOrchestrator(dry_run=False)
    orch2.enabled = True

    def _raise_fnf(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("virsh not found")

    monkeypatch.setattr(subprocess, "run", _raise_fnf)
    res_fnf = orch2._run_cmd(["virsh", "list"])
    assert res_fnf["ok"] is False and res_fnf["returncode"] == 127

    def _raise_to(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="virsh", timeout=5)

    monkeypatch.setattr(subprocess, "run", _raise_to)
    res_to = orch2._run_cmd(["virsh", "list"], timeout=5)
    assert res_to["ok"] is False and res_to["returncode"] == 124

    # 5. Host health check reports structured fields
    hc = orch.health_check()
    assert "dev_kvm_exists" in hc and "ready_for_live_kvm" in hc


def test_lolbin_override_and_cape_full_ingestion_idempotency(monkeypatch) -> None:
    # LOLBin cmdline on noisy process (svchost.exe) MUST NOT be hidden
    assert classify_event_importance("process", "svchost.exe", "info", {"cmdline": "svchost.exe -k netsvcs"}) is False
    assert (
        classify_event_importance(
            "process",
            "svchost.exe",
            "info",
            {"cmdline": "svchost.exe /c powershell -enc SQBFAFgA"},
        )
        is True
    )

    with TestClient(app) as client:
        _, headers = _login(client)
        sample_bytes = b"MZ\x90\x00dynamic-sandbox-cape-full-test-payload-001"
        sub = client.post(
            "/api/v1/submissions/file",
            files={"file": ("loader_dyn.exe", sample_bytes, "application/octet-stream")},
            headers=headers,
        )
        assert sub.status_code == 201
        sha256 = sub.json()["sha256"]

        det = client.post(
            f"/api/v1/submissions/samples/{sha256}/detonate",
            json={"execution_mode": "interactive", "os_profile": "win10_x64", "network_mode": "inetsim"},
            headers=headers,
        )
        assert det.status_code == 202
        run_id = det.json()["id"]

        # Push an out-of-order file event BEFORE its process event to test 2-pass PID counting
        r_f = client.post(
            f"/api/v1/runs/{run_id}/events",
            json={
                "event_type": "file",
                "timeshift_ms": 100,
                "pid": 4242,
                "process_name": "loader_dyn.exe",
                "severity": "suspicious",
                "payload": {"action": "write", "path": "C:\\Users\\Public\\stage2.dll"},
            },
            headers=headers,
        )
        assert r_f.status_code == 201
        r_p = client.post(
            f"/api/v1/runs/{run_id}/events",
            json={
                "event_type": "process",
                "timeshift_ms": 200,
                "pid": 4242,
                "ppid": 1000,
                "process_name": "loader_dyn.exe",
                "severity": "info",
                "payload": {"name": "loader_dyn.exe", "cmdline": "loader_dyn.exe -run"},
            },
            headers=headers,
        )
        assert r_p.status_code == 201

        snap_pre = client.get(f"/api/v1/runs/{run_id}/cockpit?only_important=true", headers=headers).json()
        p4242 = [p for p in snap_pre["processes"] if p["pid"] == 4242]
        assert len(p4242) == 1 and p4242[0]["counts"]["files"] == 1

        # Ingest full CAPEv2 behavioral report (files, registry, TCP/UDP, DNS, HTTP, Suricata, dropped, config)
        cape_report = {
            "signatures": [
                {
                    "name": "persistence_registry_run",
                    "description": "Writes persistence key under HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "severity": 3,
                    "categories": ["Persistence"],
                    "ttp": ["T1547.001"],
                    "markcount": 2,
                }
            ],
            "behavior": {
                "processes": [
                    {"process_id": 5001, "parent_id": 1020, "process_name": "loader_dyn.exe", "command_line": "loader_dyn.exe"},
                    {"process_id": 5002, "parent_id": 5001, "process_name": "powershell.exe", "command_line": "powershell -enc AAAA"},
                ],
                "summary": {
                    "write_files": ["C:\\Users\\Analyst\\AppData\\Roaming\\svchost_upd.exe"],
                    "delete_files": ["C:\\Users\\Analyst\\Desktop\\sample.tmp"],
                    "write_keys": ["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"],
                    "mutexes": ["Global\\KacaBoxTestMutex01"],
                    "executed_commands": ["vssadmin delete shadows /all /quiet"],
                },
            },
            "network": {
                "dns": [{"request": "c2.dynamic-test.example", "answers": [{"data": "198.51.100.44"}]}],
                "http": [{"method": "POST", "host": "c2.dynamic-test.example", "uri": "http://c2.dynamic-test.example/gate", "status": 200}],
                "tcp": [
                    {"src": "10.0.2.15", "sport": 49152, "dst": "198.51.100.44", "dport": 443},
                    {"src": "10.0.2.15", "sport": 49153, "dst": "10.0.2.2", "dport": 53},
                ],
                "udp": [{"src": "10.0.2.15", "sport": 55000, "dst": "203.0.113.9", "dport": 53}],
            },
            "suricata": {
                "alerts": [
                    {"signature": "ET MALWARE Test C2 Beacon", "sid": 2099999, "category": "A Network Trojan was detected", "dstip": "198.51.100.44"}
                ]
            },
            "dropped": [
                {"name": "stage2.dll", "sha256": "a" * 64, "size": 16384, "type": "PE32 DLL"}
            ],
            "CAPE": {
                "configs": [{"CobaltStrike": {"c2": ["https://c2.dynamic-test.example/gate"]}}],
                "payloads": [{"name": "unpacked_beacon.bin", "sha256": "b" * 64, "size": 65536, "type": "PE32+"}],
            },
        }

        ing1 = client.post(f"/api/v1/runs/{run_id}/ingest-cape", json=cape_report, headers=headers)
        assert ing1.status_code == 200, ing1.text
        d1 = ing1.json()
        assert d1["files_ingested"] == 2
        assert d1["registry_ingested"] == 1
        assert d1["connections_ingested"] == 3
        assert d1["dropped_count"] == 2

        snap1 = client.get(f"/api/v1/runs/{run_id}/cockpit?only_important=true", headers=headers).json()
        assert len(snap1["files_modified"]) >= 4  # 2 summary files + 2 dropped/CAPE payloads
        assert len(snap1["registry_events"]) == 1
        # Only the 2 public IPs are marked important; RFC1918 10.0.2.2 is filtered out when only_important=true
        assert len(snap1["connections"]) == 2
        assert snap1["malware_family"] == "CobaltStrike"

        # Re-ingest same report: verify idempotency (zero duplicate events)
        ing2 = client.post(f"/api/v1/runs/{run_id}/ingest-cape", json=cape_report, headers=headers)
        assert ing2.status_code == 200
        snap2 = client.get(f"/api/v1/runs/{run_id}/cockpit?only_important=true", headers=headers).json()
        assert len(snap2["files_modified"]) == len(snap1["files_modified"])
        assert len(snap2["registry_events"]) == len(snap1["registry_events"])
        assert len(snap2["connections"]) == len(snap1["connections"])

        # Verify sync-cape endpoint using mocked CAPEv2 REST calls
        db = SessionLocal()
        try:
            run_row = db.get(AnalysisRun, run_id)
            run_row.summary_json = {**(run_row.summary_json or {}), "cape_task_id": 777}
            db.commit()
        finally:
            db.close()

        monkeypatch.setattr("app.api.v1.runs.fetch_cape_task_status", lambda tid: {"ok": True, "status": "reported"})
        monkeypatch.setattr("app.api.v1.runs.fetch_cape_report", lambda tid: cape_report)
        sync_resp = client.post(f"/api/v1/runs/{run_id}/sync-cape", headers=headers)
        assert sync_resp.status_code == 200 and sync_resp.json()["synced"] is True

        # Clean up active run status
        client.post(f"/api/v1/runs/{run_id}/stop", headers=headers)


def test_ws_novnc_proxy_live_rfb_tcp_bridge_and_auth() -> None:
    """Verify real bidirectional WebSocket-to-TCP RFB/VNC binary proxy against a local mock VNC server."""
    received_from_client: list[bytes] = []
    ready_evt = threading.Event()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    # Bind on an available port inside the allowed VNC range 5900..5999
    bound_port = None
    for port in range(5980, 5999):
        try:
            srv_sock.bind(("127.0.0.1", port))
            bound_port = port
            break
        except OSError:
            continue
    assert bound_port is not None
    srv_sock.listen(1)

    def _mock_vnc_server() -> None:
        ready_evt.set()
        srv_sock.settimeout(5.0)
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.sendall(b"RFB 003.008\n")
                conn.settimeout(3.0)
                data = conn.recv(64)
                received_from_client.append(data)
                conn.sendall(b"\x01\x01")  # Security types: None
        except OSError:
            pass
        finally:
            srv_sock.close()

    t = threading.Thread(target=_mock_vnc_server, daemon=True)
    t.start()
    ready_evt.wait(timeout=2.0)

    with TestClient(app) as client:
        token, headers = _login(client)
        sub = client.post(
            "/api/v1/submissions/file",
            files={"file": ("vnc_test.exe", b"MZ\x90\x00vnc-bridge-test", "application/octet-stream")},
            headers=headers,
        )
        sha256 = sub.json()["sha256"]
        det = client.post(
            f"/api/v1/submissions/samples/{sha256}/detonate",
            json={"execution_mode": "interactive", "os_profile": "win10_x64", "network_mode": "inetsim"},
            headers=headers,
        )
        run_id = det.json()["id"]

        # Point this run's vnc_port to our live local mock RFB TCP server
        db = SessionLocal()
        try:
            run_row = db.get(AnalysisRun, run_id)
            run_row.vnc_port = bound_port
            db.commit()
        finally:
            db.close()

        # 1. Unauthenticated WS connection must be rejected
        with pytest.raises(Exception):
            with client.websocket_connect(f"/api/v1/runs/{run_id}/ws/vnc"):
                pass

        # 2. Authenticated WS connection streams RFB handshake bidirectionally
        with client.websocket_connect(
            f"/api/v1/runs/{run_id}/ws/vnc?token={token}",
            subprotocols=["binary"],
        ) as ws:
            banner = ws.receive_bytes()
            assert banner == b"RFB 003.008\n"
            ws.send_bytes(b"RFB 003.008\n")
            sec_types = ws.receive_bytes()
            assert sec_types == b"\x01\x01"

        t.join(timeout=3.0)
        assert received_from_client == [b"RFB 003.008\n"]
        client.post(f"/api/v1/runs/{run_id}/stop", headers=headers)


def test_metrics_poll_video_traversal_guard_and_health_kvm() -> None:
    with TestClient(app) as client:
        _, headers = _login(client)

        # 1. Health endpoint exposes KVM readiness details
        h = client.get("/api/v1/integrations/health", headers=headers)
        assert h.status_code == 200
        body = h.json()
        assert "kvm" in body
        assert "dev_kvm_exists" in body["kvm"] and "ready_for_live_kvm" in body["kvm"]

        # 2. Submit & launch interactive run -> poll live metrics
        sub = client.post(
            "/api/v1/submissions/file",
            files={"file": ("metrics_test.exe", b"MZ\x90\x00metrics-guard-test", "application/octet-stream")},
            headers=headers,
        )
        sha256 = sub.json()["sha256"]
        det = client.post(
            f"/api/v1/submissions/samples/{sha256}/detonate",
            json={"execution_mode": "interactive", "os_profile": "ubuntu24_x64", "network_mode": "inetsim"},
            headers=headers,
        )
        assert det.status_code == 202
        run_id = det.json()["id"]

        mp = client.post(f"/api/v1/runs/{run_id}/metrics/poll", headers=headers)
        assert mp.status_code == 200
        assert mp.json()["event_type"] == "metric"
        assert "cpu_percent" in mp.json()["payload"] and "ram_percent" in mp.json()["payload"]

        # 3. Video artifact endpoint blocks paths outside LOCAL_STORAGE_DIR
        db = SessionLocal()
        try:
            run_row = db.get(AnalysisRun, run_id)
            run_row.video_uri = "/etc/passwd"
            db.commit()
        finally:
            db.close()

        v_bad = client.get(f"/api/v1/runs/{run_id}/artifacts/video", headers=headers)
        assert v_bad.status_code == 404

        # Valid MP4 inside LOCAL_STORAGE_DIR succeeds
        valid_mp4 = Path(get_settings().LOCAL_STORAGE_DIR) / "artifacts" / run_id / "session.mp4"
        valid_mp4.parent.mkdir(parents=True, exist_ok=True)
        valid_mp4.write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")
        db = SessionLocal()
        try:
            run_row = db.get(AnalysisRun, run_id)
            run_row.video_uri = str(valid_mp4.resolve())
            db.commit()
        finally:
            db.close()

        v_ok = client.get(f"/api/v1/runs/{run_id}/artifacts/video", headers=headers)
        assert v_ok.status_code == 200
        assert v_ok.headers["content-type"] == "video/mp4"

        client.post(f"/api/v1/runs/{run_id}/stop", headers=headers)
