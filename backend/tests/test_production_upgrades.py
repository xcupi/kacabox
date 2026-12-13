import io
import os
import socket
import struct
import sys
import tempfile
import threading
import zipfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="kacabox_prod_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test_prod.db"
os.environ["STORAGE_BACKEND"] = "local"
os.environ["LOCAL_STORAGE_DIR"] = f"{_tmp}/storage"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@soc.local"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "TestAdminPass123!"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.services.clamav_client import scan_bytes_clamav  # noqa: E402
from app.services.kvm_orchestrator import KvmOrchestrator  # noqa: E402


def _admin_headers(client: TestClient) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"email": "admin@soc.local", "password": "TestAdminPass123!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_stage1_deep_parsers_and_archive_child_unpacking() -> None:
    with TestClient(app) as client:
        headers = _admin_headers(client)

        # 1. Windows LNK phishing shortcut invoking PowerShell
        lnk_bytes = b"\x4c\x00\x00\x00\x01\x14\x02\x00" + b"\x00" * 68 + "powershell.exe -enc AAAA".encode("utf-16le")
        r_lnk = client.post(
            "/api/v1/submissions/file",
            files={"file": ("Invoice.pdf.lnk", lnk_bytes, "application/octet-stream")},
            headers=headers,
        )
        assert r_lnk.status_code == 201, r_lnk.text
        assert r_lnk.json()["verdict"] in {"malicious", "suspicious"}
        assert r_lnk.json()["threat_score"] >= 55

        # 2. OLE2 Office document with AutoOpen + WScript.Shell macro pattern
        ole_bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32 + b"Sub AutoOpen()\nCreateObject(\"WScript.Shell\").Run \"cmd.exe\"\nEnd Sub"
        r_ole = client.post(
            "/api/v1/submissions/file",
            files={"file": ("Salary_Sheet.doc", ole_bytes, "application/msword")},
            headers=headers,
        )
        assert r_ole.status_code == 201, r_ole.text
        assert r_ole.json()["verdict"] == "malicious"

        # 3. ZIP archive with init.properties + malicious child file -> auto-unpacked & linked in Intel Graph
        zbuf = io.BytesIO()
        eicar_child = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\nhttp://dropper-child.evil.xyz/x"
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("init.properties", "startFile=payload.exe\n")
            zf.writestr("payload.exe", eicar_child)
        r_zip = client.post(
            "/api/v1/submissions/file",
            files={"file": ("bundle.zip", zbuf.getvalue(), "application/zip")},
            headers=headers,
        )
        assert r_zip.status_code == 201, r_zip.text
        zip_data = r_zip.json()
        # Archive inherits elevated malicious verdict/score from extracted malicious child
        assert zip_data["verdict"] == "malicious"
        assert zip_data["threat_score"] >= 85

        ov = client.get(f"/api/v1/samples/{zip_data['sha256']}/overview", headers=headers).json()
        assert ov["static_metadata"]["archive"]["init_properties"]["startFile"] == "payload.exe"
        assert any(e["label"] == "extracted_file" for e in ov["intel_graph"]["edges"])

        # 4. Integrations health + YARA hot-reload
        h = client.get("/api/v1/integrations/health", headers=headers)
        assert h.status_code == 200
        assert "yara" in h.json() and "clamav" in h.json()

        rel = client.post("/api/v1/integrations/reload-yara", headers=headers)
        assert rel.status_code == 200
        assert rel.json()["rule_file_count"] >= 1

        # 5. Manual screenshot + Download All Data ZIP bundle
        det = client.post(
            f"/api/v1/submissions/samples/{zip_data['sha256']}/detonate",
            json={"execution_mode": "interactive", "os_profile": "win10_x64", "network_mode": "inetsim"},
            headers=headers,
        )
        run_id = det.json()["id"]
        ss = client.post(f"/api/v1/runs/{run_id}/screenshot", headers=headers)
        assert ss.status_code == 200 and ss.json()["captured"] is True

        bundle = client.get(f"/api/v1/runs/{run_id}/export/bundle", headers=headers)
        assert bundle.status_code == 200
        with zipfile.ZipFile(io.BytesIO(bundle.content), "r") as zf:
            assert {"cockpit_report.json", "stix_bundle.json", "iocs.json"}.issubset(set(zf.namelist()))


def test_clamav_instream_client_against_mock_server() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    def handle_one() -> None:
        conn, _ = srv.accept()
        with conn:
            cmd = conn.recv(10)
            assert cmd == b"zINSTREAM\x00"
            buf = b""
            while True:
                hdr = conn.recv(4)
                size = struct.unpack("!I", hdr)[0]
                if size == 0:
                    break
                buf += conn.recv(size)
            if b"EICAR" in buf:
                conn.sendall(b"stream: Win.Test.EICAR_HDB-1 FOUND\x00")
            else:
                conn.sendall(b"stream: OK\x00")
        srv.close()

    t = threading.Thread(target=handle_one, daemon=True)
    t.start()

    res = scan_bytes_clamav(b"EICAR-TEST", host="127.0.0.1", port=port)
    t.join(timeout=3)
    assert res["enabled"] is True
    assert res["infected"] is True
    assert res["signature"] == "Win.Test.EICAR_HDB-1"


def test_kvm_orchestrator_dry_run_and_validation() -> None:
    orch = KvmOrchestrator(dry_run=True)
    assert orch.revert_and_start_vm("win10_x64")["dry_run"] is True
    assert orch.reboot_vm("ubuntu24_x64")["ok"] is True
    assert orch.stop_and_revert_vm("win10_x64")["action"] == "stop_and_revert"
    with pytest.raises(ValueError):
        orch._validate_name("vm; rm -rf /")


def test_suricata_eve_forwarder_translation() -> None:
    infra_dir = str(Path(__file__).resolve().parents[2] / "infra" / "telemetry")
    if infra_dir not in sys.path:
        sys.path.insert(0, infra_dir)
    from suricata_eve_forwarder import translate_eve_record

    alert_rec = {
        "event_type": "alert",
        "src_ip": "192.168.100.42",
        "dest_ip": "198.51.100.9",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {"signature": "ET MALWARE C2", "signature_id": 2012345, "severity": 1, "category": "Trojan"},
    }
    ev = translate_eve_record(alert_rec, start_ts=0.0)
    assert ev is not None
    assert ev["event_type"] == "threat"
    assert ev["severity"] == "malicious"

    # Traffic outside detonation subnet must be ignored
    lan_rec = {"event_type": "alert", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1", "alert": {"signature": "noise"}}
    assert translate_eve_record(lan_rec, start_ts=0.0) is None
