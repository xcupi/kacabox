import os
import tempfile
import zipfile
import io

# Configure isolated temp DB and local storage before importing app
_tmp = tempfile.mkdtemp(prefix="kacabox_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["STORAGE_BACKEND"] = "local"
os.environ["LOCAL_STORAGE_DIR"] = f"{_tmp}/storage"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "admin@soc.local"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "TestAdminPass123!"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


def _get_admin_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@soc.local", "password": "TestAdminPass123!"},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_full_fase1_pipeline() -> None:
    with TestClient(app) as client:
        # 1. Health & Auth
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["app"] == "KacaBox"

        headers = _get_admin_headers(client)

        # Create API key and verify X-API-Key authentication
        key_resp = client.post("/api/v1/auth/api-keys", json={"name": "SOAR-Bot"}, headers=headers)
        assert key_resp.status_code == 201
        api_key = key_resp.json()["api_key"]
        me_resp = client.get("/api/v1/auth/me", headers={"X-API-Key": api_key})
        assert me_resp.status_code == 200
        assert me_resp.json()["email"] == "admin@soc.local"

        # 2. Submit malicious EICAR + C2 IOC sample
        eicar_payload = (
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n"
            b"http://c2-dropper.evil-domain.xyz/stage2.bin\n"
            b"185.220.101.45\n"
        )
        sub1 = client.post(
            "/api/v1/submissions/file",
            files={"file": ("invoice_dropper.exe", eicar_payload, "application/octet-stream")},
            headers=headers,
        )
        assert sub1.status_code == 201, sub1.text
        d1 = sub1.json()
        assert d1["verdict"] == "malicious"
        assert d1["threat_score"] >= 80
        assert d1["deduplicated"] is False
        sha1 = d1["sha256"]

        # Verify deduplication on repeat upload
        sub1_dup = client.post(
            "/api/v1/submissions/file",
            files={"file": ("invoice_dropper.exe", eicar_payload, "application/octet-stream")},
            headers=headers,
        )
        assert sub1_dup.status_code == 201
        assert sub1_dup.json()["deduplicated"] is True

        # 3. Submit second sample sharing same C2 domain to test Intel Graph cross-sample pivot
        ps_payload = (
            b"powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass "
            b"-EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=\n"
            b"http://c2-dropper.evil-domain.xyz/beacon\n"
            b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n"
        )
        sub2 = client.post(
            "/api/v1/submissions/file",
            files={"file": ("loader.ps1", ps_payload, "text/plain")},
            headers=headers,
        )
        assert sub2.status_code == 201, sub2.text
        d2 = sub2.json()
        assert d2["verdict"] in {"suspicious", "malicious"}
        sha2 = d2["sha256"]

        # 4. Inspect Unified Sample Overview + Intel Graph pivot
        ov = client.get(f"/api/v1/samples/{sha1}/overview", headers=headers)
        assert ov.status_code == 200
        ov_data = ov.json()
        assert ov_data["malware_family"] == "EICAR.Test"
        assert len(ov_data["mitre_attack"]) >= 1
        graph_node_ids = {n["id"] for n in ov_data["intel_graph"]["nodes"]}
        assert f"sample:{sha1}" in graph_node_ids
        assert "domain:c2-dropper.evil-domain.xyz" in graph_node_ids
        assert f"sample:{sha2}" in graph_node_ids  # Cross-sample pivot verified!

        # 5. Search by shared C2 domain returns both samples
        sr = client.get("/api/v1/search?q=evil-domain.xyz", headers=headers)
        assert sr.status_code == 200
        found_hashes = {s["sha256"] for s in sr.json()}
        assert {sha1, sha2}.issubset(found_hashes)

        # 6. Queue Stage 2 Dynamic Detonation (Single-NIC WireGuard VPN mode)
        det = client.post(
            f"/api/v1/submissions/samples/{sha1}/detonate",
            json={
                "os_profile": "win10_x64",
                "network_mode": "wireguard_vpn",
                "duration_sec": 180,
                "action_script": "heavy_anti_evasion",
                "enable_script_logging": True,
                "enable_ssl_mitm": True,
            },
            headers=headers,
        )
        assert det.status_code == 202
        assert det.json()["stage"] == "dynamic"
        assert det.json()["network_mode"] == "wireguard_vpn"

        # 7. SOC Note + Safe Quarantined Download ZIP
        note_resp = client.post(
            f"/api/v1/samples/{sha1}/notes",
            json={"tlp": "TLP:AMBER", "ticket_ref": "INC-2026-0412", "content": "Confirmed phishing payload."},
            headers=headers,
        )
        assert note_resp.status_code == 201

        dl = client.get(f"/api/v1/samples/{sha1}/download", headers=headers)
        assert dl.status_code == 200
        with zipfile.ZipFile(io.BytesIO(dl.content), "r") as zf:
            names = zf.namelist()
            assert "README_WARNING.txt" in names
            assert any(n.endswith(".mal") for n in names)

        # 8. SOC Integrations preview (OpenCTI STIX 2.1, MISP Event, ELK ECS)
        stix = client.get(f"/api/v1/samples/{sha1}/export/stix", headers=headers)
        assert stix.status_code == 200
        assert stix.json()["type"] == "bundle"
        assert any(o["type"] == "report" for o in stix.json()["objects"])

        misp = client.post(f"/api/v1/samples/{sha1}/push/misp", json={"tlp": "TLP:AMBER"}, headers=headers)
        assert misp.status_code == 200
        assert misp.json()["event_preview"]["Event"]["info"].startswith("[KacaBox]")

        elk = client.post(f"/api/v1/samples/{sha1}/push/elk", headers=headers)
        assert elk.status_code == 200
        assert elk.json()["ecs_preview"]["kacabox"]["verdict"] == "malicious"
