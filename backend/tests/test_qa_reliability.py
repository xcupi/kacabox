"""Production QA, Accuracy (Benign FPR), Stability (Fuzzing), Security & Reliability Tests for KacaBox."""

from __future__ import annotations

import concurrent.futures
import io
import os
import random
import struct
import zipfile
import zlib
from pathlib import Path

from fastapi.testclient import TestClient

from app.services.quickscan import run_quickscan


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in entries.items():
            zf.writestr(k, v)
    return buf.getvalue()


def _make_clean_png(w: int = 16, h: int = 16) -> bytes:
    def ck(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + bytes([120, 140, 160] * w) for _ in range(h))
    return (
        b"\x89PNG\r\n\x1a\n"
        + ck(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + ck(b"IDAT", zlib.compress(raw))
        + ck(b"IEND", b"")
    )


def test_benign_corpus_zero_false_positive_rate() -> None:
    """Verify 0% Malicious & Suspicious FPR across clean system ELFs, scripts, docs, media, and archives."""
    samples: list[tuple[str, bytes]] = [
        ("clean.txt", b"Operations summary: all services healthy.\n"),
        ("clean.json", b'{"service": "kacabox", "status": "ok"}\n'),
        ("clean.js", b"export function sum(a, b) { return a + b; }\n"),
        ("clean.py", b"def greet(name: str) -> str:\n    return f'hello {name}'\n"),
        ("clean.ps1", b"Write-Host 'Daily health check'\nGet-Date\n"),
        ("clean.png", _make_clean_png()),
        ("clean.wasm", b"\x00asm\x01\x00\x00\x00"),
        ("clean.pdf", b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"),
        ("clean.zip", _make_zip({"readme.txt": b"Quarterly report", "meta.json": b'{"v":1}'})),
    ]
    for sys_bin in ("/bin/true", "/bin/echo"):
        if os.path.exists(sys_bin):
            samples.append((os.path.basename(sys_bin), Path(sys_bin).read_bytes()))

    for name, raw in samples:
        res = run_quickscan(raw, name, extract_children=True)
        assert res["verdict"] == "clean", f"False positive on benign {name}: {res['verdict']} ({res['threat_score']})"


def test_zip_bomb_and_path_traversal_protection() -> None:
    """Verify decompression-bomb blocking and Zip-Slip path-traversal sanitization."""
    # 15MB zero-payload compresses to ~15KB (>1000x ratio)
    bomb_zip = _make_zip({"bomb.bin": b"\x00" * (15 * 1024 * 1024)})
    res_bomb = run_quickscan(bomb_zip, "bomb.zip", extract_children=True)
    assert res_bomb["unpacked_children"] == []
    assert len(res_bomb["static_metadata"]["archive"]["zip_bomb_blocked"]) == 1
    assert any("Decompression Bomb" in i["title"] for i in res_bomb["indicators"])

    # Zip-Slip path traversal
    slip_zip = _make_zip({"../../etc/passwd": b"root:x:0:0", "/abs/evil.txt": b"evil"})
    res_slip = run_quickscan(slip_zip, "slip.zip", extract_children=True)
    child_names = [cn for cn, _ in res_slip["unpacked_children"]]
    assert all(".." not in cn and not cn.startswith("/") for cn in child_names)
    assert len(res_slip["static_metadata"]["archive"]["path_traversal_entries"]) == 2
    assert any("Path Traversal" in i["title"] for i in res_slip["indicators"])


def test_malformed_and_fuzzed_inputs_never_crash() -> None:
    """Fuzz all major binary/archive/network/registry parsers with truncated, cyclic, and bit-flipped inputs."""
    rng = random.Random(1337)
    cyclic_regf = bytearray(0x2000)
    cyclic_regf[0:4] = b"regf"
    struct.pack_into("<I", cyclic_regf, 0x24, 0x20)
    struct.pack_into("<i", cyclic_regf, 0x1020, -0x80)
    cyclic_regf[0x1024:0x1026] = b"nk"
    struct.pack_into("<H", cyclic_regf, 0x1026, 0x20)
    struct.pack_into("<I", cyclic_regf, 0x1038, 1)
    struct.pack_into("<I", cyclic_regf, 0x1040, 0x100)
    struct.pack_into("<H", cyclic_regf, 0x106C, 4)
    cyclic_regf[0x1070:0x1074] = b"ROOT"
    struct.pack_into("<i", cyclic_regf, 0x1100, -0x20)
    cyclic_regf[0x1104:0x1106] = b"ri"
    struct.pack_into("<H", cyclic_regf, 0x1106, 1)
    struct.pack_into("<I", cyclic_regf, 0x1108, 0x100)

    adversarial = [
        ("empty.bin", b""),
        ("one.bin", b"\x00"),
        ("corrupt_pe.exe", b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\xff" * 40),
        ("corrupt_elf32.elf", b"\x7fELF\x01\x01\x01\x00" + b"\xff" * 200),
        ("corrupt_pdf.pdf", b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >> stream\n\x78\x9c\xff\nendstream"),
        ("corrupt_pcapng.pcapng", b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 0) + b"\x00" * 64),
        ("corrupt_ole2.xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 128),
        ("corrupt_zip.zip", b"PK\x03\x04\x14\x00" + b"\xff" * 30),
        ("corrupt_bmp.bmp", b"BM\xff\xff\xff\xff" + b"\x00" * 64),
        ("corrupt_png.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" + b"\xff" * 17),
        ("corrupt_nes.nes", b"NES\x1a\x01\x01" + b"\x00" * 32),
        ("corrupt_mugatu.gif.Mugatu", b"\x00" * 1024),
        ("cyclic_NTUSER.DAT", bytes(cyclic_regf)),
        ("random_64kb.bin", rng.randbytes(65536)),
    ]
    for name, raw in adversarial:
        res = run_quickscan(raw, name, extract_children=True)
        assert isinstance(res, dict) and "sha256" in res and "verdict" in res


def test_api_auth_error_handling_and_concurrent_uploads() -> None:
    """Verify API auth enforcement, empty-file 400, 404 handling, integrations health, and concurrent uploads."""
    from app.main import app

    admin_email = os.environ.get("BOOTSTRAP_ADMIN_EMAIL", "admin@soc.local")
    admin_password = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", "TestAdminPass123!")

    with TestClient(app) as client:
        # 1. Unauthenticated protected route must return 401
        assert client.get("/api/v1/samples").status_code == 401
        assert client.get("/api/v1/search").status_code == 401

        # 2. Invalid credentials must return 401
        bad_login = client.post(
            "/api/v1/auth/login",
            json={"email": admin_email, "password": "WrongPassword!"},
        )
        assert bad_login.status_code == 401

        # 3. Valid login
        ok_login = client.post(
            "/api/v1/auth/login",
            json={"email": admin_email, "password": admin_password},
        )
        assert ok_login.status_code == 200
        headers = {"Authorization": f"Bearer {ok_login.json()['access_token']}"}

        # 4. Empty upload -> 400, nonexistent sample -> 404
        empty_up = client.post(
            "/api/v1/submissions/file",
            files={"file": ("empty.bin", b"", "application/octet-stream")},
            headers=headers,
        )
        assert empty_up.status_code == 400
        assert client.get(f"/api/v1/samples/{'0' * 64}/overview", headers=headers).status_code == 404

        # 5. Integrations health & YARA reload must succeed cleanly even when external SOC tools are offline
        ih = client.get("/api/v1/integrations/health", headers=headers)
        assert ih.status_code == 200
        ih_json = ih.json()
        assert {"opencti", "misp", "elk", "cape"} <= set(ih_json.keys())

        # 6. Concurrent uploads (mix of unique files + duplicate SHA-256 race test)
        payloads = [
            ("dup.ps1", b"powershell -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA="),
            ("dup.ps1", b"powershell -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA="),
            ("dup.ps1", b"powershell -enc UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA="),
            ("uniq1.txt", b"Clean text document 1"),
            ("uniq2.txt", b"Clean text document 2"),
            ("uniq3.py", b"def password_check(x):\n    altered_key = 'hiptu'\n    return x\n"),
        ]

        def _upload(item: tuple[str, bytes]) -> int:
            fname, raw = item
            r = client.post(
                "/api/v1/submissions/file",
                files={"file": (fname, raw, "application/octet-stream")},
                headers=headers,
            )
            return r.status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            codes = list(pool.map(_upload, payloads))
        assert all(c == 201 for c in codes), f"Unexpected status codes under concurrent load: {codes}"

        # 7. STIX 2.1 export returns valid STIX bundle
        samples_resp = client.get("/api/v1/samples", headers=headers)
        assert samples_resp.status_code == 200
        assert len(samples_resp.json()) >= 4
        first_sha = samples_resp.json()[0]["sha256"]
        stix = client.get(f"/api/v1/samples/{first_sha}/export/stix", headers=headers)
        assert stix.status_code == 200
        assert stix.json().get("type") == "bundle"
