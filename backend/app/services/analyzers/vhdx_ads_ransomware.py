"""KacaBox Static Analyzers for:
1. PS2EXE / .NET Reversed-Base64 PowerShell Droppers (SFTP exfil, staging dirs, MITRE T1119)
2. VHDX / NTFS ADS + JS/PowerShell UAC-Bypass (CMSTP T1218.003) + DLL Sideloading (T1574.001)
3. PE64 MSVC Ransomware DLLs with:
   - Anti-debugging API / technique enumeration (IsDebuggerPresent, parent process check,
     SetUnhandledExceptionFilter + int3)
   - AES-256-CBC encrypted RCDATA configuration decryption ([32B Key][16B IV][CT])
   - Safe pure-CPU Unicorn emulation of `.CRT$XCU` compile-time XOR string initializers

All analysis is 100% static / pure-CPU emulated — NEVER executes malware on the host OS.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
ONION_PORT_RE = re.compile(r"[a-z0-9]{16,62}\.onion(?::\d{1,5})?", re.IGNORECASE)
FQDN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|xyz|top|info|biz|uk|de|ru|cn)\b", re.I)


def analyze_ps2exe_reversed_b64(
    pe: Any, data: bytes, filename: str = "sample.exe"
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically unpack PS2EXE / .NET executables embedding reversed-Base64 PowerShell payloads."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # Detect embedded PowerShell script / PS2EXE wrapper with reversed Base64 string
    ps1_names = sorted(set(re.findall(rb"[A-Za-z0-9_.-]{3,64}\.ps1", data)))
    # Look for variable assignment holding long Base64/reversed-Base64 string (e.g. `$sCrt = "..."`)
    m_var = re.search(rb'(\$[A-Za-z0-9_]{2,24}\s*=\s*")([A-Za-z0-9+/=\s]{80,})"', data)
    if not m_var:
        # Also try UTF-16LE embedded PowerShell
        try:
            u16 = data.decode("utf-16le", errors="ignore")
        except Exception:
            u16 = ""
        if "FromBase64String" not in u16:
            return None, indicators, iocs
        return None, indicators, iocs

    raw_b64 = re.sub(rb"\s+", b"", m_var.group(2)).decode("ascii", errors="ignore")
    obfuscated_code_offset = m_var.start()
    b64_value_offset = m_var.start(2)

    decoded_ps: str | None = None
    encoding_scheme = "Base64"
    reversed_used = False

    # Try reversed Base64 first if trailing/leading '=' indicates reversal (e.g. starts with '=' or '==')
    candidates = [(raw_b64[::-1], True), (raw_b64, False)] if raw_b64.startswith("=") else [(raw_b64, False), (raw_b64[::-1], True)]
    for cand, is_rev in candidates:
        try:
            pad = "=" * ((4 - len(cand) % 4) % 4)
            raw_dec = base64.b64decode(cand + pad, validate=False)
            # Check UTF-8 or UTF-16LE text
            txt = raw_dec.decode("utf-8", errors="ignore")
            if sum(1 for c in txt if 32 <= ord(c) < 127 or c in "\r\n\t") / max(1, len(txt)) > 0.85:
                decoded_ps = txt
                reversed_used = is_rev
                break
        except Exception:
            continue

    if not decoded_ps:
        return None, indicators, iocs

    # PE header forensics
    ts = pe.FILE_HEADER.TimeDateStamp
    creation_utc = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    size_of_code = int(pe.OPTIONAL_HEADER.SizeOfCode)
    sha256 = hashlib.sha256(data).hexdigest()

    # Extract original PS1 filename
    orig_ps1 = ps1_names[0].decode("ascii", errors="ignore") if ps1_names else None
    if not orig_ps1:
        # Check ASCII strings ending in .ps1 in PE
        m_ps1 = re.search(r"([A-Za-z0-9_.-]+\.ps1)", decoded_ps, re.IGNORECASE)
        if m_ps1:
            orig_ps1 = m_ps1.group(1)

    # Extract download cmdlet (Invoke-WebRequest / Invoke-RestMethod / Start-BitsTransfer)
    dl_cmdlet = None
    for cmd in ("Invoke-WebRequest", "Invoke-RestMethod", "Start-BitsTransfer", "DownloadFile"):
        if re.search(rf"\b{re.escape(cmd)}\b", decoded_ps, re.IGNORECASE):
            dl_cmdlet = cmd
            break

    # Extract all unique public IPv4 addresses sorted lexicographically/ascending
    found_ips = sorted({ip for ip in IPV4_RE.findall(decoded_ps) if not ip.startswith(("127.", "0.", "255."))})
    for ip in found_ips:
        if ip not in iocs["ips"]:
            iocs["ips"].append(ip)

    urls = sorted(set(re.findall(r"https?://[^\s'\"`<>]+", decoded_ps)))
    for u in urls:
        if u not in iocs["urls"]:
            iocs["urls"].append(u)

    # Extract staging directory (e.g. `C:\Users\Public\Public Files`)
    staging_dir = None
    for pat in (
        r'["\'](C:\\Users\\Public\\[^"\'\r\n]+)["\']',
        r'New-Item[^\r\n]*?-Path\s+["\']([^"\'\r\n]+)["\']',
        r'mkdir\s+["\']([^"\'\r\n]+)["\']',
    ):
        m_dir = re.search(pat, decoded_ps, re.IGNORECASE)
        if m_dir:
            staging_dir = m_dir.group(1).rstrip("\\")
            break

    # Extract SFTP credentials (`open sftp://user:pass@host/...`)
    sftp_user = None
    sftp_password = None
    sftp_host = None
    m_sftp = re.search(r"sftp://([^:\s/]+):([^\s@]+)@([^\s/]+)", decoded_ps, re.IGNORECASE)
    if m_sftp:
        sftp_user = m_sftp.group(1)
        sftp_password = m_sftp.group(2)
        sftp_host = m_sftp.group(3)

    # Detect Automated Collection (MITRE T1119)
    has_auto_collection = bool(
        re.search(r"Get-ChildItem|Copy-Item|Compress-Archive|WinSCP|sftp://", decoded_ps, re.IGNORECASE)
    )

    result = {
        "sha256": sha256,
        "creation_timestamp_utc": creation_utc,
        "size_of_code": size_of_code,
        "original_ps1_filename": orig_ps1,
        "obfuscated_code_offset_hex": f"{obfuscated_code_offset:X}",
        "b64_payload_offset_hex": f"{b64_value_offset:X}",
        "encoding_scheme": encoding_scheme,
        "reversed_base64": reversed_used,
        "download_cmdlet": dl_cmdlet,
        "network_ips_ascending": found_ips,
        "network_ips_csv": ",".join(found_ips),
        "urls": urls,
        "staging_directory": staging_dir,
        "automated_collection_mitre_id": "T1119" if has_auto_collection else None,
        "sftp_username": sftp_user,
        "sftp_password": sftp_password,
        "sftp_host": sftp_host,
        "decoded_script_preview": decoded_ps[:2000],
    }

    indicators.append(
        {
            "severity": "malicious",
            "category": "Execution / Exfiltration",
            "title": "PS2EXE / Reversed-Base64 PowerShell Stealer & SFTP Exfiltrator Unpacked",
            "description": (
                f"Orig={orig_ps1}, offset=0x{obfuscated_code_offset:X}, cmdlet={dl_cmdlet}, "
                f"IPs={found_ips}, staging={staging_dir}, SFTP={sftp_user}@{sftp_host}."
            ),
            "mitre_tactic": "Collection",
            "mitre_technique": "T1119" if has_auto_collection else "T1059.001",
            "score_weight": 95,
            "source": "static",
            "evidence": {
                "original_ps1_filename": orig_ps1,
                "obfuscated_code_offset_hex": f"{obfuscated_code_offset:X}",
                "network_ips": found_ips,
                "staging_directory": staging_dir,
                "sftp_host": sftp_host,
            },
        }
    )
    return result, indicators, iocs


def _emulate_crt_string_initializers_unicorn(pe: Any) -> list[dict[str, str]]:
    """Safely emulate MSVC `.CRT$XCU` dynamic string initializers (AY_OBFUSCATE / XOR) in Unicorn."""
    recovered: list[dict[str, str]] = []
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        return recovered
    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
        from unicorn.x86_const import UC_X86_REG_GS_BASE, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_RIP, UC_X86_REG_RSP
    except Exception:
        return recovered

    ib = pe.OPTIONAL_HEADER.ImageBase
    img = bytearray(pe.get_memory_mapped_image())
    text_sec = next((s for s in pe.sections if b".text" in s.Name), None)
    rdata_sec = next((s for s in pe.sections if b".rdata" in s.Name), None)
    if not text_sec or not rdata_sec:
        return recovered

    text_start = ib + text_sec.VirtualAddress
    # Collect candidate CRT dynamic initializers from pointer tables in .rdata pointing into early .text
    # (specifically functions accessing `gs:[0x58]` TLS or `xor` decryption into `std::string` globals)
    init_funcs: list[int] = []
    rd = rdata_sec.get_data()
    for off in range(0, len(rd) - 8, 8):
        val = struct.unpack_from("<Q", rd, off)[0]
        if text_start <= val < text_start + min(0x2000, text_sec.Misc_VirtualSize):
            # Quick pre-filter: contains `gs:[0x58]` (`65 48 8b 04 25 58 00 00 00`) or `movdqa`/`xor`
            fn_off = val - ib
            snippet = img[fn_off : fn_off + 0x100]
            if b"\x65\x48\x8b\x04\x25\x58\x00\x00\x00" in snippet and val not in init_funcs:
                init_funcs.append(val)

    if not init_funcs:
        return recovered

    # Identify `std::string::assign` / `_atexit` call targets from the first initializer
    # Pattern inside each initializer:
    #   call _Init_thread / atexit helper (just after `lea rcx, [rip+...]`)
    #   ... xor decrypt ...
    #   strlen loop (`cmp byte ptr [reg + r8], 0; jne`)
    #   mov rdx, reg; lea rcx, [rip + global_str]; call assign_fn
    #   lea rcx, [rip + dtor]; add rsp, ...; pop rbx; jmp atexit_fn
    assign_targets: set[int] = set()
    skip_targets: set[int] = set()
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs

        md = Cs(CS_ARCH_X86, CS_MODE_64)
        for fn in init_funcs[:6]:
            fn_off = fn - ib
            insns = list(md.disasm(bytes(img[fn_off : fn_off + 0x160]), fn))
            for idx, ins in enumerate(insns):
                if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                    tgt = int(ins.op_str, 16)
                    # Check if preceded by `lea rcx, [rip + ...]` and `mov rdx, ...` (assign_fn)
                    prev_ops = " ".join(x.mnemonic + " " + x.op_str for x in insns[max(0, idx - 3) : idx])
                    if "lea rcx, [rip +" in prev_ops and ("mov rdx," in prev_ops):
                        assign_targets.add(tgt)
                    elif idx >= 1 and insns[idx - 1].mnemonic == "lea" and "rcx, [rip +" in insns[idx - 1].op_str:
                        skip_targets.add(tgt)
                elif ins.mnemonic == "jmp" and ins.op_str.startswith("0x"):
                    skip_targets.add(int(ins.op_str, 16))
    except Exception:
        return recovered

    if not assign_targets:
        return recovered

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    img_size = ((len(img) + 0xFFF) // 0x1000) * 0x1000
    mu.mem_map(ib, img_size)
    mu.mem_write(ib, bytes(img))

    stack = 0x7FFF0000
    mu.mem_map(stack, 0x20000)
    tls_base = 0x60000000
    mu.mem_map(tls_base, 0x10000)
    mu.mem_write(tls_base + 0x58, struct.pack("<Q", tls_base + 0x100))
    mu.mem_write(tls_base + 0x100, struct.pack("<Q", tls_base + 0x1000))
    mu.reg_write(UC_X86_REG_GS_BASE, tls_base)

    stop_addr = 0x50000000
    mu.mem_map(stop_addr, 0x1000)
    mu.mem_write(stop_addr, b"\xc3")

    seen: set[tuple[str, str]] = set()

    def hook_code(uc: Any, address: int, size: int, user_data: Any) -> None:
        if address in skip_targets:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            ret_addr = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, ret_addr)
        elif address in assign_targets:
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            r8 = uc.reg_read(UC_X86_REG_R8)
            if 0 < r8 < 512:
                try:
                    raw = bytes(uc.mem_read(rdx, r8))
                    txt = raw.decode("utf-8", errors="ignore")
                    if txt and all(32 <= ord(c) < 127 for c in txt):
                        key = (hex(rcx), txt)
                        if key not in seen:
                            seen.add(key)
                            recovered.append({"global_va": hex(rcx), "value": txt})
                except Exception:
                    pass
            rsp = uc.reg_read(UC_X86_REG_RSP)
            ret_addr = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, ret_addr)

    mu.hook_add(UC_HOOK_CODE, hook_code)
    for fn in init_funcs[:32]:
        mu.reg_write(UC_X86_REG_RSP, stack + 0x10000)
        mu.mem_write(stack + 0x10000, struct.pack("<Q", stop_addr))
        try:
            mu.emu_start(fn, stop_addr, timeout=300000, count=40000)
        except Exception:
            pass

    return recovered


def analyze_pe_rcdata_aes_and_crt_strings(
    pe: Any, data: bytes, filename: str = "payload.dll"
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze PE64 ransomware DLLs with RCDATA AES-256-CBC configs, anti-debug chains, & CRT XOR strings."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # 1) Check RCDATA resources for [32B AES-256 key][16B IV][PKCS7-padded JSON ciphertext]
    decrypted_configs: list[dict[str, Any]] = []
    rcdata_resources: list[tuple[Any, bytes]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if entry.id == 10 and hasattr(entry, "directory"):  # RT_RCDATA
                for sub in entry.directory.entries:
                    if hasattr(sub, "directory") and sub.directory.entries:
                        dstruct = sub.directory.entries[0].data.struct
                        raw = pe.get_data(dstruct.OffsetToData, dstruct.Size)
                        rcdata_resources.append((sub.id, raw))

    for rid, raw in rcdata_resources:
        if len(raw) >= 64 and (len(raw) - 48) % 16 == 0:
            key, iv, ct = raw[:32], raw[32:48], raw[48:]
            try:
                dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                pt = dec.update(ct) + dec.finalize()
                pad_len = pt[-1]
                if 1 <= pad_len <= 16 and pt[-pad_len:] == bytes([pad_len]) * pad_len:
                    pt = pt[:-pad_len]
                txt = pt.decode("utf-8")
                obj = json.loads(txt)
                if isinstance(obj, dict):
                    cfg_entry: dict[str, Any] = {
                        "resource_id": rid,
                        "aes_key_hex": key.hex(),
                        "aes_iv_hex": iv.hex(),
                        "config": obj,
                    }
                    # Extract target extensions & decode Base64 HTML ransom note if present
                    if isinstance(obj.get("fileExtensions"), list):
                        cfg_entry["file_extensions_ordered"] = obj["fileExtensions"]
                        cfg_entry["file_extensions_csv"] = ", ".join(obj["fileExtensions"])
                    if isinstance(obj.get("html_content"), str):
                        try:
                            html = base64.b64decode(obj["html_content"]).decode("utf-8", errors="ignore")
                            cfg_entry["decoded_html_note_preview"] = html[:1200]
                            onions = sorted(set(ONION_PORT_RE.findall(html)))
                            cfg_entry["onion_portals"] = onions
                            for on in onions:
                                dom = on.split(":")[0]
                                if dom not in iocs["domains"]:
                                    iocs["domains"].append(dom)
                        except Exception:
                            pass
                    decrypted_configs.append(cfg_entry)
            except Exception:
                continue

    # 2) Emulate `.CRT$XCU` compile-time XOR string initializers (if present)
    crt_strings = _emulate_crt_string_initializers_unicorn(pe)

    if not decrypted_configs and not crt_strings:
        return None, indicators, iocs

    # 3) Inspect exported entry points & anti-debugging sequence inside primary export
    exports: list[tuple[str, int]] = []
    ib = pe.OPTIONAL_HEADER.ImageBase
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.append((exp.name.decode("utf-8", errors="ignore"), ib + exp.address))

    iat: dict[int, str] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    iat[imp.address] = imp.name.decode("utf-8", errors="ignore")

    anti_debug_techniques: list[dict[str, Any]] = []
    primary_export = exports[0][0] if exports else None
    if exports and pe.OPTIONAL_HEADER.Magic == 0x20B:
        try:
            from capstone import CS_ARCH_X86, CS_MODE_64, Cs

            md = Cs(CS_ARCH_X86, CS_MODE_64)
            img = pe.get_memory_mapped_image()
            exp_va = exports[0][1]
            insns = list(md.disasm(img[exp_va - ib : exp_va - ib + 0x350], exp_va))
            has_parent_check = False
            for ins in insns:
                m_rip = re.search(r"rip\s*([+-])\s*0x([0-9a-f]+)", ins.op_str)
                if m_rip:
                    delta = int(m_rip.group(2), 16) * (1 if m_rip.group(1) == "+" else -1)
                    tgt = ins.address + ins.size + delta
                    api = iat.get(tgt)
                    if api == "IsDebuggerPresent":
                        anti_debug_techniques.append({"technique": "PEB IsDebuggerPresent", "api": "IsDebuggerPresent", "va": hex(ins.address)})
                    elif api in ("CreateToolhelp32Snapshot", "Process32FirstW") and not has_parent_check:
                        has_parent_check = True
                        anti_debug_techniques.append({"technique": "Parent Process Inspection", "api": "CreateToolhelp32Snapshot", "va": hex(ins.address)})
                elif ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                    callee = int(ins.op_str, 16)
                    if ib < callee < ib + len(img) - 0x40:
                        sub_insns = list(md.disasm(img[callee - ib : callee - ib + 0x40], callee))
                        has_set_uef = False
                        has_int3 = False
                        for si in sub_insns:
                            sm = re.search(r"rip\s*([+-])\s*0x([0-9a-f]+)", si.op_str)
                            if sm:
                                sd = int(sm.group(2), 16) * (1 if sm.group(1) == "+" else -1)
                                if iat.get(si.address + si.size + sd) == "SetUnhandledExceptionFilter":
                                    has_set_uef = True
                            if si.mnemonic == "int3":
                                has_int3 = True
                        if has_set_uef and has_int3:
                            anti_debug_techniques.append(
                                {"technique": "UnhandledExceptionFilter + int3 Trap", "api": "SetUnhandledExceptionFilter", "va": hex(callee)}
                            )
        except Exception:
            pass

    # Extract unique decoded CRT strings, FQDNs, encrypted extensions
    unique_crt = sorted({x["value"] for x in crt_strings})
    c2_fqdns = sorted({s for s in unique_crt if FQDN_RE.fullmatch(s)})
    encrypted_exts = sorted({s for s in unique_crt if re.fullmatch(r"\.[a-z0-9]{2,8}", s, re.I)})
    for dom in c2_fqdns:
        if dom not in iocs["domains"]:
            iocs["domains"].append(dom)

    final_anti_debug_api = anti_debug_techniques[-1]["api"] if anti_debug_techniques else None
    result = {
        "primary_export": primary_export,
        "all_exports": [e[0] for e in exports[:20]],
        "anti_debug_technique_count": len(anti_debug_techniques),
        "anti_debug_final_api": final_anti_debug_api,
        "anti_debug_techniques": anti_debug_techniques,
        "decrypted_rcdata_configs": decrypted_configs,
        "crt_obfuscated_strings_unique": unique_crt,
        "c2_fqdns": c2_fqdns,
        "encrypted_file_extensions": encrypted_exts,
    }

    indicators.append(
        {
            "severity": "malicious",
            "category": "Impact / Defense Evasion",
            "title": "PE64 Ransomware DLL: AES-256-CBC RCDATA Config & CRT XOR Strings Decrypted",
            "description": (
                f"Export={primary_export}, anti-debug={len(anti_debug_techniques)} ({final_anti_debug_api}), "
                f"FQDNs={c2_fqdns}, ext={encrypted_exts}, configs={len(decrypted_configs)}."
            ),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486",
            "score_weight": 95,
            "source": "static",
            "evidence": {
                "primary_export": primary_export,
                "anti_debug_count": len(anti_debug_techniques),
                "anti_debug_final_api": final_anti_debug_api,
                "c2_fqdns": c2_fqdns,
                "encrypted_file_extensions": encrypted_exts,
            },
        }
    )
    return result, indicators, iocs


def analyze_vhdx_ads_dropper(
    data: bytes, filename: str = "disk.vhdx"
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically inspect VHDX disk images containing NTFS ADS sideloading chains (JS + lolbin + payload DLL)."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if not data.startswith(b"vhdxfile"):
        return None, indicators, iocs

    with tempfile.TemporaryDirectory(prefix="kacabox_vhdx_") as td:
        vhdx_path = Path(td) / "disk.vhdx"
        out_dir = Path(td) / "out"
        out_dir.mkdir()
        vhdx_path.write_bytes(data)
        try:
            subprocess.run(
                ["7z", "x", "-y", f"-o{out_dir}", str(vhdx_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
        except Exception:
            return None, indicators, iocs

        files = sorted(p for p in out_dir.rglob("*") if p.is_file())
        if not files:
            return None, indicators, iocs

        extracted_info: list[dict[str, Any]] = []
        js_stage: dict[str, Any] = {}
        lolbin_info: dict[str, Any] = {}
        payload_dll_info: dict[str, Any] | None = None

        for fp in files:
            rel = str(fp.relative_to(out_dir))
            raw = fp.read_bytes()
            extracted_info.append({"path": rel, "size": len(raw), "md5": hashlib.md5(raw).hexdigest()})

            if rel.lower().endswith(".js") and ":" not in rel:
                src = raw.decode("utf-8", errors="ignore")
                # Check embedded Base64 image written first (e.g. `b64img` -> `redbadger.webp`)
                m_img = re.search(r'b64img\s*=\s*["\']([A-Za-z0-9+/=\s]{40,})["\']', src)
                if m_img:
                    img_bytes = base64.b64decode(re.sub(r"\s+", "", m_img.group(1)))
                    js_stage["first_dropped_file_md5"] = hashlib.md5(img_bytes).hexdigest()
                    js_stage["first_dropped_file_size"] = len(img_bytes)
                # Decode Stage-2 Base64 PowerShell command (`-enc` / `-EncodedCommand` / `FromBase64String` / long base64 var)
                for m_ps in re.finditer(r'["\']([A-Za-z0-9+/=]{200,})["\']', src):
                    b64s = m_ps.group(1)
                    try:
                        dec = base64.b64decode(b64s)
                    except Exception:
                        continue
                    for enc in ("utf-16le", "utf-8"):
                        try:
                            txt = dec.decode(enc)
                        except Exception:
                            continue
                        if any(k in txt for k in ("cmstp", "S-1-5-32-544", "Start-Process", "function ")):
                            js_stage["stage2_ps_preview"] = txt[:1500]
                            m_sid = re.search(r"S-1-5-32-\d+", txt)
                            if m_sid:
                                js_stage["local_admin_sid"] = m_sid.group(0)
                            if re.search(r"cmstp(?:\.exe)?", txt, re.I):
                                js_stage["uac_bypass_tool"] = "cmstp.exe"
                                js_stage["uac_bypass_mitre_id"] = "T1218.003"
                            break

            elif raw.startswith(b"MZ"):
                import pefile

                try:
                    pe = pefile.PE(data=raw, fast_load=False)
                except Exception:
                    continue
                is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
                if not is_dll and ":lolbin" in rel.lower():
                    # Extract Authenticode signer CN from WIN_CERTIFICATE PKCS#7 blob
                    signer = None
                    if pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress:
                        off = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress
                        sz = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size
                        cert_blob = raw[off : off + sz]
                        if b"Microsoft Corporation" in cert_blob:
                            signer = "Microsoft Corporation"
                        else:
                            # Generic ASN.1 UTF8String/PrintableString CN following OID 2.5.4.3 (`55 04 03`)
                            m_cn = re.search(rb"\x06\x03\x55\x04\x03[\x0c\x13\x16](.)([ -~]{3,80})", cert_blob)
                            if m_cn:
                                ln = m_cn.group(1)[0]
                                signer = m_cn.group(2)[:ln].decode("ascii", errors="ignore")
                    lolbin_info = {
                        "stream": rel,
                        "md5": hashlib.md5(raw).hexdigest(),
                        "signer": signer,
                        "sideloading_mitre_id": "T1574.001",
                    }
                elif is_dll:
                    p_meta, p_inds, p_iocs = analyze_pe_rcdata_aes_and_crt_strings(pe, raw, filename=rel)
                    if p_meta:
                        payload_dll_info = p_meta
                        indicators.extend(p_inds)
                        for k in ("urls", "domains", "ips"):
                            for v in p_iocs.get(k, []):
                                if v not in iocs[k]:
                                    iocs[k].append(v)

        result = {
            "filename": filename,
            "extracted_streams": extracted_info,
            "js_and_stage2_ps": js_stage,
            "lolbin_sideload": lolbin_info,
            "payload_dll": payload_dll_info,
        }
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution / Defense Evasion / Impact",
                "title": "VHDX Container with NTFS Alternate Data Streams (ADS) Sideloading Ransomware",
                "description": (
                    f"Extracted {len(extracted_info)} stream(s); UAC={js_stage.get('uac_bypass_mitre_id')}, "
                    f"lolbin signer={lolbin_info.get('signer')}, payload={payload_dll_info.get('primary_export') if payload_dll_info else None}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1574.001",
                "score_weight": 95,
                "source": "static",
                "evidence": {
                    "streams": [x["path"] for x in extracted_info],
                    "uac_bypass_mitre_id": js_stage.get("uac_bypass_mitre_id"),
                    "lolbin_signer": lolbin_info.get("signer"),
                },
            }
        )
        return result, indicators, iocs
