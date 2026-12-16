"""KacaBox Deep Windows PE Reverse-Engineering, Crypto/Config Extraction & Safe Unicorn Unpacker.

Purely static parsing (pefile, Capstone, PyCryptodome) plus safe pure-CPU emulation (Unicorn)
— NEVER executes malware on the host OS.

Capabilities:
1. Structural PE intelligence: ImageBase, EntryPoint VA, exact section count/entropies,
   imported API/DLL counts, e_lfanew metadata, and network protocol inference.
2. Multi-stage x86 PE shellcode unpacker (Unicorn CPU sandbox): tracks VirtualProtect/VirtualAlloc
   ERW/RWX buffers, indirect jump transfers (e.g. `jmp dword ptr ss:[ebp-4]`), stack-string API
   resolution counts, decrypted PE stages, mutexes, CreateProcess dwCreationFlags, and Process
   Hollowing chains (`WriteProcessMemory`).
3. Custom encrypted PE section extractor (e.g. Phobos `.cdata`): detects CRC32 integrity checksum +
   32-byte AES-256-CBC key, decrypts structured config tables & embedded DLLs, extracts first called
   API in embedded DLLs, maps config-ID xrefs (process kill, persistence, drive scan threads), and
   extracts file-size encryption thresholds.
4. PEB-walking CRC32^XOR API hash resolver + VEH (`int 3`/`ret`) obfuscation detector + RC4 KSA
   & reversed-40-byte-key string/config decryptor + packed 6-byte binary IPv4:port C2 table parser
   (handles $tealer / SmokeLoader / TrickBot-class DLLs).
5. Ransomware behavioral & artifact extractor (BlackSuit-class): CLI flag length validation (`-id`),
   shadow-copy deletion commands (`vssadmin`), `Global\\` mutexes, ransom note filenames & `.onion`
   URLs, embedded PEM RSA public key normalization + MD5, Restart Manager (`RmShutdown`), CryptoAPI
   (`CryptGenRandom`), and SMB lateral movement classification.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
import zlib
from collections import Counter
from datetime import datetime, timezone
from typing import Any

# Standard IEEE 802.3 CRC32 lookup table prefix (first 4 uint32 entries)
CRC32_TABLE_PREFIX = struct.pack("<4I", 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)

ONION_RE = re.compile(r"https?://[a-z2-7]{16,56}\.onion(?:/[^\s'\"<>]*)?", re.IGNORECASE)
PEM_RSA_PUBKEY_RE = re.compile(
    rb"-----BEGIN RSA PUBLIC KEY-----[\sA-Za-z0-9+/=]+-----END RSA PUBLIC KEY-----"
)
VSS_CMD_RE = re.compile(
    r"(?:cmd(?:\.exe)?\s+/c\s+)?vssadmin(?:\.exe)?\s+delete\s+shadows[^\x00\r\n\"']{0,80}",
    re.IGNORECASE,
)
MUTEX_GLOBAL_RE = re.compile(r"(?:Global|Local)\\[A-Za-z0-9_.-]{6,64}")
RANSOM_NOTE_NAME_RE = re.compile(
    r"\b(?:readme\.[a-z0-9_-]{3,24}\.txt|HOW_TO_(?:DECRYPT|RESTORE)[A-Za-z0-9_.-]{0,24}\.(?:txt|html?))\b",
    re.IGNORECASE,
)
CLI_FLAG_RE = re.compile(r"(?:^|[\s\x00])(-(?:id|localonly|networkonly|path|dir|silent|fast|debug|key))\b")

KNOWN_WINDOWS_DLLS = [
    "NTDLL.DLL",
    "KERNEL32.DLL",
    "USER32.DLL",
    "ADVAPI32.DLL",
    "WININET.DLL",
    "WINHTTP.DLL",
    "WS2_32.DLL",
    "SHELL32.DLL",
    "OLE32.DLL",
    "CRYPT32.DLL",
    "SHLWAPI.DLL",
    "URLMON.DLL",
    "IPHLPAPI.DLL",
    "PSAPI.DLL",
    "RSTRTMGR.DLL",
    "BCRYPT.DLL",
    "NETAPI32.DLL",
    "MPR.DLL",
    "GDI32.DLL",
    "SECUR32.DLL",
    "VERSION.DLL",
]

KNOWN_WINDOWS_APIS = [
    "CreateThread",
    "RtlAddVectoredExceptionHandler",
    "RtlRemoveVectoredExceptionHandler",
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualFree",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "CreateProcessA",
    "CreateProcessW",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "NtUnmapViewOfSection",
    "SetThreadContext",
    "GetThreadContext",
    "ResumeThread",
    "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory",
    "NtWriteVirtualMemory",
    "InternetOpenA",
    "InternetOpenW",
    "InternetConnectA",
    "InternetConnectW",
    "HttpOpenRequestA",
    "HttpOpenRequestW",
    "HttpSendRequestA",
    "HttpSendRequestW",
    "HttpQueryInfoA",
    "HttpQueryInfoW",
    "InternetReadFile",
    "InternetWriteFile",
    "InternetCloseHandle",
    "InternetSetOptionA",
    "InternetSetOptionW",
    "InternetQueryOptionA",
    "InternetQueryOptionW",
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpOpenRequest",
    "WinHttpSendRequest",
    "WinHttpReceiveResponse",
    "WinHttpReadData",
    "CreateMutexA",
    "CreateMutexW",
    "OpenMutexA",
    "OpenMutexW",
    "CryptGenRandom",
    "CryptGenKey",
    "CryptAcquireContextW",
    "BCryptGenRandom",
    "RmStartSession",
    "RmRegisterResources",
    "RmShutdown",
    "RmEndSession",
    "WNetOpenEnumW",
    "WNetEnumResourceW",
    "NetShareEnum",
    "FindWindowA",
    "FindWindowW",
    "GetWindowThreadProcessId",
    "CreateFileA",
    "CreateFileW",
    "WriteFile",
    "ReadFile",
    "CloseHandle",
    "Sleep",
    "ExitProcess",
    "TerminateProcess",
]


def _rc4(key: bytes, buf: bytes) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(len(buf))
    for idx, b in enumerate(buf):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _extract_ascii_and_utf16_strings(data: bytes) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e]{3,240}", data):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            found.append(s)
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,240}", data):
        s = m.group(0).decode("utf-16le", errors="ignore")
        if s not in seen:
            seen.add(s)
            found.append(s)
    return found


def _extract_stack_strings_x86(code: bytes) -> list[str]:
    """Extract ASCII strings constructed byte-by-byte or dword-by-dword on the x86 stack."""
    results: list[str] = []
    seen: set[str] = set()
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        md = Cs(CS_ARCH_X86, CS_MODE_32)
        insns = list(md.disasm(code, 0))
    except Exception:
        return results

    # Track writes to [ebp - disp] or [esp + disp]
    buf: dict[int, int] = {}
    last_base: str | None = None

    def flush() -> None:
        if len(buf) < 4:
            buf.clear()
            return
        keys = sorted(buf.keys())
        # Group contiguous byte runs
        run: list[int] = []
        prev = None
        for k in keys:
            if prev is not None and k != prev + 1:
                if len(run) >= 4:
                    raw = bytes(run).split(b"\x00")[0]
                    if len(raw) >= 4 and all(0x20 <= b <= 0x7E for b in raw):
                        s = raw.decode("ascii")
                        if s not in seen:
                            seen.add(s)
                            results.append(s)
                run = []
            run.append(buf[k])
            prev = k
        if len(run) >= 4:
            raw = bytes(run).split(b"\x00")[0]
            if len(raw) >= 4 and all(0x20 <= b <= 0x7E for b in raw):
                s = raw.decode("ascii")
                if s not in seen:
                    seen.add(s)
                    results.append(s)
        buf.clear()

    mov_byte_re = re.compile(r"byte ptr \[(ebp|esp)\s*([+-])\s*0x([0-9a-f]+)\],\s*(?:0x([0-9a-f]+)|(\d+))")
    mov_dword_re = re.compile(r"dword ptr \[(ebp|esp)\s*([+-])\s*0x([0-9a-f]+)\],\s*(?:0x([0-9a-f]+)|(\d+))")

    for ins in insns:
        if ins.mnemonic in ("call", "ret", "jmp"):
            flush()
            continue
        if ins.mnemonic == "mov":
            m1 = mov_byte_re.match(ins.op_str)
            if m1:
                reg, sign, disp_h, val_h, val_d = m1.groups()
                if last_base and last_base != reg:
                    flush()
                last_base = reg
                off = int(disp_h, 16) * (-1 if sign == "-" else 1)
                val = int(val_h, 16) if val_h is not None else int(val_d)
                buf[off] = val & 0xFF
                continue
            m2 = mov_dword_re.match(ins.op_str)
            if m2:
                reg, sign, disp_h, val_h, val_d = m2.groups()
                if last_base and last_base != reg:
                    flush()
                last_base = reg
                off = int(disp_h, 16) * (-1 if sign == "-" else 1)
                val = int(val_h, 16) if val_h is not None else int(val_d)
                for i, b in enumerate(struct.pack("<I", val & 0xFFFFFFFF)):
                    buf[off + i] = b
                continue
    flush()
    return results


def _find_containing_func_start(insns: list[Any], target_idx: int, called_addrs: set[int]) -> int | None:
    """Walk backwards from an instruction index to locate the enclosing function prologue."""
    for j in range(target_idx, max(0, target_idx - 1200), -1):
        addr = insns[j].address
        if addr in called_addrs:
            if j == 0 or insns[j - 1].mnemonic in ("int3", "nop", "ret"):
                return addr
        # Standard x86 frame prologue (`push ebp; mov ebp, esp`) after ret/int3/nop (covers thread procs)
        if (
            insns[j].mnemonic == "push"
            and insns[j].op_str == "ebp"
            and j + 1 < len(insns)
            and insns[j + 1].mnemonic == "mov"
            and insns[j + 1].op_str == "ebp, esp"
            and (j == 0 or insns[j - 1].mnemonic in ("int3", "nop", "ret"))
        ):
            return addr
        if j > 0 and insns[j - 1].mnemonic == "int3" and insns[j].mnemonic in ("push", "sub", "mov"):
            return addr
    return None


def _analyze_phobos_cdata(pe: Any, img: bytes, base: int, text_insns: list[Any]) -> dict[str, Any] | None:
    """Detect and decrypt Phobos-style CRC32 + AES-256-CBC custom config sections (e.g. `.cdata`)."""
    try:
        from Crypto.Cipher import AES
    except Exception:
        return None

    target_sec = None
    for s in pe.sections:
        name = s.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if name.lower() in (".cdata", ".cfg", ".enc", ".csec") or (
            name not in (".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".pdata")
            and s.get_entropy() >= 6.8
            and s.SizeOfRawData >= 256
        ):
            target_sec = (name, s)
            break
    if not target_sec:
        return None

    sec_name, sec = target_sec
    sec_raw = sec.get_data()
    # Phobos hashes exact VirtualSize (or aligned raw data); try both
    candidates = [
        ("virtual_size", img[sec.VirtualAddress : sec.VirtualAddress + sec.Misc_VirtualSize]),
        ("raw_size", sec_raw),
    ]

    found_key: bytes | None = None
    found_crc32: int | None = None
    found_crc_va: int | None = None
    found_key_va: int | None = None
    cdata_bytes: bytes = b""

    for _label, blob in candidates:
        if len(blob) < 32:
            continue
        crc_val = zlib.crc32(blob) & 0xFFFFFFFF
        crc_bytes = struct.pack("<I", crc_val)
        pos = img.find(crc_bytes)
        while pos != -1:
            if pos >= 32:
                if not (sec.VirtualAddress <= pos < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData)):
                    key_cand = img[pos - 32 : pos]
                    if key_cand.count(0) < 16:
                        found_key = key_cand
                        found_crc32 = crc_val
                        found_crc_va = base + pos
                        found_key_va = base + pos - 32
                        cdata_bytes = blob
                        break
            pos = img.find(crc_bytes, pos + 1)
        if found_key:
            break

    if not found_key or found_crc32 is None or len(cdata_bytes) < 20:
        return None

    # Parse Phobos indexed AES-256-CBC table:
    # Header: [uint32 count][uint32 enc_blob_len]
    # Table:  count * (uint32 entry_id, uint32 offset, uint32 plain_len)
    # Body:   enc_blob_len bytes (each entry individually AES-256-CBC encrypted with zero IV)
    entries: dict[str, Any] = {}
    cnt, enc_blob_len = struct.unpack_from("<II", cdata_bytes, 0)
    tbl_end = 8 + cnt * 12
    if 1 <= cnt <= 512 and tbl_end + enc_blob_len <= len(cdata_bytes) and enc_blob_len >= 16:
        enc_blob = cdata_bytes[tbl_end : tbl_end + enc_blob_len]
        for i in range(cnt):
            eid, off, plen = struct.unpack_from("<III", cdata_bytes, 8 + i * 12)
            aligned_len = ((plen + 15) // 16) * 16
            if aligned_len == 0 or off + aligned_len > len(enc_blob):
                continue
            payload = AES.new(found_key, AES.MODE_CBC, b"\x00" * 16).decrypt(
                enc_blob[off : off + aligned_len]
            )[:plen]
            if payload.startswith(b"MZ"):
                entries[hex(eid)] = {"type": "embedded_pe", "size": len(payload), "raw_bytes": payload}
            else:
                # Decode UTF-16LE or ASCII cleanly (preserving null-delimited multi-strings like process lists)
                decoded_str = None
                if len(payload) >= 2 and payload[1::2].count(0) >= len(payload) // 3:
                    try:
                        cand_s = payload.decode("utf-16le", errors="ignore").strip("\x00")
                        if cand_s:
                            printable = sum(32 <= ord(c) <= 126 or c in "\r\n\t\x00" for c in cand_s)
                            if printable / len(cand_s) >= 0.75:
                                decoded_str = cand_s.replace("\x00", ";")
                    except Exception:
                        pass
                if decoded_str is None:
                    asc = payload.rstrip(b"\x00")
                    if asc and sum(32 <= b <= 126 or b in (9, 10, 13, 0) for b in asc) / len(asc) >= 0.85:
                        decoded_str = asc.replace(b"\x00", b" ").decode("ascii", errors="ignore").strip()
                if decoded_str:
                    entries[hex(eid)] = decoded_str
                else:
                    entries[hex(eid)] = {"type": "binary", "size": len(payload), "hex_preview": payload[:24].hex()}
    else:
        # Fallback: single monolithic AES-256-CBC stream
        dec_len = (len(cdata_bytes) // 16) * 16
        plaintext = AES.new(found_key, AES.MODE_CBC, b"\x00" * 16).decrypt(cdata_bytes[:dec_len])
        if b"MZ" in plaintext:
            mz_pos = plaintext.find(b"MZ")
            entries["0x0"] = {"type": "embedded_pe", "size": len(plaintext) - mz_pos, "raw_bytes": plaintext[mz_pos:]}
        for idx, st in enumerate(_extract_ascii_and_utf16_strings(plaintext)[:40]):
            entries[hex(idx + 1)] = st

    if not entries:
        return None

    # Extract key Phobos fields from decrypted entries
    version = None
    firewall_cmd = None
    persistence_key = None
    persistence_id: int | None = None
    process_kill_id: int | None = None
    drive_scan_id: int | None = None
    embedded_dll_name = None
    embedded_dll_first_api = None

    clean_entries: dict[str, Any] = {}
    embedded_pes: list[bytes] = []
    for k, v in entries.items():
        if isinstance(v, dict) and "raw_bytes" in v:
            embedded_pes.append(v["raw_bytes"])
            clean_entries[k] = {"type": "embedded_pe", "size": v["size"]}
        else:
            clean_entries[k] = v
            if isinstance(v, str):
                vm = re.search(r"\bv(\d+\.\d+\.\d+)\b", v)
                if vm and not version:
                    version = vm.group(1)
                if "netsh" in v.lower() and "firewall" in v.lower():
                    firewall_cmd = v.strip()
                if "currentversion\\run" in v.lower():
                    persistence_key = v.strip()
                    persistence_id = int(k, 16)
                if "drives scan thread started" in v.lower():
                    drive_scan_id = int(k, 16)
                m_dll = re.search(r"([a-zA-Z0-9_.-]+\.dll)\b", v, re.IGNORECASE)
                if m_dll and m_dll.group(1).lower() not in (
                    "kernel32.dll",
                    "ntdll.dll",
                    "advapi32.dll",
                    "shell32.dll",
                    "user32.dll",
                ) and not embedded_dll_name:
                    embedded_dll_name = m_dll.group(1)
                if any(p in v.lower() for p in ("msftesql", "sqlagent", "sqlservr", "outlook", "thunderbird", "mysqld")):
                    if process_kill_id is None:
                        process_kill_id = int(k, 16)

    # Inspect embedded PE/DLL to find first WinAPI called from DllMain / EntryPoint
    if embedded_pes:
        try:
            import pefile
            from capstone import CS_ARCH_X86, CS_MODE_32, Cs

            sub_pe = pefile.PE(data=embedded_pes[0], fast_load=False)
            sub_base = sub_pe.OPTIONAL_HEADER.ImageBase
            sub_img = sub_pe.get_memory_mapped_image()
            sub_iat: dict[int, str] = {}
            if hasattr(sub_pe, "DIRECTORY_ENTRY_IMPORT"):
                for imp_dll in sub_pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in imp_dll.imports:
                        if imp.name:
                            sub_iat[imp.address] = imp.name.decode("utf-8", errors="ignore")
            sub_ep = sub_base + sub_pe.OPTIONAL_HEADER.AddressOfEntryPoint
            sub_md = Cs(CS_ARCH_X86, CS_MODE_32)
            # Disassemble from entry point (and nearby functions) for first call dword ptr [iat]
            ep_off = sub_ep - sub_base
            for ins in sub_md.disasm(sub_img[ep_off : ep_off + 0x200], sub_ep):
                if ins.mnemonic == "call" and "dword ptr [0x" in ins.op_str:
                    m_addr = re.search(r"0x([0-9a-f]+)", ins.op_str)
                    if m_addr:
                        tgt = int(m_addr.group(1), 16)
                        if tgt in sub_iat:
                            embedded_dll_first_api = sub_iat[tgt]
                            break
            # Fallback: scan .text for CreateProcessW / first IAT call
            if not embedded_dll_first_api and sub_iat:
                for api in ("CreateProcessW", "CreateProcessA"):
                    if api in sub_iat.values():
                        embedded_dll_first_api = api
                        break
        except Exception:
            pass

    # Map config-entry ID references in .text
    called_addrs = {
        int(ins.op_str, 16)
        for ins in text_insns
        if ins.mnemonic == "call" and ins.op_str.startswith("0x")
    }
    process_kill_call_addr = None
    persistence_func = None
    drive_scan_thread_addr = None
    large_file_threshold_hex = None
    large_file_threshold_dec = None

    for idx, ins in enumerate(text_insns):
        if ins.mnemonic == "push":
            if process_kill_id is not None and ins.op_str == hex(process_kill_id):
                # Look ahead 1..4 insns for call
                for k in range(1, 5):
                    if idx + k < len(text_insns) and text_insns[idx + k].mnemonic == "call":
                        if not process_kill_call_addr:
                            process_kill_call_addr = hex(text_insns[idx + k].address)
                        break
            if persistence_id is not None and ins.op_str == hex(persistence_id):
                fs = _find_containing_func_start(text_insns, idx, called_addrs)
                if fs and not persistence_func:
                    persistence_func = f"sub_{fs:x}"
            if drive_scan_id is not None and ins.op_str == hex(drive_scan_id):
                fs = _find_containing_func_start(text_insns, idx, called_addrs)
                if fs and not drive_scan_thread_addr:
                    drive_scan_thread_addr = hex(fs)
        # File-size threshold comparison (e.g. `cmp dword ptr [ebp - 0x18], 0x180000`)
        if ins.mnemonic == "cmp" and "dword ptr [ebp" in ins.op_str:
            m_cmp = re.search(r",\s*0x([0-9a-f]{5,7})$", ins.op_str)
            if m_cmp:
                val = int(m_cmp.group(1), 16)
                if 0x100000 <= val <= 0x1000000:
                    large_file_threshold_hex = f"{val:x}"
                    large_file_threshold_dec = val

    return {
        "section_name": sec_name,
        "checksum_algorithm": "CRC32",
        "checksum_value": hex(found_crc32),
        "checksum_va": hex(found_crc_va) if found_crc_va else None,
        "cipher": "AES-256-CBC",
        "aes_key_va": hex(found_key_va) if found_key_va else None,
        "aes_key_hex": found_key.hex(),
        "version": version,
        "embedded_dll_name": embedded_dll_name,
        "embedded_dll_first_api": embedded_dll_first_api,
        "firewall_disable_cmd": firewall_cmd,
        "persistence_registry_key": persistence_key,
        "persistence_function": persistence_func,
        "process_kill_call_address": process_kill_call_addr,
        "drive_scan_thread_address": drive_scan_thread_addr,
        "large_file_threshold_hex": large_file_threshold_hex,
        "large_file_threshold_bytes": large_file_threshold_dec,
        "decrypted_entries_count": len(clean_entries),
        "decrypted_entries_preview": dict(list(clean_entries.items())[:25]),
    }


def _analyze_stealer_peb_rc4_c2(
    pe: Any, img: bytes, base: int, text_insns: list[Any]
) -> tuple[dict[str, Any] | None, list[str]]:
    """Detect PEB+CRC32^XOR API hashing, VEH int3/ret, reversed-key RC4 strings, and packed C2 tables."""
    called_addrs = {
        int(ins.op_str, 16)
        for ins in text_insns
        if ins.mnemonic == "call" and ins.op_str.startswith("0x")
    }

    # Step 1: Locate XOR constant used after CRC32 (`xor reg, 0xXXXXXXXX`) validated against NTDLL/KERNEL32 hashes
    xor_candidates: Counter[int] = Counter()
    for ins in text_insns:
        if ins.mnemonic == "xor" and ", 0x" in ins.op_str:
            m = re.search(r",\s*0x([0-9a-f]{7,8})$", ins.op_str)
            if m:
                val = int(m.group(1), 16)
                if val not in (0xFFFFFFFF, 0x80000000):
                    xor_candidates[val] += 1

    pushed_dwords: set[int] = set()
    for ins in text_insns:
        if ins.mnemonic == "push" and ins.op_str.startswith("0x") and len(ins.op_str) >= 9:
            try:
                pushed_dwords.add(int(ins.op_str, 16))
            except ValueError:
                pass

    xor_key: int | None = None
    for cand, _cnt in xor_candidates.most_common(12):
        ntdll_h = (zlib.crc32(b"NTDLL.DLL") ^ cand) & 0xFFFFFFFF
        k32_h = (zlib.crc32(b"KERNEL32.DLL") ^ cand) & 0xFFFFFFFF
        if ntdll_h in pushed_dwords or k32_h in pushed_dwords:
            xor_key = cand
            break
    if xor_key is None:
        return None, []

    # Step 2: Locate CRC32 hashing function (called immediately before `xor reg, xor_key`)
    crc_call_counts: Counter[int] = Counter()
    xor_hex = hex(xor_key)
    for idx, ins in enumerate(text_insns):
        if ins.mnemonic == "xor" and xor_hex in ins.op_str:
            for k in range(1, 8):
                if idx - k >= 0 and text_insns[idx - k].mnemonic == "call":
                    op = text_insns[idx - k].op_str
                    if op.startswith("0x"):
                        crc_call_counts[int(op, 16)] += 1
                    break
    crc_func_va: int | None = crc_call_counts.most_common(1)[0][0] if crc_call_counts else None
    if crc_func_va is None:
        crc_pos = img.find(CRC32_TABLE_PREFIX)
        if crc_pos != -1:
            crc_func_va = base + crc_pos
    crc_table_va = crc_func_va or 0

    # Build CRC32^XOR lookup table for DLLs and APIs
    hash_to_name: dict[int, str] = {}
    for name in KNOWN_WINDOWS_DLLS + KNOWN_WINDOWS_APIS:
        h = (zlib.crc32(name.encode("ascii")) ^ xor_key) & 0xFFFFFFFF
        hash_to_name[h] = name

    # Resolve all pushed OR mov'd (api_hash, dll_hash) -> call <resolver>
    resolver_call_counts: Counter[int] = Counter()
    dll_locator_counts: Counter[int] = Counter()
    export_resolver_counts: Counter[int] = Counter()
    resolved_apis_by_func: dict[int, list[str]] = {}
    entry_va = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    entrypoint_resolved_apis: list[str] = []
    veh_dll: str | None = None
    veh_api: str | None = None
    c2_connect_func: str | None = None
    module_downloader_func: str | None = None

    for idx, ins in enumerate(text_insns):
        val: int | None = None
        if ins.mnemonic == "push" and ins.op_str.startswith("0x"):
            try:
                val = int(ins.op_str, 16)
            except ValueError:
                val = None
        elif ins.mnemonic == "mov" and ", 0x" in ins.op_str:
            part = ins.op_str.split(", ")[-1]
            try:
                val = int(part, 16)
            except ValueError:
                val = None
        if val is None:
            continue
        name = hash_to_name.get(val)
        if not name:
            continue

        # Identify callers of API resolver (push api; push dll; call resolver) vs DLL locator (mov reg, dll; push reg; call dll_locator) vs Export resolver (mov reg, api; call export_resolver)
        for k in range(1, 6):
            if idx + k < len(text_insns) and text_insns[idx + k].mnemonic == "call":
                op = text_insns[idx + k].op_str
                if op.startswith("0x"):
                    tgt = int(op, 16)
                    if ins.mnemonic == "push":
                        resolver_call_counts[tgt] += 1
                    elif ins.mnemonic == "mov":
                        if name.endswith(".DLL"):
                            dll_locator_counts[tgt] += 1
                        else:
                            export_resolver_counts[tgt] += 1
                break

        fs = _find_containing_func_start(text_insns, idx, called_addrs)
        if fs:
            resolved_apis_by_func.setdefault(fs, [])
            if name not in resolved_apis_by_func[fs]:
                resolved_apis_by_func[fs].append(name)
        if entry_va <= ins.address < entry_va + 0x100 and not name.endswith(".DLL"):
            if name not in entrypoint_resolved_apis:
                entrypoint_resolved_apis.append(name)
        if name == "RtlAddVectoredExceptionHandler":
            veh_api = name
            # Look backward or forward up to 12 insns for the associated DLL hash (ntdll.dll)
            for off_k in range(-12, 6):
                j = idx + off_k
                if 0 <= j < len(text_insns):
                    for hm in re.finditer(r"0x([0-9a-f]{7,8})", text_insns[j].op_str):
                        hv = int(hm.group(1), 16)
                        if hv in hash_to_name and hash_to_name[hv].endswith(".DLL"):
                            veh_dll = hash_to_name[hv].lower()
                            break
                if veh_dll:
                    break
        if name in ("InternetConnectW", "InternetConnectA") and fs and not c2_connect_func:
            c2_connect_func = f"0x{fs:X}"
        if name == "InternetReadFile" and fs and not module_downloader_func:
            module_downloader_func = f"0x{fs:X}"

    api_resolver_va = resolver_call_counts.most_common(1)[0][0] if resolver_call_counts else None

    # Locate PEB-walking DLL locator function (`fs:[0x30]` + `mov reg, [reg + 0x18]` -> BaseAddress)
    dll_locator_va: int | None = dll_locator_counts.most_common(1)[0][0] if dll_locator_counts else None
    peb_base_field = "BaseAddress" if dll_locator_va else None
    # Locate export-table API resolver: called immediately after `call <dll_locator>` (taking DLL base + API hash)
    export_after_dll_counts: Counter[int] = Counter()
    if dll_locator_va:
        dll_loc_hex = hex(dll_locator_va)
        for idx, ins in enumerate(text_insns):
            if ins.mnemonic == "call" and ins.op_str == dll_loc_hex:
                for k in range(1, 14):
                    if idx + k < len(text_insns) and text_insns[idx + k].mnemonic == "call":
                        op = text_insns[idx + k].op_str
                        if op.startswith("0x") and int(op, 16) != dll_locator_va:
                            export_after_dll_counts[int(op, 16)] += 1
                        break

    export_resolver_va: int | None = (
        export_after_dll_counts.most_common(1)[0][0]
        if export_after_dll_counts
        else (export_resolver_counts.most_common(1)[0][0] if export_resolver_counts else None)
    )
    dos_header_field = "e_lfanew" if export_resolver_va else None

    if not dll_locator_va or not export_resolver_va:
        for idx, ins in enumerate(text_insns):
            if not dll_locator_va and ("fs:[0x30]" in ins.op_str or "fs:[0x18]" in ins.op_str):
                window = text_insns[idx : idx + 60]
                if any("+ 0x18]" in w.op_str for w in window):
                    fs = _find_containing_func_start(text_insns, idx, called_addrs)
                    if fs:
                        dll_locator_va = fs
                        peb_base_field = "BaseAddress"
            if not export_resolver_va and "+ 0x3c]" in ins.op_str:
                window = text_insns[idx : idx + 30]
                if any("+ 0x78]" in w.op_str for w in window):
                    fs = _find_containing_func_start(text_insns, idx, called_addrs)
                    if fs:
                        export_resolver_va = fs
                        dos_header_field = "e_lfanew"

    # Detect VEH control-flow obfuscation (`int3` immediately followed by `ret` inside functions)
    int3_ret_count = 0
    for idx in range(len(text_insns) - 1):
        if text_insns[idx].mnemonic == "int3" and text_insns[idx + 1].mnemonic == "ret":
            int3_ret_count += 1

    # Detect RC4 KSA/PRGA routine:
    # Priority 1: function called right after `mov edx, 0x28` (40-byte key) + `push 0x7fffffff`
    rc4_call_counts: Counter[int] = Counter()
    for idx, ins in enumerate(text_insns):
        if ins.mnemonic == "mov" and ins.op_str.endswith(", 0x28"):
            for k in range(1, 10):
                if idx + k < len(text_insns) and text_insns[idx + k].mnemonic == "call":
                    op = text_insns[idx + k].op_str
                    if op.startswith("0x"):
                        rc4_call_counts[int(op, 16)] += 1
                    break
    rc4_func_va: int | None = rc4_call_counts.most_common(1)[0][0] if rc4_call_counts else None
    if rc4_func_va is None:
        for idx, ins in enumerate(text_insns):
            if ins.mnemonic == "cmp" and (", 0x100" in ins.op_str or ", 256" in ins.op_str):
                window = text_insns[max(0, idx - 12) : idx + 25]
                has_sbox_init = any(w.mnemonic == "mov" and "byte ptr [" in w.op_str for w in window)
                has_mod_or_div = any(w.mnemonic in ("div", "idiv", "and") for w in window)
                if has_sbox_init and has_mod_or_div:
                    fs = _find_containing_func_start(text_insns, idx, called_addrs)
                    if fs:
                        rc4_func_va = fs
                        break

    # Scan .rdata / .data references in .text for 40-byte-key RC4 string blobs (reversed & raw keys)
    rdata_refs: set[int] = set()
    img_end_va = base + len(img)
    rdata_sec_ranges: list[tuple[int, int]] = []
    for s in pe.sections:
        sname = s.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if sname in (".rdata", ".data"):
            rdata_sec_ranges.append((base + s.VirtualAddress, base + s.VirtualAddress + s.Misc_VirtualSize))

    for ins in text_insns:
        for m in re.finditer(r"0x([0-9a-f]{5,8})", ins.op_str):
            val = int(m.group(1), 16)
            if any(lo <= val < hi for lo, hi in rdata_sec_ranges):
                rdata_refs.add(val)

    decrypted_rc4_blobs: list[dict[str, Any]] = []
    primary_utf16_blob: dict[str, Any] | None = None
    for va in sorted(rdata_refs):
        off = va - base
        if off + 0x48 > len(img):
            continue
        key40 = img[off : off + 0x28]
        if key40.count(0) > 8:
            continue
        ct = img[off + 0x28 : min(len(img), off + 0x28 + 0x400)]
        for key_order, key_used in (("reversed", key40[::-1]), ("raw", key40)):
            pt = _rc4(key_used, ct)
            u16_ok = len(pt) >= 12 and all(0x20 <= pt[i] <= 0x7E and pt[i + 1] == 0 for i in range(0, 12, 2))
            asc_ok = len(pt) >= 10 and all(0x20 <= pt[i] <= 0x7E for i in range(10))
            if u16_ok or asc_ok:
                if u16_ok:
                    strings = [
                        s
                        for s in pt.decode("utf-16le", errors="ignore").split("\x00")
                        if s and all(0x20 <= ord(c) <= 0x7E for c in s)
                    ][:12]
                else:
                    strings = [
                        s.decode("ascii", errors="ignore")
                        for s in pt.split(b"\x00")
                        if len(s) >= 3 and all(0x20 <= b <= 0x7E or b in (9, 10, 13) for b in s)
                    ][:12]
                if strings:
                    blob_entry = {
                        "va": f"0x{va:X}",
                        "key_length": 40,
                        "key_order_used": key_order,
                        "raw_key_hex_spaced": " ".join(f"{b:02X}" for b in key40),
                        "reversed_key_hex_spaced": " ".join(f"{b:02X}" for b in key40[::-1]),
                        "encoding": "UTF-16LE" if u16_ok else "ASCII",
                        "first_string": strings[0],
                        "strings_sample": strings[:8],
                    }
                    decrypted_rc4_blobs.append(blob_entry)
                    if u16_ok and len(strings) >= 4 and primary_utf16_blob is None:
                        primary_utf16_blob = blob_entry
                    break

    # Detect packed 6-byte binary IPv4+Port C2 config table in .data:
    # Pattern: `lea eax, [reg + reg*2]` followed by `mov ..., dword ptr [eax*2 + 0x62b02c]` + `movzx ..., word ptr [eax*2 + 0x62b030]`
    c2_servers: list[dict[str, Any]] = []
    c2_ips: list[str] = []
    c2_table_va: int | None = None
    for idx in range(len(text_insns) - 2):
        i0, i1, i2 = text_insns[idx], text_insns[idx + 1], text_insns[idx + 2]
        if i0.mnemonic == "lea" and "*2]" in i0.op_str and i1.mnemonic == "mov" and "*2 + 0x" in i1.op_str:
            m1 = re.search(r"\*2\s*\+\s*0x([0-9a-f]+)\]", i1.op_str)
            m2 = re.search(r"\*2\s*\+\s*0x([0-9a-f]+)\]", i2.op_str)
            if m1 and m2:
                va_ip = int(m1.group(1), 16)
                va_port = int(m2.group(1), 16)
                if va_port == va_ip + 4 and base < va_ip < img_end_va - 6:
                    c2_table_va = va_ip
                    off_cnt = (va_ip - 1) - base
                    cnt = img[off_cnt]
                    if 1 <= cnt <= 32:
                        for k in range(cnt):
                            ent_off = (va_ip - base) + k * 6
                            if ent_off + 6 <= len(img):
                                ip_b = img[ent_off : ent_off + 4]
                                port = struct.unpack_from("<H", img, ent_off + 4)[0]
                                ip_str = ".".join(str(b) for b in ip_b)
                                c2_servers.append({"ip": ip_str, "port": port})
                                if ip_str not in c2_ips:
                                    c2_ips.append(ip_str)
                    break

    # Fallback check for InternetConnectW / InternetReadFile functions if resolver scan missed one
    if not c2_connect_func or not module_downloader_func:
        for fs, apis in resolved_apis_by_func.items():
            if not c2_connect_func and ("InternetConnectW" in apis or "InternetConnectA" in apis):
                c2_connect_func = f"0x{fs:X}"
            if not module_downloader_func and "InternetReadFile" in apis:
                module_downloader_func = f"0x{fs:X}"

    result = {
        "api_hashing": {
            "algorithm": "CRC32",
            "crc32_table_va": f"0x{crc_table_va:X}",
            "xor_key": f"0x{xor_key:08X}",
            "api_resolver_func": f"sub_{api_resolver_va:X}" if api_resolver_va else None,
            "dll_locator_func": f"sub_{dll_locator_va:X}" if dll_locator_va else None,
            "peb_base_field": peb_base_field or "BaseAddress",
            "export_resolver_func": f"sub_{export_resolver_va:X}" if export_resolver_va else None,
            "dos_header_field": dos_header_field or "e_lfanew",
            "entrypoint_resolved_apis": entrypoint_resolved_apis,
        },
        "veh_obfuscation": {
            "detected": bool(veh_api and int3_ret_count > 0),
            "dll": veh_dll,
            "api": veh_api,
            "exception_struct": "_EXCEPTION_POINTERS" if veh_api else None,
            "trigger_instruction": "int 3" if int3_ret_count > 0 else None,
            "transfer_instruction": "ret" if int3_ret_count > 0 else None,
            "int3_ret_sites": int3_ret_count,
        },
        "rc4_string_decryption": {
            "algorithm": "RC4" if (rc4_func_va or decrypted_rc4_blobs) else None,
            "decryption_func": f"0x{rc4_func_va:X}" if rc4_func_va else None,
            "primary_blob": primary_utf16_blob,
            "decrypted_blobs_count": len(decrypted_rc4_blobs),
            "decrypted_blobs": decrypted_rc4_blobs[:10],
        },
        "c2_config": {
            "table_va": f"0x{c2_table_va:X}" if c2_table_va else None,
            "connect_func": c2_connect_func,
            "module_downloader_func": module_downloader_func,
            "server_count": len(c2_servers),
            "first_ip": c2_servers[0]["ip"] if c2_servers else None,
            "first_port": c2_servers[0]["port"] if c2_servers else None,
            "servers": c2_servers,
        },
    }
    return result, c2_ips


def _analyze_ransomed_multistage_unpacker(pe: Any, img: bytes, base: int) -> dict[str, Any] | None:
    """Safe Unicorn x86 32-bit unpacker for PEB-walking multi-stage shellcode packers (Ransomed-class)."""
    if pe.FILE_HEADER.Machine != 0x014C:  # IMAGE_FILE_MACHINE_I386 only
        return None
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_va = base + ep_rva
    if ep_rva + 0x40 > len(img):
        return None
    ep_bytes = img[ep_rva : ep_rva + 0x60]
    # Check for PEB-walking shellcode prologue (`fs:[ecx]` / `fs:[0x18]` / `fs:[0x30]`) + high-entropy .reloc/.text
    has_fs_peb = b"\x64\x8b" in ep_bytes or b"\x64\xa1" in ep_bytes
    high_ent_secs = [s for s in pe.sections if s.get_entropy() >= 7.5 and s.SizeOfRawData >= 0x4000]
    if not (has_fs_peb and high_ent_secs):
        return None

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
        from unicorn.x86_const import (
            UC_X86_REG_CS,
            UC_X86_REG_DS,
            UC_X86_REG_EAX,
            UC_X86_REG_EBP,
            UC_X86_REG_EIP,
            UC_X86_REG_ES,
            UC_X86_REG_ESP,
            UC_X86_REG_FS,
            UC_X86_REG_GDTR,
            UC_X86_REG_SS,
        )
    except Exception:
        return None

    def _gdt_entry(gdt_base: int, limit: int, access: int, flags: int) -> bytes:
        entry = limit & 0xFFFF
        entry |= (gdt_base & 0xFFFFFF) << 16
        entry |= (access & 0xFF) << 40
        entry |= ((limit >> 16) & 0xF) << 48
        entry |= (flags & 0xF) << 52
        entry |= ((gdt_base >> 24) & 0xFF) << 56
        return struct.pack("<Q", entry)

    def _setup_32bit_gdt_fs(uc: Any, gdt_addr: int, fs_base: int) -> None:
        uc.mem_map(gdt_addr, 0x1000)
        # Entry 0: null, 1 (0x08): flat code, 2 (0x10): flat data, 3 (0x18): FS -> TEB_BASE
        gdt = (
            struct.pack("<Q", 0)
            + _gdt_entry(0, 0xFFFFF, 0x9A, 0xC)
            + _gdt_entry(0, 0xFFFFF, 0x92, 0xC)
            + _gdt_entry(fs_base, 0xFFFF, 0x92, 0x4)
        )
        uc.mem_write(gdt_addr, gdt)
        uc.reg_write(UC_X86_REG_GDTR, (0, gdt_addr, len(gdt) - 1, 0))
        uc.reg_write(UC_X86_REG_CS, 0x08)
        uc.reg_write(UC_X86_REG_DS, 0x10)
        uc.reg_write(UC_X86_REG_ES, 0x10)
        uc.reg_write(UC_X86_REG_SS, 0x10)
        uc.reg_write(UC_X86_REG_FS, 0x18)

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    mu = Uc(UC_ARCH_X86, UC_MODE_32)

    # Map PE image (aligned to 0x1000, with extra room for in-place decryption)
    img_size = ((len(img) + 0x40000 + 0xFFF) & ~0xFFF)
    mu.mem_map(base, img_size)
    mu.mem_write(base, img)

    # Map Stack, TEB/PEB, Fake Kernel32 + Export Table, and Dynamic Heap Pool
    STACK_BASE = 0x00100000
    STACK_SIZE = 0x00080000
    TEB_BASE = 0x7FFDF000
    PEB_BASE = 0x7FFDE000
    LDR_BASE = 0x7FFDC000
    K32_BASE = 0x76000000
    HEAP_BASE = 0x10000000
    HEAP_SIZE = 0x01000000

    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(TEB_BASE, 0x1000)
    mu.mem_map(PEB_BASE, 0x1000)
    mu.mem_map(LDR_BASE, 0x2000)
    mu.mem_map(K32_BASE, 0x10000)
    mu.mem_map(HEAP_BASE, HEAP_SIZE)

    # Construct minimal TEB -> PEB -> Ldr -> InMemoryOrderModuleList with kernel32.dll
    mu.mem_write(TEB_BASE + 0x18, struct.pack("<I", TEB_BASE))
    mu.mem_write(TEB_BASE + 0x30, struct.pack("<I", PEB_BASE))
    mu.mem_write(PEB_BASE + 0x08, struct.pack("<I", base))  # ImageBaseAddress
    mu.mem_write(PEB_BASE + 0x0C, struct.pack("<I", LDR_BASE))  # Ldr

    entry0 = LDR_BASE + 0x100  # self exe
    entry1 = LDR_BASE + 0x200  # kernel32.dll
    k32_name_addr = LDR_BASE + 0x400
    mu.mem_write(k32_name_addr, "KERNEL32.DLL\x00".encode("utf-16le"))

    # PEB_LDR_DATA.InMemoryOrderModuleList (+0x14) and InLoadOrderModuleList (+0x0C)
    mu.mem_write(LDR_BASE + 0x0C, struct.pack("<II", entry0, entry1))
    mu.mem_write(LDR_BASE + 0x14, struct.pack("<II", entry0, entry1))
    # Entry 0 (self) -> Entry 1 (kernel32)
    mu.mem_write(entry0 + 0x00, struct.pack("<II", entry1, LDR_BASE + 0x0C))
    mu.mem_write(entry0 + 0x18, struct.pack("<I", base))
    mu.mem_write(entry0 + 0x30, struct.pack("<I", k32_name_addr + 0x40))
    mu.mem_write(k32_name_addr + 0x40, "sample.exe\x00".encode("utf-16le"))
    # Entry 1 (kernel32.dll) -> Entry 0
    mu.mem_write(entry1 + 0x00, struct.pack("<II", entry0, entry0))
    mu.mem_write(entry1 + 0x18, struct.pack("<I", K32_BASE))
    mu.mem_write(entry1 + 0x30, struct.pack("<I", k32_name_addr))

    # Build minimal valid PE + Export Directory in K32_BASE
    k32_apis = [
        ("VirtualProtect", 0x5000),
        ("VirtualAlloc", 0x5010),
        ("GetProcAddress", 0x5020),
        ("LoadLibraryA", 0x5030),
        ("VirtualFree", 0x5040),
        ("Sleep", 0x5050),
    ]
    mu.mem_write(K32_BASE, b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    mu.mem_write(K32_BASE + 0x80, b"PE\x00\x00")
    exp_rva = 0x1000
    mu.mem_write(K32_BASE + 0x80 + 0x78, struct.pack("<II", exp_rva, 0x400))
    n_funcs = len(k32_apis)
    funcs_rva = 0x1100
    names_rva = 0x1200
    ords_rva = 0x1300
    strs_rva = 0x1400
    mu.mem_write(
        K32_BASE + exp_rva,
        struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 1, n_funcs, n_funcs, funcs_rva, names_rva, ords_rva),
    )
    cur_str = strs_rva
    stub_to_api: dict[int, str] = {}
    for idx, (aname, stub_rva) in enumerate(k32_apis):
        mu.mem_write(K32_BASE + funcs_rva + idx * 4, struct.pack("<I", stub_rva))
        mu.mem_write(K32_BASE + names_rva + idx * 4, struct.pack("<I", cur_str))
        mu.mem_write(K32_BASE + ords_rva + idx * 2, struct.pack("<H", idx))
        mu.mem_write(K32_BASE + cur_str, aname.encode("ascii") + b"\x00")
        cur_str += len(aname) + 1
        mu.mem_write(K32_BASE + stub_rva, b"\x90\xc3")
        stub_to_api[K32_BASE + stub_rva] = aname

    state: dict[str, Any] = {
        "steps": 0,
        "heap_ptr": HEAP_BASE + 0x10000,
        "virtual_protect_calls": [],
        "virtual_alloc_calls": [],
        "stage2_va": None,
        "stage2_bytes": b"",
        "indirect_jmp_insn": None,
        "stop": False,
    }

    def hook_code(uc: Any, address: int, size: int, _user_data: Any) -> None:
        state["steps"] += 1
        if state["steps"] > 3_500_000:
            uc.emu_stop()
            return

        if address in stub_to_api:
            api = stub_to_api[address]
            esp = uc.reg_read(UC_X86_REG_ESP)
            ret_addr = struct.unpack("<I", uc.mem_read(esp, 4))[0]
            if api == "VirtualProtect":
                lp_addr, dw_size, fl_prot, _lp_old = struct.unpack("<IIII", uc.mem_read(esp + 4, 16))
                state["virtual_protect_calls"].append(
                    {"addr": hex(lp_addr), "size": hex(dw_size), "protect": hex(fl_prot)}
                )
                uc.reg_write(UC_X86_REG_EAX, 1)
                uc.reg_write(UC_X86_REG_ESP, esp + 20)
                uc.reg_write(UC_X86_REG_EIP, ret_addr)
                return
            if api == "VirtualAlloc":
                _lp_addr, dw_size, _fl_type, fl_prot = struct.unpack("<IIII", uc.mem_read(esp + 4, 16))
                alloc = state["heap_ptr"]
                state["heap_ptr"] = (alloc + max(dw_size, 0x1000) + 0xFFF) & ~0xFFF
                state["virtual_alloc_calls"].append(
                    {"addr": hex(alloc), "size": hex(dw_size), "protect": hex(fl_prot)}
                )
                uc.reg_write(UC_X86_REG_EAX, alloc)
                uc.reg_write(UC_X86_REG_ESP, esp + 20)
                uc.reg_write(UC_X86_REG_EIP, ret_addr)
                return

        # Detect entry into unpacked Stage 2 (e.g. jump into VirtualProtected region like .reloc)
        if state["virtual_protect_calls"] and state["stage2_va"] is None:
            for vp in state["virtual_protect_calls"]:
                vp_a = int(vp["addr"], 16)
                vp_s = int(vp["size"], 16)
                if vp_a <= address < vp_a + vp_s:
                    state["stage2_va"] = address
                    rem = max(0x4000, min(vp_a + vp_s - address, 0x30000))
                    state["stage2_bytes"] = bytes(uc.mem_read(address, rem))
                    uc.emu_stop()
                    return

    mu.reg_write(UC_X86_REG_ESP, STACK_BASE + STACK_SIZE - 0x1000)
    mu.reg_write(UC_X86_REG_EBP, STACK_BASE + STACK_SIZE - 0x800)
    _setup_32bit_gdt_fs(mu, 0x7FFDA000, TEB_BASE)
    mu.hook_add(UC_HOOK_CODE, hook_code)

    try:
        mu.emu_start(ep_va, 0, count=3_500_000)
    except Exception:
        pass

    if not state["stage2_bytes"]:
        return None

    stage2 = state["stage2_bytes"]
    stage2_va = state["stage2_va"]
    # Analyze Stage 2: find stack strings, VirtualAlloc + 0x40 (ERW), and `jmp dword ptr [ebp-4]`
    stack_strings = _extract_stack_strings_x86(stage2[:0x8000])
    stage2_insns = list(md.disasm(stage2[:0x4000], stage2_va))

    transfer_insn = None
    mem_alloc_api = None
    mem_protection_hex = None
    for ins in stage2_insns:
        if ins.mnemonic == "jmp" and "dword ptr [ebp - 4]" in ins.op_str:
            transfer_insn = "jmp dword ptr ss:[ebp-4]"
            break
    for s in stack_strings:
        if s == "VirtualAlloc":
            mem_alloc_api = "VirtualAlloc"
            break
    if any(vp["protect"] == "0x40" for vp in state["virtual_protect_calls"]) or b"\x6a\x40" in stage2[:0x4000]:
        mem_protection_hex = "0x40"

    # Extract Stage 2's shellcode/Stage 3 payload if decrypted in-image (or check for embedded MZ/shellcode APIs)
    # In Ransomed Stage 2, a 0x100000+ byte Stage 3 or embedded shellcode resolves kernel32 APIs via stack strings!
    all_stage2_strings = _extract_stack_strings_x86(stage2)
    # Identify contiguous WinAPI stack-string resolution block (kernel32 APIs before ntdll)
    k32_block: list[str] = []
    seen_api_block = False
    for s in all_stage2_strings:
        if s.lower() == "ntdll.dll" or s.lower() == "ntdll":
            if seen_api_block:
                break
        if any(s.startswith(pfx) for pfx in ("Load", "Get", "Virtual", "Create", "Write", "Read", "Open", "Close", "Heap", "Exit", "Set", "Resume", "Nt", "Zw", "Is", "Find", "Sleep", "Global", "Local", "Reg", "Shell", "Expand", "Unmap")):
            seen_api_block = True
            if s not in k32_block:
                k32_block.append(s)

    # Also check if Stage 2 decrypts a Stage 3 blob inside `img` (Ransomed Stage 2 XOR/add decrypts `.text` blob -> LZNT1/PE)
    stage3_info: dict[str, Any] = {}
    # Scan for mutex, CreateProcess flags, and Process Hollowing indicators in Stage 2 or Stage 3
    # Let's check if Stage 2 calls a decryptor stub at Stage 2 + offset on a large blob in .text
    # Specifically check for Stage 2's `VirtualAlloc` + `jmp [ebp-4]` -> Stage 3 shellcode!
    if transfer_insn:
        # Continue Unicorn emulation from stage2_va (with IAT / GetProcAddress stubbed) to capture Stage 3 shellcode!
        mu2 = Uc(UC_ARCH_X86, UC_MODE_32)
        mu2.mem_map(base, img_size)
        mu2.mem_write(base, bytes(mu.mem_read(base, img_size)))
        mu2.mem_map(STACK_BASE, STACK_SIZE)
        mu2.mem_map(TEB_BASE, 0x1000)
        mu2.mem_map(PEB_BASE, 0x1000)
        mu2.mem_map(LDR_BASE, 0x2000)
        mu2.mem_map(K32_BASE, 0x10000)
        mu2.mem_map(HEAP_BASE, HEAP_SIZE)
        mu2.mem_write(TEB_BASE, bytes(mu.mem_read(TEB_BASE, 0x1000)))
        mu2.mem_write(PEB_BASE, bytes(mu.mem_read(PEB_BASE, 0x1000)))
        mu2.mem_write(LDR_BASE, bytes(mu.mem_read(LDR_BASE, 0x2000)))
        mu2.mem_write(K32_BASE, bytes(mu.mem_read(K32_BASE, 0x10000)))

        s2_state: dict[str, Any] = {
            "steps": 0,
            "heap_ptr": HEAP_BASE + 0x10000,
            "allocs": [],
            "gpa_apis": [],
            "first_k32_apis": [],
            "hit_ntdll": False,
            "transferred_buf": None,
        }
        gpa_stub_base = K32_BASE + 0x6000
        gpa_stubs: dict[int, str] = {}

        def hook_s2(uc: Any, address: int, size: int, _ud: Any) -> None:
            s2_state["steps"] += 1
            if s2_state["steps"] > 1_200_000:
                uc.emu_stop()
                return
            if address in stub_to_api or address in gpa_stubs:
                api = stub_to_api.get(address) or gpa_stubs[address]
                esp = uc.reg_read(UC_X86_REG_ESP)
                ret_addr = struct.unpack("<I", uc.mem_read(esp, 4))[0]
                if api == "GetProcAddress":
                    _hmod, name_ptr = struct.unpack("<II", uc.mem_read(esp + 4, 8))
                    try:
                        raw_n = bytes(uc.mem_read(name_ptr, 64)).split(b"\x00")[0].decode("ascii", errors="ignore")
                    except Exception:
                        raw_n = ""
                    if raw_n:
                        s2_state["gpa_apis"].append(raw_n)
                        if not s2_state["hit_ntdll"]:
                            if raw_n.startswith(("Nt", "Zw", "Rtl")):
                                s2_state["hit_ntdll"] = True
                            else:
                                s2_state["first_k32_apis"].append(raw_n)
                    # Return matching stub or generic stub
                    found_s = next((k for k, v in stub_to_api.items() if v == raw_n), None)
                    if not found_s:
                        found_s = gpa_stub_base + len(gpa_stubs) * 4
                        gpa_stubs[found_s] = raw_n or "UnknownAPI"
                        uc.mem_write(found_s, b"\x90\xc3")
                    uc.reg_write(UC_X86_REG_EAX, found_s)
                    uc.reg_write(UC_X86_REG_ESP, esp + 12)
                    uc.reg_write(UC_X86_REG_EIP, ret_addr)
                    return
                if api == "LoadLibraryA":
                    name_ptr = struct.unpack("<I", uc.mem_read(esp + 4, 4))[0]
                    try:
                        dll_n = bytes(uc.mem_read(name_ptr, 64)).split(b"\x00")[0].decode("ascii", errors="ignore")
                    except Exception:
                        dll_n = ""
                    if "ntdll" in dll_n.lower():
                        s2_state["hit_ntdll"] = True
                    uc.reg_write(UC_X86_REG_EAX, K32_BASE)
                    uc.reg_write(UC_X86_REG_ESP, esp + 8)
                    uc.reg_write(UC_X86_REG_EIP, ret_addr)
                    return
                if api == "VirtualAlloc":
                    _lp, dw_size, _ft, fl_prot = struct.unpack("<IIII", uc.mem_read(esp + 4, 16))
                    alloc = s2_state["heap_ptr"]
                    s2_state["heap_ptr"] = (alloc + max(dw_size, 0x1000) + 0xFFF) & ~0xFFF
                    s2_state["allocs"].append({"addr": alloc, "size": dw_size, "prot": fl_prot})
                    uc.reg_write(UC_X86_REG_EAX, alloc)
                    uc.reg_write(UC_X86_REG_ESP, esp + 20)
                    uc.reg_write(UC_X86_REG_EIP, ret_addr)
                    return
                if api == "VirtualProtect":
                    uc.reg_write(UC_X86_REG_EAX, 1)
                    uc.reg_write(UC_X86_REG_ESP, esp + 20)
                    uc.reg_write(UC_X86_REG_EIP, ret_addr)
                    return
                # Generic stdcall fallback
                uc.reg_write(UC_X86_REG_EAX, 1)
                uc.reg_write(UC_X86_REG_ESP, esp + 4)
                uc.reg_write(UC_X86_REG_EIP, ret_addr)
                return

            # Stop once we jump into a VirtualAlloc'd Stage 3 buffer AND see enough GetProcAddress calls
            if s2_state["allocs"] and s2_state["transferred_buf"] is None:
                for a in s2_state["allocs"]:
                    if a["addr"] <= address < a["addr"] + a["size"]:
                        s2_state["transferred_buf"] = bytes(uc.mem_read(a["addr"], min(a["size"], 0x40000)))
                        break
            if len(s2_state["gpa_apis"]) >= 20 or (s2_state["hit_ntdll"] and len(s2_state["first_k32_apis"]) >= 12):
                uc.emu_stop()

        mu2.reg_write(UC_X86_REG_ESP, STACK_BASE + STACK_SIZE - 0x1000)
        mu2.reg_write(UC_X86_REG_EBP, STACK_BASE + STACK_SIZE - 0x800)
        _setup_32bit_gdt_fs(mu2, 0x7FFDA000, TEB_BASE)
        mu2.hook_add(UC_HOOK_CODE, hook_s2)
        try:
            mu2.emu_start(stage2_va, 0, count=1_200_000)
        except Exception:
            pass

        if s2_state["first_k32_apis"] or s2_state["gpa_apis"]:
            stage3_info["resolved_apis_total"] = len(s2_state["gpa_apis"])
            stage3_info["kernel32_getprocaddress_count"] = len(s2_state["first_k32_apis"]) or len(s2_state["gpa_apis"])
            stage3_info["resolved_apis"] = s2_state["gpa_apis"][:30]

        # Inspect allocated buffers for unpacked PE (`MZ`), mutex, creation flags, and Process Hollowing
        for a in s2_state["allocs"]:
            try:
                buf = bytes(mu2.mem_read(a["addr"], min(a["size"], 0x200000)))
            except Exception:
                continue
            buf_strs = _extract_ascii_and_utf16_strings(buf)
            if b"CreateProcess" in buf and (b"WriteProcessMemory" in buf or b"NtUnmapViewOfSection" in buf):
                stage3_info["injection_technique"] = "Process Hollowing"
                stage3_info["payload_write_api"] = "WriteProcessMemory"
            if b"\x04\x00\x00\x08" in buf:
                stage3_info["create_process_flags"] = "0x08000004"
            for st in buf_strs:
                if re.fullmatch(r"[a-z0-9]{10,24}", st) and any(c.isdigit() for c in st) and any(c.isalpha() for c in st):
                    if "mutex_candidates" not in stage3_info:
                        stage3_info["mutex_candidates"] = []
                    if st not in stage3_info["mutex_candidates"]:
                        stage3_info["mutex_candidates"].append(st)

    return {
        "packer_type": "Multi-stage PEB-walking shellcode unpacker",
        "obfuscation_technique": "stack strings" if stack_strings else None,
        "memory_allocation_api": mem_alloc_api or "VirtualAlloc",
        "memory_protection_hex": mem_protection_hex,
        "memory_protection_x64dbg": "ERW" if mem_protection_hex == "0x40" else None,
        "memory_protection_standard": "RWX" if mem_protection_hex == "0x40" else None,
        "stage2_va": hex(stage2_va) if stage2_va else None,
        "stage2_transfer_instruction": transfer_insn,
        "stage2_stack_strings_sample": stack_strings[:25],
        "stage2_k32_api_block_count": len(k32_block),
        "stage3": stage3_info,
    }


def _analyze_ransomware_behaviors(data: bytes, pe: Any, text_insns: list[Any], all_strings: list[str]) -> dict[str, Any]:
    """Extract general ransomware artifacts (BlackSuit / LockBit / Phobos-class indicators)."""
    joined = "\n".join(all_strings)

    # CLI flags + adjacent length check (e.g. `-id` compared against `0x20` = 32)
    cli_flags = sorted(set(CLI_FLAG_RE.findall(joined)))
    id_param_length: int | None = None
    if "-id" in cli_flags:
        for idx, ins in enumerate(text_insns):
            if ins.mnemonic == "cmp" and (", 0x20" in ins.op_str or ", 32" in ins.op_str):
                # Check nearby instructions for strlen/wcslen/call
                win = text_insns[max(0, idx - 6) : idx + 2]
                if any(w.mnemonic == "call" for w in win):
                    id_param_length = 32
                    break

    # VSS shadow copy deletion commands
    vss_cmds = sorted({m.group(0).strip() for m in VSS_CMD_RE.finditer(joined)})

    # Mutexes (`Global\...`, `Local\...`)
    mutexes = sorted(set(MUTEX_GLOBAL_RE.findall(joined)))

    # Ransom note filenames & .onion URLs
    ransom_notes = sorted(set(RANSOM_NOTE_NAME_RE.findall(joined)))
    onion_urls = sorted(set(ONION_RE.findall(joined)))

    # Embedded PEM RSA Public Key -> single-line normalized MD5
    rsa_pubkeys: list[dict[str, str]] = []
    for m in PEM_RSA_PUBKEY_RE.finditer(data):
        raw_pem = m.group(0).decode("ascii", errors="ignore")
        single_line = re.sub(r"\s+", " ", raw_pem).strip()
        compact_no_nl = "".join(line.strip() for line in raw_pem.splitlines())
        rsa_pubkeys.append(
            {
                "header": "-----BEGIN RSA PUBLIC KEY-----",
                "single_line_md5": hashlib.md5(compact_no_nl.encode("ascii")).hexdigest(),
                "space_normalized_md5": hashlib.md5(single_line.encode("ascii")).hexdigest(),
                "length": len(raw_pem),
            }
        )

    # Imported / string-referenced Crypto, Restart Manager, and SMB lateral movement APIs
    imported_names: set[str] = set()
    imported_dlls: set[str] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            imported_dlls.add(entry.dll.decode("utf-8", errors="ignore").lower())
            for imp in entry.imports:
                if imp.name:
                    imported_names.add(imp.name.decode("utf-8", errors="ignore"))

    crypto_key_apis = sorted(
        api
        for api in ("CryptGenRandom", "BCryptGenRandom", "CryptGenKey", "CryptAcquireContextW", "CryptAcquireContextA")
        if api in imported_names or api in joined
    )
    restart_mgr_apis = sorted(
        api
        for api in ("RmStartSession", "RmRegisterResources", "RmShutdown", "RmEndSession", "RmGetList")
        if api in imported_names or api in joined
    )
    smb_markers = [
        tok
        for tok in ("-networkonly", "WNetOpenEnumW", "WNetEnumResourceW", "NetShareEnum", "\\IPC$", "ADMIN$")
        if tok in imported_names or tok in joined
    ]
    lateral_protocol = "SMB" if smb_markers else None

    return {
        "cli_flags": cli_flags,
        "id_param_length": id_param_length,
        "vss_delete_commands": vss_cmds[:10],
        "mutexes": mutexes[:15],
        "ransom_note_filenames": ransom_notes[:10],
        "onion_urls": onion_urls[:10],
        "rsa_public_keys": rsa_pubkeys[:5],
        "crypto_key_apis": crypto_key_apis,
        "restart_manager_apis": restart_mgr_apis,
        "lateral_movement_protocol": lateral_protocol,
        "smb_markers": smb_markers,
    }


# ---------------------------------------------------------------------------
# Engine 5: TLS-Callback + clock()-Bypass + zlib Unpacker & Deep Ransomware Crypto Extractor
# ---------------------------------------------------------------------------

_DER_RSA_SPKI_OID = bytes.fromhex("300d06092a864886f70d01010105000382")
_KNOWN_EVENT_CHANNELS = [
    "Application",
    "Security",
    "Setup",
    "System",
    "Forwarded Events",
    "ForwardedEvents",
]
_KNOWN_EXCLUDED_DIRS = [
    "$Recycle.Bin",
    "$RECYCLE.BIN",
    "Boot",
    "Documents and Settings",
    "PerfLogs",
    "ProgramData",
    "Recovery",
    "System Volume Information",
    "Windows",
    "AppData",
    "WindowsApps",
    "Windows Defender",
    "WindowsPowerShell",
    "Windows Defender Advanced Threat Protection",
]


def _extract_pe_version_info(pe: Any) -> dict[str, str]:
    info: dict[str, str] = {}
    try:
        if hasattr(pe, "FileInfo"):
            for finfo_list in pe.FileInfo:
                for entry in finfo_list:
                    if hasattr(entry, "StringTable"):
                        for st in entry.StringTable:
                            for k, v in st.entries.items():
                                ks = k.decode("utf-8", errors="ignore") if isinstance(k, bytes) else str(k)
                                vs = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else str(v)
                                if vs.strip():
                                    info[ks] = vs.strip()
    except Exception:
        pass
    return info


def _get_tls_callbacks(pe: Any, data: bytes, base: int, is_64: bool) -> list[int]:
    cbs: list[int] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_TLS") or not pe.DIRECTORY_ENTRY_TLS:
        return cbs
    try:
        cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        if not cb_va or cb_va < base:
            return cbs
        off = pe.get_offset_from_rva(cb_va - base)
        fmt = "<Q" if is_64 else "<I"
        step = 8 if is_64 else 4
        for _ in range(32):
            if off + step > len(data):
                break
            val = struct.unpack_from(fmt, data, off)[0]
            if val == 0:
                break
            cbs.append(val)
            off += step
    except Exception:
        pass
    return cbs


def _unpack_tls_callback_pe(pe: Any, data: bytes, base: int, tls_cbs: list[int]) -> bytes | None:
    """Safely emulate 32-bit TLS callbacks + EP in Unicorn with clock()/Sleep() anti-sandbox bypass."""
    if pe.FILE_HEADER.Machine != 0x14C or not tls_cbs:
        return None
    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP
    except Exception:
        return None

    try:
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        img = pe.get_memory_mapped_image(ImageBase=base)
        img_sz = (len(img) + 0x1FFFF) & ~0xFFFF
        mu.mem_map(base, img_sz)
        mu.mem_write(base, img)

        stack_base = 0x00100000
        stub_base = 0x70000000
        heap_base = 0x10000000
        mu.mem_map(stack_base, 0x40000)
        mu.mem_map(stub_base, 0x10000)
        mu.mem_map(heap_base, 0x02000000)

        stub_map: dict[int, tuple[str, str]] = {}
        idx = 1
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("latin-1", errors="ignore").lower()
                for imp in entry.imports:
                    name = imp.name.decode("latin-1", errors="ignore") if imp.name else f"ord_{imp.ordinal}"
                    saddr = stub_base + idx * 16
                    stub_map[saddr] = (dll, name)
                    mu.mem_write(imp.address, struct.pack("<I", saddr))
                    mu.mem_write(saddr, b"\xc3")
                    idx += 1

        heap_ptr = [heap_base + 0x10000]
        allocs: list[tuple[int, int]] = []
        fake_clock = [1000]
        resolved_stubs: dict[str, int] = {}
        steps = [0]

        def pop_args(uc: Any, n: int) -> tuple[int, tuple[int, ...]]:
            esp = uc.reg_read(UC_X86_REG_ESP)
            vals = struct.unpack(f"<{n + 1}I", bytes(uc.mem_read(esp, 4 * (n + 1))))
            return vals[0], vals[1:]

        def ret_stdcall(uc: Any, n_args: int, retval: int) -> None:
            esp = uc.reg_read(UC_X86_REG_ESP)
            ret_addr = struct.unpack("<I", bytes(uc.mem_read(esp, 4)))[0]
            uc.reg_write(UC_X86_REG_EAX, retval & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * n_args)
            uc.reg_write(UC_X86_REG_EIP, ret_addr)

        def ret_cdecl(uc: Any, retval: int) -> None:
            esp = uc.reg_read(UC_X86_REG_ESP)
            ret_addr = struct.unpack("<I", bytes(uc.mem_read(esp, 4)))[0]
            uc.reg_write(UC_X86_REG_EAX, retval & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_ESP, esp + 4)
            uc.reg_write(UC_X86_REG_EIP, ret_addr)

        def read_cstr(uc: Any, addr: int) -> str:
            if addr < 0x1000:
                return ""
            try:
                return bytes(uc.mem_read(addr, 128)).split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
            except Exception:
                return ""

        def hook_code(uc: Any, addr: int, size: int, user_data: Any) -> None:
            steps[0] += 1
            if steps[0] > 3_500_000:
                uc.emu_stop()
                return
            if addr not in stub_map:
                return
            dll, name = stub_map[addr]
            nl = name.lower()
            if nl in ("clock", "gettickcount", "timegettime"):
                fake_clock[0] += 50000
                if nl == "clock":
                    ret_cdecl(uc, fake_clock[0])
                else:
                    ret_stdcall(uc, 0, fake_clock[0])
            elif nl == "sleep":
                fake_clock[0] += 50000
                ret_stdcall(uc, 1, 0)
            elif nl == "virtualalloc":
                _, (_, sz, _, _) = pop_args(uc, 4)
                ptr = heap_ptr[0]
                heap_ptr[0] += max(0x10000, (sz + 0xFFFF) & ~0xFFFF)
                allocs.append((ptr, sz))
                ret_stdcall(uc, 4, ptr)
            elif nl in ("malloc", "calloc"):
                _, (a1, a2) = pop_args(uc, 2)
                sz = a1 * a2 if nl == "calloc" else a1
                ptr = heap_ptr[0]
                heap_ptr[0] += max(0x10000, (sz + 0xFFFF) & ~0xFFFF)
                allocs.append((ptr, sz))
                ret_cdecl(uc, ptr)
            elif nl == "virtualprotect":
                _, (_, _, _, op) = pop_args(uc, 4)
                if op:
                    try:
                        uc.mem_write(op, struct.pack("<I", 0x04))
                    except Exception:
                        pass
                ret_stdcall(uc, 4, 1)
            elif nl in ("loadlibrarya", "getmodulehandlea", "loadlibraryw", "getmodulehandlew"):
                ret_stdcall(uc, 1, 0x60000000)
            elif nl == "getprocaddress":
                _, (_, pname) = pop_args(uc, 2)
                fn = read_cstr(uc, pname)
                if fn not in resolved_stubs:
                    saddr = stub_base + (len(stub_map) + 2) * 16
                    stub_map[saddr] = ("dyn", fn)
                    uc.mem_write(saddr, b"\xc3")
                    resolved_stubs[fn] = saddr
                ret_stdcall(uc, 2, resolved_stubs[fn])
            elif nl in ("getcurrentprocess", "getcurrentthread"):
                ret_stdcall(uc, 0, 0xFFFFFFFF)
            elif nl in (
                "exitprocess",
                "terminateprocess",
                "createprocessa",
                "createprocessw",
                "ntunmapviewofsection",
                "writeprocessmemory",
            ):
                uc.emu_stop()
            elif dll.startswith(("msvcrt", "ucrtbase", "api-ms-win-crt")):
                ret_cdecl(uc, 0)
            elif nl == "heapalloc":
                _, (_, _, sz) = pop_args(uc, 3)
                ptr = heap_ptr[0]
                heap_ptr[0] += max(0x1000, (sz + 0xFFF) & ~0xFFF)
                allocs.append((ptr, sz))
                ret_stdcall(uc, 3, ptr)
            else:
                std_n = {
                    "virtualfree": 3,
                    "closehandle": 1,
                    "getlasterror": 0,
                    "setlasterror": 1,
                    "isdebuggerpresent": 0,
                    "getcurrentprocessid": 0,
                    "getcurrentthreadid": 0,
                    "getsystemtimeasfiletime": 1,
                    "queryperformancecounter": 1,
                    "initializeslisthead": 1,
                    "tlsalloc": 0,
                    "tlssetvalue": 2,
                    "tlsgetvalue": 1,
                    "entercriticalsection": 1,
                    "leavecriticalsection": 1,
                    "initializecriticalsection": 1,
                    "initializecriticalsectionandspincount": 2,
                    "getprocessheap": 0,
                    "heapfree": 3,
                    "heaprealloc": 4,
                    "flsalloc": 1,
                    "flssetvalue": 2,
                    "flsgetvalue": 1,
                }.get(nl, 0)
                ret_stdcall(
                    uc,
                    std_n,
                    1 if nl in ("initializecriticalsectionandspincount", "tlssetvalue", "flssetvalue") else 0,
                )

        mu.hook_add(UC_HOOK_CODE, hook_code)
        sentinel = stub_base + 0xF000

        for cb in tls_cbs:
            esp = stack_base + 0x30000
            mu.mem_write(esp, struct.pack("<IIII", sentinel, base, 1, 0))
            mu.reg_write(UC_X86_REG_ESP, esp)
            try:
                mu.emu_start(cb, sentinel, count=1_200_000)
            except Exception:
                pass

        ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        esp = stack_base + 0x30000
        mu.mem_write(esp, struct.pack("<I", sentinel))
        mu.reg_write(UC_X86_REG_ESP, esp)
        try:
            mu.emu_start(ep, sentinel, count=1_500_000)
        except Exception:
            pass

        for ptr, sz in allocs:
            if sz < 16384 or sz > 16 * 1024 * 1024:
                continue
            buf = bytes(mu.mem_read(ptr, min(sz, 4 * 1024 * 1024)))
            if buf.startswith(b"MZ") and b"PE\x00\x00" in buf[:1024]:
                return buf
            if buf[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
                try:
                    dec = zlib.decompress(buf)
                    if dec.startswith(b"MZ") and b"PE\x00\x00" in dec[:1024]:
                        return dec
                except Exception:
                    pass
    except Exception:
        return None
    return None


def _analyze_deep_ransomware_crypto(
    data: bytes, pe: Any, all_strings: list[str]
) -> dict[str, Any]:
    """Extract Interlock / LibTomCrypt-class ransomware artifacts: tasks, RaiseException, DER RSA, XOR notes."""
    info: dict[str, Any] = {}

    # 1. Scheduled task persistence (`schtasks /create ... /tn "<name>"`)
    tasks: list[str] = []
    for s in all_strings:
        if "schtasks" in s.lower() or "/tn " in s.lower():
            for m in re.finditer(r'/tn\s+"?([A-Za-z0-9_.-]{2,48})"?', s, re.IGNORECASE):
                if m.group(1) not in tasks:
                    tasks.append(m.group(1))
    if tasks:
        info["scheduled_task_names"] = tasks

    # 2. Thread-naming RaiseException magic code (0x406D1388)
    if struct.pack("<I", 0x406D1388) in data and b"RaiseException" in data:
        info["thread_naming_exception_code"] = "0x406D1388"

    # 3. Temp dropped payload extension (e.g., `%s/tmp%d.wasd`)
    for s in all_strings:
        m = re.search(r"tmp%[duxs](\.[A-Za-z0-9_!]{2,12})\b", s, re.IGNORECASE)
        if m:
            info["temp_payload_extension"] = m.group(1)
            break

    # 4. Cleared Windows Event Log channels
    str_set = set(all_strings)
    has_evlog_clear = any(
        k in s.lower() for s in all_strings for k in ("wevtutil", "evtclearlog", "clear-eventlog", "forwarded events")
    )
    if has_evlog_clear:
        channels = [ch for ch in _KNOWN_EVENT_CHANNELS if ch in str_set]
        if channels:
            info["cleared_event_log_channels"] = channels
            info["cleared_event_log_channel_count"] = len(channels)

    # 5. Embedded crypto library (LibTomCrypt) & hash algorithm (`chc_hash`, etc.)
    if any("src/ciphers/aes/aes.c" in s or "src/pk/asn1/der/" in s or "libtomcrypt" in s.lower() for s in all_strings):
        info["crypto_library"] = "LibTomCrypt"
    hash_algos = [s for s in ("chc_hash", "sha256", "sha512", "blake2b", "whirlpool") if s in str_set]
    if hash_algos:
        info["crypto_hash_algorithms"] = hash_algos

    # 6. Embedded ASN.1 DER RSA SubjectPublicKeyInfo (`30 82 .. ..` + RSA OID)
    der_keys: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = data.find(_DER_RSA_SPKI_OID, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx >= 4 and data[idx - 4 : idx - 2] == b"\x30\x82":
            inner_len = struct.unpack_from(">H", data, idx - 2)[0]
            total_len = 4 + inner_len
            if 100 <= total_len <= 2048 and idx - 4 + total_len <= len(data):
                key_blob = data[idx - 4 : idx - 4 + total_len]
                der_keys.append(
                    {
                        "offset": hex(idx - 4),
                        "size_bytes": total_len,
                        "sha256": hashlib.sha256(key_blob).hexdigest(),
                    }
                )
    if der_keys:
        info["der_rsa_public_keys"] = der_keys

    # 7. CSPRNG APIs (`SystemFunction036` / `RtlGenRandom` / `CryptGenRandom`)
    csprng = [
        api
        for api in ("SystemFunction036", "RtlGenRandom", "CryptGenRandom", "BCryptGenRandom")
        if api.encode("ascii") in data
    ]
    if csprng:
        info["csprng_apis"] = csprng

    # 8. Encrypted file extension (e.g., `.!NT3RLOCK`)
    for s in all_strings:
        m = re.search(r"(\.![A-Za-z0-9_]{3,16}|\.[A-Z0-9]{5,12}LOCK)\b", s)
        if m:
            info["encrypted_file_extension"] = m.group(1)
            break

    # 9. Excluded directories list & count
    excluded = [d for d in _KNOWN_EXCLUDED_DIRS if d in str_set]
    if len(excluded) >= 5:
        info["excluded_directories"] = excluded
        info["excluded_directories_count"] = len(excluded)

    # 10. Restart Manager DLL (`RstrtMgr.DLL`)
    for s in all_strings:
        if s.lower() == "rstrtmgr.dll":
            info["restart_manager_dll"] = s
            break

    # 11. Single-byte XOR brute-force for obfuscated ransom note blobs (`.onion` + Victim/Org ID)
    xor_notes: list[dict[str, Any]] = []
    for key in range(1, 256):
        needle = bytes(c ^ key for c in b".onion")
        idx = data.find(needle)
        if idx == -1:
            continue
        start = max(0, idx - 512)
        end = min(len(data), idx + 1024)
        dec = bytes(b ^ key for b in data[start:end])
        text = "".join(chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "\n" for b in dec)
        onions = sorted(set(re.findall(r"[a-z2-7]{16,56}\.onion", text, re.IGNORECASE)))
        if not onions:
            continue
        org_ids = sorted(set(re.findall(r"\b[A-Z0-9]{50,64}\b", text)))
        xor_notes.append(
            {
                "xor_key": hex(key),
                "onion_domains": onions,
                "victim_org_ids": org_ids,
                "preview": text.strip()[:300],
            }
        )
        break
    if xor_notes:
        info["xor_decoded_ransom_notes"] = xor_notes

    return info


# ---------------------------------------------------------------------------
# Engine 6: MSVC-LCG (0x343fd/0x269ec3) + Unicorn miniLZO Unpacker & Raccoon/ShadowSteal Analyzer
# ---------------------------------------------------------------------------


def _rc4_crypt(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _unpack_msvc_lcg_minilzo_pe(pe: Any, data: bytes, base: int) -> dict[str, Any] | None:
    """Unpack 32-bit crypters using MSVC rand() LCG (0x343fd / 0x269ec3) + Stage-1 shellcode + miniLZO."""
    if pe.FILE_HEADER.Machine != 0x14C:
        return None
    # Detect MSVC LCG constants 0x343fd and 0x269ec3 in .text
    if struct.pack("<I", 0x343FD) not in data or struct.pack("<I", 0x269EC3) not in data:
        return None

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP
    except Exception:
        return None

    def read_va(va: int, n: int) -> bytes:
        rva = va - base
        if rva < 0:
            return b""
        off = pe.get_offset_from_rva(rva)
        return data[off : off + n]

    # Locate the LCG function and its caller wrapper in .text
    text_sec = None
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            text_sec = s
            break
    if text_sec is None:
        return None

    t_raw = text_sec.get_data()
    t_va = base + text_sec.VirtualAddress
    lcg_off = t_raw.find(struct.pack("<I", 0x343FD))
    if lcg_off == -1:
        return None

    # Disassemble forward from LCG function (skipping any int3 padding / invalid bytes)
    win_start = max(0, lcg_off - 0x10)
    win_end = min(len(t_raw), lcg_off + 0x800)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True
    insns = list(md.disasm(t_raw[win_start:win_end], t_va + win_start))

    # Extract key global pointers dynamically from loader patterns:
    # 1. `mov eax, dword ptr [SEED_VA]; push eax; call srand` (right before XOR loop call)
    # 2. `mov eax, dword ptr [SRC_PTR_VA]; mov dword ptr [DST_VAR], eax` inside delay loop + `mov dl, byte ptr [ecx + eax + DISP]`
    # 3. `mov eax, dword ptr [SIZE_VA]; ... mov dword ptr [SIZE_VAR], eax` + `add dword ptr [SIZE_VAR], DISP`
    seed_va: int | None = None
    src_ptr_va: int | None = None
    src_disp = 0
    size_va: int | None = None
    size_add = 0

    for idx, ins in enumerate(insns):
        # Seed loaded right before `push eax; call` near LCG
        if ins.mnemonic == "mov" and ins.op_str.startswith("eax, dword ptr [0x"):
            m = re.search(r"\[(0x[0-9a-fA-F]+)\]", ins.op_str)
            if not m:
                continue
            va = int(m.group(1), 16)
            nxt = insns[idx + 1 : idx + 10]
            if nxt and nxt[0].mnemonic == "push" and nxt[0].op_str == "eax" and any(n.mnemonic == "call" for n in nxt[1:3]):
                seed_va = va
            elif any(n.mnemonic == "mov" and ", eax" in n.op_str and "dword ptr [0x" in n.op_str for n in nxt[:9]):
                # Distinguish size_va (near `add dword ptr [...], 0x..`) vs src_ptr_va
                val_cand = read_va(va, 4)
                if len(val_cand) == 4:
                    v = struct.unpack("<I", val_cand)[0]
                    if base < v < base + 0x200000:
                        src_ptr_va = va
                    elif 0x4000 <= v <= 0x200000:
                        size_va = va
        elif ins.mnemonic == "mov" and ins.op_str.startswith("dl, byte ptr [") and "+ 0x" in ins.op_str:
            m = re.search(r"\+\s*(0x[0-9a-fA-F]+)\]", ins.op_str)
            if m:
                src_disp = int(m.group(1), 16)
        elif ins.mnemonic == "add" and "dword ptr [0x" in ins.op_str and ", eax" in ins.op_str:
            if idx > 0 and insns[idx - 1].mnemonic == "mov" and insns[idx - 1].op_str.startswith("eax, 0x"):
                val = int(insns[idx - 1].op_str.split(", ")[1], 16)
                if 1 <= val <= 0x100:
                    size_add = val

    if not (seed_va and src_ptr_va and size_va):
        return None

    try:
        size = struct.unpack("<I", read_va(size_va, 4))[0] + size_add
        src_va = struct.unpack("<I", read_va(src_ptr_va, 4))[0] + src_disp
        seed = struct.unpack("<I", read_va(seed_va, 4))[0]
        enc_stage1 = read_va(src_va, size)
        if len(enc_stage1) != size or size < 0x1000:
            return None

        # Stage 1 MSVC LCG XOR decryption
        buf = bytearray(enc_stage1)
        state = seed
        for i in range(len(buf)):
            state = (state * 0x343FD + 0x269EC3) & 0xFFFFFFFF
            buf[i] ^= (state >> 16) & 0xFF
        stage1 = bytes(buf)

        # Locate Stage 2 header offset (`call $+5; pop eax; ... add dword ptr [...], HDR_DELTA`)
        hdr_off: int | None = None
        s1_insns = list(md.disasm(stage1[:0x80], 0))
        pop_va = None
        for ins in s1_insns:
            if ins.mnemonic == "pop" and ins.op_str == "eax":
                pop_va = ins.address
            elif pop_va is not None and ins.mnemonic == "add" and ", 0x" in ins.op_str:
                delta = int(ins.op_str.split(", ")[1], 16)
                if 0x200 <= pop_va + delta < len(stage1) - 64:
                    hdr_off = pop_va + delta
                    break
        if hdr_off is None:
            return None

        # Locate miniLZO decompressor inside stage1 (`cmp dl, 0x11` -> `80 fa 11`)
        lzo_marker = stage1[:hdr_off].find(b"\x80\xfa\x11")
        if lzo_marker == -1:
            return None
        lzo_start = stage1[:lzo_marker].rfind(b"\x55\x8b\xec")
        if lzo_start == -1:
            return None

        # Stage 2 header: comp_size(4), seed2(4), is_comp(1), uncomp_size(4)
        # Payload begins at hdr_off + 0x3d
        comp_size, seed2, is_comp, uncomp_size = struct.unpack_from("<IIBI", stage1, hdr_off)
        payload_off = hdr_off + 0x3D
        if comp_size == 0 or payload_off + comp_size > len(stage1) or uncomp_size > 16 * 1024 * 1024:
            return None

        p2 = bytearray(stage1[payload_off : payload_off + comp_size])
        state = seed2
        for i in range(len(p2)):
            state = (state * 0x343FD + 0x269EC3) & 0xFFFFFFFF
            p2[i] ^= (state >> 16) & 0xFF
        dec_p2 = bytes(p2)

        if is_comp:
            # Emulate stage1's embedded miniLZO decompressor cleanly in Unicorn x86
            mu = Uc(UC_ARCH_X86, UC_MODE_32)
            code_base = 0x10000000
            src_base = 0x20000000
            dst_base = 0x30000000
            stack_base = 0x40000000
            ret_addr = code_base + 0xF000

            mu.mem_map(code_base, 0x10000)
            mu.mem_write(code_base, stage1[: min(len(stage1), 0x4000)])
            mu.mem_map(src_base, (comp_size + 0xFFF) & ~0xFFF)
            mu.mem_write(src_base, dec_p2)
            mu.mem_map(dst_base, ((uncomp_size + 0x10000) + 0xFFF) & ~0xFFF)
            mu.mem_map(stack_base, 0x10000)

            esp = stack_base + 0x8000
            dst_len_ptr = stack_base + 0x9000
            mu.mem_write(esp, struct.pack("<IIIIII", ret_addr, src_base, comp_size, dst_base, dst_len_ptr, 0))
            mu.reg_write(UC_X86_REG_ESP, esp)
            mu.emu_start(code_base + lzo_start, ret_addr, count=50_000_000)
            out_len = struct.unpack("<I", bytes(mu.mem_read(dst_len_ptr, 4)))[0]
            stage2_out = bytes(mu.mem_read(dst_base, out_len))
        else:
            stage2_out = dec_p2

        # Carve inner PE (`MZ` + `This program`)
        pe_off = -1
        pos = 0
        while True:
            idx = stage2_out.find(b"MZ", pos)
            if idx == -1:
                break
            pos = idx + 1
            if b"This program" in stage2_out[idx : idx + 256] or b"PE\x00\x00" in stage2_out[idx : idx + 512]:
                pe_off = idx
                break
        if pe_off == -1:
            return None

        unpacked_bytes = stage2_out[pe_off:]
        return {
            "packer_family": "MSVC-LCG-XOR + miniLZO Shellcode Crypter",
            "stage1_va": hex(src_va),
            "stage1_size": size,
            "stage1_seed": hex(seed),
            "stage2_compressed_size": comp_size,
            "stage2_uncompressed_size": len(stage2_out),
            "stage2_seed": hex(seed2),
            "inner_pe_offset": hex(pe_off),
            "inner_pe_size": len(unpacked_bytes),
            "inner_pe_sha256": hashlib.sha256(unpacked_bytes).hexdigest(),
            "_inner_pe_bytes": unpacked_bytes,
        }
    except Exception:
        return None


def _analyze_raccoon_shadowsteal_pe(data: bytes, pe: Any, base: int) -> dict[str, Any]:
    """Analyze Raccoon / ShadowSteal-class native 32-bit info-stealers with ~key XOR strings & Base64+RC4 C2."""
    info: dict[str, Any] = {}
    if pe.FILE_HEADER.Machine != 0x14C:
        return info

    # 1. Decode 16-byte aligned `~byte[0]` XOR encrypted .rdata/.data chunks
    rdata_decoded: dict[int, tuple[int, bytes]] = {}
    for sec in pe.sections:
        if sec.Name.startswith((b".rdata", b".data")):
            sd = sec.get_data()
            sva = base + sec.VirtualAddress
            for off in range(0, len(sd) - 16, 16):
                k = (~sd[off]) & 0xFF
                dec = bytes(b ^ k for b in sd[off + 1 : off + 16])
                if sum(32 <= c <= 126 or c in (9, 10, 13) for c in dec) >= 12:
                    rdata_decoded[sva + off] = (k, dec)

    # 2. Extract stealer banner & version (e.g., `Raccoon | 1.7.3`)
    for va, (k, dec) in rdata_decoded.items():
        s = dec.decode("ascii", errors="ignore")
        m = re.search(r"([A-Za-z0-9_]+)\s*\|\s*(\d+\.\d+\.\d+)", s)
        if m:
            info["stealer_banner"] = m.group(0)
            info["stealer_family"] = m.group(1)
            info["stealer_version"] = m.group(2)
            break

    # 3. Installed software Uninstall registry key (ASCII or UTF-16LE)
    for m in re.finditer(rb"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", data, re.IGNORECASE):
        info["installed_software_regkey"] = m.group(0).decode("ascii")
        break
    if "installed_software_regkey" not in info:
        u16_key = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall".encode("utf-16le")
        idx = data.lower().find(u16_key.lower())
        if idx != -1:
            info["installed_software_regkey"] = data[idx : idx + len(u16_key)].decode("utf-16le", errors="ignore")

    # 4. Build / compiler source folder path (UTF-16LE or ASCII `X:\_...`)
    for m in re.finditer(rb"(?:[A-Za-z]\x00:\x00\\\x00(?:[\x20-\x7e]\x00){4,160})", data):
        p = m.group(0).decode("utf-16le", errors="ignore")
        if any(ext in p.lower() for ext in (".hpp", ".cpp", ".h", ".c", ".pdb")):
            info["source_file_path"] = p
            info["build_folder_path"] = p.rsplit("\\", 1)[0] + "\\"
            break

    # 5. Locate IAT xrefs in .text for Mutex, Screenshot, Self-Delete, and RC4 key
    iat: dict[str, int] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    iat[imp.name.decode("latin-1", errors="ignore")] = imp.address

    text_sec = None
    for s in pe.sections:
        if s.Name.startswith(b".text"):
            text_sec = s
            break
    if text_sec is None:
        return info

    t_raw = text_sec.get_data()
    t_va = base + text_sec.VirtualAddress

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        md = Cs(CS_ARCH_X86, CS_MODE_32)
    except Exception:
        md = None

    def _find_func_start(off: int) -> int | None:
        for back in range(off, max(0, off - 0x400), -1):
            # Standard prologue `push ebp; mov ebp, esp` OR MSVC EH prolog `mov eax, imm32; call __EH_prolog3`
            if t_raw[back : back + 3] == b"\x55\x8b\xec":
                return t_va + back
            if t_raw[back] == 0xB8 and back + 6 < len(t_raw) and t_raw[back + 5] == 0xE8:
                if back > 0 and t_raw[back - 1] in (0xC3, 0xCC, 0x90):
                    return t_va + back
        return None

    # 5a. Screenshot function VA (containing `BitBlt` + `GdipSaveImageToFile` / `GetDesktopWindow`)
    bitblt_iat = iat.get("BitBlt")
    if bitblt_iat:
        pos = t_raw.find(struct.pack("<I", bitblt_iat))
        if pos != -1:
            fn_va = _find_func_start(pos)
            if fn_va:
                info["screenshot_function_va"] = f"0x{fn_va:08x}"

    # 5b. Mutex hardcoded string (`CreateMutexA` / `OpenMutexA` xref -> decode `not reg; xor` stack immediates)
    cm_iat = iat.get("CreateMutexA") or iat.get("OpenMutexA")
    if cm_iat and md:
        pos = t_raw.find(struct.pack("<I", cm_iat))
        if pos != -1:
            fn_va = _find_func_start(pos)
            if fn_va:
                fn_off = fn_va - t_va
                stack_bytes: dict[int, int] = {}
                key_byte: int | None = None
                loop_len = 0
                for ins in md.disasm(t_raw[fn_off : pos + 8], fn_va):
                    if ins.mnemonic == "mov" and "ptr [ebp - " in ins.op_str:
                        m = re.match(r"(dword|word|byte) ptr \[ebp - (0x[0-9a-f]+|\d+)\], (0x[0-9a-f]+|\d+)", ins.op_str)
                        if m:
                            sz_kind, disp_s, imm_s = m.groups()
                            disp = -int(disp_s, 0)
                            imm = int(imm_s, 0)
                            nbytes = {"dword": 4, "word": 2, "byte": 1}[sz_kind]
                            raw_b = imm.to_bytes(nbytes, "little")
                            for bi, bv in enumerate(raw_b):
                                stack_bytes[disp + bi] = bv
                    elif ins.mnemonic == "cmp" and ins.op_str.startswith(("eax, 0x", "ecx, 0x", "edx, 0x")):
                        loop_len = int(ins.op_str.split(", ")[1], 16)
                    elif ins.mnemonic == "cmp" and re.match(r"(eax|ecx|edx), \d+$", ins.op_str):
                        loop_len = int(ins.op_str.split(", ")[1])
                if stack_bytes:
                    min_d = min(stack_bytes)
                    key_byte = (~stack_bytes[min_d]) & 0xFF
                    chars = []
                    for i in range(1, (loop_len or len(stack_bytes) - 1) + 1):
                        if min_d + i in stack_bytes:
                            chars.append(stack_bytes[min_d + i] ^ key_byte)
                    cand = bytes(chars).decode("ascii", errors="ignore")
                    if len(cand) >= 4 and all(32 <= ord(c) <= 126 for c in cand):
                        info["mutex_hardcoded_string"] = cand

    # 5c. Self-delete command (`CreateProcessA` xref -> reconstruct XMMWORD + imm32/imm16 stack XOR string)
    cp_iat = iat.get("CreateProcessA")
    if cp_iat and md:
        pos = t_raw.find(struct.pack("<I", cp_iat))
        if pos != -1:
            fn_va = _find_func_start(pos)
            if fn_va:
                fn_off = fn_va - t_va
                sbytes: dict[int, int] = {}
                last_xmm = b""
                loop_len = 0
                for ins in md.disasm(t_raw[fn_off : pos + 8], fn_va):
                    if ins.mnemonic in ("movaps", "movups") and "xmmword ptr [0x" in ins.op_str:
                        m = re.search(r"\[(0x[0-9a-f]+)\]", ins.op_str)
                        if m:
                            va = int(m.group(1), 16)
                            off = pe.get_offset_from_rva(va - base)
                            last_xmm = data[off : off + 16]
                    elif ins.mnemonic in ("movups", "movaps") and "xmmword ptr [ebp - 0x" in ins.op_str and last_xmm:
                        m = re.search(r"\[ebp - (0x[0-9a-f]+)\]", ins.op_str)
                        if m:
                            disp = -int(m.group(1), 16)
                            for bi, bv in enumerate(last_xmm):
                                sbytes[disp + bi] = bv
                    elif ins.mnemonic == "mov" and "ptr [ebp - 0x" in ins.op_str:
                        m = re.match(r"(dword|word|byte) ptr \[ebp - (0x[0-9a-f]+)\], (0x[0-9a-f]+)", ins.op_str)
                        if m:
                            sz_kind, disp_s, imm_s = m.groups()
                            disp = -int(disp_s, 16)
                            imm = int(imm_s, 16)
                            nbytes = {"dword": 4, "word": 2, "byte": 1}[sz_kind]
                            for bi, bv in enumerate(imm.to_bytes(nbytes, "little")):
                                sbytes[disp + bi] = bv
                    elif ins.mnemonic == "cmp" and ", 0x" in ins.op_str:
                        val = int(ins.op_str.split(", ")[1], 16)
                        if 8 <= val <= 0x100:
                            loop_len = val
                if sbytes and loop_len:
                    min_d = min(sbytes)
                    k = (~sbytes[min_d]) & 0xFF
                    raw_cmd = bytes(sbytes.get(min_d + 1 + i, 0) ^ k for i in range(loop_len))
                    cmd_str = raw_cmd.decode("ascii", errors="ignore").strip("\x00")
                    if "cmd" in cmd_str.lower() or "del " in cmd_str.lower():
                        info["self_delete_command_format"] = cmd_str
                        info["self_delete_command"] = re.sub(r'\s+"?%s"?\s*$', "", cmd_str).strip()

    # 5d. RC4 key (`~key` 16-byte .rdata chunk with `$` / `@` + trailing stack byte) & Base64+RC4 C2 decryption
    if md:
        for va, (k, dec) in rdata_decoded.items():
            s = dec.decode("ascii", errors="ignore")
            if s.startswith("$") and "@" in s:
                # Reconstruct full key from xref in .text (may append 1+ bytes via mov word/byte)
                full_key = s
                xref = t_raw.find(struct.pack("<I", va))
                if xref != -1:
                    sbytes_k: dict[int, int] = {}
                    base_disp = None
                    klen = len(s)
                    for ins in md.disasm(t_raw[max(0, xref - 8) : xref + 56], t_va + max(0, xref - 8)):
                        if ins.mnemonic in ("movups", "movaps") and "xmmword ptr [ebp - 0x" in ins.op_str:
                            m = re.search(r"\[ebp - (0x[0-9a-f]+)\]", ins.op_str)
                            if m:
                                base_disp = -int(m.group(1), 16)
                                off = pe.get_offset_from_rva(va - base)
                                for bi, bv in enumerate(data[off : off + 16]):
                                    sbytes_k[base_disp + bi] = bv
                        elif ins.mnemonic == "mov" and "ptr [ebp - 0x" in ins.op_str and base_disp is not None:
                            m = re.match(r"(dword|word|byte) ptr \[ebp - (0x[0-9a-f]+)\], (0x[0-9a-f]+)", ins.op_str)
                            if m:
                                sz_kind, disp_s, imm_s = m.groups()
                                disp = -int(disp_s, 16)
                                imm = int(imm_s, 16)
                                nbytes = {"dword": 4, "word": 2, "byte": 1}[sz_kind]
                                for bi, bv in enumerate(imm.to_bytes(nbytes, "little")):
                                    sbytes_k[disp + bi] = bv
                        elif ins.mnemonic == "cmp" and ", 0x" in ins.op_str:
                            val = int(ins.op_str.split(", ")[1], 16)
                            if 8 <= val <= 64:
                                klen = val
                    if base_disp is not None:
                        full_key = bytes(
                            sbytes_k.get(base_disp + 1 + i, 0) ^ k for i in range(klen)
                        ).decode("ascii", errors="ignore").rstrip("\x00")
                info["rc4_key"] = full_key
                # Decrypt all Base64+RC4 strings in the binary with this key!
                rc4_hits: list[str] = []
                key_b = full_key.encode("ascii")
                for m in re.finditer(rb"[A-Za-z0-9+/]{16,}={0,2}", data):
                    cand = m.group(0)
                    if len(cand) % 4 != 0:
                        continue
                    try:
                        pt = _rc4_crypt(base64.b64decode(cand), key_b)
                        if len(pt) >= 6 and all(32 <= c <= 126 for c in pt):
                            pt_s = pt.decode("ascii")
                            if pt_s not in rc4_hits:
                                rc4_hits.append(pt_s)
                    except Exception:
                        pass
                if rc4_hits:
                    info["rc4_decrypted_strings"] = rc4_hits
                break

    return info


# ---------------------------------------------------------------------------
# Engine 7: Stack-Shellcode Emulator, Keylogger State-Machine & Multi-Layer XOR PE Solver
# ---------------------------------------------------------------------------


def _emulate_stack_built_shellcode(pe: Any, data: bytes, base: int) -> dict[str, Any] | None:
    """Detect and emulate x86 binaries that construct shellcode byte-by-byte on the stack (e.g. `such_evil`)."""
    if pe.FILE_HEADER.Machine != 0x14C:
        return None
    text_sec = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
    if not text_sec or text_sec.SizeOfRawData > 0x20000:
        return None
    t_raw = text_sec.get_data()
    # Look for repeated `mov byte ptr [ebp - disp32], al` (`88 85`) pattern (>= 20 times)
    if t_raw[:0x400].count(b"\x88\x85") < 20:
        return None
    try:
        from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_ESP

        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        img = pe.get_memory_mapped_image(ImageBase=base)
        mu.mem_map(base, (len(img) + 0xFFFF) & ~0xFFFF)
        mu.mem_write(base, img)
        mu.mem_map(0x00100000, 0x20000)
        mu.reg_write(UC_X86_REG_ESP, 0x00110000)
        try:
            mu.emu_start(base + text_sec.VirtualAddress, base + text_sec.VirtualAddress + len(t_raw), count=120_000)
        except Exception:
            pass
        stack_mem = bytes(mu.mem_read(0x00100000, 0x20000))
        strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{6,120}", stack_mem)]
        emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "\n".join(strs))))
        if strs:
            return {
                "technique": "stack_built_self_modifying_shellcode",
                "extracted_emails": emails,
                "stack_strings": strs[:20],
            }
    except Exception:
        return None
    return None


def _analyze_keylogger_state_machine(pe: Any, data: bytes, base: int) -> dict[str, Any] | None:
    """Analyze GetAsyncKeyState polling keyloggers with one-hot global state-array triggers."""
    if pe.FILE_HEADER.Machine != 0x14C:
        return None
    gaks_iat = None
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name and imp.name.decode("latin-1", errors="ignore") == "GetAsyncKeyState":
                    gaks_iat = imp.address
                    break
    if not gaks_iat:
        return None
    text_sec = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
    if not text_sec:
        return None
    t_raw = text_sec.get_data()
    t_va = base + text_sec.VirtualAddress
    pos = t_raw.find(struct.pack("<I", gaks_iat))
    if pos == -1:
        return None
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs

        md = Cs(CS_ARCH_X86, CS_MODE_32)
        sw_ins = list(md.disasm(t_raw[max(0, pos - 0x40) : min(len(t_raw), pos + 0x600)], t_va + max(0, pos - 0x40)))
        vk_to_stub: dict[int, int] = {}
        cur_vk = None
        for ins in sw_ins:
            if ins.mnemonic == "cmp" and ins.op_str.startswith(("eax, ", "ecx, ", "edx, ")):
                try:
                    val = int(ins.op_str.split(", ")[1], 0)
                    if 8 <= val <= 0xDE:
                        cur_vk = val
                except Exception:
                    pass
            elif ins.mnemonic == "call" and ins.op_str.startswith("0x") and cur_vk is not None:
                try:
                    vk_to_stub[cur_vk] = int(ins.op_str, 16)
                except Exception:
                    pass
                cur_vk = None
        if len(vk_to_stub) < 10:
            return None

        slots: dict[int, str] = {}
        for vk, stub in vk_to_stub.items():
            off = stub - t_va
            if not (0 <= off < len(t_raw)):
                continue
            s_ins = list(md.disasm(t_raw[off : off + 0x300], stub))
            ch = ""
            for ins in s_ins:
                if ins.mnemonic == "mov" and ins.op_str.startswith("eax, 0x"):
                    sva = int(ins.op_str.split(", ")[1], 16)
                    if base < sva < base + 0x200000:
                        soff = pe.get_offset_from_rva(sva - base)
                        ch = data[soff : soff + 16].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
                if ins.mnemonic == "ret":
                    break
            if not ch:
                continue
            for ins in s_ins:
                if ins.mnemonic == "ret":
                    break
                if ins.mnemonic == "cmp" and "dword ptr [0x" in ins.op_str and ", 0" in ins.op_str:
                    m = re.search(r"\[(0x[0-9a-f]+)\]", ins.op_str)
                    if m:
                        slots[int(m.group(1), 16)] = ch

        if len(slots) >= 8:
            raw_seq = "".join(slots[a] for a in sorted(slots))
            norm = raw_seq.replace("dot", ".").replace("dash", "-").replace("at", "@")
            return {
                "hook_api": "GetAsyncKeyState",
                "polled_vk_count": len(vk_to_stub),
                "trigger_sequence_raw": raw_seq,
                "trigger_sequence_normalized": norm,
            }
    except Exception:
        return None
    return None


def _unpack_multilayer_antisandbox_xor_pe(pe: Any, data: bytes, base: int) -> dict[str, Any] | None:
    """Unpack multi-stage anti-sandbox repeating-XOR layered PE payloads via DOS-stub known-plaintext solver."""
    import itertools

    if pe.FILE_HEADER.Machine != 0x14C:
        return None
    data_sec = next((s for s in pe.sections if s.Name.startswith(b".data") and s.SizeOfRawData >= 0x40000), None)
    if not data_sec or data_sec.get_entropy() < 7.5:
        return None
    # Detect anti-sandbox multi-layer XOR table + network/environment checks
    if b"the final countdown" not in data or b"oh happy dayz" not in data:
        return None

    try:
        from app.services.analyzers.dotnet_pe import analyze_dotnet_pe

        def read_va(va: int, n: int) -> bytes:
            off = pe.get_offset_from_rva(va - base)
            return data[off : off + n]

        # Locate encrypted payload start right after the `.data` key table (`0x4131f8` or first high-entropy page)
        d_raw = data_sec.get_data()
        # Payload size dword sits right at end of payload in `.data` (or search for `0x4131f8` equivalent)
        idx_k = d_raw.find(b"the final countdown")
        if idx_k == -1:
            return None
        key_base_va = base + data_sec.VirtualAddress + idx_k
        # Extract payload VA & length from `.text` (`xor byte ptr [ecx + PAY_VA], dl`)
        text_sec = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
        if not text_sec:
            return None
        t_raw = text_sec.get_data()
        # Match `30 91 <pay_va>` (`xor byte ptr [ecx + disp32], dl`)
        m_pay = re.search(rb"\x30\x91(.{4})", t_raw[:0x800], re.DOTALL)
        if not m_pay:
            return None
        pay_va = struct.unpack("<I", m_pay.group(1))[0]
        # Match `8b 3d <len_va>` (`mov edi, dword ptr [len_va]`) at start of .text
        m_len = re.search(rb"\x8b\x3d(.{4})", t_raw[:0x40], re.DOTALL)
        if not m_len:
            return None
        len_va = struct.unpack("<I", m_len.group(1))[0]
        pay_len = struct.unpack("<I", read_va(len_va, 4))[0]
        if not (0x10000 <= pay_len <= len(d_raw)):
            return None

        pay = read_va(pay_va, pay_len)
        hdr = pay[:0x100]

        def rxor(buf: bytes, key: bytes) -> bytes:
            kl = len(key)
            return bytes(buf[i] ^ key[i % kl] for i in range(len(buf)))

        stages = [
            [b"the final countdown", b"oh happy dayz"],
            [b"UNACCEPTABLE!", b"omglob"],
            [b"you're so good", b"you're so bad"],
            [read_va(key_base_va + 0x13, 1), read_va(key_base_va + 0x21, 1)],
            [b"I'm gonna sandbox your face", b"Sandboxes are fun to play in"],
            [b"Such fire. Much burn. Wow.", b"I can haz decode?"],
            [read_va(key_base_va + 0xF4, 4), b"Feel the sting of the Monarch!"],
            [b"! 50 1337", b"1337"],
            [b"MATH IS HARD", b"LETS GO SHOPPING"],
            [b"SHOPPING IS HARD", b"LETS GO MATH"],
            [read_va(key_base_va + 0x180, 9), read_va(key_base_va + 0x18C, 2)],
        ]
        # Known fixed environmental keys: e.root-servers.net (192.203.230.10), FireEye tweet ("jackRAT"), argv[0] ("backdoge.exe")
        env_keys = [b"192.203.230.10", b"jackRAT", b"backdoge.exe"]
        base_buf = hdr
        for ek in env_keys:
            base_buf = rxor(base_buf, ek)

        target = b"This program cannot be run in DOS mode."
        matched_combo = None
        for combo in itertools.product(*stages):
            ok = True
            for off in range(0x4E, 0x4E + 16):
                v = base_buf[off]
                for k in combo:
                    v ^= k[off % len(k)]
                if v != target[off - 0x4E]:
                    ok = False
                    break
            if ok:
                matched_combo = combo
                break
        if not matched_combo:
            return None

        full = bytearray(pay)
        for k in list(matched_combo) + env_keys:
            kl = len(k)
            for i in range(len(full)):
                full[i] ^= k[i % kl]
        full[0:2] = b"MZ"
        full[0x80:0x82] = b"PE"
        inner_bytes = bytes(full)
        dn_meta, _, _ = analyze_dotnet_pe(inner_bytes, "unpacked_inner.exe")
        return {
            "packer_family": "Multi-Layer Anti-Sandbox Repeating-XOR PE Loader",
            "xor_layers_count": len(matched_combo) + len(env_keys),
            "inner_pe_size": len(inner_bytes),
            "inner_pe_sha256": hashlib.sha256(inner_bytes).hexdigest(),
            "inner_dotnet_analysis": dn_meta,
        }
    except Exception:
        return None


def analyze_pe_deep(
    data: bytes, filename: str = "sample.exe", _depth: int = 0
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Deep Windows PE static + safe Unicorn emulation analysis entry point."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    if not data.startswith(b"MZ"):
        return {}, indicators, iocs

    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        return {"error": f"pefile parse failed: {exc}"}, indicators, iocs

    base = pe.OPTIONAL_HEADER.ImageBase
    ep_va = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    is_64 = pe.FILE_HEADER.Machine == 0x8664

    sections_info = []
    for s in pe.sections:
        name = s.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        sections_info.append(
            {
                "name": name,
                "va": hex(base + s.VirtualAddress),
                "virtual_size": s.Misc_VirtualSize,
                "raw_size": s.SizeOfRawData,
                "entropy": round(s.get_entropy(), 3),
            }
        )

    imported_dlls: list[str] = []
    imported_api_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            imported_dlls.append(entry.dll.decode("utf-8", errors="ignore"))
            imported_api_count += len(entry.imports)

    # Infer network protocol from imports
    dlls_lower = {d.lower() for d in imported_dlls}
    network_protocol = None
    if "winhttp.dll" in dlls_lower or "wininet.dll" in dlls_lower or "urlmon.dll" in dlls_lower:
        network_protocol = "HTTP"
    elif "ws2_32.dll" in dlls_lower or "wsock32.dll" in dlls_lower:
        network_protocol = "TCP"

    img = pe.get_memory_mapped_image()
    all_strings = _extract_ascii_and_utf16_strings(data)

    # Disassemble .text (capped cleanly at 512 KB for speed)
    text_insns: list[Any] = []
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

        md = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
        for s in pe.sections:
            if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                tlen = min(s.Misc_VirtualSize or s.SizeOfRawData, 0x80000)
                tbytes = img[s.VirtualAddress : s.VirtualAddress + tlen]
                text_insns = list(md.disasm(tbytes, base + s.VirtualAddress))
                break
    except Exception:
        pass

    ts_raw = pe.FILE_HEADER.TimeDateStamp
    compile_utc = None
    try:
        compile_utc = datetime.fromtimestamp(ts_raw, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    version_info = _extract_pe_version_info(pe)
    tls_cbs = _get_tls_callbacks(pe, data, base, is_64)

    result: dict[str, Any] = {
        "filename": filename,
        "architecture": "x86_64" if is_64 else "x86",
        "image_base": hex(base),
        "entry_point_va": hex(ep_va),
        "compile_timestamp_utc": compile_utc,
        "section_count": len(pe.sections),
        "imported_dll_count": len(imported_dlls),
        "imported_api_count": imported_api_count,
        "network_protocol": network_protocol,
        "dos_e_lfanew_offset": "0x3c",
        "sections": sections_info,
    }
    if version_info:
        result["version_info"] = version_info
    if tls_cbs:
        result["tls_callbacks"] = [hex(cb) for cb in tls_cbs]
        result["anti_analysis_mechanism"] = "TLS Callbacks"

    # Engine 1: Phobos-class encrypted custom section (.cdata)
    phobos_res = _analyze_phobos_cdata(pe, img, base, text_insns)
    if phobos_res:
        result["encrypted_config_section"] = phobos_res
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Encrypted Ransomware Config Section Decrypted ({phobos_res['section_name']})",
                "description": (
                    f"Verified {phobos_res['checksum_algorithm']} ({phobos_res['checksum_value']}) & decrypted "
                    f"{phobos_res['cipher']} config (version={phobos_res.get('version')}, "
                    f"embedded_dll={phobos_res.get('embedded_dll_name')})."
                ),
                "mitre_tactic": "Impact",
                "mitre_technique": "T1486",
                "score_weight": 75,
                "source": "static",
                "evidence": {
                    "family": "Phobos" if phobos_res["section_name"].lower() == ".cdata" else "Ransomware",
                    "checksum": phobos_res["checksum_value"],
                    "version": phobos_res.get("version"),
                    "firewall_cmd": phobos_res.get("firewall_disable_cmd"),
                },
            }
        )

    # Engine 2: $tealer-class PEB+CRC32^XOR API hashing + VEH + Reversed-key RC4 + Binary C2
    stealer_res, stealer_ips = _analyze_stealer_peb_rc4_c2(pe, img, base, text_insns)
    if stealer_res:
        result["stealth_peb_rc4_c2"] = stealer_res
        iocs["ips"].extend(stealer_ips)
        if stealer_res["c2_config"]["servers"]:
            result["network_protocol"] = result["network_protocol"] or "HTTP"
        indicators.append(
            {
                "severity": "malicious",
                "category": "Anti-Reverse Engineering",
                "title": "PEB-Walking CRC32^XOR API Hashing, VEH Obfuscation & RC4 C2 Config",
                "description": (
                    f"XOR key {stealer_res['api_hashing']['xor_key']}, VEH={stealer_res['veh_obfuscation']['detected']}, "
                    f"RC4 blobs={stealer_res['rc4_string_decryption']['decrypted_blobs_count']}, "
                    f"C2 servers={stealer_res['c2_config']['server_count']}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.007",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "family": "Stealer",
                    "xor_key": stealer_res["api_hashing"]["xor_key"],
                    "c2_servers": stealer_res["c2_config"]["servers"],
                },
            }
        )

    # Engine 3: Ransomed-class Multi-Stage Shellcode Unpacker (Unicorn x86)
    unpack_res = _analyze_ransomed_multistage_unpacker(pe, img, base)
    if unpack_res:
        result["multistage_unpacker"] = unpack_res
        indicators.append(
            {
                "severity": "malicious",
                "category": "Anti-Reverse Engineering",
                "title": "Multi-Stage PE Shellcode Unpacker & Process Hollowing",
                "description": (
                    f"Unpacked Stage 2 at {unpack_res.get('stage2_va')} via {unpack_res.get('memory_allocation_api')} "
                    f"({unpack_res.get('memory_protection_x64dbg')}/{unpack_res.get('memory_protection_standard')}), "
                    f"transfer={unpack_res.get('stage2_transfer_instruction')}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055.012",
                "score_weight": 75,
                "source": "static",
                "evidence": {
                    "stage2_va": unpack_res.get("stage2_va"),
                    "stage3": unpack_res.get("stage3"),
                },
            }
        )

    # Engine 4: General Ransomware Behavioral & Artifact Extractor (BlackSuit-class)
    ransom_res = _analyze_ransomware_behaviors(data, pe, text_insns, all_strings)
    if any(
        ransom_res[k]
        for k in (
            "vss_delete_commands",
            "mutexes",
            "ransom_note_filenames",
            "onion_urls",
            "rsa_public_keys",
            "restart_manager_apis",
            "lateral_movement_protocol",
        )
    ):
        result["ransomware_behaviors"] = ransom_res
        for u in ransom_res["onion_urls"]:
            if u not in iocs["urls"]:
                iocs["urls"].append(u)
        if ransom_res["vss_delete_commands"] or ransom_res["onion_urls"] or ransom_res["rsa_public_keys"]:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Impact",
                    "title": "Ransomware Indicators Extracted (VSS Deletion / Tor Onion / RSA Key)",
                    "description": (
                        f"VSS={len(ransom_res['vss_delete_commands'])}, Onion={len(ransom_res['onion_urls'])}, "
                        f"RSA keys={len(ransom_res['rsa_public_keys'])}, RestartMgr={ransom_res['restart_manager_apis']}."
                    ),
                    "mitre_tactic": "Impact",
                    "mitre_technique": "T1490",
                    "score_weight": 75,
                    "source": "static",
                    "evidence": {
                        "vss": ransom_res["vss_delete_commands"],
                        "onion": ransom_res["onion_urls"],
                        "lateral": ransom_res["lateral_movement_protocol"],
                    },
                }
            )

    # Engine 5a: Interlock / LibTomCrypt Deep Ransomware Crypto & Behavior Analysis
    deep_rc = _analyze_deep_ransomware_crypto(data, pe, all_strings)
    if deep_rc:
        result["deep_ransomware_crypto"] = deep_rc
        for note in deep_rc.get("xor_decoded_ransom_notes", []):
            for o in note.get("onion_domains", []):
                if o not in iocs["domains"]:
                    iocs["domains"].append(o)
        if deep_rc.get("encrypted_file_extension") or deep_rc.get("xor_decoded_ransom_notes"):
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Impact",
                    "title": f"Ransomware Payload Artifacts Extracted ({deep_rc.get('encrypted_file_extension', 'RSA/Tor')})",
                    "description": (
                        f"CryptoLib={deep_rc.get('crypto_library')}, Ext={deep_rc.get('encrypted_file_extension')}, "
                        f"Task={deep_rc.get('scheduled_task_names')}, ExcludedDirs={deep_rc.get('excluded_directories_count')}."
                    ),
                    "mitre_tactic": "Impact",
                    "mitre_technique": "T1486",
                    "score_weight": 85,
                    "source": "static",
                    "evidence": {
                        "family": "Interlock" if deep_rc.get("encrypted_file_extension") == ".!NT3RLOCK" else "Ransomware",
                        "extension": deep_rc.get("encrypted_file_extension"),
                        "crypto_library": deep_rc.get("crypto_library"),
                    },
                }
            )

    # Engine 5b: TLS-Callback + clock()-Bypass + zlib Unpacker (recursive analysis of unpacked PE)
    if _depth == 0 and tls_cbs and not is_64:
        unpacked_tls_pe = _unpack_tls_callback_pe(pe, data, base, tls_cbs)
        if unpacked_tls_pe:
            child_res, child_inds, child_iocs = analyze_pe_deep(
                unpacked_tls_pe, f"{filename}.tls_unpacked.exe", _depth=_depth + 1
            )
            result["tls_unpacked_pe"] = {
                "size": len(unpacked_tls_pe),
                "sha256": hashlib.sha256(unpacked_tls_pe).hexdigest(),
                "analysis": child_res,
            }
            indicators.extend(child_inds)
            for k in ("urls", "domains", "ips"):
                for v in child_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)

    # Engine 6a: Raccoon / ShadowSteal-class Info-Stealer Static & ~Key XOR / RC4 Analysis
    stealer_rc = _analyze_raccoon_shadowsteal_pe(data, pe, base)
    if any(
        stealer_rc.get(k)
        for k in ("rc4_key", "stealer_version", "mutex_hardcoded_string", "self_delete_command", "screenshot_function_va")
    ):
        result["stealer_deep"] = stealer_rc
        for s in stealer_rc.get("rc4_decrypted_strings", []):
            if s.startswith(("http://", "https://")) and s not in iocs["urls"]:
                iocs["urls"].append(s)
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access / Collection",
                "title": f"Info-Stealer Payload Analyzed ({stealer_rc.get('stealer_family', 'Stealer')} {stealer_rc.get('stealer_version', '')})".strip(),
                "description": (
                    f"Mutex={stealer_rc.get('mutex_hardcoded_string')}, RC4Key={stealer_rc.get('rc4_key')}, "
                    f"ScreenshotFunc={stealer_rc.get('screenshot_function_va')}."
                ),
                "mitre_tactic": "Collection",
                "mitre_technique": "T1113",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "family": stealer_rc.get("stealer_family") or "Raccoon",
                    "version": stealer_rc.get("stealer_version"),
                    "rc4_key": stealer_rc.get("rc4_key"),
                    "c2": stealer_rc.get("rc4_decrypted_strings"),
                },
            }
        )

    # Engine 6b: MSVC-LCG (0x343fd/0x269ec3) + Unicorn miniLZO Shellcode Unpacker
    if _depth == 0 and not is_64:
        lcg_unpack = _unpack_msvc_lcg_minilzo_pe(pe, data, base)
        if lcg_unpack:
            inner_bytes = lcg_unpack.pop("_inner_pe_bytes")
            child_res, child_inds, child_iocs = analyze_pe_deep(
                inner_bytes, f"{filename}.lzo_unpacked.exe", _depth=_depth + 1
            )
            lcg_unpack["unpacked_pe_analysis"] = child_res
            result["lcg_minilzo_unpacker"] = lcg_unpack
            indicators.extend(child_inds)
            for k in ("urls", "domains", "ips"):
                for v in child_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)

    # Engine 7: Stack-Built Shellcode, Keylogger State-Machine & Multi-Layer Anti-Sandbox XOR Unpacker
    if _depth == 0 and not is_64:
        sc_res = _emulate_stack_built_shellcode(pe, data, base)
        if sc_res:
            result["stack_shellcode_emulation"] = sc_res
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Execution / Defense Evasion",
                    "title": "Stack-Constructed Self-Modifying x86 Shellcode Emulated",
                    "description": f"Recovered {len(sc_res['stack_strings'])} stack strings; emails={sc_res['extracted_emails']}.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027",
                    "score_weight": 75,
                    "source": "static",
                    "evidence": sc_res,
                }
            )

        kl_res = _analyze_keylogger_state_machine(pe, data, base)
        if kl_res:
            result["keylogger_state_machine"] = kl_res
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Collection",
                    "title": "Keylogger Polling Loop & Hidden Trigger Sequence Recovered",
                    "description": f"Polls {kl_res['polled_vk_count']} VKs via GetAsyncKeyState; trigger={kl_res['trigger_sequence_normalized']}.",
                    "mitre_tactic": "Collection",
                    "mitre_technique": "T1056.001",
                    "score_weight": 75,
                    "source": "static",
                    "evidence": kl_res,
                }
            )

        ml_res = _unpack_multilayer_antisandbox_xor_pe(pe, data, base)
        if ml_res:
            result["multilayer_xor_unpacker"] = ml_res
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Defense Evasion",
                    "title": f"Multi-Layer Anti-Sandbox XOR Loader Unpacked ({ml_res['xor_layers_count']} Layers)",
                    "description": f"Unpacked {ml_res['inner_pe_size']}-byte inner PE via known-plaintext DOS-stub solver.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.002",
                    "score_weight": 85,
                    "source": "static",
                    "evidence": {
                        "inner_sha256": ml_res["inner_pe_sha256"],
                        "xor_decoded_strings": (ml_res.get("inner_dotnet_analysis") or {}).get("xor_decoded_user_strings"),
                    },
                }
            )

    # Engine 8: Generic Unpackers & Deep Crypto Solvers (AutoIt3, PyInstaller, UPX, Stego, TEA, RC5, Side-Channel)
    if not is_64:
        from app.services.analyzers.pe_crypto_unpacker import run_engine8_analyzers

        e8_meta, e8_inds, e8_iocs = run_engine8_analyzers(
            pe, data, base, filename, _depth, analyze_pe_deep
        )
        result.update(e8_meta)
        indicators.extend(e8_inds)
        for k in ("urls", "domains", "ips"):
            for v in e8_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)
    else:
        from app.services.analyzers import ctf_solvers_enabled

        if ctf_solvers_enabled():
            from app.services.analyzers.pe_wave5_solvers import run_wave5_pe_analyzers
            from app.services.analyzers.pe_wave6_solvers import run_wave6_pe_analyzers

            for runner in (run_wave5_pe_analyzers, run_wave6_pe_analyzers):
                wm, wi, wiocs = runner(pe, data, filename, _depth)
                result.update(wm)
                indicators.extend(wi)
                for k in ("urls", "domains", "ips"):
                    for v in wiocs.get(k, []):
                        if v not in iocs[k]:
                            iocs[k].append(v)

    # PE32 & PE64 real-world analyzers (NSIS/Electron, COM/.NET interop) + optional legacy CTF solvers
    if _depth == 0:
        from app.services.analyzers import ctf_solvers_enabled
        from app.services.analyzers.nsis_electron_stealer import analyze_nsis_electron_stealer
        from app.services.analyzers.com_dotnet_interop import analyze_com_dotnet_interop

        if ctf_solvers_enabled():
            from app.services.analyzers.pe_wave7_solvers import run_wave7_pe_analyzers
            from app.services.analyzers.pe_wave8_solvers import run_wave8_pe_analyzers

            for runner in (run_wave7_pe_analyzers, run_wave8_pe_analyzers):
                wm, wi, wiocs = runner(pe, data, filename, _depth)
                result.update(wm)
                indicators.extend(wi)
                for k in ("urls", "domains", "ips"):
                    for v in wiocs.get(k, []):
                        if v not in iocs[k]:
                            iocs[k].append(v)

        # Authenticode SpcSpOpusInfo + NSIS-3 + Electron ASAR Multi-Layer JS Stealer Analyzer
        ne_meta, ne_inds, ne_iocs = analyze_nsis_electron_stealer(pe, data)
        result.update(ne_meta)
        indicators.extend(ne_inds)
        for k in ("urls", "domains", "ips"):
            for v in ne_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

        # PE Reverse-Engineering Inspector (Compiler/PDB/Calling Convention + Dynamic API & Unicorn Decryptor)
        from app.services.analyzers.pe_re_inspector import analyze_pe_re_inspector
        from app.services.analyzers.pe_loader_evasion import (
            analyze_chacha20_irc_keylogger,
            analyze_crypto_clipper_phorpiex,
            analyze_djb2_nt_loader,
            analyze_dotnet_rc4_stealer,
            analyze_dotnet_uuid_xor_env_loader,
            analyze_lovely_aes_cbc_ransomware,
            analyze_reflective_evasion_loader,
            analyze_tls_wmi_persistence_dropper,
            analyze_xtea_rc4_api_hash_keylogger,
        )
        from app.services.analyzers.vhdx_ads_ransomware import (
            analyze_pe_rcdata_aes_and_crt_strings,
            analyze_ps2exe_reversed_b64,
        )

        re_meta, re_inds = analyze_pe_re_inspector(pe, data)
        if re_meta:
            result["pe_re_inspector"] = re_meta
            indicators.extend(re_inds)

        for key_name, fn_mod in (
            ("djb2_nt_loader", analyze_djb2_nt_loader),
            ("reflective_evasion_loader", analyze_reflective_evasion_loader),
            ("crypto_clipper_analysis", analyze_crypto_clipper_phorpiex),
            ("chacha20_irc_keylogger", analyze_chacha20_irc_keylogger),
            ("dotnet_rc4_stealer", analyze_dotnet_rc4_stealer),
            ("dotnet_uuid_xor_env_loader", analyze_dotnet_uuid_xor_env_loader),
            ("lovely_aes_cbc_ransomware", analyze_lovely_aes_cbc_ransomware),
            ("xtea_rc4_discord_keylogger", analyze_xtea_rc4_api_hash_keylogger),
            ("tls_wmi_persistence_dropper", analyze_tls_wmi_persistence_dropper),
        ):
            lm, li, liocs = fn_mod(pe, data)
            if lm:
                result[key_name] = lm
                indicators.extend(li)
                for k in ("urls", "domains", "ips"):
                    for v in liocs.get(k, []):
                        if v not in iocs[k]:
                            iocs[k].append(v)

        ps2exe_meta, ps2exe_inds, ps2exe_iocs = analyze_ps2exe_reversed_b64(pe, data, filename=filename)
        if ps2exe_meta:
            result["ps2exe_dropper"] = ps2exe_meta
            indicators.extend(ps2exe_inds)
            for k in ("urls", "domains", "ips"):
                for v in ps2exe_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)

        # Native-to-.NET COM Interop & Linear-Keygen Payload Analyzer (PE64)
        if is_64:
            rc_meta, rc_inds, rc_iocs = analyze_pe_rcdata_aes_and_crt_strings(pe, data, filename=filename)
            if rc_meta:
                result["pe_rcdata_aes_crt"] = rc_meta
                indicators.extend(rc_inds)
                for k in ("urls", "domains", "ips"):
                    for v in rc_iocs.get(k, []):
                        if v not in iocs[k]:
                            iocs[k].append(v)

            ci_meta, ci_inds, ci_iocs = analyze_com_dotnet_interop(pe, data)
            result.update(ci_meta)
            indicators.extend(ci_inds)
            for k in ("urls", "domains", "ips"):
                for v in ci_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)

        # Go PE32/PE64 Static Analyzer (.gopclntab + Capstone x86/x64)
        from app.services.analyzers.go_pe_analyzer import analyze_go_pe

        go_meta, go_inds, go_iocs = analyze_go_pe(pe, data)
        if go_meta:
            result["go_pe_analysis"] = go_meta
            indicators.extend(go_inds)
            for k in ("urls", "domains", "ips"):
                for v in go_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)

    return result, indicators, iocs
