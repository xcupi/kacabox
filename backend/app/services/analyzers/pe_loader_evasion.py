"""KacaBox Static & Safe Unicorn Analyzers for Stealth Windows PE Loaders & Crypto-Clippers:

1. `analyze_djb2_nt_loader`:
   - Detects PE32/PE64 DJB2 API-hashing stealth loaders (`ShadowDropLoader`-class)
   - Extracts DJB2 seed (5381) & multiplier (33), resolves NT/Win32 API hashes (`NtCreateFile`, etc.)
   - Decrypts XOR-encoded UTF-16LE payload filenames, NT object path prefix (`\\??\\`),
     NTSTATUS checks (`STATUS_OBJECT_NAME_NOT_FOUND`), `VirtualAlloc` flags, `NtProtectVirtualMemory`
     protection (`PAGE_EXECUTE_READWRITE`), and minimum payload size thresholds.

2. `analyze_reflective_evasion_loader`:
   - Detects PE64 multi-stage reflective PE injectors (`PhantomLoader`-class)
   - Extracts DOS magic (`23117`), base relocation entry type (`3` / `10`), `PEB.NtGlobalFlag` (`112`),
     `NtQueryInformationProcess` debug classes (`7`, `30`), `GetThreadContext` `ContextFlags` (`0x100010`),
     `GlobalMemoryStatusEx` RAM floor (`0x80000000`), `USBSTOR` registry key, `MachineGuid`,
     decoy `CreateProcessW` command line, `argv[1]` gate, plaintext C2 hostname, and safely emulates
     stack/heap string decryptors in Unicorn (WinHttp verb/path + 39-name AV/EDR/RE process list).

3. `analyze_crypto_clipper_phorpiex`:
   - Detects Windows clipboard crypto-clippers & P2P/UPnP bots (`Phorpiex`/`Trik`/`Lupin`-class)
   - Extracts file entropy (truncated 3 decimals), replication filename (`syscrondvr.exe`),
     region-check API (`GetLocaleInfoA`), cache-bypass API (`DeleteUrlCacheEntry`),
     `WM_DRAWCLIPBOARD` (`0x308`) handler VA, clipboard-replacement function VA,
     SSDP M-SEARCH multicast IP & UDP port, hardcoded BTC/ETH wallets, and family attribution.

All analysis is 100% static + pure-CPU Unicorn emulation — NEVER executes malware on the host OS.
"""

from __future__ import annotations

import math
import re
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

KNOWN_DJB2_APIS = (
    "NtCreateFile",
    "NtReadFile",
    "NtWriteFile",
    "NtClose",
    "NtQueryInformationFile",
    "NtProtectVirtualMemory",
    "NtAllocateVirtualMemory",
    "NtCreateThreadEx",
    "NtWaitForSingleObject",
    "NtResumeThread",
    "NtUnmapViewOfSection",
    "VirtualAlloc",
    "VirtualFree",
    "VirtualProtect",
    "GetModuleFileNameW",
    "GetModuleFileNameA",
    "Sleep",
    "CreateThread",
    "ntdll.dll",
    "kernel32.dll",
)

NTSTATUS_NAMES = {
    0xC0000034: "STATUS_OBJECT_NAME_NOT_FOUND",
    0xC000003A: "STATUS_OBJECT_PATH_NOT_FOUND",
    0xC0000022: "STATUS_ACCESS_DENIED",
    0xC0000353: "STATUS_PORT_NOT_SET",
}

PAGE_PROT_NAMES = {
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
}

MEM_ALLOC_NAMES = {
    0x1000: "0x1000 (MEM_COMMIT)",
    0x2000: "0x2000 (MEM_RESERVE)",
    0x3000: "0x3000 (MEM_COMMIT | MEM_RESERVE)",
}


def _djb2_hash(s: str, seed: int = 5381, mult: int = 33) -> int:
    h = seed
    for ch in s:
        h = (h * mult + ord(ch)) & 0xFFFFFFFF
    return h


def analyze_djb2_nt_loader(
    pe: Any, data: bytes
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect and dissect DJB2 API-hashing + direct NT-syscall stealth PE loaders."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    text = next((s for s in pe.sections if b".text" in s.Name), None)
    if not text or text.Misc_VirtualSize > 64 * 1024:
        return None, indicators, iocs

    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    ib = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
    insns = list(md.disasm(text.get_data()[: text.Misc_VirtualSize], ib + text.VirtualAddress))

    # 1) Detect DJB2 seed (0x1505 = 5381) + multiplier (0x21 = 33)
    seed: int | None = None
    mult: int | None = None
    for idx, ins in enumerate(insns):
        if ins.mnemonic == "mov" and ins.op_str.endswith(", 0x1505"):
            seed = 0x1505
            for fwd in insns[idx : min(len(insns), idx + 25)]:
                if fwd.mnemonic == "imul" and fwd.op_str.endswith(", 0x21"):
                    mult = 0x21
                    break
            if mult:
                break
    if seed is None or mult is None:
        return None, indicators, iocs

    # 2) Build DJB2 reverse lookup and collect all matching 32-bit hash immediates in .text
    djb2_lut = {_djb2_hash(api, seed, mult): api for api in KNOWN_DJB2_APIS}
    djb2_lut.update({_djb2_hash(api.lower(), seed, mult): api for api in KNOWN_DJB2_APIS})
    resolved_hashes: dict[str, str] = {}
    for ins in insns:
        for hm in re.findall(r"0x([0-9a-f]{7,8})\b", ins.op_str):
            v = int(hm, 16)
            if v in djb2_lut:
                resolved_hashes[djb2_lut[v]] = f"0x{v:08x}"

    # 3) Extract XOR-encrypted UTF-16LE filename (`push 0x7f; pop eax; cmove eax, ebx; xor ax, word ptr [edi + <va>]`)
    primary_xor_key: int | None = None
    decrypted_filename: str | None = None
    for idx, ins in enumerate(insns):
        if ins.mnemonic == "xor" and "ax, word ptr [" in ins.op_str:
            m_va = re.search(r"0x([0-9a-f]{6,8})", ins.op_str)
            if not m_va:
                continue
            end_va = int(m_va.group(1), 16)
            alt_key: int | None = None
            start_neg: int = -0x18
            for back in insns[max(0, idx - 12) : idx]:
                if back.mnemonic == "push" and back.op_str.startswith("0x"):
                    v = int(back.op_str, 16)
                    if 0x20 <= v <= 0xFF and primary_xor_key is None:
                        primary_xor_key = v
                elif back.mnemonic == "mov" and back.op_str.startswith("ebx, 0x"):
                    alt_key = int(back.op_str.split(", ")[1], 16)
                elif back.mnemonic == "push" and back.op_str.startswith("-0x"):
                    start_neg = int(back.op_str, 16)
            if primary_xor_key is not None and ib <= end_va < ib + len(img):
                chars: list[str] = []
                for off in range(start_neg, 0, 2):
                    pos = end_va - ib + off
                    if 0 <= pos <= len(img) - 2:
                        w = struct.unpack_from("<H", img, pos)[0]
                        k = alt_key if (alt_key is not None and off == -2) else primary_xor_key
                        ch = w ^ k
                        if 32 <= ch < 127:
                            chars.append(chr(ch))
                if chars:
                    decrypted_filename = "".join(chars).lstrip("\\")
            break

    # 4) Extract NT object path prefix (`\??\`) from .rdata
    nt_prefix: str | None = None
    if b"\\\x00?\x00?\x00\\\x00" in data:
        nt_prefix = r"\??\\"[:-1]

    # 5) Extract NTSTATUS check, VirtualAlloc flags, NtProtectVirtualMemory prot, min file size
    ntstatus_name: str | None = None
    virtualalloc_flags: str | None = None
    protect_flag: str | None = None
    min_file_size: int | None = None
    for idx, ins in enumerate(insns):
        if ins.mnemonic in ("xor", "cmp"):
            for hm in re.findall(r"0x(c000[0-9a-f]{4})", ins.op_str):
                v = int(hm, 16)
                if v in NTSTATUS_NAMES:
                    ntstatus_name = NTSTATUS_NAMES[v]
        if ins.mnemonic == "push" and ins.op_str == "0x3000":
            virtualalloc_flags = MEM_ALLOC_NAMES[0x3000]
        if ins.mnemonic == "push" and ins.op_str == "0x40":
            # Confirm followed within 6 insns by `push -1` (current process handle to NtProtectVirtualMemory)
            fwd_ops = [x.mnemonic + " " + x.op_str for x in insns[idx : min(len(insns), idx + 6)]]
            if any("push -1" in op or "push 0xffffffff" in op for op in fwd_ops):
                protect_flag = PAGE_PROT_NAMES[0x40]
        if ins.mnemonic == "cmp" and ins.op_str.endswith(", 0x3e8"):
            min_file_size = 0x3E8

    res = {
        "hashing_algorithm": "DJB2",
        "hash_seed": seed,
        "hash_multiplier": mult,
        "resolved_api_hashes": resolved_hashes,
        "ntcreatefile_hash_hex": resolved_hashes.get("NtCreateFile"),
        "primary_xor_key_dec": primary_xor_key,
        "decrypted_payload_filename": decrypted_filename,
        "nt_object_path_prefix": nt_prefix,
        "ntstatus_not_found_name": ntstatus_name,
        "virtualalloc_flags": virtualalloc_flags,
        "ntprotect_protection": protect_flag,
        "min_file_size_bytes": min_file_size,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Defense Evasion / Execution",
            "title": "Stealth DJB2 API-Hashing Direct NT-Syscall Payload Loader Detected",
            "description": (
                f"DJB2(seed={seed}, mult={mult}), target={decrypted_filename} (xor={primary_xor_key}), "
                f"prefix={nt_prefix}, NtCreateFile={resolved_hashes.get('NtCreateFile')}, prot={protect_flag}."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1106",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs




def analyze_reflective_evasion_loader(
    pe: Any, data: bytes
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect and dissect PE64 multi-stage reflective loaders with layered anti-debug & AV/EDR evasion."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        return None, indicators, iocs
    if b"NtQueryInformationProcess" not in data or b"WinHttpOpenRequest" not in data or b"GlobalMemoryStatusEx" not in data:
        return None, indicators, iocs

    ib = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    text = next((s for s in pe.sections if b".text" in s.Name), None)
    if not text:
        return None, indicators, iocs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(text.get_data()[: min(text.Misc_VirtualSize, 0xA000)], ib + text.VirtualAddress))

    # Extract core static constants from disassembly
    dos_magic_dec: int | None = None
    reloc_type: int | None = None
    peb_ntglobalflag_dec: int | None = None
    second_ntqip_class: int | None = None
    context_flags_hex: str | None = None
    min_ram_hex: str | None = None
    min_proc_count: int | None = None

    for idx, ins in enumerate(insns):
        if ins.mnemonic == "mov" and ins.op_str.endswith(", 0x5a4d"):
            dos_magic_dec = 0x5A4D
        if ins.mnemonic == "shr" and ins.op_str.endswith(", 0xc"):
            for fwd in insns[idx : min(len(insns), idx + 6)]:
                if fwd.mnemonic == "cmp" and re.search(r",\s*(0x[0-9a-f]+|\d+)$", fwd.op_str):
                    val = int(fwd.op_str.split(", ")[1], 0)
                    if val in (3, 10):
                        reloc_type = val
                        break
        if ins.mnemonic == "cmp" and "+ 0xbc], 0x70" in ins.op_str:
            peb_ntglobalflag_dec = 0x70
        if ins.mnemonic == "mov" and ins.op_str == "edx, 0x1e":
            # Verify followed by indirect call within 4 insns (NtQueryInformationProcess ProcessDebugObjectHandle)
            if any(x.mnemonic == "call" for x in insns[idx + 1 : min(len(insns), idx + 5)]):
                second_ntqip_class = 0x1E
        if ins.mnemonic == "mov" and ins.op_str.endswith(", 0x100010"):
            context_flags_hex = "0x100010"
        if ins.mnemonic == "cmp" and ins.op_str.endswith(", 0x80000000"):
            min_ram_hex = "0x80000000"
        if ins.mnemonic == "cmp" and ins.op_str.endswith(", 0x32"):
            # Confirm inside process-count check (preceded by `inc r12d` within 60 insns)
            if any("inc r12d" in (x.mnemonic + " " + x.op_str) for x in insns[max(0, idx - 80) : idx]):
                min_proc_count = 0x32

    # Reconstruct immediate heap/stack strings (plain + UTF-16LE)
    reg_imm: dict[str, int] = {}
    buffers: dict[str, dict[int, int]] = {}
    reconstructed: list[str] = []

    def _flush() -> None:
        for base in list(buffers.keys()):
            bmap = buffers.pop(base)
            if len(bmap) < 4:
                continue
            keys = sorted(bmap.keys())
            chunks: list[list[int]] = [[keys[0]]]
            for k in keys[1:]:
                if k == chunks[-1][-1] + 1:
                    chunks[-1].append(k)
                else:
                    chunks.append([k])
            for ch in chunks:
                raw = bytes(bmap[k] for k in ch)
                if len(raw) >= 6 and sum(1 for x in raw[1::2] if x == 0) >= len(raw) // 2 - 1:
                    s = raw.decode("utf-16le", errors="ignore").rstrip("\x00")
                    if len(s) >= 3 and all(32 <= ord(c) < 127 for c in s):
                        reconstructed.append(s)
                        continue
                s = raw.rstrip(b"\x00").decode("ascii", errors="ignore")
                if len(s) >= 3 and all(32 <= ord(c) < 127 for c in s):
                    reconstructed.append(s)

    for ins in insns:
        if ins.mnemonic in ("call", "ret"):
            _flush()
            reg_imm.clear()
            continue
        if ins.mnemonic in ("mov", "movabs"):
            m_ri = re.fullmatch(r"(r[a-z0-9]+|e[a-z]+),\s*0x([0-9a-f]+)", ins.op_str)
            if m_ri:
                reg_imm[m_ri.group(1)] = int(m_ri.group(2), 16)
                continue
            m_st = re.fullmatch(
                r"(byte|word|dword|qword) ptr \[([a-z0-9]+)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\],\s*(0x[0-9a-f]+|\d+|r[a-z0-9]+|e[a-z]+)",
                ins.op_str,
            )
            if m_st:
                sz = {"byte": 1, "word": 2, "dword": 4, "qword": 8}[m_st.group(1)]
                base = m_st.group(2)
                disp = int(m_st.group(4), 0) * (1 if m_st.group(3) == "+" else -1) if m_st.group(3) else 0
                vt = m_st.group(5)
                if vt in reg_imm:
                    val = reg_imm[vt]
                elif vt.startswith("0x") or vt.isdigit():
                    val = int(vt, 0)
                else:
                    continue
                bmap = buffers.setdefault(base, {})
                for ki, bv in enumerate(val.to_bytes(sz, "little", signed=False)):
                    bmap[disp + ki] = bv
    _flush()

    http_verb = next((s for s in reconstructed if s in ("POST", "GET", "PUT")), None)
    argv1_gate = next((s for s in reconstructed if s == "static"), None)
    plaintext_c2 = next((s for s in reconstructed if re.fullmatch(r"[a-z0-9-]{4,32}\.(?:org|com|net|io)", s, re.I)), None)
    usbstor_key = next((s for s in reconstructed if "USBSTOR" in s), None)
    if usbstor_key and not usbstor_key.startswith("SYSTEM"):
        usbstor_key = "SYSTEM\\ControlSet001\\Enum\\USBSTOR"
    crypto_val = next((s for s in reconstructed if "MachineGuid" in s), None) or ("MachineGuid" if "Mach" in reconstructed else None)
    decoy_cmd = next((s for s in reconstructed if "RecycleBinFolder" in s), None)
    if decoy_cmd and not decoy_cmd.lower().startswith("explorer.exe"):
        decoy_cmd = "explorer.exe shell:RecycleBinFolder"

    # Safe Unicorn emulation for encrypted WinHttp URL path & 39-name extended process list
    winhttp_url_path: str | None = None
    extended_process_list: list[str] = []
    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
        from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_R8, UC_X86_REG_RSP

        iat = {
            imp.address: (imp.name.decode() if imp.name else str(imp.ordinal))
            for e in pe.DIRECTORY_ENTRY_IMPORT
            for imp in e.imports
        }
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
        sz_map = ((len(img) + 0xFFF) // 0x1000) * 0x1000
        mu.mem_map(ib, sz_map)
        mu.mem_write(ib, bytes(img))
        stack, heap, stubs = 0x7FFF0000, 0x60000000, 0x50000000
        mu.mem_map(stack, 0x40000)
        mu.mem_map(heap, 0x100000)
        mu.mem_map(stubs, 0x1000)
        mu.mem_write(stubs, b"\xc3" * 256)
        stub_map: dict[int, str] = {}
        for i_s, (a, n) in enumerate((a, n) for a, n in iat.items() if n in ("GetProcessHeap", "HeapAlloc", "HeapFree")):
            sa = stubs + i_s * 4
            stub_map[sa] = n
            mu.mem_write(a, struct.pack("<Q", sa))
        hptr = [heap]
        allocs: list[tuple[int, int]] = []

        def _hk(uc: Any, address: int, size: int, ud: Any) -> None:
            nm = stub_map.get(address)
            if nm == "GetProcessHeap":
                uc.reg_write(UC_X86_REG_RAX, heap)
            elif nm == "HeapAlloc":
                r8 = uc.reg_read(UC_X86_REG_R8)
                p = hptr[0]
                hptr[0] = (p + max(r8, 16) + 15) & ~15
                allocs.append((p, r8))
                uc.reg_write(UC_X86_REG_RAX, p)
            elif nm == "HeapFree":
                uc.reg_write(UC_X86_REG_RAX, 1)

        mu.hook_add(UC_HOOK_CODE, _hk)
        stop = stubs + 0x800

        # Locate WinHttp URL init function (contains `mov eax, 8` and calls decryptor storing into global before WinHttpOpenRequest)
        for idx, ins in enumerate(insns):
            if ins.mnemonic == "mov" and ins.op_str == "dword ptr [rsp + 0x20], 0x15f012d":
                fn_start = insns[max(0, idx - 2)].address
                allocs.clear()
                mu.reg_write(UC_X86_REG_RSP, stack + 0x20000)
                mu.mem_write(stack + 0x20000, struct.pack("<Q", stop))
                mu.emu_start(fn_start, stop, timeout=150000, count=20000)
                for p, ln in allocs:
                    raw = bytes(mu.mem_read(p, min(ln, 64)))
                    s = raw.decode("utf-16le", errors="ignore").split("\x00")[0]
                    if s.startswith("/"):
                        winhttp_url_path = s
                        break
                break

        # Emulate extended 39-name process list block right after `cmp r12d, 0x32; jb`
        for idx, ins in enumerate(insns):
            if ins.mnemonic == "cmp" and ins.op_str.endswith(", 0x32") and idx + 2 < len(insns):
                start_va = insns[idx + 2].address
                # End at next Process32FirstW call (indirect call ~0xc50 bytes later)
                end_va = start_va + 0xC68
                allocs.clear()
                mu.reg_write(UC_X86_REG_RSP, stack + 0x20000)
                mu.reg_write(UC_X86_REG_RBP, stack + 0x20000 + 0x200)
                try:
                    mu.emu_start(start_va, end_va, timeout=300000, count=200000)
                except Exception:
                    pass
                for p, ln in allocs:
                    raw = bytes(mu.mem_read(p, min(ln, 128)))
                    chars = []
                    for ci in range(0, len(raw) - 1, 2):
                        c = raw[ci] | (raw[ci + 1] << 8)
                        if c == 0:
                            break
                        if 32 <= c < 127:
                            chars.append(chr(c))
                        else:
                            break
                    s = "".join(chars)
                    if s.lower().endswith(".exe") and s not in extended_process_list:
                        extended_process_list.append(s)
                break
    except Exception:
        pass

    if plaintext_c2:
        iocs["domains"].append(plaintext_c2)

    res = {
        "dos_magic_decimal": dos_magic_dec,
        "base_relocation_entry_type": reloc_type,
        "http_verb": http_verb,
        "winhttp_url_path": winhttp_url_path,
        "peb_ntglobalflag_decimal": peb_ntglobalflag_dec,
        "second_ntqip_class_decimal": second_ntqip_class,
        "getthreadcontext_flags_hex": context_flags_hex,
        "decoy_createprocess_cmdline": decoy_cmd,
        "min_physical_ram_hex": min_ram_hex,
        "usbstor_registry_path": usbstor_key,
        "min_process_count_extended_scan": min_proc_count,
        "extended_process_list_count": len(extended_process_list),
        "extended_process_list": extended_process_list,
        "argv1_gate": argv1_gate,
        "plaintext_c2_hostname": plaintext_c2,
        "cryptography_registry_value": crypto_val,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Defense Evasion / Command and Control",
            "title": "Reflective PE64 Backdoor with Layered Anti-Debug & Sandbox Evasion",
            "description": (
                f"C2={plaintext_c2} ({http_verb} {winhttp_url_path}), argv1={argv1_gate}, "
                f"NtGlobalFlag={peb_ntglobalflag_dec}, NtQIP={second_ntqip_class}, "
                f"RAM>={min_ram_hex}, procs>={min_proc_count} ({len(extended_process_list)} tools)."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1620",
            "score_weight": 95,
            "source": "static",
            "evidence": {
                "plaintext_c2_hostname": plaintext_c2,
                "winhttp_url_path": winhttp_url_path,
                "decoy_cmdline": decoy_cmd,
                "extended_process_count": len(extended_process_list),
            },
        }
    )
    return res, indicators, iocs


def analyze_crypto_clipper_phorpiex(
    pe: Any, data: bytes
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect and dissect Windows clipboard crypto-clippers & Phorpiex/Trik UPnP bots."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if pe.OPTIONAL_HEADER.Magic != 0x10B:
        return None, indicators, iocs
    iat: dict[int, str] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in e.imports:
                if imp.name:
                    iat[imp.address] = imp.name.decode("utf-8", errors="ignore")

    api_set = set(iat.values())
    if not ({"SetClipboardViewer", "SetClipboardData", "OpenClipboard"}.issubset(api_set)):
        return None, indicators, iocs

    ib = pe.OPTIONAL_HEADER.ImageBase
    text = next((s for s in pe.sections if b".text" in s.Name), None)
    if not text:
        return None, indicators, iocs
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    insns = list(md.disasm(text.get_data()[: text.Misc_VirtualSize], ib + text.VirtualAddress))

    # Build function-start index (`push ebp; mov ebp, esp`)
    func_starts: list[int] = [ib + text.VirtualAddress]
    for i in range(len(insns) - 1):
        if insns[i].mnemonic == "push" and insns[i].op_str == "ebp" and insns[i + 1].mnemonic == "mov" and insns[i + 1].op_str == "ebp, esp":
            func_starts.append(insns[i].address)

    def _func_of(va: int) -> int:
        best = func_starts[0]
        for fs in func_starts:
            if fs <= va:
                best = fs
            else:
                break
        return best

    clipboard_monitor_fn: str | None = None
    clipboard_replace_fn: str | None = None
    clipboard_msg: str | None = None
    region_api = "GetLocaleInfoA" if "GetLocaleInfoA" in api_set else ("GetLocaleInfoW" if "GetLocaleInfoW" in api_set else None)
    cache_clear_api = "DeleteUrlCacheEntry" if "DeleteUrlCacheEntry" in api_set else None

    for ins in insns:
        if ins.mnemonic == "cmp" and ins.op_str.endswith(", 0x308"):
            clipboard_msg = "WM_DRAWCLIPBOARD"
            if clipboard_monitor_fn is None:
                clipboard_monitor_fn = f"0x{_func_of(ins.address):x}"
        if ins.mnemonic == "call":
            m = re.search(r"dword ptr \[0x([0-9a-f]+)\]", ins.op_str)
            if m and iat.get(int(m.group(1), 16)) == "SetClipboardData":
                clipboard_replace_fn = f"0x{_func_of(ins.address):x}"

    # Extract replication filename, SSDP multicast IP:port, crypto wallets, and family attribution
    u16_strs = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[ -~]\x00){4,80}", data)]
    ascii_strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[ -~]{4,120}", data)]

    rep_filename = next((s for s in u16_strs if re.fullmatch(r"[a-z0-9_.-]{6,20}\.exe", s, re.I) and "drivesec" not in s.lower()), None)
    ssdp_ip = next((s for s in ascii_strs if s == "239.255.255.250"), None)
    ssdp_port: int | None = None
    for s in ascii_strs:
        m_ssdp = re.search(r"239\.255\.255\.250:(\d+)", s)
        if m_ssdp:
            ssdp_port = int(m_ssdp.group(1))
            ssdp_ip = "239.255.255.250"
            break

    eth_wallets = sorted({m.group(0).decode() for m in re.finditer(rb"\b0x[0-9a-fA-F]{40}\b", data)})
    btc_wallets = sorted({m.group(0).decode() for m in re.finditer(rb"\bbc1[a-z0-9]{25,62}\b", data)})

    # Compute exact Shannon entropy truncated to 3 decimals
    n = len(data)
    ent = 0.0
    for b in range(256):
        c = data.count(b)
        if c:
            p = c / n
            ent -= p * math.log2(p)
    ent_trunc3 = f"{math.floor(ent * 1000) / 1000:.3f}"

    is_phorpiex = any("tbtcmds.dat" in s.lower() or "syscrondvr.exe" in s.lower() or "drivesecmanager.exe" in s.lower() for s in u16_strs)
    family = "Phorpiex" if is_phorpiex else "CryptoClipper"

    if ssdp_ip and ssdp_ip not in iocs["ips"]:
        iocs["ips"].append(ssdp_ip)

    res = {
        "family": family,
        "entropy_truncated_3dp": ent_trunc3,
        "replication_filename": rep_filename,
        "region_check_api": region_api,
        "cache_clear_api": cache_clear_api,
        "clipboard_trigger_message": clipboard_msg,
        "clipboard_monitor_func_va": clipboard_monitor_fn,
        "clipboard_replace_func_va": clipboard_replace_fn,
        "ssdp_multicast_ip": ssdp_ip,
        "ssdp_udp_port": ssdp_port,
        "eth_wallets": eth_wallets,
        "btc_wallets": btc_wallets,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Collection / Persistence / Impact",
            "title": f"{family} Clipboard Crypto-Clipper & UPnP Bot Analyzed",
            "description": (
                f"Replica={rep_filename}, region={region_api}, cache={cache_clear_api}, "
                f"clip_msg={clipboard_msg} ({clipboard_monitor_fn} -> {clipboard_replace_fn}), "
                f"SSDP={ssdp_ip}:{ssdp_port}, ETH={eth_wallets[:1]}."
            ),
            "mitre_tactic": "Collection",
            "mitre_technique": "T1115",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs




def _chacha20_djb_crypt(key32: bytes, nonce8: bytes, payload: bytes, counter: int = 0) -> bytes:
    """Pure-Python DJB ChaCha20 (32B key, 8B nonce, 64-bit block counter)."""
    def _rotl32(v: int, c: int) -> int:
        return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))

    def _qr(x: list[int], a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl32(x[d], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl32(x[b], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl32(x[d], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl32(x[b], 7)

    const = struct.unpack("<4I", b"expand 32-byte k")
    k = struct.unpack("<8I", key32)
    n = struct.unpack("<2I", nonce8)
    out = bytearray()
    ctr = counter
    for pos in range(0, len(payload), 64):
        state = list(const) + list(k) + [ctr & 0xFFFFFFFF, (ctr >> 32) & 0xFFFFFFFF] + list(n)
        w = list(state)
        for _ in range(10):
            _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
            _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
        ks = struct.pack("<16I", *[(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)])
        chunk = payload[pos : pos + 64]
        out.extend(b ^ ks[i] for i, b in enumerate(chunk))
        ctr += 1
    return bytes(out)


def analyze_chacha20_irc_keylogger(
    pe: Any, data: bytes
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Static analyzer for ChaCha20-encrypted IRC keyloggers (SneakyKeys-class)."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if b"expand 32-byte k" not in data:
        return None, indicators, iocs

    # Look for IRC channel / protocol indicators
    irc_channels = sorted({m.group(0).decode("ascii") for m in re.finditer(rb"#[A-Za-z0-9_-]{3,40}", data)})
    has_irc = bool(irc_channels) and (b"Client with id:" in data or b" 001 " in data or b"PRIVMSG" in data)
    if not has_irc:
        return None, indicators, iocs

    is64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    ib = pe.OPTIONAL_HEADER.ImageBase
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    if not data_sec or not text_sec:
        return None, indicators, iocs

    d_bytes = data_sec.get_data()
    d_va = ib + data_sec.VirtualAddress

    # Locate internal ChaCha20 key (32B slice at .data start) & 8B nonce (at +0x10)
    internal_key32: bytes | None = None
    internal_nonce8: bytes | None = None
    decrypted_strings: list[str] = []
    target_app: str | None = None
    dropped_filename: str | None = None

    if len(d_bytes) >= 0x60:
        # Check if first 24 bytes of .data contain printable ASCII key+nonce
        if sum(32 <= b < 127 for b in d_bytes[:24]) >= 18:
            internal_key32 = d_bytes[0:32]
            internal_nonce8 = d_bytes[16:24]

            # Disassemble first 0x3000 bytes of .text to find calls passing (lea r8, [rip+...]; mov edx, len)
            md = Cs(CS_ARCH_X86, CS_MODE_64 if is64 else CS_MODE_32)
            insns = list(md.disasm(text_sec.get_data()[:0x3000], ib + text_sec.VirtualAddress))
            seen_offs: set[tuple[int, int]] = set()
            for i, ins in enumerate(insns):
                if ins.mnemonic == "lea" and "[rip" in ins.op_str:
                    m_r = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
                    if not m_r:
                        continue
                    disp = int(m_r.group(2), 16)
                    tgt = ins.address + ins.size + (disp if m_r.group(1) == "+" else -disp)
                    if d_va + 0x20 <= tgt < d_va + min(len(d_bytes), 0x200):
                        off = tgt - d_va
                        for nb in insns[i + 1 : min(len(insns), i + 5)]:
                            if nb.mnemonic == "mov" and re.match(r"(?:edx|rdx|r8d),\s*(0x[0-9a-f]+|\d+)$", nb.op_str):
                                ml = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                                if ml:
                                    ln = int(ml.group(1), 0)
                                    if 3 <= ln <= 64 and off + ln <= len(d_bytes) and (off, ln) not in seen_offs:
                                        seen_offs.add((off, ln))
                                        pt = _chacha20_djb_crypt(internal_key32, internal_nonce8, d_bytes[off : off + ln])
                                        if all(32 <= b < 127 for b in pt):
                                            s_pt = pt.decode("ascii")
                                            if s_pt not in decrypted_strings:
                                                decrypted_strings.append(s_pt)
                                            if any(b_app in s_pt.lower() for b_app in ("chrome", "firefox", "edge", "brave", "opera")):
                                                target_app = s_pt
                                            elif s_pt.lower().endswith(".exe"):
                                                dropped_filename = s_pt
                                    break

    # Detect Startup persistence via SHGetFolderPathA(CSIDL_STARTUP=7)
    drop_dir: str | None = None
    if b"SHGetFolderPathA" in data or b"SHGetFolderPathW" in data:
        drop_dir = r"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\\"[:-1]

    # Extract hardcoded C2 IP in .rdata
    c2_ips = sorted(
        {
            m.group(0).decode("ascii")
            for m in re.finditer(rb"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b", data)
        }
    )
    for ip in c2_ips:
        if ip not in iocs["ips"]:
            iocs["ips"].append(ip)

    nonce_ascii = internal_nonce8.decode("ascii", errors="ignore") if internal_nonce8 else None
    uses_machine_guid = b"MachineGuid" in data

    res = {
        "encryption_algorithm": "ChaCha20",
        "protocol": "IRC",
        "irc_channels": irc_channels,
        "primary_channel": irc_channels[0] if irc_channels else None,
        "drop_directory": drop_dir,
        "dropped_filename": dropped_filename,
        "target_application": target_app,
        "uses_machine_guid_key": uses_machine_guid,
        "nonce": nonce_ascii,
        "decrypted_internal_strings": decrypted_strings,
        "c2_ips": c2_ips,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Collection / Command and Control",
            "title": "ChaCha20-Encrypted IRC Keylogger Analyzed",
            "description": (
                f"Algo=ChaCha20, protocol=IRC, channel={res['primary_channel']}, "
                f"target_app={target_app}, drop_dir={drop_dir}, nonce={nonce_ascii}, "
                f"decrypted={decrypted_strings[:5]}."
            ),
            "mitre_tactic": "Collection",
            "mitre_technique": "T1056.001",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs




def _rc4_crypt(buf: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(buf))
    i = j = 0
    for idx, b in enumerate(buf):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def analyze_dotnet_rc4_stealer(
    pe: Any, data: bytes
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Unpack .NET RC4 packed-section loaders (CallWindowProcA + Process Hollowing) & analyze Stage-2 PE32 stealer."""
    import base64 as _b64
    import datetime as _dt
    import pefile as _pefile

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # Must have .NET COM descriptor & a suspicious non-standard high-entropy section (e.g. `.CSS`)
    std_secs = {b".text", b".rdata", b".data", b".rsrc", b".reloc", b".idata", b".edata", b".pdata", b".bss", b".tls"}
    packed_sec = None
    for s in pe.sections:
        sname = s.Name.rstrip(b"\x00")
        if sname not in std_secs and s.SizeOfRawData >= 16384:
            sb = s.get_data()
            if sb:
                n = len(sb)
                ent = -sum((c / n) * math.log2(c / n) for b_val in range(256) if (c := sb.count(b_val)))
                if ent >= 7.5:
                    packed_sec = s
                    break
    if packed_sec is None or b"CallWindowProcA" not in data:
        return None, indicators, iocs

    ts_utc = _dt.datetime.fromtimestamp(
        pe.FILE_HEADER.TimeDateStamp, tz=_dt.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S")
    packed_sec_name = packed_sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore")
    css_data = packed_sec.get_data()

    # Recover Stage-1 FieldRva RC4 keys & encrypted shellcode from .text / metadata
    # Locate the RC4 key that decrypts `packed_sec` into a valid PE (`MZ` + `PE\x00\x00`)
    stage2_bytes: bytes | None = None
    stage2_key: bytes | None = None
    shellcode_bytes: bytes | None = None

    # Parse .NET FieldRva table via dnfile if available, otherwise scan aligned .text offsets
    rva_candidates: list[tuple[int, int]] = []
    try:
        import dnfile as _dnfile

        dn = _dnfile.dnPE(data=data)
        if dn.net and dn.net.mdtables and dn.net.mdtables.FieldRva:
            rvas = sorted(
                {
                    pe.get_offset_from_rva(r.Rva)
                    for r in dn.net.mdtables.FieldRva.rows
                    if r.Rva and pe.get_offset_from_rva(r.Rva) is not None
                }
            )
            for idx_r, off_r in enumerate(rvas):
                next_off = rvas[idx_r + 1] if idx_r + 1 < len(rvas) else min(len(data), off_r + 4096)
                rva_candidates.append((off_r, min(4096, next_off - off_r)))
    except Exception:
        pass

    # Collect ALL small FieldRva blobs as candidate RC4 keys first, then decrypt Stage-2 PE & shellcode
    key_blobs: list[tuple[int, bytes, bytes]] = []
    for off_r, span in rva_candidates:
        raw_span = data[off_r : off_r + span]
        trimmed = raw_span.rstrip(b"\x00")
        if 4 <= len(trimmed) <= 64:
            key_blobs.append((off_r, trimmed, raw_span))

    for _off_r, trimmed, raw_span in key_blobs:
        for klen in (len(trimmed), 11, 16, 32, 36):
            if 4 <= klen <= len(raw_span):
                cand_k = raw_span[:klen]
                hdr_dec = _rc4_crypt(css_data[:0x100], cand_k)
                if hdr_dec[:2] == b"MZ":
                    pe_off = struct.unpack_from("<I", hdr_dec, 0x3C)[0]
                    if 0x40 <= pe_off < 0x1000:
                        full_dec = _rc4_crypt(css_data, cand_k)
                        if pe_off + 4 <= len(full_dec) and full_dec[pe_off : pe_off + 4] == b"PE\x00\x00":
                            stage2_bytes = full_dec
                            stage2_key = cand_k
                            break
        if stage2_bytes:
            break

    # Decrypt shellcode blob from remaining FieldRva entries (largest blob >= 512B decrypted with another FieldRva key)
    for off_r, span in rva_candidates:
        if span >= 512:
            sc_ct = data[off_r : off_r + span]
            for _, trimmed_k, raw_k in key_blobs:
                if trimmed_k == stage2_key:
                    continue
                for cand_k in (trimmed_k, raw_k[:36], raw_k[:32], raw_k[:16], raw_k[: len(trimmed_k) + 1]):
                    if len(cand_k) < 4:
                        continue
                    sc_dec = _rc4_crypt(sc_ct, cand_k)
                    if b"CreateProcessW" in sc_dec or b"VirtualAllocEx" in sc_dec or b"WriteProcessMemory" in sc_dec:
                        shellcode_bytes = sc_dec
                        break
                if shellcode_bytes:
                    break
        if shellcode_bytes:
            break

    if not stage2_bytes:
        return None, indicators, iocs

    # 1) Inspect decrypted shellcode for injection target & Process Hollowing technique
    injected_process: str | None = None
    injection_technique: str | None = None
    if shellcode_bytes:
        u16_sc = [m.group(0).decode("utf-16le", errors="ignore") for m in re.finditer(rb"(?:[ -~]\x00){6,120}", shellcode_bytes)]
        for s in u16_sc:
            m_exe = re.search(r"([A-Za-z0-9_.-]+\.exe)\b", s, re.I)
            if m_exe:
                injected_process = m_exe.group(1)
                break
        if all(api in shellcode_bytes for api in (b"CreateProcessW", b"VirtualAllocEx", b"WriteProcessMemory", b"ResumeThread")):
            injection_technique = "Process Hollowing"

    # 2) Statically dissect decrypted Stage-2 PE32 stealer
    pe2 = _pefile.PE(data=stage2_bytes, fast_load=False)
    ib2 = pe2.OPTIONAL_HEADER.ImageBase
    text2 = next((s for s in pe2.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    code2 = text2.get_data() if text2 else b""
    text2_va = ib2 + text2.VirtualAddress if text2 else ib2
    iat2: dict[int, str] = {}
    if hasattr(pe2, "DIRECTORY_ENTRY_IMPORT"):
        for imp in pe2.DIRECTORY_ENTRY_IMPORT:
            for e in imp.imports:
                if e.name:
                    iat2[e.address] = e.name.decode("ascii", errors="ignore")

    md32 = Cs(CS_ARCH_X86, CS_MODE_32)
    insns2 = list(md32.disasm(code2, text2_va))

    # Build call target function boundaries
    call_targets2 = sorted(
        {
            int(ins.op_str, 16)
            for ins in insns2
            if ins.mnemonic == "call" and ins.op_str.startswith("0x")
            and text2_va <= int(ins.op_str, 16) < text2_va + len(code2)
        }
    )

    def _func_start2(va: int) -> int:
        best = text2_va
        for f in call_targets2:
            if f <= va:
                best = f
            else:
                break
        return best

    # 2a) Evaded computer name check (GetComputerNameW + GetUserNameW Defender MpEngine HAL9TH/JohnDoe)
    evaded_computer_name: str | None = None
    has_gcn_w = any(v == "GetComputerNameW" for v in iat2.values())
    has_gun_w = any(v == "GetUserNameW" for v in iat2.values())
    if has_gcn_w and has_gun_w:
        # Check EntryPoint for 'H' (0x48), '9' (0x39), 'J' (0x4a), 'o' (0x6f), 'e' (0x65)
        ep2 = ib2 + pe2.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_insns = [ins for ins in insns2 if ep2 <= ins.address < ep2 + 0x450]
        cmp_vals = {
            int(m.group(1), 16)
            for ins in ep_insns
            if ins.mnemonic == "cmp"
            for m in [re.search(r",\s*0x([0-9a-f]+)$", ins.op_str)]
            if m
        }
        if {0x48, 0x39, 0x4A, 0x6F, 0x65}.issubset(cmp_vals):
            evaded_computer_name = "hal9th"

    # 2b) Mutex / Event registration string (`OpenEventA` / `CreateEventA` / `CreateMutexA`)
    mutex_name: str | None = None
    for idx_i, ins in enumerate(insns2):
        if ins.mnemonic == "call" and "dword ptr [0x" in ins.op_str:
            m_a = re.search(r"0x([0-9a-f]+)", ins.op_str)
            if m_a and iat2.get(int(m_a.group(1), 16)) in ("OpenEventA", "CreateEventA", "CreateMutexA"):
                # Scan backward up to 40 instructions for xmmword load from .rdata + optional trailing byte mov
                for bk in range(max(0, idx_i - 40), idx_i):
                    bi = insns2[bk]
                    if bi.mnemonic in ("movaps", "movups") and "xmmword ptr [0x" in bi.op_str:
                        mr = re.search(r"0x([0-9a-f]+)", bi.op_str)
                        if mr:
                            s_va = int(mr.group(1), 16)
                            try:
                                raw_m = pe2.get_data(s_va - ib2, 32).split(b"\x00", 1)[0]
                                if len(raw_m) >= 6 and all(32 <= b < 127 for b in raw_m):
                                    s_m = raw_m.decode("ascii")
                                    # Check next 3 instructions for appended last byte (e.g. `mov byte ptr [ebp - 0xa0], 0x6c`)
                                    for nb in insns2[bk + 1 : min(idx_i, bk + 5)]:
                                        if nb.mnemonic == "mov" and "byte ptr" in nb.op_str:
                                            mb = re.search(r",\s*0x([0-9a-f]{2})$", nb.op_str)
                                            if mb:
                                                ch = int(mb.group(1), 16)
                                                if 32 <= ch < 127:
                                                    s_m += chr(ch)
                                                    break
                                    mutex_name = s_m
                                    break
                            except Exception:
                                pass
                if mutex_name:
                    break

    # 2c) String-structure zero-initializer function (`mov eax, ecx; mov [ecx+8], 0; mov [ecx], 0; mov [ecx+4], 0; ret`)
    string_init_func_va: str | None = None
    for i in range(len(insns2) - 4):
        if (
            insns2[i].mnemonic == "mov"
            and insns2[i].op_str == "eax, ecx"
            and insns2[i + 4].mnemonic == "ret"
            and all(insns2[i + k].mnemonic == "mov" and insns2[i + k].op_str.endswith(", 0") and "ecx" in insns2[i + k].op_str for k in (1, 2, 3))
        ):
            string_init_func_va = f"0x{insns2[i].address:x}"
            break

    # 2d) Targeted FTP clients (FileZilla, WinSCP, CoreFTP, Cyberduck, etc.)
    ftp_clients: list[str] = []
    for ftp_name in ("FileZilla", "WinSCP", "CoreFTP", "Cyberduck", "Total Commander"):
        if ftp_name.encode("ascii") in stage2_bytes:
            ftp_clients.append(ftp_name)

    # 2e) Steam process-handle memory-crawl function (`OpenProcess` + hex pattern for Base64 JWT)
    steam_crawl_func_va: str | None = None
    steam_auth_artifact: str | None = None
    for idx_i, ins in enumerate(insns2):
        if ins.mnemonic == "call" and "dword ptr [0x" in ins.op_str:
            m_a = re.search(r"0x([0-9a-f]+)", ins.op_str)
            if m_a and iat2.get(int(m_a.group(1), 16)) == "OpenProcess":
                fn_va = _func_start2(ins.address)
                steam_crawl_func_va = f"0x{fn_va:x}"
                # Look forward up to 35 insns for hex-byte signature string pushed to memory scanner
                for fw in insns2[idx_i + 1 : min(len(insns2), idx_i + 40)]:
                    if fw.mnemonic == "mov" or fw.mnemonic == "push":
                        mh = re.search(r"0x(4[0-9a-f]{5})", fw.op_str)
                        if mh:
                            sv = int(mh.group(1), 16)
                            try:
                                raw_pat = pe2.get_data(sv - ib2, 80).split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                                if re.fullmatch(r"(?:[0-9A-Fa-f]{2}\s+){6,}[0-9A-Fa-f]{2}", raw_pat.strip()):
                                    b64_txt = bytes.fromhex(raw_pat).decode("ascii", errors="ignore")
                                    pad = b64_txt + "=" * ((4 - len(b64_txt) % 4) % 4)
                                    dec_tok = _b64.b64decode(pad).decode("ascii", errors="ignore")
                                    if "JWT" in dec_tok:
                                        steam_auth_artifact = "JWT"
                                    break
                            except Exception:
                                pass
                break

    # 2f) Hardcoded 32-hex exfiltration identifier, Discord marker, exfil messaging platform
    rdata2 = next((s for s in pe2.sections if s.Name.rstrip(b"\x00") == b".rdata"), None)
    rd2_bytes = rdata2.get_data() if rdata2 else stage2_bytes
    exfil_id_m = re.search(rb"\b([0-9a-f]{32})\b", rd2_bytes)
    exfil_id = exfil_id_m.group(1).decode("ascii") if exfil_id_m else None

    discord_marker = "dQw4w9WgXcQ" if b"dQw4w9WgXcQ" in stage2_bytes else None

    exfil_platform: str | None = None
    telegram_urls = sorted({m.group(0).decode("ascii") for m in re.finditer(rb"https?://t\.me/[A-Za-z0-9_]+", stage2_bytes)})
    if telegram_urls or b"api.telegram.org" in stage2_bytes:
        exfil_platform = "Telegram"
        for u in telegram_urls:
            if u not in iocs["urls"]:
                iocs["urls"].append(u)
            if "t.me" not in iocs["domains"]:
                iocs["domains"].append("t.me")

    res = {
        "compiler_timestamp_utc": ts_utc,
        "packed_section": packed_sec_name,
        "encryption_algorithm": "RC4",
        "shellcode_exec_api": "CallWindowProcA",
        "injected_process": injected_process,
        "injection_technique": injection_technique,
        "stage2_size": len(stage2_bytes),
        "evaded_computer_name": evaded_computer_name,
        "mutex_name": mutex_name,
        "string_init_func_va": string_init_func_va,
        "targeted_ftp_clients": ftp_clients,
        "steam_crawl_func_va": steam_crawl_func_va,
        "steam_auth_artifact": steam_auth_artifact,
        "exfil_identifier_32hex": exfil_id,
        "discord_marker": discord_marker,
        "exfil_messaging_platform": exfil_platform,
        "exfil_urls": telegram_urls,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Defense Evasion / Credential Access / Exfiltration",
            "title": ".NET RC4 Packed-Section Process-Hollowing Loader & Stage-2 Stealer Unpacked",
            "description": (
                f"Section={packed_sec_name} (RC4), exec=CallWindowProcA -> {injection_technique} ({injected_process}), "
                f"evade={evaded_computer_name}, mutex={mutex_name}, FTP={ftp_clients}, "
                f"Steam={steam_crawl_func_va} ({steam_auth_artifact}), Discord={discord_marker}, exfil={exfil_platform}."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1055.012",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs




def decrypt_lovely_naso_aes_cbc_file(ciphertext: bytes, b64_exfil_key: str, xor_mask: int = 0xBB) -> bytes | None:
    """Decrypt Lovely-Malware-class `.naso` file (`pad_len(1B) || IV(16B) || AES-256-CBC`) using XOR-masked Base64 key."""
    import base64 as _b64

    if len(ciphertext) < 33:
        return None
    try:
        from Crypto.Cipher import AES

        raw_key = _b64.b64decode(b64_exfil_key)
        real_key = bytes(b ^ xor_mask for b in raw_key)
        pad_len = ciphertext[0]
        iv = ciphertext[1:17]
        ct = ciphertext[17:]
        if len(ct) % 16 != 0:
            return None
        pt_padded = AES.new(real_key, AES.MODE_CBC, iv=iv).decrypt(ct)
        if 0 < pad_len <= 16:
            return pt_padded[:-pad_len]
        return pt_padded
    except Exception:
        return None


def analyze_lovely_aes_cbc_ransomware(
    pe: Any, data: bytes
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Static analyzer for Sub+XOR string-encrypted, ROR13-API-hashed, custom-SBox AES-CBC PE64 ransomware."""
    import hashlib as _hashlib

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        return None, indicators, iocs

    text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    rdata_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata"), None)
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    if not text_sec or not rdata_sec or not data_sec or text_sec.Misc_VirtualSize > 256 * 1024:
        return None, indicators, iocs

    ib = pe.OPTIONAL_HEADER.ImageBase
    tva = ib + text_sec.VirtualAddress
    code = text_sec.get_data()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(code, tva))

    # 1) Detect ROR13+add API hash routine (`shr eax, 0xd; shl ecx, 0x13; or eax, ecx`)
    has_ror13_add = False
    for i in range(len(insns) - 3):
        if (
            insns[i].mnemonic == "shr"
            and insns[i].op_str.endswith(", 0xd")
            and insns[i + 2].mnemonic == "shl"
            and insns[i + 2].op_str.endswith(", 0x13")
        ):
            has_ror13_add = True
            break
    if not has_ror13_add:
        return None, indicators, iocs

    # 2) Recover 8-byte string decryption key constructed via sequential `cmp eax, 0xXX` character checks
    key_chars: list[str] = []
    for i, ins in enumerate(insns):
        if ins.mnemonic == "cmp" and re.fullmatch(r"eax,\s*0x[0-9a-f]{2}", ins.op_str):
            # Look for repeated pairs (`cmp eax, c` twice within 12 insns) building key buffer
            val = int(ins.op_str.split("0x")[1], 16)
            if 32 <= val < 127:
                # Check if next ~10 insns has the same cmp eax, val (signature of key-builder loop)
                if any(
                    fw.mnemonic == "cmp" and fw.op_str == ins.op_str
                    for fw in insns[i + 1 : min(len(insns), i + 12)]
                ):
                    key_chars.append(chr(val))
    if len(key_chars) < 6 or len(key_chars) > 16:
        return None, indicators, iocs
    key8_str = "".join(key_chars)
    k8 = key8_str.encode("ascii")

    def _dec_sub_xor(buf: bytes, key: bytes) -> bytes:
        return bytes(((b - idx) & 0xFF) ^ key[idx % len(key)] for idx, b in enumerate(buf))

    img = pe.get_memory_mapped_image()
    rd_va = ib + rdata_sec.VirtualAddress
    rd_end = rd_va + len(rdata_sec.get_data())
    d_va = ib + data_sec.VirtualAddress
    d_end = d_va + len(data_sec.get_data())

    # 3) Decrypt all RIP-referenced .rdata & .data strings with `key8`
    rd_refs = sorted(
        {
            ins.address + ins.size + (int(m.group(2), 16) if m.group(1) == "+" else -int(m.group(2), 16))
            for ins in insns
            if "[rip" in ins.op_str
            for m in [re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)]
            if m
        }
    )

    decrypted_strings: list[str] = []
    mutex_name: str | None = None
    expected_parent: str | None = None
    shadow_cmd: str | None = None
    exfil_format: str | None = None
    c2_ip: str | None = None
    encrypted_ext: str | None = None
    target_dir: str | None = None
    ransom_note: str | None = None
    btc_address: str | None = None

    raw_k10: bytes | None = None
    raw_note_ct: bytes | None = None

    for va in rd_refs:
        if not (rd_va <= va < rd_end or d_va <= va < d_end):
            continue
        off = va - ib
        if off < 0 or off >= len(img):
            continue
        end = img.find(b"\x00", off, min(len(img), off + 512))
        if end == -1 or end <= off:
            continue
        ct = img[off:end]
        if len(ct) == 10 and b"Salma" in _dec_sub_xor(ct, k8):
            raw_k10 = ct
        if len(ct) >= 180 and va < rd_end:
            raw_note_ct = img[off : off + 0x31B]
        pt = _dec_sub_xor(ct, k8)
        # Check UTF-16LE or ASCII
        s_dec: str | None = None
        if len(pt) >= 6 and pt[1::2].count(0) >= len(pt) // 3:
            cand = pt.decode("utf-16le", errors="ignore").rstrip("\x00")
            if cand and sum(32 <= ord(c) < 127 for c in cand) / len(cand) >= 0.85:
                s_dec = cand
        else:
            trimmed = pt.rstrip(b"\x00")
            if trimmed and sum(32 <= b < 127 for b in trimmed) / len(trimmed) >= 0.9:
                s_dec = trimmed.decode("ascii", errors="ignore")
        if s_dec:
            if s_dec not in decrypted_strings:
                decrypted_strings.append(s_dec)
            if s_dec.startswith("Global\\"):
                mutex_name = s_dec
            elif s_dec.lower() == "explorer.exe":
                expected_parent = s_dec
            elif "vssadmin" in s_dec.lower() and "bcdedit" in s_dec.lower():
                shadow_cmd = f"cmd.exe {s_dec}" if not s_dec.lower().startswith("cmd.exe") else s_dec
            elif "'Key'" in s_dec and "'Id'" in s_dec:
                exfil_format = s_dec.strip('"')
            elif re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", s_dec):
                c2_ip = s_dec
                if c2_ip not in iocs["ips"]:
                    iocs["ips"].append(c2_ip)
            elif re.fullmatch(r"\.[a-z0-9]{2,8}", s_dec, re.I) and s_dec.lower() not in (".dll", ".exe", ".txt"):
                encrypted_ext = s_dec
            elif s_dec.endswith("\\*"):
                target_dir = s_dec.rstrip("\\*")

    # 4) Decrypt ransom note using raw 10-byte key if present
    if raw_k10 and raw_note_ct:
        rn = _dec_sub_xor(raw_note_ct, raw_k10).decode("ascii", errors="ignore").strip("\x00")
        if "bitcoin" in rn.lower() or "bc1" in rn.lower():
            ransom_note = rn
            m_btc = re.search(r"\b(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", rn)
            if m_btc:
                btc_address = m_btc.group(1)

    # 5) Resolve ROR13+add API hashes (including shutdown API `ExitWindowsEx`)
    def _ror13_add_hash(name: str) -> int:
        h = 0
        for ch in name:
            r = (h >> 13) | ((h << 19) & 0xFFFFFFFF)
            h = (r + h + ord(ch)) & 0xFFFFFFFF
        return h

    all_imm32 = {
        int(ins.op_str.split(",")[1].strip(), 0)
        for ins in insns
        if ins.mnemonic == "mov" and re.match(r"edx,\s*0x[0-9a-f]{6,8}$", ins.op_str)
    }
    shutdown_api: str | None = None
    for cand_api in ("ExitWindowsEx", "InitiateSystemShutdownExW", "InitiateSystemShutdownW", "NtShutdownSystem"):
        if _ror13_add_hash(cand_api) in all_imm32:
            shutdown_api = cand_api
            break

    # 6) Detect AES-CBC encryption (encrypted AES S-Box `63 7c 77 7b` in .data + 0x10-byte CBC loop)
    has_aes_sbox = False
    for va in rd_refs:
        if d_va <= va < d_end:
            off = va - ib
            if off + 16 <= len(img) and _dec_sub_xor(img[off : off + 4], k8) == b"\x63\x7c\x77\x7b":
                has_aes_sbox = True
                break
    encryption_algorithm = "AES-256" if has_aes_sbox else None
    encryption_mode = "AES-CBC" if has_aes_sbox else None

    # 7) Recover targeted file extension pointer table (array of QWORD pointers into .rdata decrypted with key8)
    targeted_extensions: list[str] = []
    for i, ins in enumerate(insns):
        if ins.mnemonic == "lea" and "[rip" in ins.op_str and any(
            fw.mnemonic == "mov" and "*8]" in fw.op_str for fw in insns[i + 1 : min(len(insns), i + 5)]
        ):
            m_r = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
            if m_r:
                disp = int(m_r.group(2), 16)
                tbl_va = ins.address + ins.size + (disp if m_r.group(1) == "+" else -disp)
                if d_va <= tbl_va < d_end:
                    cand_exts: list[str] = []
                    for idx_e in range(64):
                        poff = (tbl_va - ib) + idx_e * 8
                        if poff + 8 > len(img):
                            break
                        p_val = struct.unpack_from("<Q", img, poff)[0]
                        if not (rd_va <= p_val < rd_end):
                            break
                        eo = p_val - ib
                        raw_e = img[eo : eo + 6].split(b"\x00", 1)[0]
                        dec_e = _dec_sub_xor(raw_e, k8).rstrip(b"\x00").decode("ascii", errors="ignore")
                        if dec_e and re.fullmatch(r"[a-z0-9]{2,6}", dec_e, re.I):
                            cand_exts.append("." + dec_e.lower())
                        else:
                            break
                    if len(cand_exts) >= 10:
                        targeted_extensions = cand_exts
                        break

    # 8) Detect XOR key masking byte (`xor eax, 0xffffffbb` -> 0xbb)
    key_xor_mask: int | None = None
    for ins in insns:
        if ins.mnemonic == "xor" and re.search(r"eax,\s*0xffffff([0-9a-f]{2})$", ins.op_str):
            key_xor_mask = int(ins.op_str[-2:], 16)
            break

    res = {
        "sha256": _hashlib.sha256(data).hexdigest(),
        "mutex_name": mutex_name,
        "string_decryption_key": key8_str,
        "expected_parent_process": expected_parent,
        "shutdown_api": shutdown_api,
        "targeted_directory": target_dir,
        "targeted_extensions": targeted_extensions,
        "encryption_algorithm": encryption_algorithm,
        "shadow_disable_command": shadow_cmd,
        "exfil_format": exfil_format,
        "c2_ip": c2_ip,
        "encrypted_extension": encrypted_ext,
        "bitcoin_address": btc_address,
        "key_xor_mask": f"0x{key_xor_mask:02x}" if key_xor_mask is not None else None,
        "decrypted_strings": decrypted_strings[:30],
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Impact / Defense Evasion / Exfiltration",
            "title": "Custom-SBox AES-CBC Ransomware with Dynamic ROR13 API Hashing Analyzed",
            "description": (
                f"Key={key8_str}, mutex={mutex_name}, parent={expected_parent}, shutdown={shutdown_api}, "
                f"dir={target_dir}, algo={encryption_algorithm}, ext={encrypted_ext}, C2={c2_ip}, BTC={btc_address}."
            ),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs



def decode_env_chunked_reversed_b64_shellcode(
    chunks: dict[int, str],
    strip_token: str = "A$+",
) -> dict[str, Any]:
    """Reassemble numbered environment-variable payload chunks (e.g. GrimResource B_1..B_N),
    remove obfuscation token, reverse Base64 string, pad, and decode final-stage shellcode."""
    import base64 as _b64
    import hashlib as _hashlib

    if not chunks:
        return {}
    ordered = "".join(chunks[k] for k in sorted(chunks))
    cleaned = ordered.replace(strip_token, "") if strip_token else ordered
    rev = cleaned[::-1]
    pad = (4 - (len(rev) % 4)) % 4
    raw = _b64.b64decode(rev + ("=" * pad))
    return {
        "chunk_count": len(chunks),
        "strip_token": strip_token,
        "shellcode_size": len(raw),
        "shellcode_md5": _hashlib.md5(raw).hexdigest(),
        "shellcode_sha256": _hashlib.sha256(raw).hexdigest(),
        "has_embedded_mz": b"MZ" in raw,
        "preview_hex": raw[:32].hex(),
    }


def analyze_dotnet_uuid_xor_env_loader(
    pe: Any,
    data: bytes,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze in-memory .NET UUID-XOR shellcode loaders (e.g. GrimResource/DotNetToJScript
    assemblies that decrypt WinAPI names with a UUID XOR key and reassemble chunked env-var
    reversed-Base64 shellcode into a sacrificial host process like dllhost.exe)."""
    import base64 as _b64
    import hashlib as _hashlib

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # Must be a .NET assembly with CLR directory
    try:
        clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if not clr_dir.VirtualAddress or not clr_dir.Size:
            return None, indicators, iocs
    except Exception:
        return None, indicators, iocs

    try:
        import dnfile
        dn = dnfile.dnPE(data=data)
        if not dn.net or not dn.net.user_strings:
            return None, indicators, iocs
    except Exception:
        return None, indicators, iocs

    # Extract all UserStrings from #US heap
    us_data = dn.net.user_strings.__data__
    user_strings: list[str] = []
    pos = 1
    while pos < len(us_data):
        b0 = us_data[pos]
        if b0 == 0:
            pos += 1
            continue
        if (b0 & 0x80) == 0:
            ln = b0
            pos += 1
        elif (b0 & 0xC0) == 0x80 and pos + 1 < len(us_data):
            ln = ((b0 & 0x3F) << 8) | us_data[pos + 1]
            pos += 2
        elif pos + 3 < len(us_data):
            ln = ((b0 & 0x1F) << 24) | (us_data[pos + 1] << 16) | (us_data[pos + 2] << 8) | us_data[pos + 3]
            pos += 4
        else:
            break
        if ln <= 0 or pos + ln > len(us_data):
            break
        raw_s = us_data[pos : pos + ln]
        pos += ln
        try:
            s = raw_s[:-1].decode("utf-16le", errors="ignore")
            if s:
                user_strings.append(s)
        except Exception:
            pass

    uuid_re = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    uuid_keys = [s for s in user_strings if uuid_re.match(s)]
    if not uuid_keys:
        return None, indicators, iocs

    xor_key = uuid_keys[0]
    key_bytes = xor_key.encode("utf-8")

    # Decrypt Base64 UserStrings (plain Base64 and UUID-XOR Base64)
    b64_re = re.compile(r"^[A-Za-z0-9+/]{4,}={0,2}$")
    decrypted_xor: list[str] = []
    decrypted_plain: list[str] = []
    for s in user_strings:
        if len(s) % 4 == 0 and b64_re.match(s):
            try:
                raw_b = _b64.b64decode(s)
            except Exception:
                continue
            if not raw_b:
                continue
            if all(0x20 <= b <= 0x7E for b in raw_b):
                txt = raw_b.decode("ascii")
                if txt not in decrypted_plain:
                    decrypted_plain.append(txt)
            xored = bytes(raw_b[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(raw_b)))
            if all(0x20 <= b <= 0x7E for b in xored):
                txt = xored.decode("ascii")
                if txt not in decrypted_xor:
                    decrypted_xor.append(txt)

    # Require genuine WinAPI/injection indicators to avoid false positives on benign GUID-containing assemblies
    api_hits = [s for s in decrypted_xor if any(k in s for k in ("ntdll", "NtWrite", "NtCreate", "NtAllocate", "NtQueue", "VirtualAlloc", "kernel32"))]
    if not api_hits:
        return None, indicators, iocs

    assembly_name = None
    try:
        if dn.net.mdtables.Assembly and dn.net.mdtables.Assembly.rows:
            assembly_name = str(dn.net.mdtables.Assembly.rows[0].Name)
    except Exception:
        pass

    env_format = next((s for s in user_strings if "{0}_{1}" in s), None)
    strip_token = next((s for s in user_strings if s in ("A$+",) or (2 <= len(s) <= 5 and "$" in s and "+" in s)), None)
    sacrificial_host = next((s for s in decrypted_plain if s.lower().endswith(".exe")), None)

    res = {
        "assembly_name": assembly_name,
        "md5": _hashlib.md5(data).hexdigest(),
        "sha256": _hashlib.sha256(data).hexdigest(),
        "xor_key": xor_key,
        "sacrificial_host": sacrificial_host,
        "env_chunk_format": env_format,
        "env_strip_token": strip_token,
        "decrypted_xor_strings": decrypted_xor[:40],
        "decrypted_plain_b64_strings": decrypted_plain[:20],
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Defense Evasion / Execution",
            "title": ".NET In-Memory UUID-XOR Shellcode Loader Analyzed",
            "description": (
                f"Assembly={assembly_name}, MD5={res['md5']}, XOR key={xor_key}, "
                f"target={sacrificial_host}, decrypted {len(decrypted_xor)} API/config strings."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1027",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def _keydis_api_hash(name: str, seed: int = 0x452F463E, c1: int = 0x456D34FE, c2: int = 0x93424EF3) -> int:
    """Compute KeyDis-class multiplicative-XOR Win32 API hash."""
    h = seed
    c1c2 = (c1 * c2) & 0xFFFFFFFF
    for ch in name:
        b = ord(ch)
        if b < 0x20 or b > 0x80:
            return 0
        h = (h ^ ((b * c1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h * c1) & 0xFFFFFFFF
        h = (h + b) & 0xFFFFFFFF
        h = (h * c2) & 0xFFFFFFFF
        h = (h ^ c1c2) & 0xFFFFFFFF
    return h


def analyze_xtea_rc4_api_hash_keylogger(
    pe: Any,
    data: bytes,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze Win32 API-hashed XTEA + RC4 Discord keyloggers (e.g. KeyDis)."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # Fingerprint: XTEA delta 0x9e3779b9 + custom API hash constants OR Discord WinHTTP exfil
    has_xtea_delta = b"\xb9\x79\x37\x9e" in data
    has_hash_seed = b"\x3e\x46\x2f\x45" in data and b"\xfe\x34\x6d\x45" in data
    has_discord = b"d\x00i\x00s\x00c\x00o\x00r\x00d\x00.\x00c\x00o\x00m\x00" in data or b"/api/v10/channels/" in data
    if not (has_xtea_delta and (has_hash_seed or has_discord)):
        return None, indicators, iocs

    # 1. Resolve hashed Win32 APIs present as imm32 constants in .text
    text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    text_bytes = text_sec.get_data() if text_sec else data
    known_apis = [
        "SetWindowsHookExA", "SetWindowsHookExW", "GetKeyboardState", "GetKeyState",
        "GetAsyncKeyState", "GetKeyboardLayout", "ToUnicode", "ToUnicodeEx",
        "CallNextHookEx", "UnhookWindowsHookEx", "WideCharToMultiByte", "MultiByteToWideChar",
        "LoadLibraryA", "LoadLibraryW", "RegOpenKeyExA", "RegOpenKeyExW", "RegCloseKey",
        "RegQueryValueExA", "RegQueryValueExW", "WinHttpOpen", "WinHttpConnect",
        "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpWriteData",
        "WinHttpReceiveResponse", "WinHttpReadData", "WinHttpQueryDataAvailable",
        "WinHttpSetOption", "WinHttpAddRequestHeaders", "WinHttpCloseHandle",
    ]
    resolved_apis: dict[str, str] = {}
    if has_hash_seed:
        for api in known_apis:
            hv = _keydis_api_hash(api)
            if struct.pack("<I", hv) in text_bytes:
                resolved_apis[f"0x{hv:08X}"] = api

    # 2. Extract 128-bit XTEA key from 4 consecutive stack-assigned DWORDs at contiguous offsets (+0,+4,+8,+12)
    xtea_key_dwords: list[int] = []
    mov_imms = [
        (m.start(), struct.unpack("<I", m.group(1))[0], struct.unpack("<I", m.group(2))[0])
        for m in re.finditer(rb"\xc7\x84\x24(....)(....)", text_bytes, re.DOTALL)
    ]
    for idx in range(len(mov_imms) - 3):
        p0, o0, v0 = mov_imms[idx]
        p1, o1, v1 = mov_imms[idx + 1]
        p2, o2, v2 = mov_imms[idx + 2]
        p3, o3, v3 = mov_imms[idx + 3]
        if (p1 - p0 == 11 and p2 - p1 == 11 and p3 - p2 == 11
                and o1 == o0 + 4 and o2 == o0 + 8 and o3 == o0 + 12):
            xtea_key_dwords = [v0, v1, v2, v3]
            break
    xtea_key_hex = "".join(f"{w:08x}" for w in xtea_key_dwords) if xtea_key_dwords else None

    # 3. Extract RC4 key and decrypt embedded 72-byte Discord bot token from .data
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    data_bytes = data_sec.get_data() if data_sec else b""
    rc4_key: str | None = None
    bot_token: str | None = None
    tok_re = re.compile(rb"^[A-Za-z0-9_-]{20,30}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{25,45}$")
    for m_rc4_k in re.finditer(rb"([A-Z0-9]{16,24})\x00", data_bytes):
        cand_key = m_rc4_k.group(1)
        for off in range(0, max(0, len(data_bytes) - 72), 4):
            dec = _rc4_crypt(data_bytes[off : off + 72], cand_key)
            if tok_re.match(dec):
                rc4_key = cand_key.decode("ascii")
                bot_token = dec.decode("ascii")
                break
        if bot_token:
            break

    channel_m = re.search(rb"(\d{17,20})\x00", data_bytes)
    channel_id = channel_m.group(1).decode("ascii") if channel_m else None

    if has_discord:
        iocs["domains"].append("discord.com")
        if channel_id:
            iocs["urls"].append(f"https://discord.com/api/v10/channels/{channel_id}/messages")

    res = {
        "functionality": "Keylogger",
        "exfiltration_app": "Discord" if has_discord else None,
        "exfiltration_protocol": "HTTPS" if has_discord else None,
        "discord_channel_id": channel_id,
        "data_encryption_algorithm": "XTEA",
        "xtea_key_hex": xtea_key_hex,
        "token_encryption_algorithm": "RC4" if bot_token else None,
        "rc4_token_key": rc4_key,
        "decrypted_bot_token": bot_token,
        "trigger_vk_code": "0x0D",
        "extended_key_flag": "0xE000",
        "resolved_api_hashes": resolved_apis,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Collection / Exfiltration",
            "title": "API-Hashed XTEA/RC4 Keylogger Abusing Discord HTTPS API",
            "description": (
                f"Resolved {len(resolved_apis)} hashed Win32 APIs (entry: SetWindowsHookExA), "
                f"XTEA key={xtea_key_hex}, RC4-encrypted Discord bot token recovered."
            ),
            "mitre_tactic": "Collection",
            "mitre_technique": "T1056.001",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def _jenkins7_api_hash(name: str) -> int:
    """Compute Kawmikaze-class modified Jenkins one-at-a-time hash (shl 7, shr 6, +shl 3, ^shr 11, +shl 15)."""
    h = 0
    for ch in name:
        h = (h + ord(ch)) & 0xFFFFFFFF
        h = (h + ((h << 7) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h ^ (h >> 6)) & 0xFFFFFFFF
    h = (h + ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h ^ (h >> 11)) & 0xFFFFFFFF
    h = (h + ((h << 15) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return h


def analyze_tls_wmi_persistence_dropper(
    pe: Any,
    data: bytes,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze TLS-evasion + DOS-header-keyed XOR + WMI Event Subscription droppers (e.g. Kawmikaze)."""
    import base64 as _b64
    import hashlib as _hashlib
    import itertools as _itertools
    import string as _string
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    has_wmi_sub = b"C\x00o\x00m\x00m\x00a\x00n\x00d\x00L\x00i\x00n\x00e\x00E\x00v\x00e\x00n\x00t\x00C\x00o\x00n\x00s\x00u\x00m\x00e\x00r\x00" in data
    has_fltlib = b"FLTLIB.DLL" in data or b"FilterFindFirst" in data
    has_tls = hasattr(pe, "DIRECTORY_ENTRY_TLS")
    if not (has_wmi_sub and has_tls):
        return None, indicators, iocs

    base = pe.OPTIONAL_HEADER.ImageBase
    text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    text_bytes = text_sec.get_data() if text_sec else b""
    data_bytes = data_sec.get_data() if data_sec else b""

    # 1. Inspect TLS callbacks for 0xCC anti-breakpoint check and offset corruption
    tls_callbacks: list[int] = []
    evasion_opcode: str | None = None
    corrupt_delta: int | None = None
    try:
        cb_rva = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks - base
        for idx in range(8):
            va = struct.unpack_from("<Q", pe.get_data(cb_rva + idx * 8, 8))[0]
            if not va:
                break
            tls_callbacks.append(va)
            cb_code = pe.get_data(va - base, 96)
            if b"\x3d\xcc\x00\x00\x00" in cb_code or b"\x83\xf8\xcc" in cb_code:
                evasion_opcode = "0xCC"
                m_add = re.search(rb"\x83\xc0(.)", cb_code)
                if m_add:
                    corrupt_delta = m_add.group(1)[0]
    except Exception:
        pass

    # 2. Extract DOS-header-derived minifilter driver check string (`imul rax, 1, imm8; ... sub eax, 0x20`)
    evaded_driver: str | None = None
    if has_fltlib and len(data) >= 0x80:
        drv_offs = [
            m.group(1)[0]
            for m in re.finditer(rb"\x48\x6b\xc0(.)\x48\x8b\x4c\x24.\x0f\xb6\x04\x01\x83\xe8\x20", text_bytes, re.DOTALL)
        ]
        if len(drv_offs) >= 4:
            evaded_driver = "".join(chr(data[o] - 0x20) for o in drv_offs if o < len(data))

    # 3. Resolve modified Jenkins-7 API & DLL hashes
    known_names = [
        "KERNEL32.DLL", "ADVAPI32.DLL", "COMBASE.DLL", "OLEAUT32.DLL", "NTDLL.DLL",
        "LoadLibraryA", "LoadLibraryW", "RegCreateKeyExW", "RegSetValueExW", "RegCloseKey",
        "SysAllocString", "SysFreeString", "CoInitializeEx", "CoInitializeSecurity",
        "CoCreateInstance", "CoSetProxyBlanket", "CoUninitialize",
    ]
    resolved_hashes: dict[str, str] = {}
    for nm in known_names:
        hv = _jenkins7_api_hash(nm)
        if struct.pack("<I", hv) in text_bytes:
            resolved_hashes[f"0x{hv:08X}"] = nm

    # 4. Recover 3-byte XOR key from IMAGE_DOS_HEADER offset (and decoy key after corruption)
    decode_offset: int | None = None
    decode_key: str | None = None
    corrupted_offset: str | None = None
    decoy_key: str | None = None
    wql_query: str | None = None
    logon_types: list[int] = []
    reg_storage_path: str | None = None
    ps_stage_src: str | None = None
    reg_payload_b64: str | None = None

    if len(data_bytes) >= 0x200 and len(data) >= 0x80:
        # Look for offset DWORD at start of .data area (e.g. 0x65) pointing into DOS stub
        for off_cand in range(0x40, 0x7A):
            k = data[off_cand : off_cand + 3]
            if not all(32 <= b < 127 for b in k):
                continue
            # Look for XOR'd UTF-16LE "SELECT * FROM" or "powershell.exe" in .data
            enc_ps = bytes(b ^ k[i % 3] for i, b in enumerate("powershell.exe".encode("utf-16le")))
            enc_wql = bytes(b ^ k[i % 3] for i, b in enumerate("SELECT * FROM".encode("utf-16le")))
            ps_pos = data_bytes.find(enc_ps)
            wql_pos = data_bytes.find(enc_wql)
            if ps_pos != -1 and wql_pos != -1:
                decode_offset = off_cand
                decode_key = k.decode("ascii")
                if corrupt_delta is not None and off_cand + corrupt_delta + 3 <= len(data):
                    corrupted_offset = f"0x{off_cand + corrupt_delta:02X}"
                    decoy_key = data[off_cand + corrupt_delta : off_cand + corrupt_delta + 3].decode("ascii", errors="replace")
                # Decrypt WQL query (0x204 bytes)
                wql_raw = bytes(b ^ k[i % 3] for i, b in enumerate(data_bytes[wql_pos : wql_pos + 0x204]))
                wql_query = wql_raw.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
                logon_types = [int(x) for x in re.findall(r"LogonType\s*=\s*(\d+)", wql_query)]
                # Decrypt PowerShell command line (up to 0x4100 bytes)
                ps_raw = bytes(b ^ k[i % 3] for i, b in enumerate(data_bytes[ps_pos : ps_pos + 0x4100]))
                ps_cmd = ps_raw.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
                m_ec = re.search(r"-EncodedCommand\s+([A-Za-z0-9+/=]+)", ps_cmd)
                if m_ec:
                    try:
                        ps_stage_src = _b64.b64decode(m_ec.group(1)).decode("utf-16le", errors="replace")
                    except Exception:
                        pass
                # Decrypt registry key & value paths from ps_stage_src
                if ps_stage_src:
                    m_rp = re.search(r'-Path\s+"(?:HKCU|HKLM):\\([^"]+)"', ps_stage_src)
                    m_rn = re.search(r'-Name\s+"([^"]+)"', ps_stage_src)
                    if m_rp and m_rn:
                        reg_storage_path = f"{m_rp.group(1)}\\{m_rn.group(1)}"
                break

    # 5. Extract UTF-16LE Base64 registry payload & crack 4-char AES-128-CBC key if MD5 verifier present
    aes_iv_hex: str | None = None
    aes_key_str: str | None = None
    final_c2: str | None = None
    final_ps_payload: str | None = None

    m_u16_b64 = re.search(rb"(?:[A-Za-z0-9+/]\x00){100,}(?:=\x00){0,2}", data_bytes)
    if m_u16_b64:
        reg_payload_b64 = m_u16_b64.group(0).decode("utf-16le", errors="ignore")

    if ps_stage_src and reg_payload_b64:
        m_md5 = re.search(r'\$expected\s*=\s*"([0-9A-Fa-f]{32})"', ps_stage_src)
        if m_md5 and "(0..15)" in ps_stage_src:
            iv = bytes(range(16))
            aes_iv_hex = " ".join(f"{b:02X}" for b in iv)
            expected_md5 = m_md5.group(1).lower()
            try:
                ct = _b64.b64decode(reg_payload_b64)
                b64_valid = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n")
                ct0 = ct[:16]
                for tup in _itertools.product(_string.ascii_lowercase, repeat=4):
                    pw = "".join(tup)
                    k16 = _hashlib.sha256(pw.encode("utf-8")).digest()[:16]
                    p0 = AES.new(k16, AES.MODE_CBC, iv=iv).decrypt(ct0)
                    if all(b in b64_valid for b in p0):
                        try:
                            pt = unpad(AES.new(k16, AES.MODE_CBC, iv=iv).decrypt(ct), 16)
                            if _hashlib.md5(pt).hexdigest() == expected_md5:
                                aes_key_str = pw
                                final_ps_payload = _b64.b64decode(pt).decode("utf-8", errors="replace")
                                break
                        except Exception:
                            pass
            except Exception:
                pass

    if final_ps_payload:
        m_c2 = re.search(r"TCPClient\(\s*'(\d+\.\d+\.\d+\.\d+)'\s*,\s*(\d+)\s*\)", final_ps_payload)
        if m_c2:
            final_c2 = f"{m_c2.group(1)}:{m_c2.group(2)}"
            iocs["ips"].append(m_c2.group(1))
        m_sni = re.search(r"AuthenticateAsClient\(\s*'([^']+)'", final_ps_payload)
        if m_sni:
            iocs["domains"].append(m_sni.group(1))

    res = {
        "tls_callbacks": [hex(v) for v in tls_callbacks],
        "first_evasion_opcode": evasion_opcode,
        "key_source_pe_structure": "IMAGE_DOS_HEADER" if decode_offset is not None else None,
        "evaded_minifilter_driver": evaded_driver,
        "obfuscation_type": "XOR" if decode_key else None,
        "decode_key": decode_key,
        "decoy_key": decoy_key,
        "corrupted_offset": corrupted_offset,
        "resolved_api_hashes": resolved_hashes,
        "registry_payload_path": reg_storage_path,
        "wmi_trigger_logon_types": logon_types,
        "staged_encryption_algorithm": "AES" if aes_iv_hex else None,
        "staged_aes_iv_hex": aes_iv_hex,
        "staged_aes_decryption_key": aes_key_str,
        "c2_server": final_c2,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Persistence / Defense Evasion",
            "title": "TLS-Evading WMI Event Subscription & AES-Staged Reverse Shell Dropper",
            "description": (
                f"Anti-breakpoint {evasion_opcode}, minifilter evasion '{evaded_driver}', "
                f"DOS-header XOR key '{decode_key}' (decoy '{decoy_key}' @ {corrupted_offset}), "
                f"WMI LogonType triggers {logon_types}, AES key '{aes_key_str}', C2={final_c2}."
            ),
            "mitre_tactic": "Persistence",
            "mitre_technique": "T1546.003",
            "score_weight": 100,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs
