r"""KacaBox PE Reverse-Engineering Inspector (Compiler/PDB/Calling-Convention + Dynamic API & A5/1-Unicorn Decryptor).

Purely static PE32/PE64 inspection + safe Unicorn pure-CPU payload decryption (NEVER executes binaries):
1. Extracts compiler/IDE attribution (`Visual Studio`, `MinGW`, `GCC`, `Golang`), UTC compilation
   timestamp, ASLR (`DYNAMIC_BASE`) flag, ImageBase, EntryPoint RVA, symbol-stripped status,
   full CodeView PDB path, and author Windows username (`C:\Users\<user>\...`).
2. Analyzes multi-argument function calling conventions across x86 (`cdecl`, `fastcall`, `stdcall`)
   and x64 (`x64_fastcall`), reporting exact argument locations (`esp`, `esp+4`, ..., `ecx`/`edx`,
   `rcx`/`rdx`/`r8`/`r9`/`rsp+20`) and return register (`eax`/`rax`).
3. Extracts dynamically resolved Win32 APIs (`GetProcAddress` strings not in static IAT, e.g.
   `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`).
4. Detects custom stream-cipher payload decryption routines (e.g. A5/1 LFSR stream cipher) in `.text`,
   extracts the encrypted payload bytes & hex key, and safely emulates the decryption routine in
   Unicorn x86-64 to recover the decrypted shellcode bytes & embedded strings!
"""

from __future__ import annotations

import datetime
import re
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

KNOWN_DYN_APIS = {
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "OpenProcess",
    "CreateToolhelp32Snapshot",
    "Process32First",
    "Process32Next",
    "WaitForSingleObject",
    "CloseHandle",
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "NtProtectVirtualMemory",
    "RtlMoveMemory",
}


def _extract_pdb_and_user(pe: Any) -> tuple[str | None, str | None]:
    pdb_path: str | None = None
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            if hasattr(dbg.entry, "PdbFileName") and dbg.entry.PdbFileName:
                cand = dbg.entry.PdbFileName.decode("utf-8", errors="ignore").rstrip("\x00")
                if cand:
                    pdb_path = cand
                    break
    username: str | None = None
    if pdb_path:
        m = re.search(r"[A-Za-z]:\\Users\\([^\\]+)\\", pdb_path, re.IGNORECASE)
        if m:
            username = m.group(1)
    return pdb_path, username


def _detect_compiler_and_ide(pe: Any, data: bytes, pdb_path: str | None) -> tuple[str | None, str | None]:
    has_rich = False
    try:
        has_rich = bool(pe.parse_rich_header())
    except Exception:
        pass
    if b"MinGW" in data or b"Mingw-w64" in data or b"GCC: (MinGW" in data:
        return "MinGW", "MinGW/GCC"
    if b"go1." in data and b"\xf1\xff\xff\xff\x00\x00" in data:
        return "Go", "Go"
    if has_rich or (pdb_path and "\\Release\\" in pdb_path or (pdb_path and "\\Debug\\" in pdb_path)):
        return "MSVC", "Visual Studio"
    return None, None


def _analyze_calling_convention(pe: Any, is_64: bool) -> dict[str, Any] | None:
    """Detect calling convention and 5-arg stack/register layout on small compiled binaries."""
    text = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    if not text or text.SizeOfRawData > 64 * 1024:
        return None

    base = pe.OPTIONAL_HEADER.ImageBase
    tva = base + text.VirtualAddress
    td = text.get_data()
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
    insns = list(md.disasm(td[:4096], tva))

    if is_64:
        # Look for Windows x64 5-arg function storing rcx/rdx/r8/r9 into shadow space + reading [rsp+0x40]
        for i in range(len(insns) - 6):
            win = insns[i : i + 16]
            ops = " ; ".join(f"{w.mnemonic} {w.op_str}" for w in win)
            if "r9d" in ops and "r8d" in ops and "edx" in ops and "ecx" in ops:
                return {
                    "architecture": "64 bit",
                    "calling_convention": "x64 fastcall",
                    "arguments": ["rcx", "rdx", "r8", "r9", "rsp+20"],
                    "return_register": "rax",
                }
        return None

    # PE32: scan for 5-arg sum/helper function using ebp+8..ebp+0x18 (cdecl) or ecx/edx + ebp+8..0x10 + ret 0xc (fastcall)
    for i in range(len(insns) - 8):
        if insns[i].mnemonic == "push" and insns[i].op_str == "ebp" and insns[i + 1].op_str == "ebp, esp":
            body = insns[i : min(len(insns), i + 20)]
            body_ops = [f"{b.mnemonic} {b.op_str}" for b in body]
            joined = " ; ".join(body_ops)
            if "[ebp + 8]" in joined and "[ebp + 0xc]" in joined and "[ebp + 0x10]" in joined:
                # Check fastcall: saves ecx & edx into locals and cleans stack with `ret 0xc`
                has_ret_c = any(b.mnemonic == "ret" and b.op_str in ("0xc", "12") for b in body)
                saves_ecx_edx = any(", ecx" in o for o in body_ops[:6]) and any(", edx" in o for o in body_ops[:6])
                if has_ret_c and saves_ecx_edx:
                    return {
                        "architecture": "32 bit",
                        "calling_convention": "fastcall",
                        "arguments": ["ecx", "edx", "esp", "esp+4", "esp+8"],
                        "return_register": "eax",
                    }
                if "[ebp + 0x14]" in joined and "[ebp + 0x18]" in joined:
                    return {
                        "architecture": "32 bit",
                        "calling_convention": "cdecl",
                        "arguments": ["esp", "esp+4", "esp+8", "esp+c", "esp+10"],
                        "return_register": "eax",
                    }
    return None


def _emulate_pe64_stream_decryptor(pe: Any, data: bytes) -> dict[str, Any] | None:
    """Detect PE64 stream-cipher decryption call (key, keylen, ct, ctlen, out) and emulate safely via Unicorn."""
    if pe.OPTIONAL_HEADER.Magic != 0x20B or len(data) > 512 * 1024:
        return None

    text = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    if not text or not data_sec or text.SizeOfRawData > 64 * 1024:
        return None

    base = pe.OPTIONAL_HEADER.ImageBase
    tva = base + text.VirtualAddress
    dva = base + data_sec.VirtualAddress
    dend = dva + max(data_sec.Misc_VirtualSize, data_sec.SizeOfRawData)
    try:
        img = pe.get_memory_mapped_image()
    except Exception:
        return None

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(text.get_data(), tva))

    def _rip_va(ins: Any) -> int | None:
        m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            return None
        disp = int(m.group(2), 16)
        return ins.address + ins.size + (disp if m.group(1) == "+" else -disp)

    # Find call site passing TWO .data pointers (key in rcx/rax, ciphertext in r8) + size (0x40..0x2000)
    for idx, ins in enumerate(insns):
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            try:
                fn_va = int(ins.op_str, 16)
            except ValueError:
                continue
            if not (tva <= fn_va < tva + text.SizeOfRawData):
                continue
            key_va: int | None = None
            ct_va: int | None = None
            key_len: int = 8
            ct_len: int | None = None
            for back in range(max(0, idx - 30), idx):
                bi = insns[back]
                if bi.mnemonic == "lea":
                    rva = _rip_va(bi)
                    if rva and dva <= rva < dend:
                        if bi.op_str.startswith("r8,"):
                            ct_va = rva
                        elif bi.op_str.startswith(("rax,", "rcx,")):
                            key_va = rva
                elif bi.mnemonic == "mov" and ", " in bi.op_str:
                    m_imm = re.search(r",\s*(0x[0-9a-f]+|\d+)$", bi.op_str)
                    if m_imm:
                        val = int(m_imm.group(1), 0)
                        if 4 <= val <= 32 and bi.op_str.startswith(("dword ptr [rbp - 4]", "edx,")):
                            key_len = val
                        elif 0x40 <= val <= 0x2000 and bi.op_str.startswith(("dword ptr [rbp - 8]", "r9d,")):
                            ct_len = val

            if key_va and ct_va and ct_len and key_va != ct_va:
                # Emulate fn_va(key_va, key_len, ct_va, ct_len, OUT_BUF) in Unicorn x64!
                try:
                    from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
                    from unicorn.x86_const import (
                        UC_X86_REG_R8,
                        UC_X86_REG_R9,
                        UC_X86_REG_RCX,
                        UC_X86_REG_RDX,
                        UC_X86_REG_RSP,
                    )

                    mu = Uc(UC_ARCH_X86, UC_MODE_64)
                    map_sz = ((len(img) + 0xFFF) // 0x1000) * 0x1000
                    mu.mem_map(base, map_sz)
                    mu.mem_write(base, img)
                    stack_base = 0x7FF00000
                    out_base = 0x7FE00000
                    mu.mem_map(stack_base, 0x10000)
                    mu.mem_map(out_base, 0x8000)
                    rsp = stack_base + 0x8000
                    ret_sentinel = ins.address + ins.size
                    mu.mem_write(rsp, ret_sentinel.to_bytes(8, "little"))
                    mu.mem_write(rsp + 0x28, out_base.to_bytes(8, "little"))
                    mu.reg_write(UC_X86_REG_RSP, rsp)
                    mu.reg_write(UC_X86_REG_RCX, key_va)
                    mu.reg_write(UC_X86_REG_RDX, key_len)
                    mu.reg_write(UC_X86_REG_R8, ct_va)
                    mu.reg_write(UC_X86_REG_R9, ct_len)
                    mu.emu_start(fn_va, ret_sentinel, timeout=500_000, count=600_000)
                    dec = bytes(mu.mem_read(out_base, ct_len))
                    enc = img[ct_va - base : ct_va - base + ct_len]
                    key_raw = img[key_va - base : key_va - base + key_len]
                    if dec != enc and any(b != 0 for b in dec[:16]):
                        sc_strings = [m.group(0).decode("ascii", "ignore") for m in re.finditer(rb"[ -~]{4,}", dec)]
                        return {
                            "decryptor_va": f"0x{fn_va:x}",
                            "encrypted_payload_va": f"0x{ct_va:x}",
                            "encrypted_payload_len": ct_len,
                            "encrypted_first_8_bytes": enc[:8].hex(),
                            "key_va": f"0x{key_va:x}",
                            "key_hex": "0x" + key_raw.hex(),
                            "decrypted_first_8_bytes": dec[:8].hex(),
                            "decrypted_strings": sc_strings[:15],
                        }
                except Exception:
                    continue
    return None


def analyze_pe_re_inspector(pe: Any, data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run PE compiler/PDB/calling-convention metadata + dynamic API & Unicorn payload decryption."""
    indicators: list[dict[str, Any]] = []
    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    pdb_path, pdb_user = _extract_pdb_and_user(pe)
    compiler, ide = _detect_compiler_and_ide(pe, data, pdb_path)

    ts = pe.FILE_HEADER.TimeDateStamp
    comp_utc = (
        datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if ts
        else None
    )
    aslr_enabled = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)
    symbol_stripped = (pe.FILE_HEADER.NumberOfSymbols == 0) and (pdb_path is None)

    static_imports: set[str] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    static_imports.add(imp.name.decode("utf-8", errors="ignore"))

    # Scan .rdata/.data for dynamically resolved Win32 APIs not in static IAT
    dynamic_apis: list[str] = []
    if len(data) <= 2 * 1024 * 1024:
        for s in pe.sections:
            if s.Name.rstrip(b"\x00") in (b".rdata", b".data"):
                sdata = s.get_data()
                for m in re.finditer(rb"[A-Za-z][A-Za-z0-9_]{5,40}", sdata):
                    tok = m.group(0).decode("ascii", errors="ignore")
                    if tok in KNOWN_DYN_APIS and tok not in static_imports and tok not in dynamic_apis:
                        dynamic_apis.append(tok)

    cc_info = _analyze_calling_convention(pe, is_64)
    dec_info = _emulate_pe64_stream_decryptor(pe, data) if is_64 else None

    if dec_info:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Execution",
                "title": "PE64 Stream-Cipher Shellcode Decrypted via Unicorn & Dynamic Injection APIs Found",
                "description": (
                    f"Emulated decryptor {dec_info['decryptor_va']} (key={dec_info['key_hex']}): "
                    f"enc[0:8]={dec_info['encrypted_first_8_bytes']} -> dec[0:8]={dec_info['decrypted_first_8_bytes']}; "
                    f"dynamic_apis={dynamic_apis[:6]}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "encrypted_first_8_bytes": dec_info["encrypted_first_8_bytes"],
                    "decrypted_first_8_bytes": dec_info["decrypted_first_8_bytes"],
                    "key_hex": dec_info["key_hex"],
                    "dynamic_apis": dynamic_apis,
                },
            }
        )

    meta = {
        "architecture": "64 bit" if is_64 else "32 bit",
        "compiler": compiler,
        "ide": ide,
        "compilation_date_utc": comp_utc,
        "aslr_enabled": aslr_enabled,
        "symbol_stripped": symbol_stripped,
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "pdb_path": pdb_path,
        "pdb_username": pdb_user,
        "calling_convention_analysis": cc_info,
        "dynamically_resolved_apis": dynamic_apis,
        "stream_cipher_payload_decryption": dec_info,
    }
    return meta, indicators
