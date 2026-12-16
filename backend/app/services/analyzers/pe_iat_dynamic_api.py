"""KacaBox Native PE32/PE64 Capstone IAT Call-Site Xref, Stack-String Dynamic API & RunPE Analyzer.

Purely static x86/x64 Capstone & `pefile` analyzer (NEVER executes binaries):
1. Extracts PE Export Table symbols (ordinals, names, VAs).
2. Locates `.text` call sites for key Win32 IAT APIs (`CreateMutexW/A`,
   `CreateToolhelp32Snapshot`, `GetUserNameW/A`, `LoadLibraryW/A`, `GetProcAddress`)
   and resolves each call site's enclosing function address (`0x402040` / `sub_402040`).
3. Extracts pushed string arguments at `CreateMutexW/A` (GUID/named mutexes) and
   `GetUserNameW/A` (hardcoded fallback/comparison usernames).
4. Statically simulates x86 stack-frame immediate stores (`mov [ebp - off], imm`)
   inside `LoadLibrary` + `GetProcAddress` functions to reconstruct stack-built
   DLL and API names (e.g. `InternetOpenW`, `InternetConnectW`, `HttpOpenRequestW`,
   `HttpSendRequestW`, `InternetReadFile`) with their exact call & global-store VAs.
5. Detects in-memory PE execution (`RunPE` / Process Hollowing / Manual PE Mapping)
   via `VirtualAlloc` + `VirtualProtect` + `LoadLibrary` + `GetProcAddress` or
   `NtUnmapViewOfSection` + `WriteProcessMemory` + `SetThreadContext` + `ResumeThread`.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _read_string_at_va(pe: Any, raw: bytes, va: int) -> str | None:
    ib = pe.OPTIONAL_HEADER.ImageBase
    if va < ib:
        return None
    try:
        off = pe.get_offset_from_rva(va - ib)
    except Exception:
        return None
    if off is None or off < 0 or off >= len(raw):
        return None
    # UTF-16LE heuristic first
    if (
        off + 4 <= len(raw)
        and 32 <= raw[off] < 127
        and raw[off + 1] == 0
        and 32 <= raw[off + 2] < 127
        and raw[off + 3] == 0
    ):
        end = raw.find(b"\x00\x00", off, min(len(raw), off + 256))
        if end != -1:
            if (end - off) % 2:
                end += 1
            s = raw[off:end].decode("utf-16le", errors="ignore")
            if len(s) >= 2 and all(32 <= ord(c) < 127 for c in s):
                return s
    # ASCII string
    end = raw.find(b"\x00", off, min(len(raw), off + 256))
    if end != -1:
        b = raw[off:end]
        if len(b) >= 2 and all(32 <= x < 127 for x in b):
            return b.decode("ascii")
    return None


def _find_enclosing_func_start_x86(t_data: bytes, t_va: int, rel_idx: int) -> int | None:
    """Walk backward from a `.text` instruction offset to find the enclosing x86 function prologue."""
    limit = max(0, rel_idx - 0xA00)
    for back in range(rel_idx, limit, -1):
        # Standard MSVC/GCC frame prologue: `push ebp; mov ebp, esp` (`55 8b ec`)
        if back + 3 <= len(t_data) and t_data[back : back + 3] == b"\x55\x8b\xec":
            return t_va + back
        # Function start immediately after 2+ int3/nop padding bytes (`cc cc` / `90 90`)
        if back >= 2 and t_data[back - 1] in (0xCC, 0x90) and t_data[back - 2] in (0xCC, 0x90, 0xC3, 0xC2):
            if t_data[back] in (0x55, 0x53, 0x56, 0x57, 0x81, 0x83, 0x6A, 0x68, 0xA1, 0x8B):
                return t_va + back
    return None


def _resolve_stack_strings_in_func(
    md: Any,
    pe: Any,
    raw: bytes,
    t_data: bytes,
    t_va: int,
    fn_va: int,
    iat: dict[int, str],
) -> list[dict[str, Any]]:
    """Statically recover `GetProcAddress` API names from BOTH stack strings and pushed literal VAs."""
    off = fn_va - t_va
    if off < 0 or off >= len(t_data):
        return []

    stack: dict[int, int] = {}  # signed ebp offset -> byte
    resolved: list[dict[str, Any]] = []
    last_lea_off: int | None = None
    pushed_strs: list[str] = []
    getproc_reg: str | None = None
    pending_api: dict[str, Any] | None = None

    for ins in md.disasm(t_data[off : min(len(t_data), off + 0x400)], fn_va):
        mn = ins.mnemonic
        op = ins.op_str

        if mn == "int3":
            break

        if mn == "push":
            m_imm = re.fullmatch(r"0x([0-9a-f]{6,8})", op)
            if m_imm:
                st = _read_string_at_va(pe, raw, int(m_imm.group(1), 16))
                if st and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{2,63}", st):
                    pushed_strs.append(st)
            continue

        if mn == "mov":
            m_gp = re.match(r"(\w+),\s*dword ptr \[0x([0-9a-f]+)\]", op)
            if m_gp and iat.get(int(m_gp.group(2), 16)) == "GetProcAddress":
                getproc_reg = m_gp.group(1)
                continue

            if pending_api is not None:
                m_gl = re.match(r"dword ptr \[0x([0-9a-f]+)\],\s*eax", op)
                if m_gl:
                    pending_api["store_va"] = hex(ins.address)
                    pending_api["global_slot"] = hex(int(m_gl.group(1), 16))
                    pending_api = None
                    continue

            m_st = re.match(
                r"(dword|word|byte) ptr \[ebp - 0x([0-9a-f]+)\],\s*(?:0x([0-9a-f]+)|(\d+)|([a-z]{2,3}))$",
                op,
            )
            if m_st:
                sz, off_h, imm_h, imm_d, _reg_z = m_st.groups()
                boff = -int(off_h, 16)
                nbytes = {"byte": 1, "word": 2, "dword": 4}[sz]
                if imm_h is not None:
                    val = int(imm_h, 16)
                elif imm_d is not None:
                    val = int(imm_d)
                else:
                    val = 0
                for k, bv in enumerate(val.to_bytes(nbytes, "little", signed=False)):
                    stack[boff + k] = bv
                continue

        elif mn == "lea":
            m_lea = re.match(r"\w+,\s*\[ebp - 0x([0-9a-f]+)\]", op)
            if m_lea:
                last_lea_off = -int(m_lea.group(1), 16)

        elif mn == "call":
            is_gp_call = False
            if getproc_reg and op == getproc_reg:
                is_gp_call = True
            else:
                m_ci = re.match(r"dword ptr \[0x([0-9a-f]+)\]", op)
                if m_ci and iat.get(int(m_ci.group(1), 16)) == "GetProcAddress":
                    is_gp_call = True

            if is_gp_call:
                api_name: str | None = None
                if last_lea_off is not None:
                    bs = bytearray()
                    cur = last_lea_off
                    while cur in stack and stack[cur] != 0 and len(bs) < 64:
                        bs.append(stack[cur])
                        cur += 1
                    cand = bs.decode("ascii", errors="ignore")
                    if len(cand) >= 4 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]+", cand):
                        api_name = cand
                    last_lea_off = None
                if not api_name and pushed_strs:
                    # Pick most recent non-DLL pushed literal (e.g. `push "IsWow64Process"; push "kernel32.dll"; call GetModuleHandleA; push eax; call GetProcAddress`)
                    for ps in reversed(pushed_strs):
                        if not ps.lower().endswith(".dll") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]+", ps):
                            api_name = ps
                            break
                    pushed_strs.clear()
                if api_name:
                    entry = {
                        "api_name": api_name,
                        "call_va": hex(ins.address),
                        "store_va": None,
                        "global_slot": None,
                        "resolver_function": f"sub_{fn_va:x}",
                        "resolver_address": hex(fn_va),
                    }
                    resolved.append(entry)
                    pending_api = entry

        elif mn == "ret":
            break

    return resolved


def analyze_pe_iat_dynamic_api(
    data: bytes,
    filename: str = "sample.dll",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze PE exports, IAT call sites, stack-string dynamic API resolution & RunPE."""
    if not data or len(data) < 256 or data[:2] != b"MZ":
        return None, [], {"urls": [], "domains": [], "ips": []}

    try:
        import pefile
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except Exception:
        return None, [], {"urls": [], "domains": [], "ips": []}

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        return None, [], {"urls": [], "domains": [], "ips": []}

    md5 = hashlib.md5(data).hexdigest()
    ib = pe.OPTIONAL_HEADER.ImageBase
    is_x86 = pe.FILE_HEADER.Machine == 0x14C

    # 1. Export table
    exports: list[dict[str, Any]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            ename = exp.name.decode("ascii", errors="ignore") if exp.name else None
            exports.append(
                {
                    "ordinal": exp.ordinal,
                    "name": ename,
                    "address": hex(ib + exp.address),
                }
            )

    # 2. Import table mapping (IAT VA -> API name)
    iat: dict[int, str] = {}
    all_import_names: set[str] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    aname = imp.name.decode("ascii", errors="ignore")
                    iat[imp.address] = aname
                    all_import_names.add(aname)

    if not is_x86 or not iat:
        return None, [], {"urls": [], "domains": [], "ips": []}

    text_secs = [s for s in pe.sections if (s.Characteristics & 0x20000000) or s.Name.startswith(b".text")]
    if not text_secs:
        return None, [], {"urls": [], "domains": [], "ips": []}
    text_sec = text_secs[0]
    t_va = ib + text_sec.VirtualAddress
    t_data = text_sec.get_data()
    if not t_data or len(t_data) > 4 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}

    md = Cs(CS_ARCH_X86, CS_MODE_32)

    # 3. Locate IAT xrefs for key behavioral APIs
    api_call_sites: dict[str, list[dict[str, Any]]] = {}
    watch_apis = {
        "CreateMutexW",
        "CreateMutexA",
        "CreateFileW",
        "CreateFileA",
        "CreateToolhelp32Snapshot",
        "GetUserNameW",
        "GetUserNameA",
        "GetSystemDefaultUILanguage",
        "GetUserDefaultUILanguage",
        "GetUserDefaultLCID",
        "GetSystemInfo",
        "GetDriveTypeW",
        "GetDriveTypeA",
        "GetModuleHandleW",
        "GetModuleHandleA",
        "LoadLibraryW",
        "LoadLibraryA",
        "GetProcAddress",
        "VirtualAlloc",
        "VirtualProtect",
    }
    for iat_va, api_name in iat.items():
        if api_name not in watch_apis:
            continue
        pat = struct.pack("<I", iat_va)
        pos = 0
        sites: list[dict[str, Any]] = []
        while True:
            idx = t_data.find(pat, pos)
            if idx == -1:
                break
            pos = idx + 1
            if idx >= 2 and t_data[idx - 2 : idx] in (
                b"\xff\x15",
                b"\x8b\x35",
                b"\x8b\x3d",
                b"\x8b\x1d",
                b"\x8b\x2d",
                b"\x8b\x15",
                b"\xa1",
            ):
                call_va = t_va + idx - 2
                fn_va = _find_enclosing_func_start_x86(t_data, t_va, idx - 2)
                sites.append(
                    {
                        "call_va": hex(call_va),
                        "function_va": hex(fn_va) if fn_va else None,
                        "function_name": f"sub_{fn_va:x}" if fn_va else None,
                    }
                )
        if sites:
            api_call_sites[api_name] = sites

    # 4. Extract CreateMutexW/A string argument & GetUserNameW/A adjacent login string
    mutexes: list[str] = []
    for mk in ("CreateMutexW", "CreateMutexA"):
        for site in api_call_sites.get(mk, []):
            cva = int(site["call_va"], 16)
            win_start = max(0, (cva - t_va) - 0x24)
            for ins in md.disasm(t_data[win_start : (cva - t_va)], t_va + win_start):
                if ins.mnemonic == "push":
                    m_imm = re.fullmatch(r"0x([0-9a-f]{6,8})", ins.op_str)
                    if m_imm:
                        st = _read_string_at_va(pe, data, int(m_imm.group(1), 16))
                        if st and len(st) >= 4:
                            _add_unique(mutexes, st)

    username_strings: list[str] = []
    for uk in ("GetUserNameW", "GetUserNameA"):
        for site in api_call_sites.get(uk, []):
            cva = int(site["call_va"], 16)
            win_start = max(0, (cva - t_va) - 0x30)
            for ins in md.disasm(t_data[win_start : (cva - t_va)], t_va + win_start):
                if ins.mnemonic == "push":
                    m_imm = re.fullmatch(r"0x([0-9a-f]{6,8})", ins.op_str)
                    if m_imm:
                        st = _read_string_at_va(pe, data, int(m_imm.group(1), 16))
                        if st and len(st) >= 2:
                            _add_unique(username_strings, st)

    # 4b. Extract CreateFileW/A pushed filename strings
    opened_files: list[str] = []
    for fk in ("CreateFileW", "CreateFileA"):
        for site in api_call_sites.get(fk, []):
            cva = int(site["call_va"], 16)
            win_start = max(0, (cva - t_va) - 0x34)
            for ins in md.disasm(t_data[win_start : (cva - t_va)], t_va + win_start):
                if ins.mnemonic == "push":
                    m_imm = re.fullmatch(r"0x([0-9a-f]{6,8})", ins.op_str)
                    if m_imm:
                        st = _read_string_at_va(pe, data, int(m_imm.group(1), 16))
                        if st and "." in st and len(st) >= 4:
                            _add_unique(opened_files, st)

    # 4c. Detect Windows LCID geofencing after GetSystemDefaultUILanguage / GetUserDefaultUILanguage / GetUserDefaultLCID
    geofenced_lcids: list[str] = []
    for gk in ("GetSystemDefaultUILanguage", "GetUserDefaultUILanguage", "GetUserDefaultLCID"):
        for site in api_call_sites.get(gk, []):
            cva = int(site["call_va"], 16)
            win_start = (cva - t_va) + 6
            win_end = min(len(t_data), win_start + 0x70)
            for ins in md.disasm(t_data[win_start:win_end], t_va + win_start):
                if ins.mnemonic == "call":
                    break
                if ins.mnemonic == "cmp":
                    m_lcid = re.match(r"(?:eax|ax|ecx|cx|edx|dx),\s*0x([0-9a-f]{2,4})$", ins.op_str)
                    if m_lcid:
                        _add_unique(geofenced_lcids, "0x" + m_lcid.group(1).upper())

    # 4d. Detect global drive/volume pointer array passed to GetDriveTypeW/A (e.g. `off_44CB08`)
    volume_arrays: list[dict[str, str]] = []
    for dk in ("GetDriveTypeW", "GetDriveTypeA"):
        for site in api_call_sites.get(dk, []):
            cva = int(site["call_va"], 16)
            win_end = min(len(t_data), (cva - t_va) + 0x24)
            for ins in md.disasm(t_data[(cva - t_va) : win_end], cva):
                if ins.mnemonic == "mov":
                    m_va = re.match(r"(?:esi|edi|ebx|ecx|edx|eax),\s*0x([0-9a-f]{6,8})$", ins.op_str)
                    if m_va:
                        arr_va = int(m_va.group(1), 16)
                        try:
                            aoff = pe.get_offset_from_rva(arr_va - ib)
                            first_ptr = struct.unpack_from("<I", data, aoff)[0]
                            first_str = _read_string_at_va(pe, data, first_ptr)
                            if first_str and re.match(r"^[A-Za-z]:\\?$", first_str):
                                entry = {
                                    "address": f"0x{arr_va:X}",
                                    "ida_label": f"off_{arr_va:X}",
                                    "first_entry": first_str,
                                    "function_va": site.get("function_va") or "",
                                }
                                if entry not in volume_arrays:
                                    volume_arrays.append(entry)
                        except Exception:
                            pass

    # 5. Resolve stack-built & pushed-string dynamic APIs in functions using LoadLibrary/GetModuleHandle + GetProcAddress
    ll_funcs = {
        s["function_va"]
        for k in ("LoadLibraryW", "LoadLibraryA", "GetModuleHandleW", "GetModuleHandleA")
        for s in api_call_sites.get(k, [])
        if s.get("function_va")
    }
    gp_funcs = {
        s["function_va"]
        for s in api_call_sites.get("GetProcAddress", [])
        if s.get("function_va")
    }
    dynamic_resolver_funcs = sorted(ll_funcs & gp_funcs)
    dynamically_resolved_apis: list[dict[str, Any]] = []
    primary_resolver_function: str | None = None

    best_resolver_count = 0
    for fn_hex in dynamic_resolver_funcs:
        fn_va = int(fn_hex, 16)
        apis = _resolve_stack_strings_in_func(md, pe, data, t_data, t_va, fn_va, iat)
        if apis:
            if len(apis) > best_resolver_count:
                best_resolver_count = len(apis)
                primary_resolver_function = f"sub_{fn_va:x}"
            dynamically_resolved_apis.extend(apis)

    # 6. Detect in-memory PE execution (`RunPE` / Manual PE Loader / Process Hollowing)
    in_memory_exec_technique: str | None = None
    in_memory_exec_evidence: list[str] = []
    has_manual_pe_loader = (
        {"VirtualAlloc", "VirtualProtect", "GetProcAddress"}.issubset(all_import_names)
        and bool(ll_funcs & gp_funcs)
        and (b"\x4d\x5a" in t_data or b"\x50\x45\x00\x00" in t_data or "VirtualFree" in all_import_names)
    )
    has_hollowing = {
        "WriteProcessMemory",
        "SetThreadContext",
        "ResumeThread",
    }.issubset(all_import_names)
    if has_manual_pe_loader or has_hollowing:
        in_memory_exec_technique = "RunPE"
        if has_hollowing:
            in_memory_exec_evidence.append("Process Hollowing IAT (WriteProcessMemory/SetThreadContext/ResumeThread)")
        if has_manual_pe_loader:
            in_memory_exec_evidence.append("Manual In-Memory PE Mapper (VirtualAlloc/VirtualProtect/LoadLibrary/GetProcAddress)")

    # 7. Process snapshot caller function(s)
    process_snapshot_functions = [
        s["function_va"]
        for s in api_call_sites.get("CreateToolhelp32Snapshot", [])
        if s.get("function_va")
    ]

    # Only emit metadata & indicators if meaningful behavioral signals exist
    has_signal = bool(
        dynamically_resolved_apis
        or geofenced_lcids
        or volume_arrays
        or (mutexes and (process_snapshot_functions or opened_files))
        or (in_memory_exec_technique and exports)
    )
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    indicators: list[dict[str, Any]] = []
    if geofenced_lcids:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"System Language / Country Geofencing Detected ({len(geofenced_lcids)} excluded LCIDs)",
                "description": (
                    f"Checks GetSystemDefaultUILanguage / LCID against {len(geofenced_lcids)} excluded locales: "
                    f"{', '.join(geofenced_lcids)}."
                ),
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1614.001",
                "score_weight": 60,
                "source": "static",
                "evidence": {"geofenced_lcids": geofenced_lcids},
            }
        )
    if dynamically_resolved_apis:
        api_names = [a["api_name"] for a in dynamically_resolved_apis]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Stack-String Dynamic API Resolution ({primary_resolver_function}: {len(api_names)} APIs)",
                "description": (
                    f"Function {primary_resolver_function} dynamically resolves {len(api_names)} Win32/WinINet APIs "
                    f"via stack strings + GetProcAddress: {', '.join(api_names[:8])}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.007",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "resolver_function": primary_resolver_function,
                    "resolved_apis": dynamically_resolved_apis[:15],
                },
            }
        )

    if in_memory_exec_technique:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"In-Memory PE Execution Loader Detected ({in_memory_exec_technique})",
                "description": "; ".join(in_memory_exec_evidence),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055.012",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "technique": in_memory_exec_technique,
                    "exports": [e["name"] for e in exports if e.get("name")],
                },
            }
        )

    if process_snapshot_functions or mutexes:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Discovery",
                "title": f"Process Enumeration & Single-Instance Mutex ({mutexes[0] if mutexes else 'N/A'})",
                "description": (
                    f"CreateToolhelp32Snapshot called from {process_snapshot_functions}; "
                    f"CreateMutex={mutexes}; GetUserName buffers={username_strings}."
                ),
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1057",
                "score_weight": 45,
                "source": "static",
                "evidence": {
                    "mutexes": mutexes,
                    "process_snapshot_functions": process_snapshot_functions,
                    "username_strings": username_strings,
                },
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "md5": md5,
        "exports": exports,
        "export_names": [e["name"] for e in exports if e.get("name")],
        "mutexes": mutexes,
        "opened_files": opened_files,
        "geofenced_lcids": geofenced_lcids,
        "geofenced_lcid_count": len(geofenced_lcids),
        "volume_arrays": volume_arrays,
        "api_call_sites": {
            k: v[:10] for k, v in api_call_sites.items()
        },
        "process_snapshot_functions": process_snapshot_functions,
        "username_strings": username_strings,
        "primary_resolver_function": primary_resolver_function,
        "dynamic_resolver_functions": [f"sub_{int(x, 16):x}" for x in dynamic_resolver_funcs],
        "dynamically_resolved_apis": dynamically_resolved_apis,
        "in_memory_exec_technique": in_memory_exec_technique,
        "in_memory_exec_evidence": in_memory_exec_evidence,
    }
    return meta, indicators, {"urls": [], "domains": [], "ips": []}
