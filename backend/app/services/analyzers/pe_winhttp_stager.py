"""KacaBox Static Native PE WinHTTP C2 Stager Analyzer (x86 / x64).

Purely static PE disassembly analyzer (NEVER executes the binary):
1. Resolves WinHTTP & stager IAT entries (`WinHttpOpen`, `WinHttpConnect`,
   `WinHttpOpenRequest`, `WinHttpSendRequest`, `SHGetFolderPathW/A`,
   `CreateProcessA/W`, `CreateDirectoryA/W`, `WaitForSingleObject`).
2. Disassembles `.text` with Capstone to extract call-site arguments:
   - `WinHttpOpen`: User-Agent string
   - `WinHttpConnect`: C2 hostname / IP and port
   - `WinHttpOpenRequest`: HTTP verbs, `dwFlags` hex (e.g. `0x800000` `WINHTTP_FLAG_SECURE`)
   - `WinHttpSendRequest`: `pwszHeaders` HTTP header strings
   - `SHGetFolderPathW`: runtime-assembled / inlined `wcscpy` widechar suffix appended
     to the resolved folder path (both `.rdata` chunk copies and stack immediate writes)
   - `WaitForSingleObject`: process wait timeout in decimal milliseconds
3. Correlates `.rdata` string references inside `.text` to extract:
   - JSON C2 registration / check / status POST body format strings
   - Staging subdirectories (`%s\\<dir>`) and downloaded/launched child executables (`%s\\<file>.exe`)
   - C2 HTTP paths (`/register`, `/check`, `/status`, `/download/...`)
   - Self-deletion child command-line format strings (`cmd.exe /c ... del /f /q "%s"`)
"""

from __future__ import annotations

import re
import struct
from typing import Any

import capstone
import pefile


_TARGET_APIS = {
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpOpenRequest",
    "WinHttpSendRequest",
    "WinHttpReceiveResponse",
    "WinHttpQueryDataAvailable",
    "WinHttpReadData",
    "SHGetFolderPathW",
    "SHGetFolderPathA",
    "CreateProcessA",
    "CreateProcessW",
    "CreateDirectoryA",
    "CreateDirectoryW",
    "WaitForSingleObject",
    "LoadLibraryA",
    "LoadLibraryW",
    "VirtualProtect",
}

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_RIP_REL_RE = re.compile(r"rip\s*([+-])\s*(0x[0-9a-fA-F]+)")

_WINHTTP_FLAG_NAMES = {
    0x00000100: "WINHTTP_FLAG_REFRESH",
    0x00800000: "WINHTTP_FLAG_SECURE",
    0x00000040: "WINHTTP_FLAG_ESCAPE_PERCENT",
    0x00000080: "WINHTTP_FLAG_NULL_CODEPAGE",
    0x00000200: "WINHTTP_FLAG_ESCAPE_DISABLE",
    0x00000400: "WINHTTP_FLAG_ESCAPE_DISABLE_QUERY",
}

_HEX_TOKEN_RE = re.compile(r"0x[0-9a-fA-F]+")
_STAGE_PATH_FMT_RE = re.compile(r"^%s\\([^\\/\r\n]+)$")
_ENDPOINT_RE = re.compile(r"^/[A-Za-z0-9._/\-]{2,80}$")


def _read_va_cstr(pe: pefile.PE, data: bytes, va: int, img_base: int) -> str | None:
    if va < img_base or va >= img_base + pe.OPTIONAL_HEADER.SizeOfImage:
        return None
    try:
        off = pe.get_offset_from_rva(va - img_base)
    except Exception:
        return None
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, min(len(data), off + 512))
    if end <= off + 1:
        return None
    raw = data[off:end]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode("ascii")
    return None


def _read_va_wstr(pe: pefile.PE, data: bytes, va: int, img_base: int) -> str | None:
    if va < img_base or va >= img_base + pe.OPTIONAL_HEADER.SizeOfImage:
        return None
    try:
        off = pe.get_offset_from_rva(va - img_base)
    except Exception:
        return None
    if off is None or off < 0 or off >= len(data) - 2:
        return None
    chars: list[str] = []
    max_bytes = min(512, len(data) - off)
    for i in range(0, max_bytes - 1, 2):
        ch = struct.unpack_from("<H", data, off + i)[0]
        if ch == 0:
            break
        if 32 <= ch < 127 or ch in (9, 10, 13):
            chars.append(chr(ch))
        else:
            return None
    if len(chars) >= 2:
        return "".join(chars)
    return None


def _parse_int_operand(op: str) -> int | None:
    s = op.strip()
    if not s:
        return None
    try:
        if s.startswith(("-0x", "0x", "-0X", "0X")):
            return int(s, 16)
        if s.lstrip("-").isdigit():
            return int(s, 10)
    except ValueError:
        return None
    return None


def _collect_x86_pushes(insns: list[Any], call_idx: int, max_args: int = 8) -> list[str]:
    """Collect the stdcall `push` operands immediately preceding an x86 `call`, in argument order (arg0 first)."""
    args: list[str] = []
    # Walk backwards up to 24 instructions, stopping at another call or control-flow boundary
    for j in range(call_idx - 1, max(-1, call_idx - 25), -1):
        ins = insns[j]
        mnem = ins.mnemonic
        if mnem in ("call", "ret", "retn", "jmp", "int3"):
            break
        if mnem.startswith("j"):
            # Stop at branch instructions unless we haven't collected anything yet
            if args:
                break
            continue
        if mnem == "push":
            args.append(ins.op_str.strip())
            if len(args) >= max_args:
                break
    return args


def _reconstruct_shgetfolder_suffix(
    pe: pefile.PE,
    data: bytes,
    img_base: int,
    insns: list[Any],
    call_idx: int,
) -> str | None:
    """Reconstruct runtime-assembled or inlined `wcscpy` UTF-16LE suffix appended after `SHGetFolderPathW`."""
    rdata_chunks: list[tuple[int, bytes]] = []
    stack_writes: dict[int, bytes] = {}

    for j in range(call_idx + 1, min(len(insns), call_idx + 55)):
        ins = insns[j]
        if ins.mnemonic in ("ret", "retn", "int3"):
            break
        # Pattern 1: MSVC inlined wcscpy loading dwords/words from .rdata (`mov ecx, dword ptr [0x41c298]`)
        if ins.mnemonic == "mov" and "," in ins.op_str:
            dst, src = [p.strip() for p in ins.op_str.split(",", 1)]
            m_src_va = re.search(r"(dword|word)\s+ptr\s+\[(0x[0-9a-fA-F]+)\]", src)
            if m_src_va:
                sz = 4 if m_src_va.group(1) == "dword" else 2
                va = int(m_src_va.group(2), 16)
                if img_base <= va < img_base + pe.OPTIONAL_HEADER.SizeOfImage:
                    try:
                        off = pe.get_offset_from_rva(va - img_base)
                        if off is not None and off + sz <= len(data):
                            rdata_chunks.append((va, data[off : off + sz]))
                    except Exception:
                        pass
            # Pattern 2: Stack immediate UTF-16LE writes (`mov word ptr [ebp - 0x20], 0x5c`)
            m_dst_stk = re.search(r"(dword|word)\s+ptr\s+\[(?:ebp|esp|rbp|rsp|eax|ecx|edx|edi|esi)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\]", dst)
            imm = _parse_int_operand(src)
            if m_dst_stk and imm is not None and imm >= 0:
                sz = 4 if m_dst_stk.group(1) == "dword" else 2
                sign = -1 if m_dst_stk.group(2) == "-" else 1
                disp = _parse_int_operand(m_dst_stk.group(3) or "0") or 0
                off_key = sign * disp
                try:
                    raw_b = struct.pack("<I" if sz == 4 else "<H", imm & (0xFFFFFFFF if sz == 4 else 0xFFFF))
                    stack_writes[off_key] = raw_b
                except Exception:
                    pass

    # Prefer contiguous `.rdata` widechar chunks copied right after SHGetFolderPathW
    if rdata_chunks:
        rdata_chunks.sort(key=lambda x: x[0])
        base_va = rdata_chunks[0][0]
        # Verify chunks are contiguous starting at base_va (or simply read the full null-terminated wstr at base_va)
        ws = _read_va_wstr(pe, data, base_va, img_base)
        if ws and (ws.startswith("\\") or len(ws) >= 3):
            return ws
        blob = b"".join(chunk for _, chunk in rdata_chunks)
        try:
            decoded = blob.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
            if len(decoded) >= 2 and all(32 <= ord(c) < 127 for c in decoded):
                return decoded
        except Exception:
            pass

    # Fallback: contiguous stack-written widechar buffer
    if len(stack_writes) >= 2:
        ordered = sorted(stack_writes.items(), key=lambda kv: kv[0])
        blob = b"".join(b for _, b in ordered)
        try:
            decoded = blob.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
            if len(decoded) >= 2 and all(32 <= ord(c) < 127 for c in decoded):
                return decoded
        except Exception:
            pass

    return None


def _decode_winhttp_flags(val: int) -> list[str]:
    names = [name for bit, name in _WINHTTP_FLAG_NAMES.items() if val & bit]
    return names


def _collect_x64_reg_args(insns: list[Any], call_idx: int, lookback: int = 16) -> dict[str, tuple[int | None, int | None]]:
    """Trace x64 Windows ABI register arguments (`rcx, rdx, r8, r9`) right before a call.

    Returns `{reg: (rip_rel_va, imm_val)}`.
    """
    regs: dict[str, tuple[int | None, int | None]] = {}
    alias_map = {
        "rcx": "rcx", "ecx": "rcx", "cx": "rcx",
        "rdx": "rdx", "edx": "rdx", "dx": "rdx",
        "r8": "r8", "r8d": "r8", "r8w": "r8",
        "r9": "r9", "r9d": "r9", "r9w": "r9",
    }
    for j in range(call_idx - 1, max(-1, call_idx - lookback - 1), -1):
        ins = insns[j]
        if ins.mnemonic in ("call", "ret", "jmp"):
            break
        if ins.mnemonic in ("lea", "mov", "xor") and "," in ins.op_str:
            lhs, rhs = [p.strip() for p in ins.op_str.split(",", 1)]
            canon = alias_map.get(lhs)
            if not canon or canon in regs:
                continue
            if ins.mnemonic == "xor" and lhs == rhs:
                regs[canon] = (None, 0)
                continue
            m_rip = _RIP_REL_RE.search(rhs)
            if m_rip:
                disp = int(m_rip.group(2), 16)
                va = (ins.address + ins.size) + (disp if m_rip.group(1) == "+" else -disp)
                regs[canon] = (va, None)
                continue
            try:
                regs[canon] = (None, int(rhs, 0))
            except ValueError:
                regs[canon] = (None, None)
    return regs


def _build_pdata_funcs(pe: pefile.PE, img_base: int) -> list[tuple[int, int]]:
    funcs: list[tuple[int, int]] = []
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_EXCEPTION"):
            for entry in pe.DIRECTORY_ENTRY_EXCEPTION:
                s = img_base + entry.struct.BeginAddress
                e = img_base + entry.struct.EndAddress
                if e > s:
                    funcs.append((s, e))
    except Exception:
        pass
    return sorted(funcs)


def _find_pdata_func(pdata_funcs: list[tuple[int, int]], addr: int) -> int | None:
    for s, e in pdata_funcs:
        if s <= addr < e:
            return s
    return None


def analyze_pe_winhttp_stager(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze a native PE WinHTTP C2 stager binary."""
    if not data.startswith(b"MZ") or len(data) < 512:
        return None, [], {"urls": [], "domains": [], "ips": []}

    # Fast pre-check before full PE parsing + Capstone disassembly
    low = data.lower()
    if b"winhttp.dll" not in low and b"winhttpopen" not in low:
        return None, [], {"urls": [], "domains": [], "ips": []}

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        return None, [], {"urls": [], "domains": [], "ips": []}

    img_base = pe.OPTIONAL_HEADER.ImageBase
    is_64 = pe.FILE_HEADER.Machine == 0x8664

    iat_map: dict[int, str] = {}
    winhttp_apis: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="ignore").lower()
            for imp in entry.imports:
                if not imp.name:
                    continue
                nm = imp.name.decode("utf-8", errors="ignore")
                if "winhttp" in dll:
                    winhttp_apis.append(nm)
                if nm in _TARGET_APIS:
                    iat_map[imp.address] = nm

    if not winhttp_apis:
        return None, [], {"urls": [], "domains": [], "ips": []}

    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if text_sec is None:
        return None, [], {"urls": [], "domains": [], "ips": []}

    # Cap disassembly to first 192KB of .text (user code precedes CRT boilerplate in MSVC/MinGW)
    code_bytes = text_sec.get_data()[:196_608]
    code_base = img_base + text_sec.VirtualAddress
    sa = pe.OPTIONAL_HEADER.SectionAlignment or 0x1000
    text_vsize_aligned = ((max(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData) + sa - 1) // sa) * sa
    text_start_va = hex(code_base)
    text_end_va = hex(code_base + text_vsize_aligned)
    pdata_funcs = _build_pdata_funcs(pe, img_base) if is_64 else []

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32)
    insns = list(md.disasm(code_bytes, code_base))

    c2_hosts: list[str] = []
    c2_ports: list[int] = []
    user_agents: list[str] = []
    http_verbs: list[str] = []
    http_headers: list[str] = []
    winhttp_open_request_flags: list[dict[str, Any]] = []
    shgetfolder_suffixes: list[str] = []
    wait_timeouts_ms: list[int] = []
    loaded_dlls: list[str] = []
    virtual_protect_rwx = False
    api_call_sites: dict[str, list[str]] = {}
    api_enclosing_functions: dict[str, list[str]] = {}
    http_response_apis: list[str] = []

    # 1. Inspect resolved IAT call sites
    for idx, ins in enumerate(insns):
        if ins.mnemonic != "call":
            continue
        target_va: int | None = None
        if not is_64 and ins.op_str.startswith("dword ptr [0x"):
            m = _HEX_TOKEN_RE.search(ins.op_str)
            if m:
                target_va = int(m.group(0), 16)
        elif is_64 and "rip" in ins.op_str:
            m = _RIP_REL_RE.search(ins.op_str)
            if m:
                disp = int(m.group(2), 16)
                target_va = (ins.address + ins.size) + (disp if m.group(1) == "+" else -disp)

        if target_va is None or target_va not in iat_map:
            continue

        api = iat_map[target_va]
        api_call_sites.setdefault(api, []).append(hex(ins.address))
        if pdata_funcs:
            enc_va = _find_pdata_func(pdata_funcs, ins.address)
            if enc_va is not None:
                fn_label = f"sub_{enc_va:X}"
                lst = api_enclosing_functions.setdefault(api, [])
                if fn_label not in lst:
                    lst.append(fn_label)
        if api in ("WinHttpReceiveResponse", "WinHttpQueryDataAvailable", "WinHttpReadData"):
            if api not in http_response_apis:
                http_response_apis.append(api)

        if not is_64:
            pushes = _collect_x86_pushes(insns, idx, max_args=8)
            if api == "WinHttpOpen" and len(pushes) >= 1:
                va = _parse_int_operand(pushes[0])
                if va:
                    ua = _read_va_wstr(pe, data, va, img_base)
                    if ua and ua not in user_agents:
                        user_agents.append(ua)

            elif api == "WinHttpConnect" and len(pushes) >= 3:
                host_va = _parse_int_operand(pushes[1])
                port_val = _parse_int_operand(pushes[2])
                if host_va:
                    host = _read_va_wstr(pe, data, host_va, img_base)
                    if host and host not in c2_hosts:
                        c2_hosts.append(host)
                if port_val is not None and 0 < port_val <= 65535 and port_val not in c2_ports:
                    c2_ports.append(port_val)

            elif api == "WinHttpOpenRequest" and len(pushes) >= 7:
                verb_va = _parse_int_operand(pushes[1])
                if verb_va:
                    verb = _read_va_wstr(pe, data, verb_va, img_base)
                    if verb and verb not in http_verbs:
                        http_verbs.append(verb)
                flags_val = _parse_int_operand(pushes[6])
                if flags_val is not None and flags_val > 0:
                    hex_str = hex(flags_val)
                    if not any(f["hex"] == hex_str for f in winhttp_open_request_flags):
                        winhttp_open_request_flags.append(
                            {
                                "hex": hex_str,
                                "decimal": flags_val,
                                "names": _decode_winhttp_flags(flags_val),
                                "call_va": hex(ins.address),
                            }
                        )

            elif api == "WinHttpSendRequest" and len(pushes) >= 2:
                hdr_va = _parse_int_operand(pushes[1])
                if hdr_va:
                    hdr = _read_va_wstr(pe, data, hdr_va, img_base)
                    if hdr and hdr not in http_headers:
                        http_headers.append(hdr)

            elif api in ("SHGetFolderPathW", "SHGetFolderPathA"):
                suf = _reconstruct_shgetfolder_suffix(pe, data, img_base, insns, idx)
                if suf and suf not in shgetfolder_suffixes:
                    shgetfolder_suffixes.append(suf)

            elif api == "WaitForSingleObject" and len(pushes) >= 2:
                ms = _parse_int_operand(pushes[1])
                if ms is not None and 0 < ms < 0xFFFFFFFF and ms not in wait_timeouts_ms:
                    wait_timeouts_ms.append(ms)

            elif api in ("LoadLibraryA", "LoadLibraryW") and len(pushes) >= 1:
                va = _parse_int_operand(pushes[0])
                if va:
                    dll_s = _read_va_wstr(pe, data, va, img_base) if api.endswith("W") else _read_va_cstr(pe, data, va, img_base)
                    if dll_s and dll_s not in loaded_dlls:
                        loaded_dlls.append(dll_s)
        else:
            x64_args = _collect_x64_reg_args(insns, idx, lookback=18)
            if api == "WinHttpOpen" and "rcx" in x64_args and x64_args["rcx"][0]:
                ua = _read_va_wstr(pe, data, x64_args["rcx"][0], img_base)
                if ua and ua not in user_agents:
                    user_agents.append(ua)
            elif api == "WinHttpConnect":
                if "rdx" in x64_args and x64_args["rdx"][0]:
                    host = _read_va_wstr(pe, data, x64_args["rdx"][0], img_base)
                    if host and host not in c2_hosts:
                        c2_hosts.append(host)
                if "r8" in x64_args and x64_args["r8"][1]:
                    pv = x64_args["r8"][1]
                    if 0 < pv <= 65535 and pv not in c2_ports:
                        c2_ports.append(pv)
            elif api == "WinHttpOpenRequest":
                if "rdx" in x64_args and x64_args["rdx"][0]:
                    verb = _read_va_wstr(pe, data, x64_args["rdx"][0], img_base)
                    if verb and verb not in http_verbs:
                        http_verbs.append(verb)
            elif api == "WinHttpSendRequest":
                if "rdx" in x64_args and x64_args["rdx"][0]:
                    hdr = _read_va_wstr(pe, data, x64_args["rdx"][0], img_base)
                    if hdr and hdr not in http_headers:
                        http_headers.append(hdr)
            elif api in ("LoadLibraryA", "LoadLibraryW") and "rcx" in x64_args and x64_args["rcx"][0]:
                va = x64_args["rcx"][0]
                dll_s = _read_va_wstr(pe, data, va, img_base) if api.endswith("W") else _read_va_cstr(pe, data, va, img_base)
                if dll_s and dll_s not in loaded_dlls:
                    loaded_dlls.append(dll_s)
            elif api == "VirtualProtect" and "r8" in x64_args and x64_args["r8"][1] in (0x40, 0x20):
                virtual_protect_rwx = True

    # 2. Scan `.rdata` strings referenced directly from `.text` instructions (both x86 absolute & x64 RIP-relative)
    seen_vas: set[int] = set()
    json_formats: list[str] = []
    c2_endpoints: list[str] = []
    staging_subdirs: list[str] = []
    staged_files: list[str] = []
    staged_executables: list[str] = []
    self_delete_formats: list[str] = []
    base_directories: list[str] = []

    img_end = img_base + pe.OPTIONAL_HEADER.SizeOfImage
    for ins in insns:
        cand_vas: list[int] = []
        if is_64 and "rip" in ins.op_str:
            m_r = _RIP_REL_RE.search(ins.op_str)
            if m_r:
                disp = int(m_r.group(2), 16)
                cand_vas.append((ins.address + ins.size) + (disp if m_r.group(1) == "+" else -disp))
        else:
            for tok in _HEX_TOKEN_RE.findall(ins.op_str):
                cand_vas.append(int(tok, 16))

        for va in cand_vas:
            if va in seen_vas or not (img_base <= va < img_end) or va in iat_map:
                continue
            seen_vas.add(va)

            wstr = _read_va_wstr(pe, data, va, img_base)
            astr = _read_va_cstr(pe, data, va, img_base) if wstr is None else None
            s = wstr if wstr is not None else astr
            if not s or len(s) < 3:
                continue

            # Direct IPv4 C2 host referenced in WinHTTP stager code (e.g. struct-stored host pointer)
            if _IPV4_RE.fullmatch(s) and s not in c2_hosts and not s.startswith(("127.", "0.")):
                c2_hosts.append(s)

            # JSON format strings
            if s.startswith("{") and s.endswith("}") and "%s" in s and '":' in s:
                if s not in json_formats:
                    json_formats.append(s)

            # HTTP C2 paths (e.g. `/payload.bin`, `/register`)
            if _ENDPOINT_RE.fullmatch(s) and s.lower() not in ("/c", "/f", "/q", "/s", "/k"):
                if s not in c2_endpoints:
                    c2_endpoints.append(s)
                leaf = s.rsplit("/", 1)[-1]
                if "." in leaf and leaf.lower().endswith((".bin", ".exe", ".dll", ".dat", ".ps1", ".bat", ".zip", ".raw")):
                    if leaf not in staged_files:
                        staged_files.append(leaf)

            # Staging `%s\<name>` patterns
            m_st = _STAGE_PATH_FMT_RE.match(s)
            if m_st:
                leaf = m_st.group(1)
                if "." in leaf:
                    if leaf not in staged_files:
                        staged_files.append(leaf)
                    if leaf.lower().endswith((".exe", ".bat", ".cmd", ".ps1", ".com")):
                        if leaf not in staged_executables:
                            staged_executables.append(leaf)
                else:
                    if leaf not in staging_subdirs:
                        staging_subdirs.append(leaf)

            # Self-deletion child command format strings
            sl = s.lower()
            if ("cmd.exe" in sl or "cmd /c" in sl) and ("del " in sl or "erase " in sl):
                if s not in self_delete_formats:
                    self_delete_formats.append(s)

            # Hardcoded Windows fallback directory
            if re.match(r"^[A-Za-z]:\\Users\\", s) and s not in base_directories:
                base_directories.append(s)

    # Identify registration JSON format (the richest JSON body containing client/computer/username/domain)
    registration_json_format = ""
    if json_formats:
        reg_cands = [
            j for j in json_formats
            if any(k in j.lower() for k in ("computer_name", "hostname", "username", "domain"))
        ]
        registration_json_format = reg_cands[0] if reg_cands else max(json_formats, key=len)

    has_stager_signal = any([
        c2_hosts,
        user_agents,
        winhttp_open_request_flags,
        json_formats,
        self_delete_formats,
        staged_executables,
        staged_files,
        (loaded_dlls and virtual_protect_rwx),
    ])
    if not has_stager_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    open_fns = api_enclosing_functions.get("WinHttpOpen", [])
    connect_fns = api_enclosing_functions.get("WinHttpConnect", [])
    recv_fns = api_enclosing_functions.get("WinHttpReceiveResponse", [])
    main_fn_va = ("0x" + open_fns[0].split("_", 1)[1].lower()) if open_fns else None
    module_stomping_detected = bool(loaded_dlls and virtual_protect_rwx)

    meta: dict[str, Any] = {
        "filename": filename,
        "architecture": "x64" if is_64 else "x86",
        "text_start_va": text_start_va,
        "text_end_va": text_end_va,
        "main_function_va": main_fn_va,
        "http_connect_function": connect_fns[0] if connect_fns else None,
        "http_response_function": recv_fns[0] if recv_fns else None,
        "http_response_first_api": http_response_apis[0] if http_response_apis else None,
        "http_response_apis": http_response_apis,
        "loaded_dlls": loaded_dlls,
        "module_stomping_detected": module_stomping_detected,
        "winhttp_imports": sorted(set(winhttp_apis)),
        "c2_hosts": c2_hosts,
        "c2_ports": c2_ports,
        "c2_endpoints": c2_endpoints,
        "user_agents": user_agents,
        "http_verbs": http_verbs,
        "http_headers": http_headers,
        "winhttp_open_request_flags": winhttp_open_request_flags,
        "json_format_strings": json_formats,
        "registration_json_format": registration_json_format,
        "shgetfolder_appended_paths": shgetfolder_suffixes,
        "fallback_directories": base_directories,
        "staging_subdirectories": staging_subdirs,
        "staged_files": staged_files,
        "staged_executables": staged_executables,
        "self_delete_command_formats": self_delete_formats,
        "wait_timeouts_ms": wait_timeouts_ms,
        "api_call_sites": api_call_sites,
        "api_enclosing_functions": api_enclosing_functions,
    }

    indicators: list[dict[str, Any]] = []
    if c2_hosts or user_agents:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Native WinHTTP C2 Stager Configuration",
                "description": (
                    f"WinHTTP stager contacts {', '.join(c2_hosts) or 'unknown host'} "
                    f"(port {c2_ports[0] if c2_ports else 'unknown'}) with User-Agent "
                    f"'{user_agents[0] if user_agents else 'default'}'."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 40,
                "source": "static",
            }
        )
    if staged_executables or staged_files:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Ingress Tool Transfer",
                "title": "Second-Stage Payload Download & Execution",
                "description": (
                    f"Downloads and stages {', '.join(staged_files)} into "
                    f"'{staging_subdirs[0] if staging_subdirs else 'working dir'}' "
                    f"and launches {', '.join(staged_executables) or 'in-memory payload'}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 35,
                "source": "static",
            }
        )
    if module_stomping_detected:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"In-Memory Module Stomping / Shellcode Execution ({loaded_dlls[0]})",
                "description": (
                    f"Loads legitimate DLL {loaded_dlls} via LoadLibrary and applies "
                    f"VirtualProtect(PAGE_EXECUTE_READWRITE) to execute downloaded payload."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055",
                "score_weight": 45,
                "source": "static",
                "evidence": {"loaded_dlls": loaded_dlls, "staged_files": staged_files},
            }
        )
    if self_delete_formats:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "Delayed Command-Shell Self-Deletion Routine",
                "description": f"Spawns self-deletion command template: {self_delete_formats[0]}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1070.004",
                "score_weight": 30,
                "source": "static",
            }
        )

    domains = [h for h in c2_hosts if "." in h and not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", h)]
    ips = [h for h in c2_hosts if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", h)]
    urls = [
        f"{'https' if (443 in c2_ports or any(f['decimal'] & 0x800000 for f in winhttp_open_request_flags)) else 'http'}://{h}{ep}"
        for h in c2_hosts
        for ep in (c2_endpoints[:6] or [""])
    ]

    return meta, indicators, {"urls": urls, "domains": domains, "ips": ips}
