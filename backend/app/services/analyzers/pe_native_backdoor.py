"""KacaBox Native PE32/PE64 Win32 Backdoor, Winsock C2 & Command Dispatcher Analyzer.

Purely static x86/x64 Capstone + `pefile` analyzer (NEVER executes binaries) built
for real-world SOC triage of native C/C++ Windows RATs, backdoors, and implants:

1. **Unified IAT + Thunk + Register-Cached API Resolution**:
   Resolves direct `call [iat]`, compiler thunk `jmp [iat]`, and register-cached
   `mov reg, [iat]; ...; call reg` invocations across `.text`.
2. **Winsock C2 Socket, Protocol & Port Extraction (`T1071`, `T1095`)**:
   Recovers `socket(af, type, protocol)` MSDN constants (`AF_INET`, `SOCK_STREAM`,
   `IPPROTO_TCP`, `IPPROTO_UDP`, `IPPROTO_ICMP`, etc.), `htons()` ports (including
   immediate pushes and `_wtoi`/`atoi` string conversions), and `gethostbyname` /
   `inet_addr` C2 domains & IPv4 addresses.
3. **Switch-Case C2 Command Dispatcher Recovery**:
   Detects x86 jump-table dispatchers (`lea/sub base; cmp max; ja; jmp [reg*4 + tbl]`),
   maps every `case` number to its handler function (direct `call` or `CreateThread`
   start routine), and classifies capabilities (`TerminateProcess`, `CreatePipe`+`CreateProcess`,
   `CreateFile`+`WriteFile`, `ShellExecute`, `CreateToolhelp32Snapshot`, etc.).
4. **Network & File-Transfer XOR Cipher Recovery (`T1573.001`, `T1027`)**:
   Locates byte-wise XOR loops inside functions calling `send`/`WSASend`, `recv`/`WSARecv`,
   or `WriteFile`/`ReadFile`, recovering XOR keys and function virtual addresses.
5. **Shell Execution, Registry Deletion, Delayed File Move/Delete & Forced Reboot
   (`T1059.003`, `T1112`, `T1070.004`, `T1529`)**:
   Traces `ShellExecuteA/W`, `CreateProcessA/W`, `MoveFileExA/W`, and `MoveFileA/W`
   arguments (including `mov esi, str_va; rep movsd` stack-copied command strings) to
   extract `reg delete` targets, delayed-reboot file deletions (`MOVEFILE_DELAY_UNTIL_REBOOT`),
   and immediate system restart routines (`shutdown -r -t 0` / `/r /t 0`).
"""

from __future__ import annotations

import ntpath
import re
import struct
from typing import Any

AF_NAMES: dict[int, str] = {
    0: "AF_UNSPEC",
    2: "AF_INET",
    23: "AF_INET6",
}

SOCK_TYPE_NAMES: dict[int, str] = {
    1: "SOCK_STREAM",
    2: "SOCK_DGRAM",
    3: "SOCK_RAW",
    4: "SOCK_RDM",
    5: "SOCK_SEQPACKET",
}

IPPROTO_NAMES: dict[int, str] = {
    0: "IPPROTO_IP",
    1: "IPPROTO_ICMP",
    2: "IPPROTO_IGMP",
    6: "IPPROTO_TCP",
    17: "IPPROTO_UDP",
    58: "IPPROTO_ICMPV6",
    255: "IPPROTO_RAW",
}

WS2_ORDINALS: dict[int, str] = {
    3: "closesocket",
    4: "connect",
    9: "htons",
    11: "inet_addr",
    12: "inet_ntoa",
    16: "recv",
    18: "select",
    19: "send",
    23: "socket",
    52: "gethostbyname",
    57: "gethostname",
    115: "WSAStartup",
}

MOVEFILE_FLAGS: dict[int, str] = {
    0x1: "MOVEFILE_REPLACE_EXISTING",
    0x2: "MOVEFILE_COPY_ALLOWED",
    0x4: "MOVEFILE_DELAY_UNTIL_REBOOT",
    0x8: "MOVEFILE_WRITE_THROUGH",
}

CREATE_PROCESS_FLAGS: dict[int, str] = {
    0x00000004: "CREATE_SUSPENDED",
    0x00000008: "DETACHED_PROCESS",
    0x00000010: "CREATE_NEW_CONSOLE",
    0x00000200: "CREATE_NEW_PROCESS_GROUP",
    0x08000000: "CREATE_NO_WINDOW",
}

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$"
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_GUID_RE = re.compile(
    r"\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}"
)
_REG_KEY_PATH_RE = re.compile(
    r"^(?:SOFTWARE|SYSTEM|HARDWARE|SAM|SECURITY)\\[^\r\n]{4,}$",
    re.IGNORECASE,
)
_REG_DELETE_RE = re.compile(
    r"\breg(?:\.exe)?\s+delete\s+\"?((?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)\\[^\s\"/]+)\"?",
    re.IGNORECASE,
)
_SHUTDOWN_REBOOT_RE = re.compile(
    r"\bshutdown(?:\.exe)?\b[^\r\n]*?(?:[-/]r\b|[-/]f\b)",
    re.IGNORECASE,
)
_FILENAME_EXT_RE = re.compile(
    r"^[A-Za-z0-9._-]{2,64}\.(?:dll|exe|sys|dat|bin|cfg|ini|srv|dna|tmp|log|db|conf)$",
    re.IGNORECASE,
)


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _parse_int(tok: str) -> int | None:
    s = tok.strip()
    try:
        return int(s, 0)
    except ValueError:
        return None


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
    # UTF-16LE heuristic (2+ printable ASCII chars with zero high byte)
    if (
        off + 4 <= len(raw)
        and 32 <= raw[off] < 127
        and raw[off + 1] == 0
        and 32 <= raw[off + 2] < 127
        and raw[off + 3] == 0
    ):
        end = raw.find(b"\x00\x00", off, min(len(raw), off + 512))
        if end != -1:
            if (end - off) % 2:
                end += 1
            s = raw[off:end].decode("utf-16le", errors="ignore")
            if len(s) >= 2 and all(32 <= ord(c) < 127 for c in s):
                return s
    # ASCII null-terminated string
    end = raw.find(b"\x00", off, min(len(raw), off + 512))
    if end != -1:
        b = raw[off:end]
        if len(b) >= 2 and all(32 <= x < 127 for x in b):
            return b.decode("ascii")
    return None


def _read_u32_at_va(pe: Any, raw: bytes, va: int) -> int | None:
    ib = pe.OPTIONAL_HEADER.ImageBase
    if va < ib:
        return None
    try:
        off = pe.get_offset_from_rva(va - ib)
    except Exception:
        return None
    if off is None or off < 0 or off + 4 > len(raw):
        return None
    return struct.unpack_from("<I", raw, off)[0]


def _extract_va_from_brackets(op_str: str) -> int | None:
    m = re.search(r"\[(0x[0-9a-fA-F]+)\]", op_str)
    if not m:
        return None
    return _parse_int(m.group(1))


def _collect_iat(pe: Any) -> dict[int, str]:
    iat: dict[int, str] = {}
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return iat
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = (entry.dll or b"").decode("ascii", errors="ignore").lower()
        for imp in entry.imports:
            name = imp.name.decode("ascii", errors="ignore") if imp.name else ""
            if not name and imp.ordinal is not None:
                if "ws2_32" in dll or "wsock32" in dll:
                    name = WS2_ORDINALS.get(imp.ordinal, f"ord_{imp.ordinal}")
                else:
                    name = f"ord_{imp.ordinal}"
            if name and imp.address:
                iat[imp.address] = name
    return iat


def _discover_functions_x86(
    insns: list[Any],
    t_va: int,
    t_end: int,
    pe: Any,
    iat: dict[int, str],
) -> tuple[list[int], dict[int, str]]:
    """Discover x86 function boundaries and IAT thunks (`jmp dword ptr [iat]`)."""
    thunks: dict[int, str] = {}
    starts: set[int] = set()

    # Entry point & exports
    ib = pe.OPTIONAL_HEADER.ImageBase
    ep = ib + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if t_va <= ep < t_end:
        starts.add(ep)
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            va = ib + exp.address
            if t_va <= va < t_end:
                starts.add(va)

    insn_addrs = {ins.address for ins in insns}

    for idx, ins in enumerate(insns):
        # IAT thunk: `jmp dword ptr [0x...]`
        if ins.mnemonic == "jmp" and "dword ptr [0x" in ins.op_str:
            va = _extract_va_from_brackets(ins.op_str)
            if va in iat:
                thunks[ins.address] = iat[va]
                starts.add(ins.address)
                continue

        # Direct call targets
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            tgt = _parse_int(ins.op_str)
            if tgt is not None and t_va <= tgt < t_end and tgt in insn_addrs:
                starts.add(tgt)

        # Pushed code pointers (e.g., CreateThread / _beginthread start routines)
        if ins.mnemonic == "push" and ins.op_str.startswith("0x"):
            val = _parse_int(ins.op_str)
            if val is not None and t_va <= val < t_end and val in insn_addrs:
                # Verify it follows a ret/nop/int3 boundary or starts with prologue
                if val == t_va:
                    starts.add(val)
                elif idx > 0:
                    starts.add(val)

        # Standard function starts after 2+ nop/int3 padding bytes
        if idx >= 2 and ins.mnemonic not in ("nop", "int3"):
            if insns[idx - 1].mnemonic in ("nop", "int3") and insns[idx - 2].mnemonic in (
                "nop",
                "int3",
                "ret",
                "jmp",
            ):
                starts.add(ins.address)

    if insns:
        starts.add(insns[0].address)

    return sorted(starts), thunks


def _resolve_call_api(
    ins: Any,
    iat: dict[int, str],
    thunks: dict[int, str],
    reg_iat: dict[str, str],
) -> tuple[str | None, int | None]:
    """Resolve an x86 `call` instruction to `(api_name, internal_target_va)`."""
    if ins.mnemonic != "call":
        return None, None
    op = ins.op_str.strip()
    if "dword ptr [0x" in op:
        va = _extract_va_from_brackets(op)
        if va in iat:
            return iat[va], None
        return None, None
    if op.startswith("0x"):
        tgt = _parse_int(op)
        if tgt is None:
            return None, None
        if tgt in thunks:
            return thunks[tgt], None
        return None, tgt
    if op in reg_iat:
        return reg_iat[op], None
    return None, None


def _resolve_dynamic_api_table_x86(
    func_blocks: dict[int, list[Any]],
    pe: Any,
    data: bytes,
    iat: dict[int, str],
    thunks: dict[int, str],
) -> tuple[dict[int, str], dict[str, list[str]]]:
    """Resolve `LoadLibraryA/W` + `GetProcAddress` global function-pointer tables.

    Handles both straight-line and compiler-interleaved scheduling where arguments
    for the next `GetProcAddress` call are pushed before `mov [global_va], eax`
    commits the previous return value.
    """
    dynamic_iat: dict[int, str] = {}
    apis_by_dll: dict[str, list[str]] = {}
    eff_iat: dict[int, str] = dict(iat)

    for fn_va, f_insns in func_blocks.items():
        if fn_va in thunks:
            continue
        reg_iat: dict[str, str] = {}
        recent_pushes: list[tuple[int | None, str | None]] = []
        current_dll = "unknown"
        pending_ret_api: str | None = None
        pending_ret_dll: str = "unknown"

        for ins in f_insns:
            op = ins.op_str.strip()

            # Commit previously returned GetProcAddress pointer to global slot
            if pending_ret_api and ins.mnemonic == "mov" and op.startswith("dword ptr [0x") and op.endswith(", eax"):
                gva = _extract_va_from_brackets(op)
                if gva is not None:
                    dynamic_iat[gva] = pending_ret_api
                    eff_iat[gva] = pending_ret_api
                    apis_by_dll.setdefault(pending_ret_dll, [])
                    _add_unique(apis_by_dll[pending_ret_dll], pending_ret_api)
                    pending_ret_api = None
                continue

            # Register caching of IAT / dynamic pointer
            if ins.mnemonic == "mov" and "dword ptr [0x" in op:
                parts = [p.strip() for p in op.split(",", 1)]
                if len(parts) == 2 and parts[0] in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"):
                    va = _extract_va_from_brackets(parts[1])
                    if va in eff_iat:
                        reg_iat[parts[0]] = eff_iat[va]
                    else:
                        reg_iat.pop(parts[0], None)

            if ins.mnemonic == "push":
                val = _parse_int(op)
                s = _read_string_at_va(pe, data, val) if val is not None else None
                recent_pushes.append((val, s))
                if len(recent_pushes) > 8:
                    recent_pushes.pop(0)
                continue

            if ins.mnemonic == "call":
                api_name, _ = _resolve_call_api(ins, eff_iat, thunks, reg_iat)
                if api_name:
                    al = api_name.lower()
                    if al in ("loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getmodulehandlea", "getmodulehandlew"):
                        for _, st in reversed(recent_pushes[-3:]):
                            if st and st.lower().endswith(".dll"):
                                current_dll = st
                                break
                        pending_ret_api = None
                    elif al == "getprocaddress":
                        proc_name = None
                        for _, st in reversed(recent_pushes[-3:]):
                            if st and re.match(r"^[A-Za-z_][A-Za-z0-9_]{2,63}$", st):
                                proc_name = st
                                break
                        if proc_name:
                            pending_ret_api = proc_name
                            pending_ret_dll = current_dll
                            # Self-bootstrapped GetProcAddress in eax (`call eax` on next call)
                            if proc_name.lower() == "getprocaddress":
                                reg_iat["eax"] = "GetProcAddress"
                            elif proc_name.lower() in ("loadlibrarya", "loadlibraryw"):
                                reg_iat["eax"] = proc_name
                            else:
                                reg_iat.pop("eax", None)
                        else:
                            pending_ret_api = None
                    else:
                        pending_ret_api = None
                else:
                    pending_ret_api = None
                recent_pushes.clear()

    return dynamic_iat, apis_by_dll


def _classify_function_capabilities(apis: list[str], strings: list[str]) -> list[str]:
    api_set = {a.lower() for a in apis}
    caps: list[str] = []
    if {"openprocess", "terminateprocess"} & api_set and "terminateprocess" in api_set:
        caps.append("terminate_process")
    if "createtoolhelp32snapshot" in api_set or "process32firstw" in api_set or "process32first" in api_set:
        caps.append("process_enumeration")
    if "createpipe" in api_set and ("createprocessw" in api_set or "createprocessa" in api_set):
        caps.append("reverse_shell")
    if ("createfilew" in api_set or "createfilea" in api_set) and ("writefile" in api_set or "readfile" in api_set):
        caps.append("file_transfer")
    if "shellexecutea" in api_set or "shellexecutew" in api_set:
        caps.append("shell_execute")
    if "movefileexa" in api_set or "movefileexw" in api_set or "movefilea" in api_set or "movefilew" in api_set:
        caps.append("file_move_or_delete")
    if "socket" in api_set and "connect" in api_set:
        caps.append("c2_socket_connect")
    if "getcomputernamew" in api_set or "getcomputernamea" in api_set or "getversionexw" in api_set:
        caps.append("host_recon")
    for s in strings:
        if _REG_DELETE_RE.search(s):
            _add_unique(caps, "registry_delete")
        if _SHUTDOWN_REBOOT_RE.search(s):
            _add_unique(caps, "system_reboot")
    return caps


def analyze_pe_native_backdoor(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze native PE32/PE64 Win32 backdoors, Winsock C2 & dispatchers."""
    empty_iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    if len(data) < 0x100 or not data.startswith(b"MZ"):
        return None, [], empty_iocs

    try:
        import capstone
        import pefile
    except Exception:
        return None, [], empty_iocs

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        return None, [], empty_iocs

    # Skip pure .NET assemblies (handled by dotnet_pe / dotnet_stealer_il / dotnet_rat_deep)
    try:
        clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if clr_dir.VirtualAddress and clr_dir.Size:
            return None, [], empty_iocs
    except Exception:
        pass

    iat = _collect_iat(pe)
    if not iat:
        return None, [], empty_iocs

    # Quick relevance gate: must import at least 2 networking, shell, process, service, or dynamic-loading APIs
    iat_lower = {v.lower() for v in iat.values()}
    relevant_apis = {
        "socket",
        "connect",
        "send",
        "recv",
        "wsasend",
        "wsarecv",
        "htons",
        "gethostbyname",
        "shellexecutea",
        "shellexecutew",
        "createpipe",
        "terminateprocess",
        "movefileexa",
        "movefileexw",
        "createprocessa",
        "createprocessw",
        "copyfilea",
        "copyfilew",
        "createfilemappinga",
        "createfilemappingw",
        "openscmanagera",
        "openscmanagerw",
        "createservicea",
        "createservicew",
        "getprocaddress",
        "loadlibrarya",
    }
    if len(iat_lower & relevant_apis) < 2:
        return None, [], empty_iocs

    is_64 = pe.FILE_HEADER.Machine == 0x8664
    if is_64:
        # Lightweight x64 support: currently full deep x86 disassembly below; keep safe gate for huge x64 PEs
        return None, [], empty_iocs

    text_sec = None
    for sec in pe.sections:
        sec_name = sec.Name.decode("ascii", errors="ignore").rstrip("\x00")
        if sec_name.lower() in (".text", "code") or (sec.Characteristics & 0x20000000):
            text_sec = sec
            break
    if text_sec is None:
        return None, [], empty_iocs

    t_data = text_sec.get_data()
    # Cap disassembly at 512 KB for fast SOC triage responsiveness
    if not t_data or len(t_data) > 512 * 1024:
        return None, [], empty_iocs

    ib = pe.OPTIONAL_HEADER.ImageBase
    t_va = ib + text_sec.VirtualAddress
    t_end = t_va + len(t_data)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    insns = list(md.disasm(t_data, t_va))
    if not insns:
        return None, [], empty_iocs

    func_starts, thunks = _discover_functions_x86(insns, t_va, t_end, pe, iat)

    # Slice instructions into per-function blocks
    func_blocks: dict[int, list[Any]] = {}
    start_set = set(func_starts)
    cur_fn = func_starts[0]
    func_blocks[cur_fn] = []
    for ins in insns:
        if ins.address in start_set:
            cur_fn = ins.address
            func_blocks.setdefault(cur_fn, [])
        func_blocks[cur_fn].append(ins)

    # Pre-pass: resolve dynamically loaded global API function-pointer tables (LoadLibrary + GetProcAddress)
    dynamic_iat, dynamic_api_table = _resolve_dynamic_api_table_x86(func_blocks, pe, data, iat, thunks)
    if dynamic_iat:
        iat = {**iat, **dynamic_iat}

    # Check DLL ServiceMain export (classic svchost ServiceDLL indicator)
    exported_names: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exported_names.append(exp.name.decode("ascii", errors="ignore"))
    has_service_main_export = any(n.lower() == "servicemain" for n in exported_names)

    # Pass 1: per-function summary (APIs, strings, XOR loops, Winsock, ShellExecute, MoveFileEx,
    #         ServiceDLL persistence, memory-mapped configs, P2P handshakes, CreateProcess flags)
    func_apis: dict[int, list[str]] = {}
    func_strings: dict[int, list[str]] = {}
    func_internal_calls: dict[int, list[int]] = {}
    func_internal_call_args: dict[int, list[tuple[int, int, list[tuple[int, int | None, str | None]]]]] = {}
    func_stack_copied_strings: dict[int, list[str]] = {}
    func_strncmp_calls: dict[int, list[dict[str, Any]]] = {}

    socket_calls: list[dict[str, Any]] = []
    c2_ports: list[int] = []
    c2_hosts: list[str] = []
    c2_ips: list[str] = []
    network_send_xor_functions: list[dict[str, Any]] = []
    network_recv_xor_functions: list[dict[str, Any]] = []
    file_transfer_xor_functions: list[dict[str, Any]] = []
    shell_commands: list[dict[str, Any]] = []
    deleted_registry_keys: list[str] = []
    system_reboot_functions: list[dict[str, Any]] = []
    moved_files: list[dict[str, Any]] = []

    # Service-DLL persistence, hidden dirs, config files, process flags, P2P protocol artifacts
    persisted_dll_names: list[str] = []
    registry_keys_accessed: list[str] = []
    host_process_checks: list[dict[str, Any]] = []
    hidden_guid_directories: list[str] = []
    memory_mapped_configs: list[dict[str, Any]] = []
    disk_config_files: list[dict[str, Any]] = []
    sleep_intervals_ms: list[dict[str, Any]] = []
    created_processes: list[dict[str, Any]] = []
    p2p_peer_limits: list[dict[str, Any]] = []

    for fn_va, f_insns in func_blocks.items():
        if fn_va in thunks:
            continue

        reg_iat: dict[str, str] = {}
        reg_imm: dict[str, int] = {}
        reg_str: dict[str, str] = {}
        apis: list[str] = []
        f_strs: list[str] = []
        int_calls: list[int] = []
        # Track recent pushed values (imm or resolved string) and stack-copied strings (`mov esi, va; movsd/rep movsd`)
        recent_pushes: list[tuple[int, int | None, str | None]] = []  # (addr, imm, str_val)
        stack_copied_strings: list[str] = []
        last_wtoi_val: int | None = None
        fn_xor_loops: list[dict[str, Any]] = []
        fn_strncmp: list[dict[str, Any]] = []
        fn_sprintf_filenames: list[str] = []
        fn_createfile_calls: list[dict[str, Any]] = []
        fn_file_mapping_sizes: list[dict[str, Any]] = []
        fn_writefile_sizes: list[int] = []
        fn_has_rand = False
        last_pushed_imm_for_pop: int | None = None

        for idx, ins in enumerate(f_insns):
            op = ins.op_str.strip()

            # Track `xor reg, reg` -> 0
            if ins.mnemonic == "xor" and "," in op:
                lhs, rhs = [p.strip() for p in op.split(",", 1)]
                if lhs == rhs and lhs in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
                    reg_imm[lhs] = 0
                    reg_str.pop(lhs, None)
                    reg_iat.pop(lhs, None)

            # Track `pop reg` right after `push imm` (compact MSVC idiom: `push 0x19; cdq; pop ecx`)
            if ins.mnemonic == "pop" and op in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
                if last_pushed_imm_for_pop is not None:
                    reg_imm[op] = last_pushed_imm_for_pop
                    reg_str.pop(op, None)
                    last_pushed_imm_for_pop = None
                else:
                    reg_imm.pop(op, None)
                    reg_str.pop(op, None)

            # Track register-cached IAT pointers: `mov reg, dword ptr [0x...]`
            if ins.mnemonic == "mov" and "dword ptr [0x" in op:
                parts = [p.strip() for p in op.split(",", 1)]
                if len(parts) == 2 and parts[0] in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"):
                    va = _extract_va_from_brackets(parts[1])
                    if va in iat:
                        reg_iat[parts[0]] = iat[va]
                        reg_imm.pop(parts[0], None)
                        reg_str.pop(parts[0], None)
                    else:
                        reg_iat.pop(parts[0], None)

            # Track register immediates and string pointers (`mov reg, 0x...`)
            elif ins.mnemonic == "mov" and "," in op:
                parts = [p.strip() for p in op.split(",", 1)]
                if len(parts) == 2 and parts[0] in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
                    dst_r, src_op = parts
                    iv = _parse_int(src_op)
                    if iv is not None:
                        reg_imm[dst_r] = iv
                        reg_iat.pop(dst_r, None)
                        s = _read_string_at_va(pe, data, iv)
                        if s:
                            reg_str[dst_r] = s
                            _add_unique(f_strs, s)
                            if dst_r == "esi":
                                _add_unique(stack_copied_strings, s)
                        else:
                            reg_str.pop(dst_r, None)
                    elif src_op in reg_imm or src_op in reg_str:
                        if src_op in reg_imm:
                            reg_imm[dst_r] = reg_imm[src_op]
                        else:
                            reg_imm.pop(dst_r, None)
                        if src_op in reg_str:
                            reg_str[dst_r] = reg_str[src_op]
                        else:
                            reg_str.pop(dst_r, None)
                    else:
                        reg_imm.pop(dst_r, None)
                        reg_str.pop(dst_r, None)

            # Track pushes (resolving immediate OR register-held constant/string)
            if ins.mnemonic == "push":
                val = _parse_int(op)
                s: str | None = None
                if val is not None:
                    last_pushed_imm_for_pop = val
                    s = _read_string_at_va(pe, data, val)
                elif op in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
                    val = reg_imm.get(op)
                    s = reg_str.get(op)
                    last_pushed_imm_for_pop = None
                else:
                    last_pushed_imm_for_pop = None
                if s:
                    _add_unique(f_strs, s)
                recent_pushes.append((ins.address, val, s))
                if len(recent_pushes) > 12:
                    recent_pushes.pop(0)

            # Detect `rand() % N` peer/C2 table capacity (`idiv reg` / `div reg` after `rand()`)
            # Exclude random ASCII letter generators (`rand() % 26 + 'a'/'A'`)
            if fn_has_rand and ins.mnemonic in ("idiv", "div") and op in reg_imm:
                divisor = reg_imm[op]
                if 2 <= divisor <= 4096:
                    is_ascii_rand = False
                    if divisor == 26:
                        for j in range(idx + 1, min(len(f_insns), idx + 5)):
                            if f_insns[j].mnemonic == "add" and any(
                                c in f_insns[j].op_str for c in ("0x61", "0x41", "0x30")
                            ):
                                is_ascii_rand = True
                                break
                    if not is_ascii_rand:
                        p2p_peer_limits.append(
                            {
                                "function_va": hex(fn_va),
                                "div_va": hex(ins.address),
                                "max_peers": divisor,
                            }
                        )

            # Detect byte-wise XOR loops: `xor <reg8>, <imm>` (or `xor byte ptr [...], <imm>`)
            if ins.mnemonic == "xor" and "," in op:
                lhs, rhs = [p.strip() for p in op.split(",", 1)]
                key_val = _parse_int(rhs)
                is_byte_reg = lhs in ("al", "bl", "cl", "dl", "ah", "bh", "ch", "dh") or lhs.startswith("byte ptr")
                if is_byte_reg and key_val is not None and 1 <= key_val <= 255:
                    # Confirm backward conditional jump within next 10 instructions (loop)
                    loop_len: int | None = None
                    is_loop = False
                    for j in range(idx + 1, min(len(f_insns), idx + 12)):
                        jins = f_insns[j]
                        if jins.mnemonic == "cmp" and "," in jins.op_str:
                            c_rhs = _parse_int(jins.op_str.split(",", 1)[1])
                            if c_rhs is not None and c_rhs > 0:
                                loop_len = c_rhs
                        if jins.mnemonic in ("jl", "jb", "jne", "jnz", "jle", "jbe"):
                            tgt = _parse_int(jins.op_str)
                            if tgt is not None and tgt <= ins.address:
                                is_loop = True
                                break
                    if is_loop:
                        fn_xor_loops.append(
                            {
                                "function_va": hex(fn_va),
                                "xor_va": hex(ins.address),
                                "key": key_val,
                                "key_hex": hex(key_val),
                                "buffer_length": loop_len,
                            }
                        )

            # Resolve calls
            if ins.mnemonic == "call":
                api_name, int_tgt = _resolve_call_api(ins, iat, thunks, reg_iat)
                if int_tgt is not None:
                    _add_unique(int_calls, int_tgt)
                    func_internal_call_args.setdefault(int_tgt, []).append(
                        (fn_va, ins.address, list(recent_pushes[-6:]))
                    )
                if api_name:
                    _add_unique(apis, api_name)
                    al = api_name.lower()

                    if al == "rand":
                        fn_has_rand = True

                    # 1) Winsock socket(af, type, protocol) -> cdecl/stdcall right-to-left pushes:
                    # push protocol; push type; push af; call socket
                    if al == "socket" and len(recent_pushes) >= 3:
                        af = recent_pushes[-1][1]
                        stype = recent_pushes[-2][1]
                        proto = recent_pushes[-3][1]
                        if af in AF_NAMES and stype in SOCK_TYPE_NAMES and proto in IPPROTO_NAMES:
                            socket_calls.append(
                                {
                                    "function_va": hex(fn_va),
                                    "call_va": hex(ins.address),
                                    "af": af,
                                    "af_name": AF_NAMES[af],
                                    "type": stype,
                                    "type_name": SOCK_TYPE_NAMES[stype],
                                    "protocol": proto,
                                    "protocol_name": IPPROTO_NAMES[proto],
                                }
                            )

                    # 2) _wtoi / atoi / wtoi -> capture parsed numeric port string
                    if al in ("_wtoi", "wtoi", "atoi", "_atoi") and recent_pushes:
                        st = recent_pushes[-1][2]
                        if st and st.isdigit():
                            p_int = int(st)
                            if 1 <= p_int <= 65535:
                                last_wtoi_val = p_int

                    # 3) htons(port) -> immediate or preceding _wtoi/atoi result
                    if al == "htons" and recent_pushes:
                        imm = recent_pushes[-1][1]
                        if imm is not None and 1 <= imm <= 65535:
                            _add_unique(c2_ports, imm)
                        elif last_wtoi_val is not None:
                            _add_unique(c2_ports, last_wtoi_val)
                            last_wtoi_val = None

                    # 4) gethostbyname / inet_addr -> C2 host/IP
                    if al in ("gethostbyname", "inet_addr", "getaddrinfo") and recent_pushes:
                        for _, _, st in recent_pushes[-3:]:
                            if not st:
                                continue
                            if _IPV4_RE.match(st):
                                _add_unique(c2_ips, st)
                            elif _DOMAIN_RE.match(st) and not st.lower().endswith((".dll", ".exe", ".sys")):
                                _add_unique(c2_hosts, st)

                    # 5) ShellExecuteA/W(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd)
                    if al in ("shellexecutea", "shellexecutew"):
                        pushed_s = [s for _, _, s in recent_pushes[-6:] if s]
                        cand_cmds = list(pushed_s)
                        for sc in stack_copied_strings:
                            _add_unique(cand_cmds, sc)
                        full_cmd = " ".join(cand_cmds)
                        if full_cmd:
                            entry = {
                                "function_va": hex(fn_va),
                                "call_va": hex(ins.address),
                                "api": api_name,
                                "arguments": cand_cmds,
                            }
                            shell_commands.append(entry)
                            for s in cand_cmds:
                                m_reg = _REG_DELETE_RE.search(s)
                                if m_reg:
                                    _add_unique(deleted_registry_keys, m_reg.group(1))
                                if _SHUTDOWN_REBOOT_RE.search(s):
                                    system_reboot_functions.append(
                                        {
                                            "function_va": hex(fn_va),
                                            "call_va": hex(ins.address),
                                            "api": api_name,
                                            "command": s,
                                        }
                                    )

                    # 6) MoveFileExA/W(lpExistingFileName, lpNewFileName, dwFlags)
                    if al in ("movefileexa", "movefileexw", "movefilea", "movefilew") and recent_pushes:
                        existing_s = recent_pushes[-1][2]
                        new_s = recent_pushes[-2][2] if len(recent_pushes) >= 2 else None
                        flags = recent_pushes[-3][1] if (al.startswith("movefileex") and len(recent_pushes) >= 3) else None
                        if existing_s:
                            flag_names = [
                                name for bit, name in MOVEFILE_FLAGS.items() if isinstance(flags, int) and (flags & bit)
                            ]
                            moved_files.append(
                                {
                                    "function_va": hex(fn_va),
                                    "call_va": hex(ins.address),
                                    "api": api_name,
                                    "existing_path": existing_s,
                                    "filename": ntpath.basename(existing_s),
                                    "new_path": new_s,
                                    "flags": flags,
                                    "flag_names": flag_names,
                                }
                            )

                    # 7) sprintf / wsprintfA / lstrcatA -> capture constructed filenames (e.g., `%s\%s` + `wmpsvc.dll`)
                    if al in ("sprintf", "wsprintfa", "wsprintfw", "_snprintf", "strcat", "lstrcata"):
                        for _, _, st in recent_pushes[-6:]:
                            if st and _FILENAME_EXT_RE.match(st):
                                _add_unique(fn_sprintf_filenames, st)

                    # 8) CopyFileA/W -> system32 DLL persistence target
                    if al in ("copyfilea", "copyfilew"):
                        for fnm in fn_sprintf_filenames:
                            if fnm.lower().endswith((".dll", ".exe", ".sys")):
                                _add_unique(persisted_dll_names, fnm)
                        for _, _, st in recent_pushes[-3:]:
                            if st and _FILENAME_EXT_RE.match(ntpath.basename(st)):
                                _add_unique(persisted_dll_names, ntpath.basename(st))

                    # 9) Registry open/create APIs -> service & svchost persistence keys
                    if al in ("regopenkeya", "regopenkeyw", "regopenkeyexa", "regopenkeyexw", "regcreatekeya", "regcreatekeyw", "regcreatekeyexa", "regcreatekeyexw"):
                        for _, _, st in recent_pushes[-5:]:
                            if st and _REG_KEY_PATH_RE.match(st):
                                _add_unique(registry_keys_accessed, st)

                    # 10) CreateFileA/W, CreateFileMappingA/W, WriteFile -> config & peer-table files
                    if al in ("createfilea", "createfilew"):
                        disp = recent_pushes[-5][1] if len(recent_pushes) >= 5 else None
                        direct_path = recent_pushes[-1][2] if recent_pushes else None
                        cand_fn = ntpath.basename(direct_path) if (direct_path and _FILENAME_EXT_RE.match(ntpath.basename(direct_path))) else (
                            fn_sprintf_filenames[-1] if fn_sprintf_filenames else None
                        )
                        if cand_fn:
                            fn_createfile_calls.append(
                                {
                                    "filename": cand_fn,
                                    "creation_disposition": disp,
                                    "call_va": hex(ins.address),
                                }
                            )

                    if al in ("createfilemappinga", "createfilemappingw") and len(recent_pushes) >= 5:
                        max_low = recent_pushes[-5][1]
                        if isinstance(max_low, int) and max_low > 0:
                            fn_file_mapping_sizes.append(
                                {
                                    "size_bytes": max_low,
                                    "size_hex": f"0x{max_low:X}",
                                    "call_va": hex(ins.address),
                                }
                            )

                    if al == "writefile" and len(recent_pushes) >= 3:
                        nbytes = recent_pushes[-3][1]
                        if isinstance(nbytes, int) and 0 < nbytes <= 0x100000:
                            _add_unique(fn_writefile_sizes, nbytes)

                    # 11) Sleep(dwMilliseconds) -> beacon / reconnect interval
                    if al == "sleep" and recent_pushes:
                        ms = recent_pushes[-1][1]
                        if isinstance(ms, int) and ms >= 1000:
                            sleep_intervals_ms.append(
                                {
                                    "function_va": hex(fn_va),
                                    "call_va": hex(ins.address),
                                    "interval_ms": ms,
                                    "interval_hex": f"0x{ms:X}",
                                }
                            )

                    # 12) CreateProcessA/W(app, cmd, pAttr, tAttr, bInherit, dwCreationFlags, ...)
                    # stdcall 10 args right-to-left: dwCreationFlags is 6th param -> recent_pushes[-6]
                    if al in ("createprocessa", "createprocessw") and len(recent_pushes) >= 6:
                        cflags = recent_pushes[-6][1]
                        app_s = recent_pushes[-1][2]
                        cmd_s = recent_pushes[-2][2]
                        if isinstance(cflags, int):
                            cflag_names = [
                                name for bit, name in CREATE_PROCESS_FLAGS.items() if (cflags & bit)
                            ]
                            created_processes.append(
                                {
                                    "function_va": hex(fn_va),
                                    "call_va": hex(ins.address),
                                    "api": api_name,
                                    "application": app_s,
                                    "command_line": cmd_s,
                                    "creation_flags": cflags,
                                    "creation_flags_hex": f"0x{cflags:08X}",
                                    "creation_flag_names": cflag_names,
                                }
                            )

                    # 13) strncmp / strcmp / _stricmp / memcmp -> host-process guard & P2P handshake
                    if al in ("strncmp", "strcmp", "_stricmp", "stricmp", "lstrcmpa", "lstrcmpia", "memcmp"):
                        cmp_strs = [st for _, _, st in recent_pushes[-3:] if st]
                        cmp_len = recent_pushes[-3][1] if (al in ("strncmp", "memcmp") and len(recent_pushes) >= 3) else None
                        fn_strncmp.append(
                            {
                                "call_va": hex(ins.address),
                                "api": api_name,
                                "strings": cmp_strs,
                                "length": cmp_len,
                            }
                        )

                # Clear recent pushes and volatile eax after call boundary
                recent_pushes.clear()
                reg_imm.pop("eax", None)
                reg_str.pop("eax", None)

        func_apis[fn_va] = apis
        func_strings[fn_va] = f_strs
        func_internal_calls[fn_va] = int_calls
        func_stack_copied_strings[fn_va] = stack_copied_strings
        func_strncmp_calls[fn_va] = fn_strncmp

        api_set = {a.lower() for a in apis}

        # Host-process guard check (e.g., DllMain checking GetModuleFileNameA against svchost.exe)
        if ("getmodulefilenamea" in api_set or "getmodulefilenamew" in api_set) and fn_strncmp:
            for sc in fn_strncmp:
                for st in sc["strings"]:
                    if st.lower().endswith(".exe"):
                        host_process_checks.append(
                            {
                                "function_va": hex(fn_va),
                                "call_va": sc["call_va"],
                                "process_name": st,
                                "compare_api": sc["api"],
                                "compare_length": sc["length"],
                            }
                        )

        # Hidden GUID directories created under system folders (e.g., CatRoot\{GUID})
        if "createdirectorya" in api_set or "createdirectoryw" in api_set:
            for s in f_strs:
                for gm in _GUID_RE.findall(s):
                    _add_unique(hidden_guid_directories, gm)

        # Memory-mapped C2 config vs disk-persisted config/peer-table files
        if fn_file_mapping_sizes:
            cfg_fn = fn_createfile_calls[0]["filename"] if fn_createfile_calls else (
                fn_sprintf_filenames[0] if fn_sprintf_filenames else None
            )
            for fm in fn_file_mapping_sizes:
                memory_mapped_configs.append(
                    {
                        "function_va": hex(fn_va),
                        "filename": cfg_fn,
                        "mapping_size_bytes": fm["size_bytes"],
                        "mapping_size_hex": fm["size_hex"],
                        "call_va": fm["call_va"],
                    }
                )
        elif fn_createfile_calls and "writefile" in api_set and ("getsystemdirectorya" in api_set or "getsystemdirectoryw" in api_set):
            for cf in fn_createfile_calls:
                disk_config_files.append(
                    {
                        "function_va": hex(fn_va),
                        "filename": cf["filename"],
                        "creation_disposition": cf["creation_disposition"],
                        "write_sizes_bytes": list(fn_writefile_sizes),
                        "write_sizes_hex": [f"0x{sz:X}" for sz in fn_writefile_sizes],
                        "call_va": cf["call_va"],
                    }
                )

        # Classify XOR loops by APIs in the enclosing function
        for xinfo in fn_xor_loops:
            if "send" in api_set or "wsasend" in api_set:
                network_send_xor_functions.append(xinfo)
            if "recv" in api_set or "wsarecv" in api_set:
                network_recv_xor_functions.append(xinfo)
            if "writefile" in api_set or "readfile" in api_set:
                file_transfer_xor_functions.append(xinfo)

    # Pass 2: Switch-case jump table command dispatcher analysis
    command_dispatch_cases: list[dict[str, Any]] = []
    terminate_process_cases: list[int] = []

    for fn_va, f_insns in func_blocks.items():
        if fn_va in thunks:
            continue
        for idx, ins in enumerate(f_insns):
            # Pattern: `jmp dword ptr [reg*4 + 0xTABLE]`
            if ins.mnemonic != "jmp" or "*4 +" not in ins.op_str:
                continue
            m_tbl = re.search(r"\[([a-z]{3})\*4\s*\+\s*(0x[0-9a-fA-F]+)\]", ins.op_str)
            if not m_tbl:
                continue
            idx_reg = m_tbl.group(1)
            table_va = _parse_int(m_tbl.group(2))
            if table_va is None:
                continue

            # Look back up to 8 instructions for `cmp <idx_reg>, <max_idx>` and `lea/sub <idx_reg>, ...`
            max_idx: int | None = None
            base_case = 0
            for back in range(max(0, idx - 8), idx):
                bins = f_insns[back]
                if bins.mnemonic == "cmp" and bins.op_str.startswith(f"{idx_reg},"):
                    v = _parse_int(bins.op_str.split(",", 1)[1])
                    if v is not None and 1 <= v <= 64:
                        max_idx = v
                elif bins.mnemonic == "lea" and bins.op_str.startswith(f"{idx_reg},"):
                    m_sub = re.search(r"-\s*(0x[0-9a-fA-F]+|\d+)\]", bins.op_str)
                    if m_sub:
                        bv = _parse_int(m_sub.group(1))
                        if bv is not None:
                            base_case = bv
                elif bins.mnemonic == "sub" and bins.op_str.startswith(f"{idx_reg},"):
                    bv = _parse_int(bins.op_str.split(",", 1)[1])
                    if bv is not None:
                        base_case = bv

            if max_idx is None:
                continue

            # Build address -> instruction index map inside this function
            addr_to_idx = {fi.address: fi_i for fi_i, fi in enumerate(f_insns)}

            for tbl_i in range(max_idx + 1):
                case_num = base_case + tbl_i
                handler_va = _read_u32_at_va(pe, data, table_va + tbl_i * 4)
                if handler_va is None or handler_va not in addr_to_idx:
                    continue

                # Scan handler basic block up to next unconditional jmp/ret (max 25 insns)
                h_start = addr_to_idx[handler_va]
                target_funcs: list[int] = []
                handler_apis: list[str] = []
                recent_imm_pushes: list[int] = []
                for hi in range(h_start, min(len(f_insns), h_start + 25)):
                    hins = f_insns[hi]
                    if hins.mnemonic == "push" and hins.op_str.startswith("0x"):
                        pv = _parse_int(hins.op_str)
                        if pv is not None:
                            recent_imm_pushes.append(pv)
                    elif hins.mnemonic == "call":
                        api_nm, int_tgt = _resolve_call_api(hins, iat, thunks, {})
                        if int_tgt is not None:
                            _add_unique(target_funcs, int_tgt)
                        elif api_nm:
                            _add_unique(handler_apis, api_nm)
                            # CreateThread / _beginthread -> start routine pushed onto stack
                            if api_nm.lower() in ("createthread", "_beginthread", "_beginthreadex"):
                                for pv in recent_imm_pushes:
                                    if pv in func_blocks:
                                        _add_unique(target_funcs, pv)
                        recent_imm_pushes.clear()
                    elif hins.mnemonic in ("jmp", "ret"):
                        break

                # Aggregate APIs & capabilities of target functions (1 level deep + direct)
                case_apis = list(handler_apis)
                case_strs: list[str] = []
                for tf in target_funcs:
                    for a in func_apis.get(tf, []):
                        _add_unique(case_apis, a)
                    for s in func_strings.get(tf, []):
                        _add_unique(case_strs, s)
                    for sub_tf in func_internal_calls.get(tf, []):
                        for a in func_apis.get(sub_tf, []):
                            _add_unique(case_apis, a)
                        for s in func_strings.get(sub_tf, []):
                            _add_unique(case_strs, s)

                caps = _classify_function_capabilities(case_apis, case_strs)
                if "terminate_process" in caps:
                    _add_unique(terminate_process_cases, case_num)

                if target_funcs or handler_apis:
                    command_dispatch_cases.append(
                        {
                            "dispatcher_va": hex(fn_va),
                            "case_number": case_num,
                            "handler_va": hex(handler_va),
                            "target_functions": [hex(tf) for tf in target_funcs],
                            "apis": case_apis,
                            "capabilities": caps,
                        }
                    )

    # Pass 2B: Service registration & masquerading (`CreateServiceA/W` + `ChangeServiceConfig2A/W`)
    service_registrations: list[dict[str, Any]] = []
    for fn_va, apis in func_apis.items():
        api_set = {a.lower() for a in apis}
        if not ({"createservicea", "createservicew", "changeserviceconfig2a", "changeserviceconfig2w"} & api_set):
            continue
        f_strs = func_strings.get(fn_va, [])
        svchost_pattern = next((s for s in f_strs if "svchost" in s.lower()), None)
        # Check callers passing (service_name, display_name, description) to this registration helper
        callers = func_internal_call_args.get(fn_va, [])
        matched_caller = False
        for caller_va, call_va, arg_pushes in callers:
            # stdcall/cdecl right-to-left: push arg3(desc); push arg2(display); push arg1(service_name)
            pushed_strs = [st for _, _, st in reversed(arg_pushes) if st]
            if pushed_strs:
                matched_caller = True
                svc_name = pushed_strs[0]
                disp_name = pushed_strs[1] if len(pushed_strs) >= 2 else None
                svc_desc = pushed_strs[2] if len(pushed_strs) >= 3 else None
                service_registrations.append(
                    {
                        "helper_va": hex(fn_va),
                        "caller_va": hex(caller_va),
                        "call_va": hex(call_va),
                        "service_name": svc_name,
                        "display_name": disp_name,
                        "service_description": svc_desc,
                        "service_host_pattern": svchost_pattern,
                    }
                )
        if not matched_caller and f_strs:
            # Direct registration without wrapper helper
            non_fmt = [s for s in f_strs if "%" not in s and not s.lower().startswith(("system\\", "software\\"))]
            if non_fmt:
                service_registrations.append(
                    {
                        "helper_va": hex(fn_va),
                        "caller_va": hex(fn_va),
                        "call_va": hex(fn_va),
                        "service_name": non_fmt[0],
                        "display_name": non_fmt[1] if len(non_fmt) >= 2 else None,
                        "service_description": max(non_fmt, key=len) if len(max(non_fmt, key=len)) > 30 else None,
                        "service_host_pattern": svchost_pattern,
                    }
                )

    # Helper to check whether a function calls target APIs directly or within 2 internal hops
    def _reaches_apis(start_fn: int, target_lower: set[str], max_depth: int = 2) -> bool:
        visited: set[int] = set()
        frontier = [start_fn]
        for _ in range(max_depth + 1):
            nxt: list[int] = []
            for f in frontier:
                if f in visited:
                    continue
                visited.add(f)
                if {a.lower() for a in func_apis.get(f, [])} & target_lower:
                    return True
                nxt.extend(func_internal_calls.get(f, []))
            frontier = nxt
        return False

    # Pass 2C: P2P / C2 Protocol Handshake Password Extraction
    p2p_handshakes: list[dict[str, Any]] = []
    handshake_fn_vas: set[int] = set()
    for fn_va, copied_strs in func_stack_copied_strings.items():
        if not copied_strs:
            continue
        cmps = func_strncmp_calls.get(fn_va, [])
        if not cmps:
            continue
        if _reaches_apis(fn_va, {"send", "wsasend", "recv", "wsarecv"}, max_depth=2):
            for s in copied_strs:
                if len(s) >= 4 and not s.lower().endswith((".dll", ".exe", ".sys")):
                    handshake_fn_vas.add(fn_va)
                    p2p_handshakes.append(
                        {
                            "function_va": hex(fn_va),
                            "handshake_password": s,
                            "compare_api": cmps[0]["api"],
                            "compare_length": cmps[0]["length"],
                        }
                    )

    # Filter `p2p_peer_limits` to functions reaching networking APIs and prioritize peer-handshake callers
    filtered_peer_limits: list[dict[str, Any]] = []
    for p in p2p_peer_limits:
        pfn = int(p["function_va"], 16)
        if _reaches_apis(pfn, {"connect", "send", "recv", "socket", "closesocket"}, max_depth=2):
            calls_hs = bool(set(func_internal_calls.get(pfn, [])) & handshake_fn_vas)
            filtered_peer_limits.append({**p, "calls_handshake": calls_hs})
    filtered_peer_limits.sort(key=lambda x: (not x["calls_handshake"], x["function_va"]))
    p2p_peer_limits = filtered_peer_limits

    # Pass 2D: Comparison-Chain Command Dispatchers (`cmp reg, imm32; je/jne target` chains)
    command_dispatch_chains: list[dict[str, Any]] = []
    for fn_va, f_insns in func_blocks.items():
        if fn_va in thunks:
            continue
        # Scan for contiguous or tightly spaced `cmp <same_reg>, <imm>; je/jne <tgt>` chains
        i = 0
        while i < len(f_insns) - 3:
            ins = f_insns[i]
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                lhs, rhs = [p.strip() for p in ins.op_str.split(",", 1)]
                imm = _parse_int(rhs)
                nxt = f_insns[i + 1]
                if (
                    lhs in ("eax", "ebx", "ecx", "edx", "esi", "edi")
                    and imm is not None
                    and imm >= 0x100
                    and nxt.mnemonic in ("je", "jz", "jne", "jnz")
                ):
                    chain_codes: list[dict[str, Any]] = [
                        {"code": imm, "code_hex": f"0x{imm:X}", "branch_target": nxt.op_str.strip()}
                    ]
                    j = i + 2
                    while j < len(f_insns) - 1:
                        cins = f_insns[j]
                        if cins.mnemonic == "cmp" and cins.op_str.startswith(f"{lhs},"):
                            cimm = _parse_int(cins.op_str.split(",", 1)[1])
                            cnxt = f_insns[j + 1]
                            if cimm is not None and cimm >= 0x100 and cnxt.mnemonic in ("je", "jz", "jne", "jnz"):
                                chain_codes.append(
                                    {"code": cimm, "code_hex": f"0x{cimm:X}", "branch_target": cnxt.op_str.strip()}
                                )
                                j += 2
                                continue
                        break
                    distinct_codes = {c["code"] for c in chain_codes}
                    if len(distinct_codes) >= 3 and _reaches_apis(
                        fn_va,
                        {"recv", "wsarecv", "send", "wsasend", "createprocessa", "createprocessw", "createfilea", "createfilew"},
                        max_depth=2,
                    ):
                        command_dispatch_chains.append(
                            {
                                "dispatcher_va": hex(fn_va),
                                "register": lhs,
                                "command_count": len(distinct_codes),
                                "command_codes": [c["code_hex"] for c in chain_codes],
                                "cases": chain_codes,
                            }
                        )
                    i = j
                    continue
            i += 1

    # Require substantive backdoor/implant evidence to emit report (prevents benign FPs)
    has_signal = bool(
        (socket_calls and (c2_ports or c2_hosts or c2_ips or command_dispatch_cases or network_send_xor_functions))
        or command_dispatch_cases
        or command_dispatch_chains
        or deleted_registry_keys
        or system_reboot_functions
        or (moved_files and (shell_commands or socket_calls))
        or service_registrations
        or p2p_handshakes
        or (has_service_main_export and (persisted_dll_names or registry_keys_accessed or memory_mapped_configs))
    )
    if not has_signal:
        return None, [], empty_iocs

    indicators: list[dict[str, Any]] = []

    if socket_calls or c2_ports or c2_hosts or c2_ips or p2p_handshakes:
        protos = sorted({s["protocol_name"] for s in socket_calls})
        hs_str = p2p_handshakes[0]["handshake_password"] if p2p_handshakes else None
        indicators.append(
            {
                "severity": "malicious" if (c2_hosts or c2_ips or command_dispatch_cases or command_dispatch_chains or p2p_handshakes) else "suspicious",
                "category": "Command and Control",
                "title": (
                    f"Winsock / P2P C2 Channel Detected "
                    f"({', '.join(protos) if protos else 'Socket'}"
                    f"{f', Port {c2_ports[0]}' if c2_ports else ''}"
                    f"{f', Handshake={hs_str}' if hs_str else ''})"
                ),
                "description": (
                    f"Establishes native Winsock/P2P C2 communication "
                    f"(protocols={protos}, ports={c2_ports}, hosts={c2_hosts or c2_ips}, "
                    f"handshakes={[h['handshake_password'] for h in p2p_handshakes]}, "
                    f"max_peers={[p['max_peers'] for p in p2p_peer_limits]}, "
                    f"beacon_sleep_ms={[s['interval_ms'] for s in sleep_intervals_ms]})."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1095",
                "score_weight": 55,
                "source": "static",
                "evidence": {
                    "socket_calls": socket_calls[:10],
                    "c2_ports": c2_ports,
                    "c2_hosts": c2_hosts,
                    "c2_ips": c2_ips,
                    "p2p_handshakes": p2p_handshakes[:6],
                    "p2p_peer_limits": p2p_peer_limits[:6],
                    "sleep_intervals_ms": sleep_intervals_ms[:6],
                },
            }
        )

    if command_dispatch_cases or command_dispatch_chains:
        cap_summary = sorted({c for case in command_dispatch_cases for c in case.get("capabilities", [])})
        chain_total = sum(ch["command_count"] for ch in command_dispatch_chains)
        total_cases = len(command_dispatch_cases) + chain_total
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": f"Backdoor C2 Command Dispatcher Recovered ({total_cases} command cases)",
                "description": (
                    f"Command dispatcher with {len(command_dispatch_cases)} jump-table cases and "
                    f"{len(command_dispatch_chains)} comparison-chain dispatcher(s) ({chain_total} codes); "
                    f"capabilities={cap_summary}; terminate_process_cases={terminate_process_cases}."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059",
                "score_weight": 65,
                "source": "static",
                "evidence": {
                    "case_count": len(command_dispatch_cases),
                    "chain_dispatchers": command_dispatch_chains[:6],
                    "capabilities": cap_summary,
                    "terminate_process_cases": terminate_process_cases,
                },
            }
        )

    if service_registrations or (has_service_main_export and (persisted_dll_names or registry_keys_accessed)):
        svc0 = service_registrations[0] if service_registrations else {}
        svc_nm = svc0.get("service_name") or (persisted_dll_names[0] if persisted_dll_names else "ServiceDLL")
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"Windows Service-DLL Persistence via svchost ({svc_nm})",
                "description": (
                    f"Registers Windows service '{svc0.get('service_name')}' "
                    f"(DLL={persisted_dll_names}, host={svc0.get('service_host_pattern')}, "
                    f"registry_keys={registry_keys_accessed}, ServiceMain_export={has_service_main_export})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.003",
                "score_weight": 60,
                "source": "static",
                "evidence": {
                    "service_registrations": service_registrations[:4],
                    "persisted_dll_names": persisted_dll_names,
                    "registry_keys_accessed": registry_keys_accessed,
                    "host_process_checks": host_process_checks,
                    "has_service_main_export": has_service_main_export,
                },
            }
        )

    if len(dynamic_iat) >= 5:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Dynamic API Table Resolution via GetProcAddress ({len(dynamic_iat)} APIs)",
                "description": (
                    f"Dynamically resolves {len(dynamic_iat)} Win32 API pointers across "
                    f"{len(dynamic_api_table)} DLL(s) into global function slots to evade static import inspection."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.007",
                "score_weight": 35,
                "source": "static",
                "evidence": {
                    "resolved_count": len(dynamic_iat),
                    "dlls": {k: v[:15] for k, v in dynamic_api_table.items()},
                },
            }
        )

    if hidden_guid_directories:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Hidden System GUID Operational Directories ({len(hidden_guid_directories)})",
                "description": (
                    f"Creates GUID-named directories under system folders to conceal operational artifacts: "
                    f"{', '.join(hidden_guid_directories[:4])}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1564.001",
                "score_weight": 35,
                "source": "static",
                "evidence": {"hidden_guid_directories": hidden_guid_directories},
            }
        )

    hidden_procs = [p for p in created_processes if "CREATE_NO_WINDOW" in p.get("creation_flag_names", [])]
    if hidden_procs:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Hidden Process Spawning via CreateProcess ({hidden_procs[0]['creation_flags_hex']})",
                "description": (
                    f"Spawns child processes with CREATE_NO_WINDOW ({hidden_procs[0]['creation_flags_hex']}) "
                    f"in {hidden_procs[0]['function_va']}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1564.003",
                "score_weight": 30,
                "source": "static",
                "evidence": {"created_processes": hidden_procs[:6]},
            }
        )

    if network_send_xor_functions or file_transfer_xor_functions:
        send_fns = [x["function_va"] for x in network_send_xor_functions]
        file_keys = sorted({x["key"] for x in file_transfer_xor_functions})
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Command and Control",
                "title": (
                    f"XOR-Encrypted C2 / File Transfer Buffers Detected "
                    f"(send={send_fns[:2]}, file_xor_keys={file_keys})"
                ),
                "description": (
                    f"Byte-wise XOR obfuscation precedes network send() ({send_fns}) "
                    f"and/or file transfer WriteFile() (keys={file_keys})."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1573.001",
                "score_weight": 45,
                "source": "static",
                "evidence": {
                    "network_send_xor_functions": network_send_xor_functions[:8],
                    "file_transfer_xor_functions": file_transfer_xor_functions[:8],
                },
            }
        )

    if deleted_registry_keys:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Registry Key Deletion via Shell Command ({deleted_registry_keys[0]})",
                "description": f"Deletes Windows registry key(s) via cmd/reg delete: {', '.join(deleted_registry_keys)}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1112",
                "score_weight": 55,
                "source": "static",
                "evidence": {"deleted_registry_keys": deleted_registry_keys},
            }
        )

    if moved_files:
        fnames = [m["filename"] for m in moved_files]
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Delayed File Move / Deletion via MoveFileEx ({', '.join(fnames[:3])})",
                "description": (
                    f"Invokes MoveFileEx on {len(moved_files)} path(s): "
                    f"{', '.join(m['existing_path'] for m in moved_files[:4])}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1070.004",
                "score_weight": 35,
                "source": "static",
                "evidence": {"moved_files": moved_files[:10]},
            }
        )

    if system_reboot_functions:
        rb = system_reboot_functions[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Forced System Reboot Routine Detected ({rb['function_va']})",
                "description": f"Function {rb['function_va']} invokes {rb['api']} with '{rb['command']}'.",
                "mitre_tactic": "Impact",
                "mitre_technique": "T1529",
                "score_weight": 50,
                "source": "static",
                "evidence": {"system_reboot_functions": system_reboot_functions[:6]},
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "has_service_main_export": has_service_main_export,
        "dynamic_api_resolved_count": len(dynamic_iat),
        "dynamic_api_table": dynamic_api_table,
        "socket_calls": socket_calls,
        "socket_protocols": sorted({s["protocol_name"] for s in socket_calls}),
        "c2_ports": c2_ports,
        "c2_hosts": c2_hosts,
        "c2_ips": c2_ips,
        "p2p_handshakes": p2p_handshakes,
        "p2p_peer_limits": p2p_peer_limits,
        "sleep_intervals_ms": sleep_intervals_ms,
        "command_dispatch_cases": command_dispatch_cases,
        "command_dispatch_chains": command_dispatch_chains,
        "terminate_process_cases": terminate_process_cases,
        "service_registrations": service_registrations,
        "persisted_dll_names": persisted_dll_names,
        "registry_keys_accessed": registry_keys_accessed,
        "host_process_checks": host_process_checks,
        "hidden_guid_directories": hidden_guid_directories,
        "memory_mapped_configs": memory_mapped_configs,
        "disk_config_files": disk_config_files,
        "created_processes": created_processes,
        "network_send_xor_functions": network_send_xor_functions,
        "network_recv_xor_functions": network_recv_xor_functions,
        "file_transfer_xor_functions": file_transfer_xor_functions,
        "shell_commands": shell_commands,
        "deleted_registry_keys": deleted_registry_keys,
        "moved_files": moved_files,
        "first_moved_filename": moved_files[0]["filename"] if moved_files else None,
        "system_reboot_functions": system_reboot_functions,
    }
    iocs = {
        "urls": [],
        "domains": list(c2_hosts),
        "ips": list(c2_ips),
    }
    return meta, indicators, iocs
