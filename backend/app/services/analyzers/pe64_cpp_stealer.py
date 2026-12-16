"""KacaBox PE64 Native C++ Infostealer, Crypto Clipper & Anti-Analysis Static Analyzer.

Purely static `.pdata` (`RUNTIME_FUNCTION`) + IAT-xref + RIP-relative Capstone x86-64
analyzer (NEVER executes binaries), built for fast real-world SOC triage of large
statically-linked PE64 C++ infostealers (e.g., binaries embedding libcurl/OpenSSL):

1. **Host Reconnaissance APIs (`T1082`)**:
   Detects `GetSystemInfo` / `GetNativeSystemInfo` / `GlobalMemoryStatusEx` IAT xrefs
   and staging telemetry files (e.g., `system info.txt`).
2. **Registry Run-Key Persistence (`T1547.001`)**:
   Locates `RegCreateKeyExW/A` + `RegSetValueExW/A` enclosing `.pdata` functions and
   extracts Run subkeys, persistence value names, and dropped executable paths.
3. **Crypto Clipboard Hijacker Detection (`T1115`)**:
   Locates functions referencing clipboard APIs (`OpenClipboard`, `GetClipboardData`,
   `SetClipboardData`, statically or dynamically via `user32.dll`) and extracts embedded
   cryptocurrency address regexes (BTC Bech32/Base58, ETH, XMR, LTC, etc.).
4. **Anti-Analysis Process Blocklist & Sandbox IP/User Blacklists (`T1497.001`, `T1562.001`)**:
   Recovers contiguous `.exe` anti-analysis process arrays (near `CreateToolhelp32Snapshot`/
   `TerminateProcess` callers), sandbox username/HWID lists (`WDAGUtilityAccount`, etc.),
   and analyst/sandbox IP blacklists, plus staged drop/copy paths.
"""

from __future__ import annotations

import bisect
import re
import struct
from typing import Any

_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
)
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:[/\\][^\x00\"<>|*?\r\n]{2,120}$")
_CRYPTO_REGEX_RE = re.compile(
    r"^\^(?:\(bc1\|\[13\]\)|0x\[a-fA-F0-9\]|4\[0-9AB\]|\[LM3\]|r\[0-9a-zA-Z\]|T\[A-Za-z1-9\]|D\{1\}|\[13\]\[a-km-zA-HJ-NP-Z1-9\])"
)
_SANDBOX_USER_MARKERS = {
    "wdagutilityaccount",
    "abby",
    "hmarc",
    "patex",
    "george",
    "john",
    "lisa",
    "frank",
    "bruno",
    "harry johnson",
}
_ANALYST_EXE_MARKERS = {
    "x64dbg.exe",
    "x32dbg.exe",
    "wireshark.exe",
    "fiddler.exe",
    "processhacker.exe",
    "procmon.exe",
    "procexp.exe",
    "ghidra.exe",
    "radare2.exe",
    "ida.exe",
    "ida64.exe",
    "ollydbg.exe",
    "immunitydebugger.exe",
    "tcpview.exe",
    "regshot.exe",
    "cuckoo.exe",
    "dumpcap.exe",
}


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _read_pe_str_rva(pe: Any, data: bytes, rva: int) -> str | None:
    if rva <= 0:
        return None
    try:
        fo = pe.get_offset_from_rva(rva)
    except Exception:
        return None
    if fo is None or fo < 0 or fo >= len(data):
        return None
    # UTF-16LE
    if (
        fo + 4 <= len(data)
        and 32 <= data[fo] < 127
        and data[fo + 1] == 0
        and 32 <= data[fo + 2] < 127
        and data[fo + 3] == 0
    ):
        end = data.find(b"\x00\x00", fo, min(len(data), fo + 512))
        if end != -1:
            if (end - fo) % 2:
                end += 1
            s = data[fo:end].decode("utf-16le", errors="ignore")
            if len(s) >= 2 and all(32 <= ord(c) < 127 for c in s):
                return s
    # ASCII
    end = data.find(b"\x00", fo, min(len(data), fo + 512))
    if end != -1:
        b = data[fo:end]
        if len(b) >= 2 and all(32 <= x < 127 for x in b):
            return b.decode("ascii")
    return None


def _extract_contiguous_exe_cluster(exe_events: list[tuple[int, str]], max_gap: int = 256) -> list[str]:
    """Return the largest contiguous cluster of `.exe` string loads (isolates C++ blocklist arrays)."""
    if not exe_events:
        return []
    clusters: list[list[str]] = []
    cur: list[str] = [exe_events[0][1]]
    prev_addr = exe_events[0][0]
    for addr, name in exe_events[1:]:
        if addr - prev_addr <= max_gap:
            _add_unique(cur, name)
        else:
            clusters.append(cur)
            cur = [name]
        prev_addr = addr
    clusters.append(cur)
    # Prefer cluster containing known analyst/debugger tool names
    scored = sorted(
        clusters,
        key=lambda c: (
            sum(1 for x in c if x.lower() in _ANALYST_EXE_MARKERS),
            len(c),
        ),
        reverse=True,
    )
    return scored[0]


def analyze_pe64_cpp_stealer(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze PE64 native C++ infostealers, crypto clippers, and anti-analysis routines."""
    empty_iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    if len(data) < 0x200 or not data.startswith(b"MZ"):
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

    if pe.OPTIONAL_HEADER.Magic != 0x20B:  # PE64 only
        return None, [], empty_iocs

    # Skip .NET assemblies
    try:
        clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if clr.VirtualAddress and clr.Size:
            return None, [], empty_iocs
    except Exception:
        pass

    text = next((s for s in pe.sections if s.Name.rstrip(b"\x00").lower() in (b".text", b"code")), None)
    pdata = next((s for s in pe.sections if s.Name.rstrip(b"\x00").lower() == b".pdata"), None)
    if text is None or pdata is None or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return None, [], empty_iocs

    ib = pe.OPTIONAL_HEADER.ImageBase
    iat_rvas: dict[int, str] = {}
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name and imp.address:
                iat_rvas[imp.address - ib] = imp.name.decode("ascii", errors="ignore")

    iat_names = set(iat_rvas.values())
    gate_apis = {
        "GetSystemInfo",
        "GetNativeSystemInfo",
        "CreateToolhelp32Snapshot",
        "TerminateProcess",
        "RegCreateKeyExW",
        "RegCreateKeyExA",
        "RegSetValueExW",
        "RegSetValueExA",
        "OpenClipboard",
        "GetClipboardData",
    }
    if len(iat_names & gate_apis) < 3:
        return None, [], empty_iocs

    # Parse `.pdata` RUNTIME_FUNCTION table
    pd = pdata.get_data()
    fns: list[tuple[int, int]] = []
    for off in range(0, len(pd) - 11, 12):
        b, e, _ = struct.unpack_from("<III", pd, off)
        if b < e:
            fns.append((b, e))
    if not fns:
        return None, [], empty_iocs
    fns.sort()
    starts = [f[0] for f in fns]

    def _find_fn(rva: int) -> tuple[int, int] | None:
        idx = bisect.bisect_right(starts, rva) - 1
        if 0 <= idx < len(fns) and fns[idx][0] <= rva < fns[idx][1]:
            return fns[idx]
        return None

    td = text.get_data()
    t_rva = text.VirtualAddress

    # 1. Fast byte scan for `ff 15 <rel32>` (`call qword ptr [rip + rel32]`) -> map APIs to enclosing `.pdata` functions
    api_funcs: dict[str, set[tuple[int, int]]] = {}
    pos = 0
    td_len = len(td)
    while True:
        idx = td.find(b"\xff\x15", pos)
        if idx == -1 or idx + 6 > td_len:
            break
        rel = struct.unpack_from("<i", td, idx + 2)[0]
        tgt_rva = t_rva + idx + 6 + rel
        an = iat_rvas.get(tgt_rva)
        if an in gate_apis or an in ("CopyFileW", "CopyFileA", "IsDebuggerPresent"):
            fn = _find_fn(t_rva + idx)
            if fn:
                api_funcs.setdefault(an, set()).add(fn)
        pos = idx + 2

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def _disasm_fn_strings(b: int, e: int) -> tuple[list[tuple[int, str]], list[str]]:
        if b < t_rva or e - t_rva > td_len or e - b > 65536:
            return [], []
        events: list[tuple[int, str]] = []
        uniq: list[str] = []
        for ins in md.disasm(td[b - t_rva : e - t_rva], ib + b):
            if ins.mnemonic == "lea" and "rip" in ins.op_str:
                m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
                if m:
                    disp = int(m.group(2), 16)
                    tva = ins.address + ins.size + (disp if m.group(1) == "+" else -disp)
                    s = _read_pe_str_rva(pe, data, tva - ib)
                    if s:
                        events.append((ins.address, s))
                        _add_unique(uniq, s)
        return events, uniq

    # 2. Extract Registry Run-key persistence from `RegCreateKeyEx*` / `RegSetValueEx*` functions
    reg_persistence: list[dict[str, Any]] = []
    for fn in sorted(
        api_funcs.get("RegCreateKeyExW", set())
        | api_funcs.get("RegCreateKeyExA", set())
        | api_funcs.get("RegSetValueExW", set())
        | api_funcs.get("RegSetValueExA", set())
    )[:8]:
        _, fstrs = _disasm_fn_strings(*fn)
        run_key = next((s for s in fstrs if "currentversion\\run" in s.lower()), None)
        if run_key:
            val_names = [
                s
                for s in fstrs
                if s != run_key
                and "\\" not in s
                and "/" not in s
                and re.fullmatch(r"[A-Za-z0-9_.-]{2,32}", s)
            ]
            exe_paths = [s for s in fstrs if s.lower().endswith(".exe")]
            reg_persistence.append(
                {
                    "function_va": hex(ib + fn[0]),
                    "registry_key": run_key,
                    "value_name": val_names[0] if val_names else None,
                    "value_names": val_names,
                    "payload_paths": exe_paths,
                }
            )

    # 3. Scan user-code `.pdata` region (first 256 KB of `.text`, where MSVC places user code before static libs)
    #    for clipboard hijackers, anti-analysis process blocklists, sandbox IP blacklists, and staging paths
    clipboard_regexes: list[dict[str, Any]] = []
    anti_analysis_processes: list[str] = []
    anti_analysis_proc_fn: str | None = None
    blacklisted_ips: list[str] = []
    blacklisted_ip_fn: str | None = None
    staging_paths: list[str] = []
    system_info_paths: list[str] = []
    first_copied_path: str | None = None

    user_limit = t_rva + min(td_len, 256 * 1024)
    for b, e in fns:
        if b >= user_limit:
            break
        if e - b < 64 or e - b > 65536:
            continue
        events, fstrs = _disasm_fn_strings(b, e)
        if not fstrs:
            continue
        fstrs_low = {s.lower() for s in fstrs}

        # 3a. Crypto clipboard hijacker (`OpenClipboard` / `GetClipboardData` + crypto regex)
        if {"openclipboard", "getclipboarddata"} & fstrs_low or (b, e) in (
            api_funcs.get("OpenClipboard", set()) | api_funcs.get("GetClipboardData", set())
        ):
            fn_regexes = [s for s in fstrs if _CRYPTO_REGEX_RE.match(s)]
            if fn_regexes:
                clipboard_regexes.append(
                    {
                        "function_va": hex(ib + b),
                        "patterns": fn_regexes,
                        "first_pattern": fn_regexes[0],
                    }
                )

        # 3b. Anti-analysis sandbox IP & username blacklist (`WDAGUtilityAccount` + 3+ public IPs)
        sbx_user_hits = len(fstrs_low & _SANDBOX_USER_MARKERS)
        ip_list = [
            s.strip()
            for s in fstrs
            if _IPV4_RE.match(s.strip()) and not s.strip().startswith(("127.", "0.", "255.", "2.5."))
        ]
        if len(ip_list) >= 3 and (sbx_user_hits >= 2 or len(ip_list) >= 8):
            if len(ip_list) > len(blacklisted_ips):
                blacklisted_ips = ip_list
                blacklisted_ip_fn = hex(ib + b)

        # 3c. Anti-analysis process killer blocklist (contiguous cluster of analyst/debugger `.exe` names)
        exe_events = [(addr, s.strip()) for addr, s in events if s.strip().lower().endswith(".exe")]
        if len(exe_events) >= 5:
            cluster = _extract_contiguous_exe_cluster(exe_events, max_gap=256)
            analyst_hits = sum(1 for x in cluster if x.lower() in _ANALYST_EXE_MARKERS)
            if analyst_hits >= 3 and len(cluster) > len(anti_analysis_processes):
                anti_analysis_processes = cluster
                anti_analysis_proc_fn = hex(ib + b)

        # 3d. Hardcoded staging / drop paths & `system info.txt`
        fn_paths = [s for s in fstrs if _WIN_PATH_RE.match(s)]
        if len(fn_paths) >= 3:
            for fp in fn_paths:
                _add_unique(staging_paths, fp)
                if first_copied_path is None and "." in fp.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]:
                    first_copied_path = fp
                if "system" in fp.lower() and fp.lower().endswith(".txt"):
                    _add_unique(system_info_paths, fp)

    host_recon_apis = [a for a in ("GetSystemInfo", "GetNativeSystemInfo") if a in api_funcs]

    has_signal = bool(
        clipboard_regexes
        or anti_analysis_processes
        or blacklisted_ips
        or (reg_persistence and (staging_paths or host_recon_apis))
    )
    if not has_signal:
        return None, [], empty_iocs

    indicators: list[dict[str, Any]] = []
    if clipboard_regexes:
        p0 = clipboard_regexes[0]["first_pattern"]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Collection",
                "title": f"C++ Crypto Clipboard Hijacker Detected ({p0})",
                "description": (
                    f"Function {clipboard_regexes[0]['function_va']} monitors clipboard via OpenClipboard/GetClipboardData "
                    f"and matches {len(clipboard_regexes[0]['patterns'])} crypto address regex(es)."
                ),
                "mitre_tactic": "Collection",
                "mitre_technique": "T1115",
                "score_weight": 75,
                "source": "static",
                "evidence": {"clipboard_regexes": clipboard_regexes},
            }
        )

    if anti_analysis_processes:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Native C++ Anti-Analysis Process Blocklist ({len(anti_analysis_processes)} processes)",
                "description": (
                    f"Function {anti_analysis_proc_fn} checks/terminates {len(anti_analysis_processes)} analyst/debugger "
                    f"processes: {', '.join(anti_analysis_processes[:6])}..."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562.001",
                "score_weight": 60,
                "source": "static",
                "evidence": {
                    "function_va": anti_analysis_proc_fn,
                    "count": len(anti_analysis_processes),
                    "processes": anti_analysis_processes,
                },
            }
        )

    if blacklisted_ips:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Sandbox / Analyst IP Blacklist Embedded ({len(blacklisted_ips)} IPs, first={blacklisted_ips[0]})",
                "description": (
                    f"Function {blacklisted_ip_fn} embeds {len(blacklisted_ips)} blacklisted sandbox/analyst IPs "
                    f"starting with {blacklisted_ips[0]}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497.001",
                "score_weight": 55,
                "source": "static",
                "evidence": {
                    "function_va": blacklisted_ip_fn,
                    "count": len(blacklisted_ips),
                    "first_ip": blacklisted_ips[0],
                    "sample_ips": blacklisted_ips[:10],
                },
            }
        )

    if reg_persistence:
        rp0 = reg_persistence[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"Registry Run Key Persistence via RegCreateKeyEx ({rp0['value_name']})",
                "description": (
                    f"Function {rp0['function_va']} registers persistence value '{rp0['value_name']}' "
                    f"under '{rp0['registry_key']}' (payload={rp0['payload_paths'][:2]})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1547.001",
                "score_weight": 60,
                "source": "static",
                "evidence": {"registry_persistence": reg_persistence},
            }
        )

    if host_recon_apis and (system_info_paths or staging_paths):
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Discovery",
                "title": f"Host System Reconnaissance & Staging ({host_recon_apis[0]}, {system_info_paths[:1] or staging_paths[:1]})",
                "description": (
                    f"Calls {', '.join(host_recon_apis)} and stages collected host data to "
                    f"{system_info_paths[:2] or staging_paths[:2]}."
                ),
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1082",
                "score_weight": 35,
                "source": "static",
                "evidence": {
                    "host_recon_apis": host_recon_apis,
                    "first_copied_path": first_copied_path,
                    "system_info_paths": system_info_paths,
                },
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "host_recon_apis": host_recon_apis,
        "first_copied_path": first_copied_path,
        "staging_paths": staging_paths[:40],
        "system_info_paths": system_info_paths,
        "anti_analysis_process_fn": anti_analysis_proc_fn,
        "anti_analysis_processes": anti_analysis_processes,
        "anti_analysis_process_count": len(anti_analysis_processes),
        "blacklisted_ip_fn": blacklisted_ip_fn,
        "blacklisted_ips": blacklisted_ips[:60],
        "blacklisted_ip_count": len(blacklisted_ips),
        "first_blacklisted_ip": blacklisted_ips[0] if blacklisted_ips else None,
        "clipboard_regexes": clipboard_regexes,
        "first_clipboard_regex": clipboard_regexes[0]["first_pattern"] if clipboard_regexes else None,
        "registry_persistence": reg_persistence,
        "run_registry_value_name": reg_persistence[0]["value_name"] if reg_persistence else None,
    }
    return meta, indicators, empty_iocs
