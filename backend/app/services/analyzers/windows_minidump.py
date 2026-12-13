"""KacaBox Windows User-Mode Process Minidump (MDMP) Forensic & Injection Analyzer.

Pure-Python static parser for Windows Minidump (`MDMP`) files — zero external debugger dependency:
1. Parses SystemInfoStream (7) & MiscInfoStream (15): exact Windows OS build version
   (e.g. `10.0.10240.16384`), process PID, and process creation UTC timestamp.
2. Parses ModuleListStream (4): primary executable full path and loaded DLL inventory.
3. Parses ThreadListStream (3) & ThreadInfoListStream (17): total thread count, per-thread
   StartAddress, and UTC creation timestamps (including earliest & latest thread created).
4. Parses MemoryInfoListStream (16) & Memory64ListStream (9): detects unbacked private
   executable (`MEM_PRIVATE` + `PAGE_EXECUTE*`) memory regions, correlates thread start
   addresses to pinpoint injected shellcode BaseAddress (hex & WinDbg ``high`low`` notation),
   and detects x64 stager shellcode (`fc 48 83 e4 f0`) and reflective PE payloads (`4d 5a 41 52`).
5. Extracts Named Pipe IPC channels (`\\\\.\\pipe\\...`) and automatically decodes embedded
   Cobalt Strike Beacon v3/v4 (`XOR 0x69` / `XOR 0x2e` / `XOR 0x00`) TLV configurations
   (C2 IP/domain, URI, port, User-Agent, spawnto, and framework attribution).
"""

from __future__ import annotations

import datetime
import re
import struct
from typing import Any

MDMP_MAGIC = b"MDMP"
PIPE_ASCII_RE = re.compile(rb"\\\\\.\\pipe\\([A-Za-z0-9_.-]{3,64})", re.IGNORECASE)
PIPE_UTF16_RE = re.compile(
    rb"(?:\\\x00\\\x00\.\x00\\\x00p\x00i\x00p\x00e\x00\\\x00)"
    rb"((?:[A-Za-z0-9_.-]\x00){3,64})",
    re.IGNORECASE,
)
IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
WIN_VER_RE = re.compile(r"\b(\d+\.\d+\.\d{4,6}\.\d{3,6})\b")

# Cobalt Strike Beacon TLV setting IDs
CS_SETTING_NAMES = {
    1: "beacon_type",
    2: "port",
    3: "sleep_ms",
    4: "max_get_size",
    5: "jitter",
    8: "c2_server",
    9: "user_agent",
    10: "http_post_uri",
    26: "http_get_verb",
    27: "http_post_verb",
    29: "spawnto_x86",
    30: "spawnto_x64",
    37: "watermark",
}


def _filetime_to_utc(ft: int) -> str | None:
    if not ft or ft < 116444736000000000:
        return None
    try:
        dt = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(microseconds=ft // 10)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def _fmt_windbg_addr(addr: int) -> str:
    hi = (addr >> 32) & 0xFFFFFFFF
    lo = addr & 0xFFFFFFFF
    if hi:
        return f"{hi:x}`{lo:08x}"
    return f"0`{lo:08x}"


def _parse_cobalt_strike_config(mem: bytes) -> dict[str, Any] | None:
    """Scan memory buffer for Cobalt Strike Beacon v3/v4 TLV config (XOR 0x2e, 0x69, or 0x00)."""
    for xk in (0x2E, 0x69, 0x00):
        # Fast marker search without XORing entire buffer first
        marker = bytes(b ^ xk for b in b"\x00\x01\x00\x01\x00\x02")
        idx = mem.find(marker)
        if idx == -1:
            continue
        window = bytes(b ^ xk for b in mem[idx : min(len(mem), idx + 4096)])
        parsed: dict[str, Any] = {"xor_key": f"0x{xk:02x}", "config_offset": f"0x{idx:x}", "settings": {}}
        p = 0
        valid_entries = 0
        while p + 6 <= len(window):
            sid, stype, slen = struct.unpack_from(">HHH", window, p)
            if sid == 0 and stype == 0:
                break
            if slen > 1024 or p + 6 + slen > len(window):
                break
            val = window[p + 6 : p + 6 + slen]
            key_name = CS_SETTING_NAMES.get(sid, f"setting_{sid}")
            if stype == 3:
                s = val.rstrip(b"\x00").decode("latin-1", errors="replace")
                if key_name in CS_SETTING_NAMES.values():
                    parsed["settings"][key_name] = s
                valid_entries += 1
            elif stype in (1, 2) and slen in (2, 4):
                num = struct.unpack(">H" if slen == 2 else ">I", val)[0]
                if key_name in CS_SETTING_NAMES.values():
                    parsed["settings"][key_name] = num
                valid_entries += 1
            p += 6 + slen
        if valid_entries >= 4 and parsed["settings"].get("c2_server"):
            c2_raw = str(parsed["settings"]["c2_server"])
            c2_host = c2_raw.split(",")[0].strip()
            parsed["c2_host"] = c2_host
            parsed["c2_uri"] = c2_raw.split(",")[1].strip() if "," in c2_raw else None
            return parsed
    return None


def analyze_windows_minidump(data: bytes, filename: str = "dump.dmp") -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze a Windows User-Mode Process Minidump (`MDMP`) statically."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if len(data) < 64 or data[:4] != MDMP_MAGIC:
        return None, indicators, iocs

    try:
        _, _ver, nstreams, dir_rva, _csum, dump_ts, _flags = struct.unpack_from("<4sIIIIII", data, 0)
    except struct.error:
        return None, indicators, iocs

    if nstreams == 0 or nstreams > 128 or dir_rva + nstreams * 12 > len(data):
        return None, indicators, iocs

    streams: dict[int, tuple[int, int]] = {}
    for i in range(nstreams):
        stype, dsize, drva = struct.unpack_from("<III", data, dir_rva + i * 12)
        if stype != 0 and drva + dsize <= len(data):
            streams[stype] = (dsize, drva)

    # 1) SystemInfoStream (7) & MiscInfoStream (15)
    os_short_version: str | None = None
    os_full_version: str | None = None
    arch_id: int | None = None
    if 7 in streams:
        sz, rva = streams[7]
        if sz >= 24:
            arch_id, _lvl, _rev, _nproc, _ptype, maj, min_, build, _plat, _csd = struct.unpack_from("<HHHBBIIIII", data, rva)
            os_short_version = f"{maj}.{min_}.{build}"

    pid: int | None = None
    process_create_utc: str | None = None
    if 15 in streams:
        sz, rva = streams[15]
        if sz >= 16:
            _msz, _flg1, pid_v, ctime_v = struct.unpack_from("<IIII", data, rva)
            pid = pid_v
            if ctime_v:
                process_create_utc = datetime.datetime.fromtimestamp(ctime_v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if sz >= 64:
            u16 = data[rva : rva + sz].decode("utf-16-le", errors="ignore")
            vers = WIN_VER_RE.findall(u16)
            if os_short_version:
                exact = [v for v in vers if v.startswith(os_short_version + ".")]
                os_full_version = exact[0] if exact else (vers[0] if vers else os_short_version)
            elif vers:
                os_full_version = vers[0]

    # 2) ModuleListStream (4) — primary executable path & module count
    primary_exe_path: str | None = None
    module_count = 0
    if 4 in streams:
        sz, rva = streams[4]
        if sz >= 4:
            module_count = struct.unpack_from("<I", data, rva)[0]
            if module_count >= 1 and rva + 4 + 108 <= len(data):
                _base, _isz, _cs, _tds, name_rva = struct.unpack_from("<QIIII", data, rva + 4)
                if name_rva + 4 <= len(data):
                    nlen = struct.unpack_from("<I", data, name_rva)[0]
                    if 0 < nlen < 2048 and name_rva + 4 + nlen <= len(data):
                        primary_exe_path = data[name_rva + 4 : name_rva + 4 + nlen].decode("utf-16-le", errors="ignore").rstrip("\x00")

    # 3) ThreadListStream (3) & ThreadInfoListStream (17)
    thread_count = 0
    if 3 in streams:
        sz, rva = streams[3]
        if sz >= 4:
            thread_count = struct.unpack_from("<I", data, rva)[0]

    threads: list[dict[str, Any]] = []
    if 17 in streams:
        sz, rva = streams[17]
        if sz >= 12:
            hsz, esz, nent = struct.unpack_from("<III", data, rva)
            if not thread_count:
                thread_count = nent
            for idx in range(min(nent, 512)):
                off = rva + hsz + idx * esz
                if off + 56 > len(data):
                    break
                tid, _df, _ds, _de, ctime_ft, _et, _kt, _ut, start_addr = struct.unpack_from("<IIIIQQQQQ", data, off)
                threads.append(
                    {
                        "tid": tid,
                        "start_address": f"0x{start_addr:016x}",
                        "start_address_int": start_addr,
                        "start_address_windbg": _fmt_windbg_addr(start_addr),
                        "create_time_utc": _filetime_to_utc(ctime_ft),
                        "create_time_ft": ctime_ft,
                    }
                )

    last_thread_created_utc: str | None = None
    if threads:
        valid_ts = [t for t in threads if t["create_time_utc"]]
        if valid_ts:
            latest = max(valid_ts, key=lambda t: t["create_time_ft"])
            last_thread_created_utc = latest["create_time_utc"]

    # 4) MemoryInfoListStream (16): find unbacked MEM_PRIVATE + PAGE_EXECUTE* regions
    private_exec_regions: dict[int, dict[str, Any]] = {}
    if 16 in streams:
        sz, rva = streams[16]
        if sz >= 16:
            hsz, esz, nent = struct.unpack_from("<IIQ", data, rva)
            for idx in range(min(nent, 10000)):
                off = rva + hsz + idx * esz
                if off + 44 > len(data):
                    break
                ba, _ab, ap, _, rsz, state, prot, mtype = struct.unpack_from("<QQIIQIII", data, off)
                if mtype == 0x20000 and state == 0x1000 and (prot & 0xF0):
                    private_exec_regions[ba] = {
                        "base_address": f"0x{ba:016x}",
                        "base_address_windbg": _fmt_windbg_addr(ba),
                        "base_int": ba,
                        "size": rsz,
                        "size_hex": f"0x{rsz:x}",
                        "protect": f"0x{prot:x}",
                        "allocation_protect": f"0x{ap:x}",
                        "thread_entry_match": any(ba <= t["start_address_int"] < ba + rsz for t in threads),
                        "kind": "private_exec",
                    }

    # 5) Scan private executable regions inside Memory64ListStream (9) for shellcode & Beacon configs
    beacon_configs: list[dict[str, Any]] = []
    c2_ips: list[str] = []
    c2_framework: str | None = None
    injected_shellcode_regions: list[dict[str, Any]] = []

    if 9 in streams and private_exec_regions:
        sz, rva = streams[9]
        if sz >= 16:
            n_ranges, base_data_rva = struct.unpack_from("<QQ", data, rva)
            cur_rva = base_data_rva
            for idx in range(min(n_ranges, 50000)):
                ent_off = rva + 16 + idx * 16
                if ent_off + 16 > len(data):
                    break
                s_va, d_sz = struct.unpack_from("<QQ", data, ent_off)
                if s_va in private_exec_regions and cur_rva + d_sz <= len(data):
                    reg = private_exec_regions[s_va]
                    mem = data[cur_rva : cur_rva + min(d_sz, 8 * 1024 * 1024)]
                    reg["head_hex"] = mem[:16].hex()
                    if mem.startswith(b"\xfc\x48\x83\xe4\xf0"):
                        reg["kind"] = "x64_stager_shellcode"
                        injected_shellcode_regions.append(reg)
                    elif mem.startswith(b"MZAR") or b"beacon.dll" in mem:
                        reg["kind"] = "cobalt_strike_beacon_pe"
                        c2_framework = "Cobalt Strike"
                    elif reg["thread_entry_match"]:
                        reg["kind"] = "injected_thread_code"
                        injected_shellcode_regions.append(reg)

                    # Extract non-loopback IPs from shellcode/stager regions
                    if reg["kind"] in ("x64_stager_shellcode", "injected_thread_code"):
                        for ipm in IPV4_RE.findall(mem[:65536]):
                            ips = ipm.decode("ascii", errors="ignore")
                            if not ips.startswith(("0.", "127.", "255.")) and ips not in c2_ips:
                                c2_ips.append(ips)

                    cs_cfg = _parse_cobalt_strike_config(mem)
                    if cs_cfg:
                        cs_cfg["region_base"] = reg["base_address"]
                        beacon_configs.append(cs_cfg)
                        c2_framework = "Cobalt Strike"
                        host = cs_cfg.get("c2_host")
                        if host:
                            if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
                                if host not in c2_ips:
                                    c2_ips.append(host)
                            elif host not in iocs["domains"]:
                                iocs["domains"].append(host)
                cur_rva += d_sz

    # 6) Extract Named Pipes (`\\.\pipe\...`) across the dump
    named_pipes: list[str] = []
    for pm in PIPE_ASCII_RE.findall(data):
        pname = pm.decode("ascii", errors="ignore")
        if pname and pname not in named_pipes:
            named_pipes.append(pname)
    for pm in PIPE_UTF16_RE.findall(data):
        pname = pm.decode("utf-16-le", errors="ignore")
        if pname and pname not in named_pipes:
            named_pipes.append(pname)
    # Prioritize suspicious C2/Beacon named pipes (MSSE-*, postex_*, msagent_*, status_*)
    suspicious_pipes = [
        p for p in named_pipes if re.search(r"^(?:MSSE-|postex_|msagent_|status_|mojo\.)", p, re.I)
    ]

    for ip in c2_ips:
        if ip not in iocs["ips"]:
            iocs["ips"].append(ip)

    # Pick primary injected shellcode BaseAddress (prefer x64_stager_shellcode + thread_entry_match)
    primary_shellcode: dict[str, Any] | None = None
    for cand in injected_shellcode_regions:
        if cand["kind"] == "x64_stager_shellcode" and cand["thread_entry_match"]:
            primary_shellcode = cand
            break
    if not primary_shellcode and injected_shellcode_regions:
        primary_shellcode = injected_shellcode_regions[0]

    # Clean internal int keys from thread summaries
    clean_threads = [
        {k: v for k, v in t.items() if k not in ("start_address_int", "create_time_ft")}
        for t in threads[:32]
    ]
    clean_exec = [
        {k: v for k, v in r.items() if k != "base_int"}
        for r in private_exec_regions.values()
    ]

    result = {
        "os_version": os_full_version or os_short_version,
        "os_short_version": os_short_version,
        "architecture_id": arch_id,
        "pid": pid,
        "process_create_utc": process_create_utc,
        "primary_executable_path": primary_exe_path,
        "module_count": module_count,
        "thread_count": thread_count,
        "last_thread_created_utc": last_thread_created_utc,
        "threads": clean_threads,
        "named_pipes": named_pipes[:20],
        "suspicious_named_pipes": suspicious_pipes[:10],
        "private_exec_regions": clean_exec[:15],
        "injected_shellcode_base": primary_shellcode["base_address"] if primary_shellcode else None,
        "injected_shellcode_base_windbg": primary_shellcode["base_address_windbg"] if primary_shellcode else None,
        "c2_framework": c2_framework,
        "c2_ips": c2_ips,
        "cobalt_strike_configs": beacon_configs[:5],
    }

    if c2_framework or beacon_configs or injected_shellcode_regions or suspicious_pipes:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Command and Control",
                "title": f"Process Minidump Memory Injection & {c2_framework or 'C2'} Beacon Detected",
                "description": (
                    f"Process {primary_exe_path} (PID={pid}, threads={thread_count}) contains "
                    f"{len(private_exec_regions)} private executable region(s); "
                    f"shellcode={result['injected_shellcode_base_windbg']}, C2={c2_ips}, pipes={suspicious_pipes[:3]}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055",
                "score_weight": 95,
                "source": "static",
                "evidence": {
                    "os_version": result["os_version"],
                    "pid": pid,
                    "c2_framework": c2_framework,
                    "c2_ips": c2_ips,
                    "suspicious_named_pipes": suspicious_pipes[:5],
                    "injected_shellcode_base_windbg": result["injected_shellcode_base_windbg"],
                },
            }
        )

    return result, indicators, iocs
