"""KacaBox Disk Triage Archive Analyzer (Velociraptor / KAPE / Windows Forensics ZIPs).

Purely static forensic parsing — NEVER executes extracted binaries or scripts:
1. Detects Windows triage archives (Velociraptor `uploads/auto/`, `$Recycle.Bin`, `NTUSER.DAT`, `winevt/Logs/*.evtx`).
2. Parses `$Recycle.Bin` `$I*` metadata headers (v1/v2) and correlates paired `$R*` binaries.
3. Classifies BYOVD (Bring Your Own Vulnerable Driver) `.sys` kernel drivers via PE VersionInfo
   and known vulnerable driver signatures (e.g., `GameDriverX64.sys`/`PwrdDriver` -> `CVE-2025-61155`).
4. Parses `NTUSER.DAT` registry hive `vk` value cells to recover `Run`/`RunOnce` persistence
   entries, staged loader commands, dropped script/DLL names, and attacker staging directories.
5. Inspects Windows Event Logs (`.evtx`, especially PowerShell Operational & Windows PowerShell)
   to detect and deobfuscate integer-array PowerShell decoders (e.g., `function cS([int[]]$a){-join...}`),
   extract reverse-shell C2 IP:port pairs, and identify cloud storage exfiltration endpoints
   (Azure Blob Storage `*.blob.core.windows.net`, AzCopy/Rclone, etc.).
6. Automatically invokes KacaBox's deep PE analyzer (`analyze_pe_deep`) on recovered `$R*.exe`
   payloads from `$Recycle.Bin` so packed ransomware/implants are unpacked and analyzed end-to-end.
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.services.analyzers.native_pe import analyze_pe_deep

# Known BYOVD vulnerable driver signatures (lowercase match on OriginalFilename / ProductName / InternalName / strings)
BYOVD_SIGNATURES: list[dict[str, Any]] = [
    {
        "tokens": ("gamedriverx64", "pwrddriver", "perfect world", "pwrd"),
        "cve": "CVE-2025-61155",
        "driver_family": "Perfect World Anti-Cheat (GameDriverX64 / PwrdDriver)",
        "vulnerability": "Arbitrary process termination via IOCTL 0x222040 (ZwTerminateProcess without caller validation)",
    },
    {
        "tokens": ("rtcore64.sys", "rtcore32.sys"),
        "cve": "CVE-2019-16098",
        "driver_family": "Micro-Star MSI Afterburner (RTCore64)",
        "vulnerability": "Arbitrary physical/virtual kernel memory read/write",
    },
    {
        "tokens": ("dbutil_2_3.sys",),
        "cve": "CVE-2021-21551",
        "driver_family": "Dell BIOS Utility (dbutil_2_3)",
        "vulnerability": "Arbitrary kernel memory read/write via IOCTL",
    },
    {
        "tokens": ("zam64.sys", "zamguard64.sys"),
        "cve": "CVE-2021-31728",
        "driver_family": "Zemana AntiMalware (zam64)",
        "vulnerability": "Arbitrary process termination & kernel read/write",
    },
    {
        "tokens": ("truesight.sys",),
        "cve": "CVE-2022-34700",
        "driver_family": "RogueKiller TrueSight",
        "vulnerability": "Arbitrary process termination via IOCTL",
    },
    {
        "tokens": ("procexp152.sys",),
        "cve": "CVE-2023-29360",
        "driver_family": "Sysinternals Process Explorer Driver (abused BYOVD)",
        "vulnerability": "Arbitrary process handle duplication and termination",
    },
]

IPV4_PORT_RE = re.compile(
    r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)):(\d{2,5})\b"
)
IPV4_STR_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b")
AZURE_BLOB_RE = re.compile(r"https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/[^\s'\"<>]*)?", re.IGNORECASE)
PS_INT_DECODER_RE = re.compile(
    r"function\s+([A-Za-z_][A-Za-z0-9_]{0,24})\s*\(\s*\[int\[\]\]\s*\$[A-Za-z0-9_]+\s*\)\s*\{[^}]{0,120}\[char\]",
    re.IGNORECASE,
)
URL_STR_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,256}")
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00]{1,80}\\)*[^\\/:*?\"<>|\r\n\x00]{1,80}")


def is_disk_triage_zip(data: bytes) -> bool:
    """Fast check whether a ZIP archive is a Velociraptor/KAPE Windows forensic triage collection."""
    if not data.startswith(b"PK\x03\x04"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            if len(names) < 20:
                return False
            markers = 0
            for n in names[:2500]:
                nl = n.lower()
                if "$recycle.bin/" in nl or nl.endswith("ntuser.dat") or "winevt/logs/" in nl or "uploads/auto/" in nl:
                    markers += 1
                    if markers >= 3:
                        return True
    except Exception:
        return False
    return False


def _filetime_to_utc(ft: int) -> str | None:
    if ft <= 0:
        return None
    try:
        unix_ts = (ft - 116444736000000000) / 10_000_000
        if 946684800 <= unix_ts <= 4102444800:
            return datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    return None


def _parse_recycle_i_file(raw: bytes) -> dict[str, Any]:
    """Parse Windows $I* Recycle Bin metadata file (Version 1: Vista-Win8.1, Version 2: Win10+)."""
    if len(raw) < 28:
        return {}
    version, orig_size, del_ft = struct.unpack_from("<QQQ", raw, 0)
    orig_path = ""
    if version == 2 and len(raw) >= 30:
        char_len = struct.unpack_from("<I", raw, 24)[0]
        path_bytes = raw[28 : 28 + char_len * 2]
        orig_path = path_bytes.decode("utf-16le", errors="ignore").rstrip("\x00")
    elif version == 1:
        orig_path = raw[24:544].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
    return {
        "format_version": version,
        "original_size": orig_size,
        "deleted_utc": _filetime_to_utc(del_ft),
        "original_path": orig_path,
        "original_filename": orig_path.rsplit("\\", 1)[-1] if "\\" in orig_path else orig_path,
        "original_directory": orig_path.rsplit("\\", 1)[0] if "\\" in orig_path else "",
    }


def _extract_pe_version_strings(pe_bytes: bytes) -> dict[str, str]:
    """Extract PE VS_VERSION_INFO string table fields cleanly via pefile."""
    info: dict[str, str] = {}
    try:
        import pefile

        pe = pefile.PE(data=pe_bytes, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        )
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


def _classify_byovd_driver(driver_bytes: bytes, orig_name: str = "") -> dict[str, Any]:
    """Analyze a `.sys` Windows kernel driver for BYOVD vulnerable driver signatures."""
    ver = _extract_pe_version_strings(driver_bytes)
    sha256 = hashlib.sha256(driver_bytes).hexdigest()
    haystack = " ".join(
        [
            orig_name,
            ver.get("OriginalFilename", ""),
            ver.get("InternalName", ""),
            ver.get("ProductName", ""),
            ver.get("FileDescription", ""),
            ver.get("CompanyName", ""),
        ]
    ).lower()
    # Also scan printable ASCII/UTF-16 strings for driver device/symbolic link names
    ascii_hits = b" ".join(re.findall(rb"[A-Za-z0-9_.-]{5,48}", driver_bytes))
    utf16_hits = b" ".join(re.findall(rb"(?:[A-Za-z0-9_.-]\x00){5,48}", driver_bytes))
    extra_text = (
        ascii_hits.decode("ascii", errors="ignore") + " " + utf16_hits.decode("utf-16le", errors="ignore")
    ).lower()
    combined = haystack + " " + extra_text

    matched_sig: dict[str, Any] | None = None
    for sig in BYOVD_SIGNATURES:
        if any(tok in combined for tok in sig["tokens"]):
            matched_sig = sig
            break

    has_terminate = b"ZwTerminateProcess" in driver_bytes or b"NtTerminateProcess" in driver_bytes
    has_ioctl_222040 = struct.pack("<I", 0x222040) in driver_bytes

    return {
        "sha256": sha256,
        "size": len(driver_bytes),
        "version_info": ver,
        "imports_zw_terminate_process": has_terminate,
        "has_ioctl_0x222040": has_ioctl_222040,
        "byovd_match": matched_sig is not None,
        "cve": matched_sig["cve"] if matched_sig else None,
        "driver_family": matched_sig["driver_family"] if matched_sig else None,
        "vulnerability": matched_sig["vulnerability"] if matched_sig else None,
    }


def _parse_ntuser_hive_suspicious_values(hive_bytes: bytes, hive_path: str) -> list[dict[str, Any]]:
    """Parse Windows Registry Hive `vk` (Value Key) cells to extract suspicious Run/script/persistence entries."""
    findings: list[dict[str, Any]] = []
    if not hive_bytes.startswith(b"regf"):
        return findings

    # Locate hbin base offset (0x1000)
    hbin_base = 0x1000
    suspicious_kw = (
        "http://",
        "https://",
        "wscript",
        "cscript",
        "powershell",
        "rundll32",
        "regsvr32",
        "mshta",
        "cmd.exe",
        "iwr ",
        "invoke-webrequest",
        "downloadstring",
        ".dll",
        ".js",
        ".vbs",
        ".ps1",
        "programdata",
        "appdata",
    )

    pos = hbin_base
    hive_len = len(hive_bytes)
    seen: set[tuple[str, str]] = set()
    while True:
        idx = hive_bytes.find(b"vk", pos)
        if idx == -1 or idx + 20 > hive_len:
            break
        pos = idx + 2
        try:
            # Cell size is int32 immediately before 'vk' (negative = allocated)
            if idx < 4:
                continue
            cell_size = struct.unpack_from("<i", hive_bytes, idx - 4)[0]
            if cell_size >= 0 or abs(cell_size) > 4096 or abs(cell_size) < 24:
                continue
            name_len, data_len, data_off, val_type, flags = struct.unpack_from("<HIIIH", hive_bytes, idx + 2)
            if name_len > 256 or idx + 20 + name_len > hive_len:
                continue
            if val_type not in (1, 2):  # REG_SZ / REG_EXPAND_SZ
                continue
            actual_len = data_len & 0x7FFFFFFF
            inline = bool(data_len & 0x80000000)
            if actual_len == 0 or actual_len > 8192:
                continue

            if flags & 1:
                val_name = hive_bytes[idx + 20 : idx + 20 + name_len].decode("latin-1", errors="ignore")
            else:
                val_name = hive_bytes[idx + 20 : idx + 20 + name_len].decode("utf-16le", errors="ignore")

            if inline:
                raw_val = hive_bytes[idx + 8 : idx + 8 + min(actual_len, 4)]
            else:
                abs_off = hbin_base + data_off + 4
                if abs_off < hbin_base or abs_off + actual_len > hive_len:
                    continue
                raw_val = hive_bytes[abs_off : abs_off + actual_len]

            val_str = raw_val.decode("utf-16le", errors="ignore").rstrip("\x00").strip()
            if not val_str or len(val_str) < 6:
                continue
            vl = val_str.lower()
            if any(kw in vl for kw in suspicious_kw):
                # Skip benign Windows defaults
                if any(
                    benign in vl
                    for benign in (
                        "onedrive.exe",
                        "edgeupdate.exe",
                        "microsoft\\edge\\",
                        "system32\\shell32.dll",
                        "system32\\imageres.dll",
                        "windowsapps\\",
                        "program files\\common files\\microsoft shared",
                    )
                ):
                    continue
                key_pair = (val_name, val_str)
                if key_pair in seen:
                    continue
                seen.add(key_pair)
                findings.append(
                    {
                        "hive": hive_path,
                        "value_name": val_name,
                        "value_data": val_str[:600],
                    }
                )
        except Exception:
            continue
    return findings


def _deobfuscate_powershell_int_arrays(text: str) -> dict[str, Any]:
    """Detect and decode PowerShell `[int[]]` character-array obfuscation functions (e.g., `cS @(104,116,...)`)."""
    decoder_funcs: list[str] = []
    decoded_strings: list[str] = []
    inlined_text = text

    for m in PS_INT_DECODER_RE.finditer(text):
        fname = m.group(1)
        if fname not in decoder_funcs:
            decoder_funcs.append(fname)

    # Also detect inline `cS @(...)` style calls even if function definition was in another ScriptBlock
    for fname in decoder_funcs or ["cS"]:
        call_re = re.compile(rf"\b{re.escape(fname)}\s*@\s*\(([0-9,\s]+)\)")

        def _repl(match: re.Match[str]) -> str:
            nums = [int(x) for x in re.findall(r"\d+", match.group(1))]
            if nums and all(0 <= n <= 0x10FFFF for n in nums):
                try:
                    s = "".join(chr(n) for n in nums).strip()
                    if s and s not in decoded_strings:
                        decoded_strings.append(s)
                    return s
                except Exception:
                    pass
            return match.group(0)

        inlined_text = call_re.sub(_repl, inlined_text)

    # Resolve simple `$var = "..."` or `$var = <decoded>` substitutions for URL/cloud reconstruction
    var_map: dict[str, str] = {}
    for m in re.finditer(r"\$([A-Za-z_][A-Za-z0-9_]{1,24})\s*=\s*(?:['\"])?([A-Za-z0-9_.:/-]{3,80})(?:['\"])?", inlined_text):
        var_map[m.group(1)] = m.group(2)
    resolved_text = inlined_text
    for k, v in var_map.items():
        if f"${k}" in resolved_text:
            resolved_text = resolved_text.replace(f"${k}", v)

    return {
        "decoder_functions": decoder_funcs,
        "decoded_strings": decoded_strings,
        "resolved_text": resolved_text,
    }


def _analyze_evtx_powershell_and_c2(evtx_bytes: bytes, evtx_name: str) -> dict[str, Any]:
    """Extract PowerShell ScriptBlocks, deobfuscated integer arrays, reverse shells, and cloud exfil from EVTX."""
    # EVTX stores BinXML strings in UTF-16LE (and occasionally ASCII)
    u16_chunks = [
        m.group().decode("utf-16le", errors="ignore")
        for m in re.finditer(rb"(?:[\x09\x0a\x0d\x20-\x7e]\x00){10,}", evtx_bytes)
    ]
    joined = "\n".join(u16_chunks)

    ps_deob = _deobfuscate_powershell_int_arrays(joined)
    combined_text = ps_deob["resolved_text"] + "\n" + "\n".join(ps_deob["decoded_strings"])

    c2_ip_ports: list[str] = []
    for ip, port in IPV4_PORT_RE.findall(combined_text):
        if ip.startswith(("127.", "0.", "169.254.", "255.")):
            continue
        ep = f"{ip}:{port}"
        if ep not in c2_ip_ports:
            c2_ip_ports.append(ep)

    # Also match `TCPClient("16.16.200.35",4443)` or `New-Object ... ('ip', port)`
    for m in re.finditer(
        r"TCPClient\s*\(\s*['\"]?((?:\d{1,3}\.){3}\d{1,3})['\"]?\s*,\s*(\d{2,5})\s*\)",
        combined_text,
        re.IGNORECASE,
    ):
        ep = f"{m.group(1)}:{m.group(2)}"
        if ep not in c2_ip_ports:
            c2_ip_ports.append(ep)

    # Also catch `$ip = 'x.x.x.x'` + `$port = NNNN` within 300 chars
    for m in re.finditer(r"((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))", combined_text):
        ip = m.group(1)
        if ip.startswith(("127.", "0.", "169.254.", "255.", "10.", "192.168.")):
            continue
        ctx = combined_text[m.start() : m.start() + 300]
        pm = re.search(r"(?:port|TcpClient)[^\d]{1,30}(\d{2,5})\b", ctx, re.IGNORECASE)
        if pm:
            ep = f"{ip}:{pm.group(1)}"
            if ep not in c2_ip_ports:
                c2_ip_ports.append(ep)

    azure_accounts: list[str] = []
    azure_urls: list[str] = []
    for m in AZURE_BLOB_RE.finditer(combined_text):
        acct = m.group(1)
        url = m.group(0)
        if acct not in azure_accounts:
            azure_accounts.append(acct)
        if url not in azure_urls:
            azure_urls.append(url)

    urls = sorted(set(URL_STR_RE.findall(combined_text)))[:50]

    return {
        "evtx_file": evtx_name,
        "powershell_decoder_functions": ps_deob["decoder_functions"],
        "powershell_decoded_strings": ps_deob["decoded_strings"][:100],
        "c2_ip_ports": c2_ip_ports,
        "azure_storage_accounts": azure_accounts,
        "azure_blob_urls": azure_urls,
        "urls": urls,
    }


def _read_zip_member(zf: zipfile.ZipFile, name: str, pwd: bytes | None) -> bytes:
    if pwd:
        try:
            return zf.read(name, pwd=pwd)
        except Exception:
            pass
    return zf.read(name)


def analyze_disk_triage_zip(
    data: bytes,
    filename: str = "triage.zip",
    zip_password: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Deep forensic analyzer for Velociraptor/KAPE Windows triage ZIP archives."""
    result: dict[str, Any] = {
        "archive_filename": filename,
        "recycle_bin_entries": [],
        "byovd_drivers": [],
        "registry_persistence": [],
        "initial_access_indicators": {},
        "powershell_evtx_analysis": [],
        "recovered_pe_analyses": [],
    }
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "ips": [], "domains": []}
    pwd_bytes = zip_password.encode("utf-8") if zip_password else None

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return {}, [], iocs

    with zf:
        names = zf.namelist()
        result["total_archive_entries"] = len(names)

        # 1. Parse $Recycle.Bin ($I* + $R* pairs)
        recycle_i: dict[str, dict[str, Any]] = {}
        recycle_r: dict[str, str] = {}
        for n in names:
            if "$recycle.bin/" not in n.lower() or n.endswith("/"):
                continue
            base = Path(n).name
            if base.startswith("$I"):
                key = base[2:]
                try:
                    meta = _parse_recycle_i_file(_read_zip_member(zf, n, pwd_bytes))
                    meta["i_file"] = n
                    recycle_i[key] = meta
                except Exception:
                    pass
            elif base.startswith("$R"):
                key = base[2:]
                recycle_r[key] = n

        for key, meta in sorted(recycle_i.items()):
            entry = dict(meta)
            r_path = recycle_r.get(key)
            if r_path:
                entry["r_file"] = r_path
                try:
                    r_bytes = _read_zip_member(zf, r_path, pwd_bytes)
                    entry["r_sha256"] = hashlib.sha256(r_bytes).hexdigest()
                    entry["r_size"] = len(r_bytes)

                    # Analyze .sys kernel drivers for BYOVD
                    if r_path.lower().endswith(".sys") or entry.get("original_filename", "").lower().endswith(".sys"):
                        drv = _classify_byovd_driver(r_bytes, entry.get("original_filename", ""))
                        drv["r_file"] = r_path
                        drv["original_path"] = entry.get("original_path")
                        drv["original_filename"] = entry.get("original_filename")
                        result["byovd_drivers"].append(drv)
                        if drv.get("byovd_match"):
                            indicators.append(
                                {
                                    "severity": "malicious",
                                    "category": "Privilege Escalation / Defense Evasion",
                                    "title": f"BYOVD Vulnerable Kernel Driver Detected: {drv['cve']} ({entry.get('original_filename')})",
                                    "description": (
                                        f"Driver {entry.get('original_path')} matches {drv['driver_family']} ({drv['cve']})."
                                    ),
                                    "mitre_tactic": "Defense Evasion",
                                    "mitre_technique": "T1068",
                                    "score_weight": 85,
                                    "source": "static",
                                    "evidence": {
                                        "cve": drv["cve"],
                                        "driver_name": entry.get("original_filename"),
                                        "original_path": entry.get("original_path"),
                                        "sha256": drv["sha256"],
                                    },
                                }
                            )

                    # Deep-analyze recovered PE executables ($R*.exe / $R*.dll)
                    elif r_bytes.startswith(b"MZ") and len(r_bytes) <= 25 * 1024 * 1024:
                        pe_deep, pe_inds, pe_iocs = analyze_pe_deep(r_bytes, Path(r_path).name)
                        result["recovered_pe_analyses"].append(
                            {
                                "r_file": r_path,
                                "original_path": entry.get("original_path"),
                                "sha256": entry["r_sha256"],
                                "pe_deep": pe_deep,
                            }
                        )
                        indicators.extend(pe_inds)
                        for k in ("urls", "ips", "domains"):
                            iocs[k].extend(pe_iocs.get(k, []))
                except Exception:
                    pass
            result["recycle_bin_entries"].append(entry)

        # 2. Parse NTUSER.DAT hives for Run/RunOnce & initial-access commands
        for n in names:
            if not n.lower().endswith("ntuser.dat"):
                continue
            try:
                hive_bytes = _read_zip_member(zf, n, pwd_bytes)
                reg_hits = _parse_ntuser_hive_suspicious_values(hive_bytes, n)
                result["registry_persistence"].extend(reg_hits)
            except Exception:
                pass

        # Extract structured initial-access / staging indicators from registry persistence
        init_ind: dict[str, Any] = {
            "downloaded_scripts": [],
            "c2_ips": [],
            "persistence_value_names": [],
            "staged_dlls": [],
            "staging_directories": [],
        }
        for hit in result["registry_persistence"]:
            vname = hit.get("value_name", "")
            vdata = hit.get("value_data", "")
            if vname and vname not in init_ind["persistence_value_names"]:
                # Check if Run-style persistence (DLL/rundll32/regsvr32/wscript/powershell)
                if any(k in vdata.lower() for k in ("rundll32", "regsvr32", ".dll", "wscript", "powershell", "device")):
                    init_ind["persistence_value_names"].append(vname)
            for u in URL_STR_RE.findall(vdata):
                if u not in iocs["urls"]:
                    iocs["urls"].append(u)
            for ip in IPV4_STR_RE.findall(vdata):
                if not ip.startswith(("127.", "0.", "169.254.")):
                    if ip not in init_ind["c2_ips"]:
                        init_ind["c2_ips"].append(ip)
                    if ip not in iocs["ips"]:
                        iocs["ips"].append(ip)
            for m in re.finditer(r"([A-Za-z0-9_.-]+\.(?:js|vbs|ps1|hta))", vdata, re.IGNORECASE):
                sname = m.group(1)
                if sname not in init_ind["downloaded_scripts"]:
                    init_ind["downloaded_scripts"].append(sname)
            for m in re.finditer(r"([A-Za-z0-9_.-]+\.dll)", vdata, re.IGNORECASE):
                dname = m.group(1)
                if dname.lower() not in ("shell32.dll", "rundll32.exe") and dname not in init_ind["staged_dlls"]:
                    init_ind["staged_dlls"].append(dname)
            for m in WIN_PATH_RE.finditer(vdata):
                p = m.group(0)
                if "\\" in p and any(k in p.lower() for k in ("programdata\\", "appdata\\", "users\\")):
                    parent = p.rsplit("\\", 1)[0]
                    if parent not in init_ind["staging_directories"]:
                        init_ind["staging_directories"].append(parent)
        result["initial_access_indicators"] = init_ind

        # 3. Parse PowerShell EVTX logs for ScriptBlock obfuscation, reverse shell C2, and Azure Blob exfil
        for n in names:
            nl = n.lower()
            if not nl.endswith(".evtx"):
                continue
            if "powershell" not in nl:
                continue
            try:
                info = zf.getinfo(n)
                if info.file_size > 35 * 1024 * 1024:
                    continue
                evtx_bytes = _read_zip_member(zf, n, pwd_bytes)
                ev_res = _analyze_evtx_powershell_and_c2(evtx_bytes, Path(n).name)
                if (
                    ev_res["powershell_decoder_functions"]
                    or ev_res["c2_ip_ports"]
                    or ev_res["azure_storage_accounts"]
                    or ev_res["powershell_decoded_strings"]
                ):
                    result["powershell_evtx_analysis"].append(ev_res)
                    for u in ev_res["urls"] + ev_res["azure_blob_urls"]:
                        if u not in iocs["urls"]:
                            iocs["urls"].append(u)
                    for ep in ev_res["c2_ip_ports"]:
                        ip = ep.split(":", 1)[0]
                        if ip not in iocs["ips"]:
                            iocs["ips"].append(ip)
            except Exception:
                pass

    # Emit consolidated triage indicators
    all_ps_decoders = sorted(
        {fn for ev in result["powershell_evtx_analysis"] for fn in ev.get("powershell_decoder_functions", [])}
    )
    all_c2_eps = sorted({ep for ev in result["powershell_evtx_analysis"] for ep in ev.get("c2_ip_ports", [])})
    all_azure = sorted(
        {ac for ev in result["powershell_evtx_analysis"] for ac in ev.get("azure_storage_accounts", [])}
    )
    if all_ps_decoders or all_c2_eps or all_azure:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution / Exfiltration",
                "title": "PowerShell Obfuscation, Reverse Shell C2 & Cloud Exfiltration in EVTX",
                "description": (
                    f"PS Decoders={all_ps_decoders}, C2 Endpoints={all_c2_eps}, "
                    f"Azure Storage Accounts={all_azure}."
                ),
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1567",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "powershell_decoders": all_ps_decoders,
                    "c2_endpoints": all_c2_eps,
                    "azure_storage_accounts": all_azure,
                },
            }
        )

    if result["registry_persistence"]:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": "Suspicious User Registry Run / Staging Artifacts in NTUSER.DAT",
                "description": (
                    f"Found {len(result['registry_persistence'])} suspicious registry value(s): "
                    f"Run keys={init_ind['persistence_value_names']}, DLLs={init_ind['staged_dlls']}."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1547.001",
                "score_weight": 70,
                "source": "static",
                "evidence": init_ind,
            }
        )

    return result, indicators, iocs
