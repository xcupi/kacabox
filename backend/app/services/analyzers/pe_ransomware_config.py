"""KacaBox Static PE Ransomware Embedded Config, Registry Mod & Dropper URL Analyzer.

Works cleanly on both on-disk PEs and memory-dumped (`ImageSectionObject`) PEs:
1. Extracts embedded JSON ransomware configurations (e.g., BlackCat/ALPHV, Royal,
   BlackBasta, LockBit variants) via balanced `json.JSONDecoder.raw_decode`,
   recovering hardcoded lateral-movement credentials, `kill_services`,
   `kill_processes`, encryption cipher modes, and ransom note filenames.
2. Extracts embedded `reg add <key> /v <val> /d <data>` registry tampering commands
   (ASCII and UTF-16LE), e.g., `LanmanServer\\Parameters` `MaxMpxCt`.
3. Detects hardcoded executable/script download URLs (`http(s)://.../payload.exe`)
   inside PE droppers (especially direct-IP URLs) with MITRE `T1105`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import struct
from typing import Any
from urllib.parse import urlparse

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

PAYLOAD_URL_RE = re.compile(
    r"https?://[A-Za-z0-9._-]+(?::\d{1,5})?/[A-Za-z0-9._~/%-]{1,180}\.(?:exe|dll|scr|msi|ps1|bat|vbs|hta|bin|dat)(?:\?[^\s\"'<>]{1,64})?",
    re.IGNORECASE,
)

REG_ADD_RE = re.compile(
    r"reg(?:\.exe)?\s+add\s+[\"']?(HKEY_[A-Z_]+\\[A-Za-z0-9_\\ -]+|HK[A-Z]{2}\\[A-Za-z0-9_\\ -]+)[\"']?([^\r\n\x00]{0,160})",
    re.IGNORECASE,
)

SCHTASKS_RE = re.compile(
    r"schtasks(?:\.exe)?\s+/(Create|Delete|Change)([^\r\n\x00]{4,220})",
    re.IGNORECASE,
)

TG_CONTACT_RE = re.compile(
    r"telegram\s*[:\-]\s*(@[A-Za-z0-9_]{4,32})",
    re.IGNORECASE,
)

_RANSOM_JSON_ANCHORS = (
    b'"kill_services"',
    b'"kill_processes"',
    b'"default_file_cipher"',
    b'"credentials"',
    b'"exclude_directory_names"',
    b'"note_file_name"',
)

_BENIGN_URL_HOSTS = frozenset(
    {
        "schemas.microsoft.com",
        "www.w3.org",
        "crl.microsoft.com",
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "timestamp.digicert.com",
        "ocsp.sectigo.com",
        "crl.sectigo.com",
        "www.microsoft.com",
        "go.microsoft.com",
    }
)


def _is_direct_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False


def _extract_embedded_ransomware_json(data: bytes) -> dict[str, Any] | None:
    """Locate and decode an embedded JSON ransomware configuration object inside a PE binary."""
    decoder = json.JSONDecoder()
    checked_starts: set[int] = set()

    for anchor in _RANSOM_JSON_ANCHORS:
        pos = 0
        while True:
            idx = data.find(anchor, pos)
            if idx == -1:
                break
            pos = idx + len(anchor)
            # Walk backward to candidate `{` boundaries within 16 KB
            window_start = max(0, idx - 16384)
            search_from = idx
            for _ in range(12):
                brace = data.rfind(b"{", window_start, search_from)
                if brace == -1:
                    break
                search_from = brace
                if brace in checked_starts:
                    continue
                checked_starts.add(brace)
                chunk = data[brace : min(len(data), brace + 65536)].decode("utf-8", errors="ignore")
                try:
                    obj, _end = decoder.raw_decode(chunk)
                except Exception:
                    continue
                if isinstance(obj, dict) and any(
                    k in obj for k in ("kill_services", "kill_processes", "default_file_cipher", "credentials", "note_file_name")
                ):
                    return obj
    return None


_RANSOM_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9._%+-]{2,64}@(?:onionmail\.org|protonmail\.com|proton\.me|tutanota\.com|cock\.li|mail2tor\.com|keemail\.me|gmx\.com|airmail\.cc|secmail\.pro|dnmx\.org|elude\.in|tuta\.io|[A-Za-z0-9-]{2,32}\.[a-z]{2,8}))\b",
    re.IGNORECASE,
)

_TOR_ONION_RE = re.compile(
    r"\b([a-z2-7]{56}\.onion|[a-z2-7]{16}\.onion)\b",
    re.IGNORECASE,
)

_BCDEDIT_CMD_RE = re.compile(
    r"(?:/[cCkK]\s+)?(bcdedit(?:\.exe)?\s+/set\s+\{[^}]+\}\s+[A-Za-z0-9_-]+(?:\s+[A-Za-z0-9_-]+)?)",
    re.IGNORECASE,
)

_VSS_CMD_RE = re.compile(
    r"(vssadmin(?:\.exe)?\s+delete\s+shadows[^\r\n\x00\"']{0,80})",
    re.IGNORECASE,
)


def _read_pe_string_va(pe: pefile.PE, data: bytes, va: int) -> str | None:
    """Read a UTF-16LE or ASCII NUL-terminated string at a PE virtual address."""
    base = pe.OPTIONAL_HEADER.ImageBase
    if va < base:
        return None
    try:
        off = pe.get_offset_from_rva(va - base)
    except Exception:
        return None
    if off is None or off < 0 or off >= len(data):
        return None
    # Detect UTF-16LE string
    if off + 4 <= len(data) and data[off + 1] == 0 and 32 <= data[off] < 127:
        end = off
        limit = min(len(data), off + 512)
        while end + 1 < limit and not (data[end] == 0 and data[end + 1] == 0):
            end += 2
        s = data[off:end].decode("utf-16le", errors="ignore")
        if len(s) >= 2 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
            return s
    # Fallback ASCII
    end = data.find(b"\x00", off, min(len(data), off + 256))
    if end != -1 and end - off >= 2:
        s = data[off:end].decode("ascii", errors="ignore")
        if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
            return s
    return None


def _analyze_native_pe_ransomware_behaviors(data: bytes) -> dict[str, Any]:
    """Disassemble PE32 ransomware routines to recover DLL loads, IFEO/Raccine deletions,
    recovery-inhibition commands, terminated process kill-lists, CLI flags, and ransom contacts."""
    out: dict[str, Any] = {}
    txt_ascii = data.decode("latin1", errors="ignore")
    txt_utf16 = data.decode("utf-16le", errors="ignore") if len(data) <= 8 * 1024 * 1024 else ""

    # 1. Ransom note emails & Tor `.onion` domains
    emails: list[str] = []
    emails_exact: list[str] = []
    onions: list[str] = []
    for src in (txt_ascii, txt_utf16):
        if not src:
            continue
        for m in _TOR_ONION_RE.finditer(src):
            dom = m.group(1).lower()
            if dom not in onions:
                onions.append(dom)
        for m in _RANSOM_EMAIL_RE.finditer(src):
            raw_em = m.group(1)
            em = raw_em.lower()
            # Filter out compiler/CRT/MSDN benign emails if any
            if any(b in em for b in ("microsoft.com", "example.com", "w3.org", "schemas.")):
                continue
            if em not in emails:
                emails.append(em)
                emails_exact.append(raw_em)
    if emails:
        out["threat_actor_emails"] = emails[:10]
        out["threat_actor_emails_exact"] = emails_exact[:10]
    if onions:
        out["tor_onion_domains"] = onions[:10]

    # 2. Recovery inhibition commands (`bcdedit`, `vssadmin`, WMI `Win32_ShadowCopy`) from strings + split-concat patterns
    recovery_cmds: list[str] = []
    wmi_shadow_formats: list[str] = []
    for src in (txt_ascii, txt_utf16):
        if not src:
            continue
        for m in _BCDEDIT_CMD_RE.finditer(src):
            cmd = re.sub(r"\s+", " ", m.group(1)).strip()
            if cmd not in recovery_cmds:
                recovery_cmds.append(cmd)
        for m in _VSS_CMD_RE.finditer(src):
            cmd = re.sub(r"\s+", " ", m.group(1)).strip()
            if cmd not in recovery_cmds:
                recovery_cmds.append(cmd)
        for m in re.finditer(r"(Win32_ShadowCopy\.[A-Za-z0-9_]+='[^']{1,16}')", src):
            fmt_s = m.group(1)
            if fmt_s not in wmi_shadow_formats:
                wmi_shadow_formats.append(fmt_s)
    if wmi_shadow_formats:
        out["wmi_shadow_delete_formats"] = wmi_shadow_formats

    # 3. PE32 x86 behavioral disassembly (LoadLibrary, RegDeleteKey/IFEO, VSS concat, Process kill-list, CLI flags)
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        if recovery_cmds:
            out["recovery_inhibition_commands"] = recovery_cmds
        return out

    if pe.OPTIONAL_HEADER.Magic != 0x10B:  # PE32 x86
        if recovery_cmds:
            out["recovery_inhibition_commands"] = recovery_cmds
        return out

    base = pe.OPTIONAL_HEADER.ImageBase
    iat: dict[int, str] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    iat[imp.address] = imp.name.decode("ascii", errors="ignore")

    text_sec = next(
        (s for s in pe.sections if s.Name.rstrip(b"\x00").lower() in (b".text", b"code", b".code")),
        None,
    )
    if text_sec is None or not iat:
        if recovery_cmds:
            out["recovery_inhibition_commands"] = recovery_cmds
        return out

    text_bytes = text_sec.get_data()
    text_va = base + text_sec.VirtualAddress
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    def _find_iat_call_offsets(api_names: tuple[str, ...]) -> list[tuple[int, str]]:
        hits: list[tuple[int, str]] = []
        for slot_va, name in iat.items():
            if name not in api_names:
                continue
            pat = b"\xff\x15" + struct.pack("<I", slot_va)
            pos = 0
            while True:
                idx = text_bytes.find(pat, pos)
                if idx == -1:
                    break
                hits.append((idx, name))
                pos = idx + 6
        return hits

    # 3a. Dynamic DLL loads (`LoadLibraryA` / `LoadLibraryW`)
    loaded_dlls: list[str] = []
    for off, _api in _find_iat_call_offsets(("LoadLibraryA", "LoadLibraryW")):
        win_start = max(0, off - 32)
        insns = list(md.disasm(text_bytes[win_start : off + 6], text_va + win_start))
        for ins in reversed(insns[:-1]):
            if ins.mnemonic == "push" and ins.op_str.startswith("0x"):
                try:
                    sva = int(ins.op_str, 16)
                    s = _read_pe_string_va(pe, data, sva)
                    if s and s.lower().endswith(".dll") and s not in loaded_dlls:
                        loaded_dlls.append(s)
                except ValueError:
                    pass
                break
    if loaded_dlls:
        out["loaded_dlls"] = loaded_dlls

    # 3b. Process termination kill-list (`CreateToolhelp32Snapshot` + pointer array of `*.exe`)
    terminated_procs: list[str] = []
    for off, _api in _find_iat_call_offsets(("CreateToolhelp32Snapshot",)):
        win = text_bytes[off : min(len(text_bytes), off + 256)]
        for ins in md.disasm(win, text_va + off):
            if ins.mnemonic == "ret":
                break
            if ins.mnemonic == "mov" and ", 0x" in ins.op_str:
                try:
                    tva = int(ins.op_str.split(", 0x", 1)[1].split()[0], 16)
                    toff = pe.get_offset_from_rva(tva - base)
                except Exception:
                    continue
                if toff is None or toff < 0 or toff + 8 > len(data):
                    continue
                cand: list[str] = []
                for idx_p in range(64):
                    if toff + (idx_p + 1) * 4 > len(data):
                        break
                    ptr = struct.unpack_from("<I", data, toff + idx_p * 4)[0]
                    ps = _read_pe_string_va(pe, data, ptr)
                    if ps and ps.lower().endswith(".exe") and len(ps) <= 64:
                        cand.append(ps)
                    else:
                        break
                if len(cand) >= 3:
                    terminated_procs = cand
                    break
        if terminated_procs:
            break
    if terminated_procs:
        out["terminated_processes"] = terminated_procs
        out["terminated_process_count"] = len(terminated_procs)

    # 3c. CLI argument flags & sub-options across ALL `CommandLineToArgvW` parser functions
    cli_args: list[str] = []
    cli_sub_options: list[str] = []
    lstrcmp_slots = {
        slot_va
        for slot_va, nm in iat.items()
        if nm in ("lstrcmpiW", "lstrcmpW", "lstrcmpiA", "lstrcmpA", "_wcsicmp", "_stricmp", "wcscmp", "strcmp")
    }
    for off, _api in _find_iat_call_offsets(("CommandLineToArgvW",)):
        win = text_bytes[off : min(len(text_bytes), off + 512)]
        fn_insns = list(md.disasm(win, text_va + off))
        last_pushed_str: str | None = None
        for ins in fn_insns:
            if ins.mnemonic == "ret":
                break
            if ins.mnemonic in ("push", "mov") and "0x" in ins.op_str:
                for hm in re.findall(r"0x[0-9a-f]+", ins.op_str):
                    s = _read_pe_string_va(pe, data, int(hm, 16))
                    if s:
                        last_pushed_str = s
                        if re.fullmatch(r"[-/][A-Za-z][A-Za-z0-9_-]{0,15}", s):
                            if s not in cli_args:
                                cli_args.append(s)
            elif ins.mnemonic == "call" and last_pushed_str:
                is_cmp_call = False
                if "dword ptr [0x" in ins.op_str:
                    cm = re.search(r"\[(0x[0-9a-f]+)\]", ins.op_str)
                    if cm and int(cm.group(1), 16) in lstrcmp_slots:
                        is_cmp_call = True
                elif ins.op_str.strip() in ("esi", "edi", "ebx", "eax") and lstrcmp_slots:
                    is_cmp_call = True
                if (
                    is_cmp_call
                    and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,15}", last_pushed_str)
                    and last_pushed_str not in cli_args
                    and last_pushed_str not in cli_sub_options
                    and not last_pushed_str.lower().endswith(("exe", "dll"))
                ):
                    cli_sub_options.append(last_pushed_str)
                last_pushed_str = None
    if cli_args or cli_sub_options:
        all_cli = cli_args + [x for x in cli_sub_options if x not in cli_args]
        out["cli_arguments"] = cli_args
        out["cli_argument_count"] = len(cli_args)
        out["cli_sub_options"] = cli_sub_options
        out["cli_all_arguments"] = all_cli
        out["cli_total_argument_count"] = len(all_cli)

    # 3d. Defense-impairment registry key deletions & split VSS command (`ShellExecuteW` / `GetWindowsDirectoryW` cluster)
    deleted_reg_keys: list[str] = []
    for off, _api in _find_iat_call_offsets(("ShellExecuteW", "ShellExecuteA", "RegDeleteKeyExW", "RegDeleteKeyW")):
        win_start = max(0, off - 256)
        insns = list(md.disasm(text_bytes[win_start : min(len(text_bytes), off + 32)], text_va + win_start))
        local_keys: list[str] = []
        vss_exe_part: str | None = None
        vss_arg_part: str | None = None
        for ins in insns:
            if ins.mnemonic in ("push", "mov") and "0x" in ins.op_str:
                for hm in re.findall(r"0x[0-9a-f]+", ins.op_str):
                    s = _read_pe_string_va(pe, data, int(hm, 16))
                    if not s:
                        continue
                    if (
                        s.startswith(("SOFTWARE\\", "SYSTEM\\", "Software\\", "System\\"))
                        and ("Raccine" in s or "Image File Execution Options\\" in s or "Windows Defender" in s)
                    ):
                        if s not in local_keys:
                            local_keys.append(s)
                    if "vssadmin.exe" in s.lower():
                        vss_exe_part = "vssadmin.exe"
                    elif "delete shadows" in s.lower():
                        vss_arg_part = s.strip()
        if len(local_keys) > len(deleted_reg_keys):
            deleted_reg_keys = local_keys
        if vss_exe_part and vss_arg_part:
            combined_vss = f"{vss_exe_part} {vss_arg_part}"
            if combined_vss not in recovery_cmds:
                recovery_cmds.insert(0, combined_vss)

    def _align_x86_window_start(off: int, max_back: int) -> int:
        lo = max(0, off - max_back)
        # Prefer `push ebp; mov ebp, esp` (`55 8b ec`) or post-`int3`/`ret` boundary for exact x86 alignment
        p_pro = text_bytes.rfind(b"\x55\x8b\xec", lo, off)
        if p_pro != -1:
            return p_pro
        p_cc = text_bytes.rfind(b"\xcc\xcc", lo, off)
        if p_cc != -1:
            p = p_cc + 2
            while p < off and text_bytes[p] == 0xCC:
                p += 1
            return p
        return lo

    # 3e. Custom Heap Allocations (`HeapCreate(flOptions, dwInitialSize, dwMaximumSize)`)
    heap_allocations: list[dict[str, Any]] = []
    for off, _api in _find_iat_call_offsets(("HeapCreate",)):
        win_start = _align_x86_window_start(off, 48)
        insns = list(md.disasm(text_bytes[win_start : off + 6], text_va + win_start))
        pushes: list[int | None] = []
        for ins in insns[:-1]:
            if ins.mnemonic == "push":
                try:
                    pushes.append(int(ins.op_str.strip(), 0))
                except ValueError:
                    pushes.append(None)
        if len(pushes) >= 3:
            fl_opts, init_sz, max_sz = pushes[-1], pushes[-2], pushes[-3]
            if isinstance(init_sz, int) and init_sz > 0:
                heap_allocations.append(
                    {
                        "call_va": hex(text_va + off),
                        "fl_options": fl_opts,
                        "initial_size": init_sz,
                        "initial_size_hex": f"0x{init_sz:X}",
                        "max_size": max_sz,
                    }
                )
    if heap_allocations:
        out["heap_allocations"] = heap_allocations

    # 3f. Token Privilege Escalation Array (`LookupPrivilegeValueW/A`, `T1134`)
    requested_privileges: list[str] = []
    for off, _api in _find_iat_call_offsets(("LookupPrivilegeValueW", "LookupPrivilegeValueA")):
        win_start = _align_x86_window_start(off, 200)
        insns = list(md.disasm(text_bytes[win_start : off + 6], text_va + win_start))
        for ins in insns[:-1]:
            if ins.mnemonic in ("mov", "push") and "0x" in ins.op_str:
                for hm in re.findall(r"0x[0-9a-f]+", ins.op_str):
                    s = _read_pe_string_va(pe, data, int(hm, 16))
                    if s and re.fullmatch(r"Se[A-Za-z0-9]+Privilege", s) and s not in requested_privileges:
                        requested_privileges.append(s)
    if requested_privileges:
        out["requested_privileges"] = requested_privileges
        out["last_requested_privilege"] = requested_privileges[-1]

    # 3g. Single-Instance Mutex (`CreateMutexW/A`, `T1480`)
    created_mutexes: list[str] = []
    for off, _api in _find_iat_call_offsets(("CreateMutexW", "CreateMutexA")):
        win_start = _align_x86_window_start(off, 48)
        insns = list(md.disasm(text_bytes[win_start : off + 6], text_va + win_start))
        for ins in insns[:-1]:
            if ins.mnemonic == "push" and ins.op_str.startswith("0x"):
                try:
                    s = _read_pe_string_va(pe, data, int(ins.op_str, 16))
                    if s and len(s) >= 3 and s not in created_mutexes:
                        created_mutexes.append(s)
                except ValueError:
                    pass
    if created_mutexes:
        out["created_mutexes"] = created_mutexes

    # 3h. Recycle Bin Purging (`SHEmptyRecycleBinW/A`, `T1485`)
    empty_recycle_bin: list[dict[str, Any]] = []
    for off, _api in _find_iat_call_offsets(("SHEmptyRecycleBinW", "SHEmptyRecycleBinA")):
        win_start = _align_x86_window_start(off, 40)
        insns = list(md.disasm(text_bytes[win_start : off + 6], text_va + win_start))
        pushes_rb: list[int | None] = []
        for ins in insns[:-1]:
            if ins.mnemonic == "push":
                try:
                    pushes_rb.append(int(ins.op_str.strip(), 0))
                except ValueError:
                    pushes_rb.append(None)
        if len(pushes_rb) >= 3 and isinstance(pushes_rb[-3], int):
            empty_recycle_bin.append(
                {
                    "call_va": hex(text_va + off),
                    "dw_flags": pushes_rb[-3],
                }
            )
    if empty_recycle_bin:
        out["empty_recycle_bin"] = empty_recycle_bin

    # 3i. WMI Shadow-Copy Deletion Formats & Self-Delete Ping Commands (`wsprintfW/A`)
    self_delete_commands: list[dict[str, Any]] = []
    for off, _api in _find_iat_call_offsets(("wsprintfW", "wsprintfA")):
        win_start = max(0, off - 48)
        insns = list(md.disasm(text_bytes[win_start : off + 6], text_va + win_start))
        for ins in insns[:-1]:
            if ins.mnemonic == "push" and ins.op_str.startswith("0x"):
                try:
                    s = _read_pe_string_va(pe, data, int(ins.op_str, 16))
                except ValueError:
                    continue
                if not s:
                    continue
                if "win32_shadowcopy" in s.lower() and s not in wmi_shadow_formats:
                    wmi_shadow_formats.append(s)
                if "ping " in s.lower() and ("del " in s.lower() or "&" in s):
                    m_ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", s)
                    entry_sd = {
                        "call_va": hex(text_va + off),
                        "command": s,
                        "ip": m_ip.group(1) if m_ip else None,
                    }
                    if entry_sd not in self_delete_commands:
                        self_delete_commands.append(entry_sd)
    if wmi_shadow_formats:
        out["wmi_shadow_delete_formats"] = wmi_shadow_formats
    if self_delete_commands:
        out["self_delete_commands"] = self_delete_commands

    if deleted_reg_keys:
        out["deleted_registry_keys"] = deleted_reg_keys
        out["deleted_registry_key_count"] = len(deleted_reg_keys)
    if recovery_cmds:
        out["recovery_inhibition_commands"] = recovery_cmds

    return out


def analyze_pe_ransomware_and_dropper(
    data: bytes,
    filename: str = "sample.exe",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Extract embedded ransomware JSON config, registry modifications, and dropper download URLs."""
    if not data or len(data) < 64 or data[:2] != b"MZ":
        return None, [], {"urls": [], "domains": [], "ips": []}

    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    txt_ascii = data.decode("latin1", errors="ignore")
    txt_utf16 = data.decode("utf-16le", errors="ignore") if len(data) <= 8 * 1024 * 1024 else ""

    # 1. Hardcoded payload download URLs (`.exe`, `.dll`, `.ps1`, etc.)
    payload_download_urls: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for src_txt in (txt_ascii, txt_utf16):
        if not src_txt:
            continue
        for m in PAYLOAD_URL_RE.finditer(src_txt):
            u = m.group(0).rstrip("'\",;.)]>")
            if u in seen_urls:
                continue
            parsed = urlparse(u)
            host = (parsed.hostname or "").strip().lower()
            if not host or host in _BENIGN_URL_HOSTS:
                continue
            seen_urls.add(u)
            is_ip = _is_direct_ip(host)
            payload_name = parsed.path.rsplit("/", 1)[-1]
            payload_download_urls.append(
                {
                    "url": u,
                    "host": host,
                    "is_direct_ip": is_ip,
                    "filename": payload_name,
                }
            )
            if u not in iocs["urls"]:
                iocs["urls"].append(u)
            if is_ip and host not in iocs["ips"]:
                iocs["ips"].append(host)
            elif not is_ip and "." in host and host not in iocs["domains"]:
                iocs["domains"].append(host)

    # 2. Embedded `reg add` commands
    registry_modifications: list[dict[str, Any]] = []
    seen_reg: set[tuple[str, str | None]] = set()
    for src_txt in (txt_ascii, txt_utf16):
        if not src_txt:
            continue
        for m in REG_ADD_RE.finditer(src_txt):
            key = m.group(1).strip()
            tail = m.group(2)
            # Truncate tail at first non-printable or obvious Rust string concatenation boundary
            tail_clean = re.split(r"[\x00-\x08\x0b-\x1f]|(?:enum_|locker::)", tail)[0].strip()
            m_v = re.search(r"/v\s+([^\s/\"']+)", tail_clean, re.IGNORECASE)
            m_d = re.search(r"/d\s+([^\s/\"']+)", tail_clean, re.IGNORECASE)
            m_t = re.search(r"/t\s+([A-Z_]+)", tail_clean, re.IGNORECASE)
            val_name = m_v.group(1) if m_v else None
            if (key, val_name) in seen_reg:
                continue
            seen_reg.add((key, val_name))
            registry_modifications.append(
                {
                    "registry_key": key,
                    "value_name": val_name,
                    "value_data": m_d.group(1) if m_d else None,
                    "value_type": m_t.group(1) if m_t else None,
                    "command": f"reg add {key} {tail_clean}".strip(),
                }
            )

    # 2b. Embedded SCHTASKS.exe persistence commands & threat-actor Telegram contacts
    scheduled_tasks: list[dict[str, Any]] = []
    seen_tasks: set[tuple[str, str | None]] = set()
    threat_actor_telegram_handles: list[str] = []
    for src_txt in (txt_ascii, txt_utf16):
        if not src_txt:
            continue
        for m in SCHTASKS_RE.finditer(src_txt):
            action = m.group(1)
            args_str = re.split(r"[\x00-\x08\x0b-\x1f]", m.group(2))[0].strip()
            m_tn = re.search(r'/TN\s+"([^"]+)"|/TN\s+([^\s/]+)', args_str, re.IGNORECASE)
            tn = (m_tn.group(1) or m_tn.group(2)).strip() if m_tn else None
            if (action.lower(), tn) in seen_tasks:
                continue
            seen_tasks.add((action.lower(), tn))
            scheduled_tasks.append(
                {
                    "action": action,
                    "task_name": tn,
                    "command": f"SCHTASKS.exe /{action} {args_str}".strip(),
                }
            )
        for mtg in TG_CONTACT_RE.finditer(src_txt):
            h = mtg.group(1)
            if h not in threat_actor_telegram_handles:
                threat_actor_telegram_handles.append(h)

    # 3. Embedded Ransomware JSON Configuration (BlackCat/ALPHV, etc.)
    ransom_cfg = _extract_embedded_ransomware_json(data)
    embedded_credentials: list[dict[str, str]] = []
    kill_services: list[str] = []
    kill_processes: list[str] = []
    inferred_family: str | None = None
    cipher_mode: str | None = None
    note_file_name: str | None = None

    if ransom_cfg:
        raw_creds = ransom_cfg.get("credentials")
        if isinstance(raw_creds, list):
            for entry in raw_creds:
                if isinstance(entry, list) and len(entry) >= 2:
                    embedded_credentials.append({"account": str(entry[0]), "password": str(entry[1])})
                elif isinstance(entry, dict):
                    acct = str(entry.get("username") or entry.get("user") or entry.get("account") or "")
                    pwd = str(entry.get("password") or entry.get("pass") or "")
                    if acct or pwd:
                        embedded_credentials.append({"account": acct, "password": pwd})

        if isinstance(ransom_cfg.get("kill_services"), list):
            kill_services = [str(x) for x in ransom_cfg["kill_services"][:40]]
        if isinstance(ransom_cfg.get("kill_processes"), list):
            kill_processes = [str(x) for x in ransom_cfg["kill_processes"][:40]]
        if isinstance(ransom_cfg.get("default_file_cipher"), str):
            cipher_mode = ransom_cfg["default_file_cipher"]
        if isinstance(ransom_cfg.get("note_file_name"), str):
            note_file_name = ransom_cfg["note_file_name"]

        if (
            "default_file_cipher" in ransom_cfg
            or "default_file_mode" in ransom_cfg
            or b"locker::core::" in data
            or (b"rustc" in data and b"MaxMpxCt" in data)
        ):
            inferred_family = "BlackCat / ALPHV"

    # 4. Native PE32 ransomware behavioral disassembly (DLL loads, IFEO/Raccine deletions,
    #    vssadmin/bcdedit recovery inhibition, process kill-list, CLI args, Tor/email contacts)
    native_rw = _analyze_native_pe_ransomware_behaviors(data)
    for dom in native_rw.get("tor_onion_domains", []):
        if dom not in iocs["domains"]:
            iocs["domains"].append(dom)

    has_signal = bool(
        payload_download_urls
        or registry_modifications
        or ransom_cfg
        or scheduled_tasks
        or threat_actor_telegram_handles
        or native_rw.get("recovery_inhibition_commands")
        or native_rw.get("deleted_registry_keys")
        or native_rw.get("terminated_processes")
        or native_rw.get("tor_onion_domains")
    )
    if not has_signal:
        return None, [], iocs

    if native_rw.get("recovery_inhibition_commands"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Ransomware System Recovery Inhibition ({len(native_rw['recovery_inhibition_commands'])} command(s))",
                "description": (
                    f"Executes recovery-inhibition commands: {native_rw['recovery_inhibition_commands'][:5]}."
                ),
                "mitre_tactic": "Impact",
                "mitre_technique": "T1490",
                "score_weight": 80,
                "source": "static",
                "evidence": {"recovery_inhibition_commands": native_rw["recovery_inhibition_commands"]},
            }
        )

    if native_rw.get("deleted_registry_keys"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Anti-Ransomware / IFEO Registry Key Deletion ({native_rw['deleted_registry_key_count']} keys)",
                "description": (
                    f"Deletes {native_rw['deleted_registry_key_count']} defense/IFEO registry keys "
                    f"(sample: {native_rw['deleted_registry_keys'][:3]})."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562.001",
                "score_weight": 70,
                "source": "static",
                "evidence": {"deleted_registry_keys": native_rw["deleted_registry_keys"]},
            }
        )

    if native_rw.get("terminated_processes"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Database/Backup Process Termination Kill-List ({native_rw['terminated_process_count']} processes)",
                "description": (
                    f"Terminates {native_rw['terminated_process_count']} running processes via "
                    f"`CreateToolhelp32Snapshot`/`TerminateProcess`: {native_rw['terminated_processes'][:8]}."
                ),
                "mitre_tactic": "Impact",
                "mitre_technique": "T1489",
                "score_weight": 65,
                "source": "static",
                "evidence": {"terminated_processes": native_rw["terminated_processes"]},
            }
        )

    if scheduled_tasks:
        created = [t["task_name"] for t in scheduled_tasks if t["action"].lower() == "create" and t.get("task_name")]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"Scheduled Task Persistence via SCHTASKS.exe ({', '.join(created) or len(scheduled_tasks)})",
                "description": f"Embedded SCHTASKS commands: {[t['command'] for t in scheduled_tasks[:4]]}.",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1053.005",
                "score_weight": 75,
                "source": "static",
                "evidence": {"scheduled_tasks": scheduled_tasks[:10]},
            }
        )

    if payload_download_urls:
        first_dl = payload_download_urls[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f"PE Dropper Hardcoded Payload URL ({first_dl['url']})",
                "description": (
                    f"PE embeds direct payload download URL(s): {[d['url'] for d in payload_download_urls[:5]]}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 75 if first_dl["is_direct_ip"] else 60,
                "source": "static",
                "evidence": {"payload_download_urls": payload_download_urls[:10]},
            }
        )

    if ransom_cfg:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Embedded Ransomware Configuration Extracted ({inferred_family or 'Generic Ransomware'}, {len(embedded_credentials)} credential(s))",
                "description": (
                    f"Extracted embedded JSON config: cipher={cipher_mode}, credentials={len(embedded_credentials)}, "
                    f"kill_services={len(kill_services)}, kill_processes={len(kill_processes)}."
                ),
                "mitre_tactic": "Impact",
                "mitre_technique": "T1486",
                "score_weight": 95,
                "source": "static",
                "evidence": {
                    "family": inferred_family,
                    "cipher": cipher_mode,
                    "credentials": embedded_credentials[:10],
                    "kill_services": kill_services[:15],
                    "kill_processes": kill_processes[:15],
                },
            }
        )

    if registry_modifications:
        first_reg = registry_modifications[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Embedded Registry Modification Command ({first_reg['registry_key']})",
                "description": f"Modifies Windows registry via `{first_reg['command']}`.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1112",
                "score_weight": 65,
                "source": "static",
                "evidence": {"registry_modifications": registry_modifications[:10]},
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "inferred_family": inferred_family,
        "payload_download_urls": payload_download_urls,
        "registry_modifications": registry_modifications,
        "scheduled_tasks": scheduled_tasks,
        "threat_actor_telegram_handles": threat_actor_telegram_handles,
        "has_embedded_ransomware_config": bool(ransom_cfg),
        "cipher_mode": cipher_mode,
        "note_file_name": note_file_name,
        "embedded_credentials": embedded_credentials,
        "kill_services": kill_services,
        "kill_processes": kill_processes or native_rw.get("terminated_processes", []),
        **native_rw,
    }
    return meta, indicators, iocs
