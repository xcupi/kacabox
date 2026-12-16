r"""KacaBox Deep .NET RAT Behavioral, Persistence, Defense-Impairment & Constant Analyzer.

Purely static ECMA-335 metadata & CIL bytecode analyzer using `dnfile` (NEVER executes samples).
Designed for real-world SOC analysis of full-featured .NET Remote Access Trojans
(OctoRAT, AsyncRAT, QuasarRAT, DCRat, VenomRAT, Orcus, LimeRAT, etc.):

1. ECMA-335 `Constant` table decoding (`I4`, `U4`, `I8`, `R4`, `R8`, `STRING`):
   extracts compile-time constants (e.g., `MAX_CONSECUTIVE_ERRORS`, retry limits).
2. `.cctor` numeric & `SemaphoreSlim` field initializer tracking:
   extracts static tuning parameters (`targetFPS`, `networkSemaphore`, etc.).
3. GUID / single-instance Mutex extraction (`Mutex::.ctor` / `Main`).
4. Scheduled Task persistence (`schtasks.exe` `/create /tn ... /sc ... /mo ...`) -> `T1053.005`.
5. Defense impairment detection:
   - UAC disabling (`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` + `EnableLUA`) -> `T1562.001`
   - Windows Firewall disabling (`netsh` `advfirewall set allprofiles state off`) -> `T1562.004`
   - Self-hiding / melt file attribute bitmask decoding (`File.SetAttributes` `Hidden | System`) -> `T1564.001`
6. Config resource delimiter & melt-flag index parsing (`GetConfig` + `Split`).
7. C2 protocol telemetry: health-check timeout ms, debug log filename, client-info & keylogger
   packet types, clipboard monitor relay object, wallet grabber & archive filename, browser
   extractor class & default browser target, and disruption loop caps/delays.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from app.services.analyzers.dotnet_stealer_il import _extract_il_fields, _extract_il_ops, _get_cil_body

GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")

_FILE_ATTR_FLAGS: list[tuple[int, str]] = [
    (0x0001, "ReadOnly"),
    (0x0002, "Hidden"),
    (0x0004, "System"),
    (0x0020, "Archive"),
    (0x0100, "Temporary"),
]


def decode_dotnet_file_attributes(mask: int) -> str:
    """Decode System.IO.FileAttributes bitmask (e.g. `6` -> `'Hidden | System'`)."""
    names = [name for bit, name in _FILE_ATTR_FLAGS if mask & bit]
    return " | ".join(names) if names else str(mask)


def _decode_constant_value(ctype: int, raw: bytes) -> Any:
    try:
        if ctype == 0x02 and len(raw) >= 1:  # BOOLEAN
            return bool(raw[0])
        if ctype == 0x03 and len(raw) >= 2:  # CHAR
            return chr(struct.unpack_from("<H", raw, 0)[0])
        if ctype == 0x08 and len(raw) >= 4:  # I4
            return struct.unpack_from("<i", raw, 0)[0]
        if ctype == 0x09 and len(raw) >= 4:  # U4
            return struct.unpack_from("<I", raw, 0)[0]
        if ctype == 0x0A and len(raw) >= 8:  # I8
            return struct.unpack_from("<q", raw, 0)[0]
        if ctype == 0x0C and len(raw) >= 4:  # R4
            return round(struct.unpack_from("<f", raw, 0)[0], 4)
        if ctype == 0x0D and len(raw) >= 8:  # R8
            return round(struct.unpack_from("<d", raw, 0)[0], 4)
        if ctype == 0x0E:  # STRING (UTF-16LE)
            return raw.decode("utf-16le", errors="ignore")
    except Exception:
        pass
    return None


def _walk_il_events(
    il: bytes,
    us_heap: Any,
    mdef_names: dict[int, str],
    mref_names: dict[int, str],
    fdef_names: dict[int, str],
) -> list[tuple[str, Any]]:
    """Produce ordered lightweight CIL events: ('str', s), ('int', v), ('float', v), ('call', nm), ('stsfld', fn), ('ldsfld', fn)."""
    events: list[tuple[str, Any]] = []
    i, n = 0, len(il)
    while i < n:
        op = il[i]
        if 0x16 <= op <= 0x1E:  # ldc.i4.0 .. ldc.i4.8
            events.append(("int", op - 0x16))
            i += 1
        elif op == 0x15:  # ldc.i4.m1
            events.append(("int", -1))
            i += 1
        elif op == 0x1F and i + 2 <= n:  # ldc.i4.s
            events.append(("int", struct.unpack_from("<b", il, i + 1)[0]))
            i += 2
        elif op == 0x20 and i + 5 <= n:  # ldc.i4
            events.append(("int", struct.unpack_from("<i", il, i + 1)[0]))
            i += 5
        elif op == 0x23 and i + 9 <= n:  # ldc.r8
            events.append(("float", struct.unpack_from("<d", il, i + 1)[0]))
            i += 9
        elif op == 0x72 and i + 5 <= n:  # ldstr
            tok = struct.unpack_from("<I", il, i + 1)[0]
            if (tok >> 24) == 0x70 and us_heap is not None:
                try:
                    entry = us_heap.get(tok & 0x00FFFFFF)
                    if entry is not None and entry.value is not None:
                        events.append(("str", str(entry.value)))
                except Exception:
                    pass
                i += 5
                continue
            i += 1
        elif op in (0x28, 0x6F, 0x73) and i + 5 <= n:  # call / callvirt / newobj
            tok = struct.unpack_from("<I", il, i + 1)[0]
            nm = mdef_names.get(tok) or mref_names.get(tok)
            if nm:
                events.append(("call", nm))
                i += 5
                continue
            i += 1
        elif op == 0x80 and i + 5 <= n:  # stsfld
            tok = struct.unpack_from("<I", il, i + 1)[0]
            fn = fdef_names.get(tok)
            if fn:
                events.append(("stsfld", fn))
                i += 5
                continue
            i += 1
        elif op == 0x7E and i + 5 <= n:  # ldsfld
            tok = struct.unpack_from("<I", il, i + 1)[0]
            fn = fdef_names.get(tok)
            if fn:
                events.append(("ldsfld", fn))
                i += 5
                continue
            i += 1
        elif op in (0x7B, 0x7C, 0x7D, 0x7F) and i + 5 <= n:
            i += 5
        else:
            i += 1
    return events


def analyze_dotnet_rat_deep(
    data: bytes,
    filename: str = "sample.exe",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Deep static CIL analysis for full-featured .NET RATs (constants, defense impairment, persistence, telemetry)."""
    try:
        import dnfile
    except Exception:
        return None, [], {"urls": [], "domains": [], "ips": []}

    try:
        pe = dnfile.dnPE(data=data)
        if not pe.net or not pe.net.mdtables or not pe.net.mdtables.TypeDef or not pe.net.mdtables.MethodDef:
            return None, [], {"urls": [], "domains": [], "ips": []}
    except Exception:
        return None, [], {"urls": [], "domains": [], "ips": []}

    md = pe.net.mdtables
    us = pe.net.user_strings

    mdef_names: dict[int, str] = {}
    mdef_owners: dict[int, str] = {}
    fdef_names: dict[int, str] = {}
    type_names: list[str] = []

    for td in md.TypeDef.rows:
        tname = f"{td.TypeNamespace}.{td.TypeName}".lstrip(".")
        type_names.append(tname)
        for mref in td.MethodList or []:
            mdef_names[0x06000000 | mref.row_index] = f"{tname}::{mref.row.Name}"
            mdef_owners[mref.row_index] = tname
        for fref in td.FieldList or []:
            fdef_names[0x04000000 | fref.row_index] = f"{tname}::{fref.row.Name}"

    mref_names: dict[int, str] = {}
    if md.MemberRef:
        for ri, r in enumerate(md.MemberRef.rows, 1):
            mref_names[0x0A000000 | ri] = str(r.Name)

    # 1. Decode ECMA-335 Constant table
    constants: dict[str, Any] = {}
    if md.Constant:
        for r in md.Constant.rows:
            parent_name = str(r.Parent.row.Name) if (r.Parent and r.Parent.row and r.Parent.row.Name) else ""
            raw_val = r.Value.value if (r.Value and isinstance(r.Value.value, (bytes, bytearray))) else b""
            if parent_name and raw_val:
                val = _decode_constant_value(int(r.Type), bytes(raw_val))
                if val is not None:
                    constants[parent_name] = val

    static_numeric_fields: dict[str, Any] = {}
    mutexes: list[str] = []
    schtasks_persistence: dict[str, Any] | None = None
    self_delete_attributes: str | None = None
    disable_uac_registry_key: str | None = None
    disable_firewall_args: str | None = None
    config_separator: str | None = None
    melt_config_index: int | None = None
    health_check_timeout_ms: int | None = None
    debug_log_file: str | None = None
    client_info_packet_type: str | None = None
    keylogger_packet_type: str | None = None
    wallet_grabber_class: str | None = None
    wallet_archive_filename: str | None = None
    browser_extractor_class: str | None = None
    default_browser_history: str | None = None
    spam_disk_max_count: int | None = None
    spam_disk_delay_ms: int | None = None
    clipboard_monitor_arg: str | None = None
    packet_commands: list[str] = []

    for mi, r in enumerate(md.MethodDef.rows, 1):
        owner = mdef_owners.get(mi, "")
        mname = str(r.Name or "")
        owner_low = owner.lower()
        mname_low = mname.lower()
        il = _get_cil_body(pe, data, r.Rva)
        if not il:
            continue
        strs, calls = _extract_il_ops(il, us, mdef_names, mref_names)
        events = _walk_il_events(il, us, mdef_names, mref_names, fdef_names)

        # 2. `.cctor` numeric & SemaphoreSlim initializers
        if mname == ".cctor" and ("program" in owner_low or "client" in owner_low or "config" in owner_low):
            for idx, (ek, ev) in enumerate(events):
                if ek == "stsfld":
                    short_fn = ev.split("::", 1)[-1]
                    # Direct numeric assignment: `ldc.i4 <val>; stsfld <field>`
                    if idx >= 1 and events[idx - 1][0] in ("int", "float"):
                        static_numeric_fields[short_fn] = events[idx - 1][1]
                    # SemaphoreSlim(initial, max): `ldc.i4 <n>; ldc.i4 <m>; newobj .ctor; stsfld <field>`
                    elif (
                        idx >= 3
                        and events[idx - 1] == ("call", ".ctor")
                        and events[idx - 2][0] == "int"
                        and events[idx - 3][0] == "int"
                        and "semaphore" in short_fn.lower()
                    ):
                        static_numeric_fields[short_fn] = events[idx - 2][1]

        # 3. Mutex names & Main-invoked browser extractor class
        if mname_low == "main":
            for s in strs:
                if GUID_RE.search(s) or ("mutex" in s.lower() and len(s) >= 8):
                    if s not in mutexes:
                        mutexes.append(s)
            for c in calls:
                if "::" in c:
                    cls = c.split("::", 1)[0]
                    if "browser" in cls.lower() and ("extract" in cls.lower() or "steal" in cls.lower()):
                        browser_extractor_class = cls.split(".")[0] if "browser" in cls.split(".")[0].lower() else cls.rsplit(".", 1)[-1]

        # 4. Scheduled task persistence (`AddToStartup` / `schtasks.exe`)
        if "schtasks.exe" in [s.lower() for s in strs] and any("/create" in s.lower() for s in strs):
            task_name: str | None = None
            interval_min: int | None = None
            joined = " ".join(strs)
            m_mo = re.search(r"/sc\s+minute\s+/mo\s+(\d+)", joined, re.IGNORECASE)
            if m_mo:
                interval_min = int(m_mo.group(1))
            for s in strs:
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{3,40}", s) and s.lower() not in ("schtasks.exe", "runas"):
                    task_name = s
                    break
            if task_name or interval_min is not None:
                schtasks_persistence = {
                    "method": mname,
                    "task_name": task_name,
                    "interval_minutes": interval_min,
                }

        # 5. Config resource split separator & melt index (`Initialize`)
        if any("GetConfig" in c for c in calls) and "Split" in calls:
            for idx, (ek, ev) in enumerate(events):
                if ek == "call" and ev == "Split":
                    for back in range(max(0, idx - 6), idx):
                        if events[back][0] == "int" and 32 <= events[back][1] < 127:
                            ch = chr(events[back][1])
                            if ch in ("|", ";", ",", ":", "^", "~", "#"):
                                config_separator = ch
                                break
                if ek == "stsfld" and "melt" in ev.lower():
                    for back in range(idx - 1, max(-1, idx - 12), -1):
                        if events[back][0] == "int" and 0 <= events[back][1] <= 20:
                            melt_config_index = events[back][1]
                            break
            for c in calls:
                if "Wallet" in c and c.endswith("::.ctor"):
                    wallet_grabber_class = c.split("::", 1)[0].rsplit(".", 1)[-1]

        # 6. SelfDelete `File.SetAttributes(path, Hidden | System)`
        if "SetAttributes" in calls and ("selfdelete" in mname_low or "melt" in mname_low or "hide" in mname_low):
            for idx, (ek, ev) in enumerate(events):
                if ek == "call" and ev == "SetAttributes":
                    for back in range(idx - 1, max(-1, idx - 5), -1):
                        if events[back][0] == "int" and events[back][1] > 0:
                            self_delete_attributes = decode_dotnet_file_attributes(events[back][1])
                            break

        # 7. Connection health check timeout (`CheckConnectionHealth`)
        if "get_TotalMilliseconds" in calls and ("health" in mname_low or "timeout" in mname_low or "keepalive" in mname_low):
            for ek, ev in events:
                if ek in ("float", "int") and 1000 <= ev <= 600000:
                    health_check_timeout_ms = int(ev)
                    break

        # 8. Debug log filename (`WriteLog` -> `GetTempPath` + `AppendAllText`, prioritize `Program`)
        if "GetTempPath" in calls and ("AppendAllText" in calls or "WriteAllText" in calls):
            for s in strs:
                if s.lower().endswith((".log", ".txt")) and len(s) > 4 and len(s) <= 64 and " " not in s:
                    if debug_log_file is None or "program" in owner_low:
                        debug_log_file = s
                    break

        # 9. ClientInfo packet type (`SendClientInfo` -> `SendPacket`)
        if ("clientinfo" in mname_low or "sendinfo" in mname_low) and any("SendPacket" in c for c in calls):
            for s in strs:
                if re.fullmatch(r"[a-z][a-z0-9_]{2,20}", s) and s not in ("true", "false"):
                    client_info_packet_type = s
                    break

        # 10. Keylogger packet type (lambda/callback sending keystroke JSON via `SendPacket`)
        if any("SendPacket" in c for c in calls) and any('{"key":' in s for s in strs):
            for s in strs:
                if re.fullmatch(r"[a-z][a-z0-9_]{3,28}", s) and "key" in s:
                    keylogger_packet_type = s
                    break

        # 11. Wallet archive filename (`CreatePackage` + `SendBinaryFile`)
        if any("SendBinaryFile" in c for c in calls) and any("Wallet" in c for c in calls):
            for s in strs:
                if s.lower().endswith(".zip") and len(s) > 4 and len(s) <= 64:
                    wallet_archive_filename = s
                    break

        # 12. HandlePacket & its lambdas (UAC disable, Firewall disable, browser history, spam_disk, clipboard)
        if "handlepacket" in mname_low or "b__51" in mname_low:
            for idx, s in enumerate(strs):
                sl = s.lower()
                if re.fullmatch(r"[a-z]{2,14}_[a-z0-9_]{2,24}", s) and s not in packet_commands:
                    packet_commands.append(s)
                if "policies\\system" in sl:
                    disable_uac_registry_key = s
                if "advfirewall" in sl and "state off" in sl:
                    disable_firewall_args = s
                if sl == "browser" and idx + 1 < len(strs) and strs[idx + 1].lower() in ("chrome", "edge", "firefox", "brave", "opera"):
                    if default_browser_history is None:
                        default_browser_history = strs[idx + 1]
            # ClipboardMonitor::Start relay argument type
            for idx, (ek, ev) in enumerate(events):
                if ek == "call" and "ClipboardMonitor::Start" in ev:
                    for back in range(idx - 1, max(-1, idx - 5), -1):
                        if events[back][0] == "ldsfld":
                            fld_nm = events[back][1].split("::", 1)[-1]
                            if "network" in fld_nm.lower():
                                clipboard_monitor_arg = "Network"
                            else:
                                clipboard_monitor_arg = fld_nm
                            break
            # fun_spam_disk loop delay (`explorer.exe` + `Sleep`)
            if "explorer.exe" in [s.lower() for s in strs] and "Sleep" in calls:
                for idx, (ek, ev) in enumerate(events):
                    if ek == "call" and ev == "Sleep" and idx >= 1 and events[idx - 1][0] == "int":
                        spam_disk_delay_ms = events[idx - 1][1]
                        break
            # fun_spam_disk upper cap (`if (count > N) count = N;` clamp after JSON `count` field)
            if "fun_spam_disk" in strs:
                for idx, (ek, ev) in enumerate(events):
                    if ek == "str" and ev == "count":
                        for fwd in range(idx + 1, min(len(events) - 1, idx + 12)):
                            if (
                                events[fwd][0] == "int"
                                and events[fwd + 1] == events[fwd]
                                and 10 <= events[fwd][1] <= 1000
                            ):
                                spam_disk_max_count = events[fwd][1]
                                break
                        if spam_disk_max_count is not None:
                            break

    # Check if we actually extracted meaningful RAT-specific artifacts
    has_signal = (
        bool(disable_uac_registry_key)
        or bool(disable_firewall_args)
        or bool(schtasks_persistence)
        or bool(self_delete_attributes)
        or len(packet_commands) >= 5
    )
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    family: str | None = None
    if any("octorat" in m.lower() for m in mutexes):
        family = "OctoRAT"

    indicators: list[dict[str, Any]] = []
    if disable_uac_registry_key or disable_firewall_args:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "RAT Disables Windows Security Controls (UAC / Firewall)",
                "description": (
                    f"UAC disable key={disable_uac_registry_key}; Firewall args={disable_firewall_args}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562.004" if disable_firewall_args else "T1562.001",
                "score_weight": 65,
                "source": "static",
                "evidence": {
                    "family": family,
                    "disable_uac_registry_key": disable_uac_registry_key,
                    "disable_firewall_args": disable_firewall_args,
                },
            }
        )

    if schtasks_persistence:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f".NET RAT Scheduled Task Persistence ({schtasks_persistence.get('task_name')})",
                "description": f"Creates recurring scheduled task every {schtasks_persistence.get('interval_minutes')} minute(s).",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1053.005",
                "score_weight": 55,
                "source": "static",
                "evidence": schtasks_persistence,
            }
        )

    if self_delete_attributes:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f".NET RAT Self-Hiding / Melt File Attributes ({self_delete_attributes})",
                "description": f"Sets executable FileAttributes to `{self_delete_attributes}`.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1564.001",
                "score_weight": 35,
                "source": "static",
                "evidence": {"self_delete_attributes": self_delete_attributes, "melt_config_index": melt_config_index},
            }
        )

    meta: dict[str, Any] = {
        "family": family,
        "mutexes": mutexes,
        "constants": constants,
        "static_numeric_fields": static_numeric_fields,
        "schtasks_persistence": schtasks_persistence,
        "self_delete_attributes": self_delete_attributes,
        "disable_uac_registry_key": disable_uac_registry_key,
        "disable_firewall_args": disable_firewall_args,
        "config_separator": config_separator,
        "melt_config_index": melt_config_index,
        "health_check_timeout_ms": health_check_timeout_ms,
        "debug_log_file": debug_log_file,
        "client_info_packet_type": client_info_packet_type,
        "keylogger_packet_type": keylogger_packet_type,
        "wallet_grabber_class": wallet_grabber_class,
        "wallet_archive_filename": wallet_archive_filename,
        "browser_extractor_class": browser_extractor_class,
        "default_browser_history": default_browser_history,
        "spam_disk_max_count": spam_disk_max_count,
        "spam_disk_delay_ms": spam_disk_delay_ms,
        "clipboard_monitor_arg": clipboard_monitor_arg,
        "packet_commands": packet_commands[:60],
    }
    return meta, indicators, {"urls": [], "domains": [], "ips": []}
