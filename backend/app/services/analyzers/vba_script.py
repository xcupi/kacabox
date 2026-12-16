"""KacaBox Static Standalone VBA / VBScript Deobfuscator & Dropper Analyzer.

Purely static analysis (NEVER executes VBScript/VBA):
1. Detects hex-to-ASCII decoder functions (`Chr$(Val("&H" & Mid$(...)))`, `CInt("&H" & ...)`)
   with randomized names, replaces calls with decoded literals, evaluates `Chr()`/`ChrW()`/
   `StrReverse()`, and folds VBA `&` / `+` string concatenations.
2. Resolves simple VBA string variable assignments so indirect arguments to `.Open`,
   `.setRequestHeader`, `.SaveToFile`, `CreateObject`, and `GetObject` resolve cleanly.
3. Extracts structured SOC intelligence:
   - AutoExec routines (`AutoOpen`, `Document_Open`, `Workbook_Open`)
   - COM objects (`MSXML2.ServerXMLHTTP`, `ADODB.Stream`, `WScript.Shell`, etc.)
   - WMI execution monikers (`winmgmts:\\\\.\\root\\cimv2:Win32_Process`, `Win32_ProcessStartup`)
   - HTTP methods, download URLs, spoofed `User-Agent` headers
   - Dropped payload file paths & filenames (`.SaveToFile` targets)
"""

from __future__ import annotations

import ntpath
import re
from typing import Any
from urllib.parse import urlparse


_URL_RE = re.compile(r"https?://[^\s'\"<>\\]{5,240}", re.IGNORECASE)
_DOMAIN_VALID_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_AUTOEXEC_RE = re.compile(
    r"\b(?:Sub|Function)\s+(Document_Open|AutoOpen|Auto_Open|Workbook_Open|Document_Close|AutoClose|AutoExec)\s*\(",
    re.IGNORECASE,
)
_HIVE_HEX_MAP: dict[int, str] = {
    0x80000000: "HKCR",
    0x80000001: "HKCU",
    0x80000002: "HKLM",
    0x80000003: "HKU",
    0x80000005: "HKCC",
}
_PROC_BLOCK_RE = re.compile(
    r"(?is)\b(Sub|Function)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?(.*?)\bEnd\s+\1\b"
)


def _split_vba_args(arg_str: str) -> list[str]:
    """Split comma-separated VBA arguments respecting double-quoted strings."""
    args: list[str] = []
    cur: list[str] = []
    in_q = False
    i = 0
    while i < len(arg_str):
        ch = arg_str[i]
        if ch == '"':
            if in_q and i + 1 < len(arg_str) and arg_str[i + 1] == '"':
                cur.append('""')
                i += 2
                continue
            in_q = not in_q
            cur.append(ch)
        elif ch == "," and not in_q:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur or args:
        args.append("".join(cur).strip())
    return args


def _analyze_vba_procedures(deobf: str, global_env: dict[str, str]) -> dict[str, Any]:
    """Extract per-procedure WMI queries, StdRegProv tampering, multipart exfil, Shell & Office COM ops."""
    procedures: list[dict[str, Any]] = []
    wmi_queries: list[dict[str, Any]] = []
    exfil_uploads: list[dict[str, Any]] = []
    registry_modifications: list[dict[str, Any]] = []
    shell_namespace_ops: list[dict[str, Any]] = []
    office_com_collections: list[dict[str, Any]] = []

    for m in _PROC_BLOCK_RE.finditer(deobf):
        kind, pname, body = m.group(1), m.group(2), m.group(3)
        local_env = dict(global_env)
        local_env.update(_extract_vba_string_env(body))
        hive_consts: dict[str, str] = {}
        for cm in re.finditer(r"(?i)\b(?:Const\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*&H([0-9A-Fa-f]{8})\b", body):
            hv = _HIVE_HEX_MAP.get(int(cm.group(2), 16))
            if hv:
                hive_consts[cm.group(1).lower()] = hv

        # Determine active WMI namespace(s) in this procedure
        ns_list = [
            _resolve_vba_expr(gm.group(1), local_env).strip('" ')
            for gm in re.finditer(r"(?i)\bGetObject\s*\(\s*([^)]+)\)", body)
        ]
        active_ns = ns_list[0] if ns_list else None

        proc_wmi_classes: list[str] = []
        # 1a. WMI `.InstancesOf("ClassName")`
        for wm in re.finditer(r'(?i)\.InstancesOf\s*\(\s*([^)]+)\)', body):
            cls = _resolve_vba_expr(wm.group(1), local_env).strip('" ')
            if cls and cls not in proc_wmi_classes:
                proc_wmi_classes.append(cls)
                wmi_queries.append(
                    {
                        "procedure": pname,
                        "method": "InstancesOf",
                        "wmi_class": cls,
                        "namespace": active_ns,
                    }
                )
        # 1b. WMI `.ExecQuery("Select ... from ClassName")`
        for wm in re.finditer(r'(?i)\.ExecQuery\s*\(\s*([^)]+)\)', body):
            q = _resolve_vba_expr(wm.group(1), local_env).strip('" ')
            fm = re.search(r"(?i)\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)", q)
            if fm:
                cls = fm.group(1)
                if cls not in proc_wmi_classes:
                    proc_wmi_classes.append(cls)
                wmi_queries.append(
                    {
                        "procedure": pname,
                        "method": "ExecQuery",
                        "wmi_class": cls,
                        "query": q,
                        "namespace": active_ns,
                    }
                )

        # 2. Labeled telemetry/info fields collected inside WMI recon procedures (`"ComputerName: " & .Caption`)
        collected_info_labels: list[str] = []
        if proc_wmi_classes:
            for lm in re.finditer(r'"([A-Za-z][A-Za-z0-9 _-]{1,32}):\s*"\s*&', body):
                lbl = lm.group(1).strip()
                if lbl and lbl not in collected_info_labels:
                    collected_info_labels.append(lbl)

        # 3. Multipart / form-data HTTP exfiltration filenames (`filename=""Info.txt""` or `filename="Info.txt"`)
        proc_exfil_files: list[str] = []
        for em in re.finditer(
            r'(?i)Content-Disposition\s*:\s*form-data\s*;[^\r\n]*?filename\s*=\s*"+([^"\r\n;]+)"+',
            body,
        ):
            fn = em.group(1).strip()
            if fn and fn not in proc_exfil_files:
                proc_exfil_files.append(fn)
                nm_m = re.search(r'(?i)name\s*=\s*"+([^"\r\n;]+)"+', em.group(0))
                exfil_uploads.append(
                    {
                        "procedure": pname,
                        "filename": fn,
                        "field_name": nm_m.group(1).strip() if nm_m else None,
                    }
                )

        # 4. Registry modifications via WMI StdRegProv (`.SetStringValue` / `.SetDwordValue` / `.SetExpandedStringValue`)
        proc_reg_mods: list[dict[str, Any]] = []
        for rm in re.finditer(
            r"(?im)\.(SetStringValue|SetDwordValue|SetExpandedStringValue|SetMultiStringValue|SetBinaryValue)\s+([^\r\n]+)",
            body,
        ):
            rmethod = rm.group(1)
            rargs = _split_vba_args(rm.group(2))
            if len(rargs) >= 4:
                raw_hive = rargs[0].strip()
                if raw_hive.lower() in hive_consts:
                    hive = hive_consts[raw_hive.lower()]
                elif raw_hive.lower().startswith("&h"):
                    hive = _HIVE_HEX_MAP.get(int(raw_hive[2:], 16), raw_hive)
                else:
                    hive = raw_hive
                subkey = _resolve_vba_expr(rargs[1], local_env).strip('" ')
                val_name = _resolve_vba_expr(rargs[2], local_env).strip('" ')
                val_data = _resolve_vba_expr(rargs[3], local_env).strip('" ')
                full_path = f"{hive}\\{subkey}\\{val_name}" if (hive and subkey and val_name) else subkey
                entry = {
                    "procedure": pname,
                    "method": rmethod,
                    "hive": hive,
                    "subkey": subkey,
                    "value_name": val_name,
                    "full_path": full_path,
                    "value": val_data,
                }
                proc_reg_mods.append(entry)
                registry_modifications.append(entry)

        # 5. Shell.Application Namespace root directory lookup (`Set osa = CreateObject("Shell.Application").Namespace(...)` -> `osa.Self.Path`)
        proc_shell_ops: list[dict[str, str]] = []
        for sm in re.finditer(
            r'(?i)\bSet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*CreateObject\s*\(\s*"Shell\.Application"\s*\)\.Namespace\s*\(',
            body,
        ):
            ovar = sm.group(1)
            pm = re.search(rf"(?i)\b({re.escape(ovar)}\.Self\.Path)\b", body)
            if pm:
                se = {
                    "procedure": pname,
                    "object_var": ovar,
                    "root_path_expression": pm.group(1),
                }
                proc_shell_ops.append(se)
                shell_namespace_ops.append(se)

        # 6. Office COM document/recent-files harvesting (`Set obWord = CreateObject("Word.Application")` -> `obWord.RecentFiles`)
        proc_office_ops: list[dict[str, str]] = []
        for om in re.finditer(
            r'(?i)\bSet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*CreateObject\s*\(\s*"((?:Word|Excel|PowerPoint|Outlook)\.Application)"\s*\)',
            body,
        ):
            ovar, app_name = om.group(1), om.group(2)
            for cm in re.finditer(
                rf"(?i)\bFor\s+Each\s+[A-Za-z_][A-Za-z0-9_]*\s+In\s+({re.escape(ovar)}\.[A-Za-z_][A-Za-z0-9_.]*)",
                body,
            ):
                oe = {
                    "procedure": pname,
                    "application": app_name,
                    "object_var": ovar,
                    "collection_property": cm.group(1),
                }
                proc_office_ops.append(oe)
                office_com_collections.append(oe)

        procedures.append(
            {
                "kind": kind,
                "name": pname,
                "wmi_classes": proc_wmi_classes,
                "collected_info_labels": collected_info_labels,
                "collected_info_count": len(collected_info_labels),
                "exfil_filenames": proc_exfil_files,
                "registry_modifications": proc_reg_mods,
                "shell_namespace_ops": proc_shell_ops,
                "office_com_collections": proc_office_ops,
            }
        )

    return {
        "procedures": procedures,
        "wmi_queries": wmi_queries,
        "exfil_uploads": exfil_uploads,
        "registry_modifications": registry_modifications,
        "shell_namespace_ops": shell_namespace_ops,
        "office_com_collections": office_com_collections,
    }


def _decode_hex_str(hex_s: str) -> str | None:
    cleaned = re.sub(r"\s+", "", hex_s)
    if len(cleaned) < 2 or len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        return None
    try:
        return bytes.fromhex(cleaned).decode("cp1252", errors="replace")
    except Exception:
        return None


def _vba_quote(s: str) -> str:
    return '"' + s.replace('"', '""') + '"'


def deobfuscate_vba_source(src: str) -> tuple[str, list[str]]:
    """Deobfuscate hex-encoded VBA/VBS calls, Chr()/StrReverse(), and `&` concatenations."""
    # Join VBA line continuations (` _\r\n`)
    code = re.sub(r"[ \t]+_\r?\n", " ", src)

    # 1. Discover all hex-decoder function names (`Function <name>(...) ... Val("&H" & Mid$...)`)
    hex_funcs: list[str] = []
    fn_blocks = re.finditer(
        r"(?is)\bFunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)(.*?)End\s+Function",
        code,
    )
    for m in fn_blocks:
        fname, body = m.group(1), m.group(2)
        if re.search(r'(?i)&H["\']\s*&\s*Mid\$?\s*\(', body) and re.search(r"(?i)ChrW?\$?\s*\(", body):
            if fname not in hex_funcs:
                hex_funcs.append(fname)

    # 2. Replace hex decoder calls `fn("4d53...")` with decoded quoted strings
    if hex_funcs:
        fn_alt = "|".join(re.escape(f) for f in hex_funcs)
        call_re = re.compile(rf'\b(?:{fn_alt})\s*\(\s*"([0-9a-fA-F\s]+)"\s*\)')

        def _repl_hex(m: re.Match[str]) -> str:
            dec = _decode_hex_str(m.group(1))
            return _vba_quote(dec) if dec is not None else m.group(0)

        code = call_re.sub(_repl_hex, code)

    # 3. Replace literal `Chr(N)` / `Chr$(N)` / `ChrW(N)` calls
    def _repl_chr(m: re.Match[str]) -> str:
        val = int(m.group(1))
        if 1 <= val < 65536:
            return _vba_quote(chr(val))
        return m.group(0)

    code = re.sub(r"(?i)\bChrW?\$?\s*\(\s*(\d{1,5})\s*\)", _repl_chr, code)

    # 4. Replace literal `StrReverse("...")`
    code = re.sub(
        r'(?i)\bStrReverse\s*\(\s*"([^"]*)"\s*\)',
        lambda m: _vba_quote(m.group(1)[::-1]),
        code,
    )

    # 5. Fold adjacent string literal concatenations (`"abc" & "def"` -> `"abcdef"`)
    concat_re = re.compile(r'"((?:[^"]|"")*)"\s*[&+]\s*"((?:[^"]|"")*)"')
    for _ in range(30):
        new_code = concat_re.sub(lambda m: '"' + m.group(1) + m.group(2) + '"', code)
        if new_code == code:
            break
        code = new_code

    return code, hex_funcs


def _extract_vba_string_env(deobf_code: str) -> dict[str, str]:
    """Resolve simple VBA string variable assignments (`var = "..."` or `var = x & "..."`)."""
    env: dict[str, str] = {}
    for line in deobf_code.splitlines():
        s = line.strip()
        # Direct string literal assignment
        m = re.match(r'^(?:Let\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"((?:[^"]|"")*)"\s*$', s)
        if m:
            env[m.group(1).lower()] = m.group(2).replace('""', '"')
            continue
        # Assignment combining Environ(...) / variable with literal suffix (`path = Environ("TEMP") & "\foo.exe"`)
        m2 = re.match(r'^(?:Let\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$', s)
        if m2 and "&" in m2.group(2):
            vname = m2.group(1).lower()
            parts = [p.strip() for p in m2.group(2).split("&")]
            resolved_parts: list[str] = []
            for p in parts:
                if p.startswith('"') and p.endswith('"'):
                    resolved_parts.append(p[1:-1].replace('""', '"'))
                elif p.lower() in env:
                    resolved_parts.append(env[p.lower()])
                else:
                    m_env = re.match(r'(?i)Environ\$?\s*\(\s*"([^"]+)"\s*\)', p)
                    if m_env:
                        resolved_parts.append(f"%{m_env.group(1)}%")
                    else:
                        resolved_parts.append(p)
            if any(p.startswith('"') for p in parts):
                env[vname] = "".join(resolved_parts)
    return env


def _resolve_vba_expr(expr: str, env: dict[str, str]) -> str:
    s = expr.strip()
    if s.startswith('"') and s.endswith('"'):
        return s[1:-1].replace('""', '"')
    if s.lower() in env:
        return env[s.lower()]
    if "&" in s:
        out: list[str] = []
        for p in s.split("&"):
            p = p.strip()
            if p.startswith('"') and p.endswith('"'):
                out.append(p[1:-1].replace('""', '"'))
            elif p.lower() in env:
                out.append(env[p.lower()])
            else:
                out.append(p)
        return "".join(out)
    return s


def analyze_vba_script(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze standalone `.vb` / `.vbs` / `.vba` scripts."""
    if not data or len(data) > 5 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}

    raw_src = data.decode("utf-8", errors="ignore")
    if not raw_src.strip():
        return None, [], {"urls": [], "domains": [], "ips": []}

    deobf, hex_funcs = deobfuscate_vba_source(raw_src)
    env = _extract_vba_string_env(deobf)

    def _add(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    autoexec_events = sorted(set(_AUTOEXEC_RE.findall(deobf)))

    com_objects: list[str] = []
    http_objects: list[str] = []
    stream_objects: list[str] = []
    shell_objects: list[str] = []
    for m in re.finditer(r"(?i)\bCreateObject\s*\(\s*([^)]+)\)", deobf):
        val = _resolve_vba_expr(m.group(1), env).strip('" ')
        _add(com_objects, val)
        vl = val.lower()
        if any(k in vl for k in ("xmlhttp", "winhttp", "internetexplorer")):
            _add(http_objects, val)
        elif "adodb.stream" in vl or "filesystemobject" in vl:
            _add(stream_objects, val)
        elif "wscript.shell" in vl or "shell.application" in vl:
            _add(shell_objects, val)

    wmi_objects: list[str] = []
    for m in re.finditer(r"(?i)\bGetObject\s*\(\s*([^)]+)\)", deobf):
        val = _resolve_vba_expr(m.group(1), env).strip('" ')
        _add(wmi_objects, val)

    # HTTP requests & headers (User-Agent)
    http_requests: list[dict[str, str]] = []
    user_agents: list[str] = []
    urls: list[str] = []
    for m in re.finditer(r'(?i)\.Open\s+"(GET|POST|HEAD|PUT)"\s*,\s*([^,\r\n]+)', deobf):
        method = m.group(1).upper()
        url_val = _resolve_vba_expr(m.group(2), env)
        http_requests.append({"method": method, "url": url_val})
        if url_val.lower().startswith(("http://", "https://")) and '"' not in url_val and "&" not in url_val:
            _add(urls, url_val)

    for m in re.finditer(r'(?i)\.setRequestHeader\s+([^,\r\n]+)\s*,\s*([^\r\n]+)', deobf):
        hname = _resolve_vba_expr(m.group(1), env)
        hval = _resolve_vba_expr(m.group(2), env)
        if hname.lower() == "user-agent":
            _add(user_agents, hval)

    # Also collect any URLs anywhere in deobfuscated text or resolved variables
    for blob in [deobf, *env.values()]:
        for u in _URL_RE.findall(blob):
            u_clean = u.rstrip('",;)')
            if '"' not in u_clean and "&" not in u_clean:
                _add(urls, u_clean)

    # Dropped files from `.SaveToFile <target>` and URL/path basenames
    dropped_paths: list[str] = []
    dropped_filenames: list[str] = []
    for m in re.finditer(r"(?i)\.SaveToFile\s+([^,\r\n]+)", deobf):
        target = _resolve_vba_expr(m.group(1), env)
        _add(dropped_paths, target)
        base = ntpath.basename(target.replace("/", "\\"))
        if base and "." in base:
            _add(dropped_filenames, base)

    for u in urls:
        path_part = urlparse(u).path
        leaf = path_part.rsplit("/", 1)[-1]
        if leaf and re.search(r"\.(?:exe|dll|msi|ps1|bat|vbs|hta|scr|zip|bin)$", leaf, re.IGNORECASE):
            _add(dropped_filenames, leaf)

    # Extract valid hostnames only (skip template expressions)
    domains: list[str] = []
    for u in urls:
        h = (urlparse(u).hostname or "").lower()
        if h and _DOMAIN_VALID_RE.match(h) and h not in domains:
            domains.append(h)

    # Deep per-procedure APT recon, StdRegProv tampering, multipart exfil, Shell & Office COM analysis
    proc_info = _analyze_vba_procedures(deobf, env)
    has_sched_task = any("schedule.service" in c.lower() for c in com_objects)

    has_signal = any(
        [
            com_objects,
            wmi_objects,
            urls,
            hex_funcs,
            autoexec_events,
            dropped_paths,
            proc_info["wmi_queries"],
            proc_info["registry_modifications"],
            proc_info["exfil_uploads"],
        ]
    )
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "filename": filename,
        "autoexec_events": autoexec_events,
        "hex_decoder_functions": hex_funcs,
        "com_objects": com_objects,
        "http_objects": http_objects,
        "stream_objects": stream_objects,
        "shell_objects": shell_objects,
        "wmi_objects": wmi_objects,
        "http_requests": http_requests,
        "user_agents": user_agents,
        "urls": urls,
        "domains": domains,
        "dropped_paths": dropped_paths,
        "dropped_filenames": dropped_filenames,
        "scheduled_task_persistence": has_sched_task,
        "procedures": proc_info["procedures"],
        "wmi_queries": proc_info["wmi_queries"],
        "exfil_uploads": proc_info["exfil_uploads"],
        "registry_modifications": proc_info["registry_modifications"],
        "shell_namespace_ops": proc_info["shell_namespace_ops"],
        "office_com_collections": proc_info["office_com_collections"],
    }

    indicators: list[dict[str, Any]] = []
    if hex_funcs:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "VBA Hex-Encoded String Obfuscation",
                "description": f"Decoded hex-string obfuscation across {len(hex_funcs)} helper function(s): {', '.join(hex_funcs)}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 30,
                "source": "static",
            }
        )
    if http_objects or urls:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "VBA/VBS HTTP Payload Downloader",
                "description": (
                    f"Uses {', '.join(http_objects) or 'HTTP'} "
                    f"(UA: {user_agents[0] if user_agents else 'default'}) to download {', '.join(urls[:4])}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 40,
                "source": "static",
            }
        )
    if proc_info["exfil_uploads"]:
        fnames = [u["filename"] for u in proc_info["exfil_uploads"]]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": f"VBS Multipart Form-Data HTTP Exfiltration ({', '.join(fnames[:3])})",
                "description": (
                    f"Procedure(s) {[u['procedure'] for u in proc_info['exfil_uploads']]} exfiltrate "
                    f"collected telemetry via multipart/form-data filename(s): {', '.join(fnames)}."
                ),
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "score_weight": 55,
                "source": "static",
                "evidence": {"exfil_uploads": proc_info["exfil_uploads"]},
            }
        )
    if proc_info["registry_modifications"]:
        rpaths = [r["full_path"] for r in proc_info["registry_modifications"]]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"WMI StdRegProv Registry Tampering ({len(rpaths)} keys)",
                "description": f"Modifies Windows registry values via StdRegProv: {', '.join(rpaths[:3])}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1112",
                "score_weight": 45,
                "source": "static",
                "evidence": {"registry_modifications": proc_info["registry_modifications"]},
            }
        )
    av_queries = [q for q in proc_info["wmi_queries"] if "antivirus" in q["wmi_class"].lower() or "securitycenter" in (q.get("namespace") or "").lower()]
    if av_queries:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Discovery",
                "title": f"Security Software Discovery via WMI ({av_queries[0]['wmi_class']})",
                "description": f"Queries WMI class {av_queries[0]['wmi_class']} in {av_queries[0]['procedure']} to enumerate installed AV products.",
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1518.001",
                "score_weight": 35,
                "source": "static",
                "evidence": {"wmi_queries": av_queries},
            }
        )
    if proc_info["office_com_collections"]:
        oc0 = proc_info["office_com_collections"][0]
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Collection",
                "title": f"Office COM Document History Collection ({oc0['collection_property']})",
                "description": f"Instantiates {oc0['application']} in {oc0['procedure']} to harvest {oc0['collection_property']}.",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1005",
                "score_weight": 35,
                "source": "static",
                "evidence": {"office_com_collections": proc_info["office_com_collections"]},
            }
        )
    if has_sched_task:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": "VBScript Scheduled Task Persistence (Schedule.Service COM)",
                "description": "Instantiates Schedule.Service COM object to register a scheduled task for persistence.",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1053.005",
                "score_weight": 45,
                "source": "static",
            }
        )
    if stream_objects or dropped_paths:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "ADODB.Stream / FileSystem Payload Drop",
                "description": f"Uses {', '.join(stream_objects)} to write payload to {', '.join(dropped_paths[:4])}.",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.005",
                "score_weight": 25,
                "source": "static",
            }
        )
    if wmi_objects:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "WMI Stealth Execution / Reconnaissance (`winmgmts:`)",
                "description": f"Instantiates WMI object(s): {', '.join(wmi_objects[:4])}.",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1047",
                "score_weight": 35,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": urls, "domains": domains, "ips": []}
