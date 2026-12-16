"""KacaBox PDF Actions, Obfuscated JavaScript & PowerShell/WMI Persistence Analyzer.

General-purpose real-world SOC static analyzer for weaponized PDFs (including
malformed PDFs that break strict parsers and optionally password-encrypted PDFs):
1. Structural keyword triage (pdfid-equivalent counts: /OpenAction, /Launch, /AA,
   /JS, /JavaScript, /EmbeddedFile, /XFA, /ObjStm, /Encrypt, /URI, /SubmitForm).
2. Optional decryption via `pypdf` when `/Encrypt` is present.
3. `/OpenAction` and `/Launch` (`/Win` `/F`, `/P`) action extractor with PDF octal
   escape decoding (`\\103` -> `C`).
4. Multi-layer PowerShell static deobfuscator:
   - `-EncodedCommand` / `-Enc` (UTF-16LE and UTF-8/ASCII Base64, plus automatic
     reversed-string detection).
   - Format-string reordering (`"{5}{0}..." -f 'a','b',...`), `[array]::Reverse`,
     and `[Convert]::FromBase64String(...)`.
5. Pure-Python Dean Edwards `eval(function(p,a,c,k,e,d){...})` JavaScript unpacker
   and HTTP exfiltration (`XMLHttpRequest` / `fetch`) telemetry extractor.
6. Behavioral extractors for `Compress-Archive` staging, WMI Event Subscription
   persistence (`wmic` `__EventFilter` / `WITHIN` interval -> decimal hours /
   `CommandLineEventConsumer`), and LOLBin download-and-execute chains.
"""

from __future__ import annotations

import base64
import io
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{6,256}")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

PDF_TRIAGE_KEYWORDS: tuple[str, ...] = (
    "/OpenAction",
    "/Launch",
    "/AA",
    "/JS",
    "/JavaScript",
    "/AcroForm",
    "/EmbeddedFile",
    "/XFA",
    "/ObjStm",
    "/Encrypt",
    "/URI",
    "/SubmitForm",
)

LOLBIN_NAMES: tuple[str, ...] = (
    "certutil.exe",
    "bitsadmin.exe",
    "mshta.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "curl.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "wscript.exe",
    "cscript.exe",
    "forfiles.exe",
    "schtasks.exe",
    "wmic.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
)

_PS_MARKERS = (
    "compress-archive",
    "expand-archive",
    "invoke-expression",
    "invoke-webrequest",
    "downloadstring",
    "downloadfile",
    "wmic",
    "schtasks",
    "powershell",
    "certutil",
    "bitsadmin",
    "mshta",
    "-destinationpath",
    "-path",
    "__eventfilter",
    "commandlineeventconsumer",
    "http://",
    "https://",
)


def _is_routable_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False


def _unescape_pdf_string(text: str) -> str:
    """Decode PDF octal escapes (\\103 -> C) and standard backslash escapes."""
    out = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) & 0xFF), text)
    out = out.replace("\\\\", "\\").replace("\\(", "(").replace("\\)", ")")
    return out


def _score_ps_readability(text: str) -> int:
    low = text.lower()
    score = sum(10 for mk in _PS_MARKERS if mk in low)
    if text and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
        score += 3
    return score


def _decode_b64_smart(b64_raw: str, force_reverse_before_b64: bool = False) -> str | None:
    """Decode Base64 trying UTF-16LE and UTF-8/ASCII, plus reversed-string variants."""
    cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", b64_raw)
    if len(cleaned) < 12:
        return None

    candidates_b64 = [cleaned[::-1]] if force_reverse_before_b64 else [cleaned, cleaned[::-1]]
    best_text: str | None = None
    best_score = -1

    for cand in candidates_b64:
        pad = (-len(cand)) % 4
        padded = cand + ("=" * pad)
        try:
            raw = base64.b64decode(padded, validate=False)
        except Exception:
            continue
        if not raw:
            continue

        decoded_variants: list[str] = []
        # UTF-16LE (standard PowerShell -EncodedCommand)
        if len(raw) >= 4 and len(raw) % 2 == 0 and raw[1::2].count(0) >= len(raw) // 4:
            try:
                t16 = raw.decode("utf-16le", errors="ignore").strip("\x00")
                if t16:
                    decoded_variants.append(t16)
                    decoded_variants.append(t16[::-1])
            except Exception:
                pass
        # UTF-8 / ASCII
        try:
            t8 = raw.decode("utf-8", errors="ignore").strip("\x00")
            if t8:
                decoded_variants.append(t8)
                decoded_variants.append(t8[::-1])
        except Exception:
            pass

        for var in decoded_variants:
            printable_ratio = sum(1 for c in var if 32 <= ord(c) < 127 or c in "\r\n\t") / max(len(var), 1)
            if printable_ratio < 0.85:
                continue
            sc = _score_ps_readability(var)
            if sc > best_score:
                best_score = sc
                best_text = var

    return best_text if best_score >= 3 else None


def _reconstruct_ps_format_string(text: str) -> list[str]:
    """Reconstruct PowerShell format-operator strings: '"{5}{0}..." -f \'a\',\'b\',...'."""
    results: list[str] = []
    # Match ("{0}{1}..." -f 'arg0', 'arg1', ...)
    for m in re.finditer(
        r"""["']((?:\{\d+\}\s*){2,})["']\s*-f\s*((?:['"][^'"]*['"]\s*,?\s*){2,})""",
        text,
        re.DOTALL | re.IGNORECASE,
    ):
        fmt = m.group(1)
        args_blob = m.group(2)
        indices = [int(x) for x in re.findall(r"\{(\d+)\}", fmt)]
        parts = [pm.group(1) for pm in re.finditer(r"""['"]([^'"]*)['"]""", args_blob)]
        if not indices or not parts:
            continue
        rebuilt = "".join(parts[idx] for idx in indices if 0 <= idx < len(parts))
        if rebuilt:
            results.append(rebuilt)
    return results


def _base_encode(num: int, radix: int) -> str:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if num == 0:
        return "0"
    digits: list[str] = []
    while num > 0:
        num, rem = divmod(num, radix)
        digits.append(alphabet[rem])
    return "".join(reversed(digits))


def unpack_dean_edwards_packer(js_source: str) -> dict[str, Any] | None:
    """Safely unpack Dean Edwards `eval(function(p,a,c,k,e,d){...})` in pure Python."""
    if "eval(function(p,a,c,k,e," not in re.sub(r"\s+", "", js_source):
        return None

    # Locate the packed argument tuple: }('payload', radix, count, 'sym1|sym2|...'.split('|')
    m = re.search(
        r"""\}\s*\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(['"])((?:\\.|(?!\5).)*)\5\s*\.split\(\s*['"]\|['"]\s*\)""",
        js_source,
        re.DOTALL,
    )
    if not m:
        return None

    payload = m.group(2)
    radix = int(m.group(3))
    count = int(m.group(4))
    symtab = m.group(6).split("|")

    # Unescape JS string literals inside payload
    payload = payload.replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")

    if radix < 2 or radix > 62:
        return None

    mapping: dict[str, str] = {}
    for idx in range(min(count, len(symtab))):
        key = _base_encode(idx, radix)
        if symtab[idx]:
            mapping[key] = symtab[idx]

    unpacked = re.sub(r"\b[0-9A-Za-z]+\b", lambda tok: mapping.get(tok.group(0), tok.group(0)), payload)
    return {
        "obfuscation_name": "eval",
        "obfuscation_detail": "Dean Edwards Packer (eval)",
        "radix": radix,
        "symbol_count": count,
        "unpacked_js": unpacked,
    }


def _extract_js_http_telemetry(js_code: str) -> dict[str, Any]:
    """Extract URL, domain, HTTP method, headers, and payload from deobfuscated JS."""
    urls = sorted(set(URL_RE.findall(js_code)))
    domains: list[str] = []
    for u in urls:
        host = (urlparse(u).hostname or "").strip().lower()
        if host and host not in domains:
            domains.append(host)

    http_methods: list[str] = []
    # XMLHttpRequest.open("POST", url)
    for m in re.finditer(r"""\.open\s*\(\s*['"]([A-Za-z]+)['"]\s*,""", js_code):
        meth = m.group(1).upper()
        if meth not in http_methods:
            http_methods.append(meth)
    # fetch(url, { method: "POST" })
    for m in re.finditer(r"""method\s*:\s*['"]([A-Za-z]+)['"]""", js_code, re.IGNORECASE):
        meth = m.group(1).upper()
        if meth not in http_methods:
            http_methods.append(meth)

    headers: list[dict[str, str]] = []
    for m in re.finditer(r"""\.setRequestHeader\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)""", js_code):
        headers.append({"name": m.group(1), "value": m.group(2)})

    return {
        "urls": urls,
        "domains": domains,
        "http_methods": http_methods,
        "primary_domain": domains[0] if domains else None,
        "primary_http_method": http_methods[0] if http_methods else None,
        "headers": headers,
    }


def _parse_archive_staging(cmd: str) -> dict[str, Any] | None:
    """Extract Compress-Archive / Expand-Archive targeted directory, output filename & file type."""
    if not re.search(r"\b(?:Compress-Archive|Expand-Archive)\b", cmd, re.IGNORECASE):
        return None

    m_path = re.search(r"-Path\s+(['\"]?)([^\s'\"]+)\1", cmd, re.IGNORECASE)
    m_dest = re.search(r"-DestinationPath\s+(['\"]?)([^\s'\"]+)\1", cmd, re.IGNORECASE)
    raw_src = m_path.group(2) if m_path else None
    raw_dest = m_dest.group(2) if m_dest else None

    # Normalize obfuscated path separators (e.g. `C:%Documents%*` -> `C:\Documents\`)
    norm_src_dir: str | None = None
    if raw_src:
        cleaned = raw_src.replace("%", "\\").rstrip("*")
        if not cleaned.endswith("\\"):
            cleaned += "\\"
        norm_src_dir = cleaned

    created_filename: str | None = None
    inferred_file_type: str | None = None
    if raw_dest:
        dest_clean = raw_dest.replace("%", "\\").rstrip("\\")
        created_filename = dest_clean.rsplit("\\", 1)[-1]
        if "." in created_filename:
            inferred_file_type = created_filename.rsplit(".", 1)[-1].lower()
        elif re.search(r"\bCompress-Archive\b", cmd, re.IGNORECASE):
            # PowerShell Compress-Archive creates a .zip archive by default
            inferred_file_type = "zip"

    return {
        "cmdlet": "Compress-Archive" if re.search(r"\bCompress-Archive\b", cmd, re.IGNORECASE) else "Expand-Archive",
        "raw_source_path": raw_src,
        "targeted_directory": norm_src_dir,
        "raw_destination_path": raw_dest,
        "created_filename": created_filename,
        "inferred_file_type": inferred_file_type,
        "command": cmd,
    }


def _parse_wmi_persistence_and_lolbins(cmd: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Extract WMI Event Subscription persistence and LOLBin download/exec indicators."""
    wmi_info: dict[str, Any] | None = None
    lolbin_downloads: list[dict[str, Any]] = []

    low = cmd.lower()
    if any(k in low for k in ("__eventfilter", "commandlineeventconsumer", "__filtertoconsumerbinding", "root\\subscription")):
        tool = "wmic" if re.search(r"\bwmic\b", low) else ("powershell" if "register-wmievent" in low or "set-wmiinstance" in low else "wmi")
        m_ns = re.search(r"""/NAMESPACE\s*:\s*['"]([^'"]+)['"]""", cmd, re.IGNORECASE)
        m_within = re.search(r"\bWITHIN\s+(\d+(?:\.\d+)?)\b", cmd, re.IGNORECASE)
        within_sec = float(m_within.group(1)) if m_within else None
        if within_sec is None:
            m_ms = re.search(r"IntervalBetweenEvents\s*=\s*(\d+)", cmd, re.IGNORECASE)
            if m_ms:
                within_sec = int(m_ms.group(1)) / 1000.0

        interval_hours = round(within_sec / 3600.0, 4) if within_sec is not None else None
        m_exec = re.search(r"""ExecutablePath\s*=\s*['"]([^'"]+)['"]""", cmd, re.IGNORECASE)
        exec_path = m_exec.group(1).strip() if m_exec else None
        exec_basename = exec_path.replace("/", "\\").rsplit("\\", 1)[-1].strip() if exec_path else None

        m_cmdline = re.search(r"""CommandLineTemplate\s*=\s*(['"])(.*?)\1""", cmd, re.IGNORECASE | re.DOTALL)
        cmdline_tpl = m_cmdline.group(2) if m_cmdline else None

        m_filter_name = re.search(r"""__EventFilter\s+CREATE\s+Name\s*=\s*['"]([^'"]+)['"]""", cmd, re.IGNORECASE)
        m_cons_name = re.search(r"""CommandLineEventConsumer\s+CREATE\s+Name\s*=\s*['"]([^'"]+)['"]""", cmd, re.IGNORECASE)

        wmi_info = {
            "persistence_tool": tool,
            "namespace": m_ns.group(1) if m_ns else r"\\root\subscription",
            "event_filter_name": m_filter_name.group(1) if m_filter_name else None,
            "consumer_name": m_cons_name.group(1) if m_cons_name else None,
            "within_seconds": within_sec,
            "interval_hours": interval_hours,
            "interval_hours_display": f"{interval_hours:g} hours" if interval_hours is not None else None,
            "executable_path": exec_path,
            "lolbin": exec_basename,
            "command_line_template": cmdline_tpl,
        }

    # Extract LOLBin download-and-execute commands (from CommandLineTemplate or raw command)
    search_targets = [cmd]
    if wmi_info and wmi_info.get("command_line_template"):
        search_targets.insert(0, str(wmi_info["command_line_template"]))

    seen_urls: set[str] = set()
    for target in search_targets:
        tlow = target.lower()
        detected_lolbin: str | None = None
        if wmi_info and wmi_info.get("lolbin"):
            detected_lolbin = str(wmi_info["lolbin"])
        else:
            for lb in LOLBIN_NAMES:
                if lb in tlow or lb.replace(".exe", "") in re.findall(r"[a-z0-9_.-]+", tlow):
                    detected_lolbin = lb
                    break

        urls = URL_RE.findall(target)
        for raw_u in urls:
            u = raw_u.rstrip("'\",;.)]>")
            if u in seen_urls:
                continue
            seen_urls.add(u)
            parsed = urlparse(u)
            host = (parsed.hostname or "").strip()
            src_ip = host if _is_routable_ip(host) else None
            # Check explicit output filename after URL (e.g. `certutil -urlcache -split -f http://ip/a.exe out.exe`)
            # or fall back to URL path basename
            url_basename = parsed.path.rstrip("/").rsplit("/", 1)[-1] if parsed.path and "/" in parsed.path else None
            downloaded_file: str | None = None
            m_after = re.search(re.escape(u) + r"""[\s'"]+([A-Za-z0-9_.\\:-]+\.[A-Za-z0-9]{2,5})""", target)
            if m_after:
                downloaded_file = m_after.group(1).replace("/", "\\").rsplit("\\", 1)[-1]
            elif url_basename and "." in url_basename:
                downloaded_file = url_basename

            lolbin_downloads.append(
                {
                    "lolbin": detected_lolbin,
                    "url": u,
                    "host": host,
                    "source_ip": src_ip,
                    "downloaded_filename": downloaded_file,
                    "url_filename": url_basename,
                }
            )

    return wmi_info, lolbin_downloads


def analyze_pdf_actions_and_payloads(
    data: bytes,
    decoded_streams: dict[int, bytes],
    passwords: tuple[str, ...] = ("", "infected", "malware", "letsdefend"),
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze PDF structural keywords, /Launch actions, obfuscated JS, PowerShell & WMI persistence."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    norm_names = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), data)
    triage_keywords = {
        kw: len(re.findall(kw.encode("ascii") + rb"\b", norm_names))
        for kw in PDF_TRIAGE_KEYWORDS
    }

    # Optional pypdf decryption pass for encrypted PDFs
    encryption_info: dict[str, Any] = {
        "is_encrypted": triage_keywords.get("/Encrypt", 0) > 0,
        "decrypted": False,
        "password_used": None,
    }
    extra_texts: list[str] = []
    if encryption_info["is_encrypted"]:
        try:
            import pypdf  # type: ignore

            reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
            if reader.is_encrypted:
                for pwd in passwords:
                    try:
                        status = reader.decrypt(pwd)
                        if status:
                            encryption_info["decrypted"] = True
                            encryption_info["password_used"] = pwd if pwd else "(empty)"
                            for page in reader.pages:
                                try:
                                    extra_texts.append(page.extract_text() or "")
                                except Exception:
                                    pass
                            break
                    except Exception:
                        continue
        except Exception:
            pass

    # Parse all PDF objects resiliently (even if malformed syntax / bad xref)
    launch_actions: list[dict[str, Any]] = []
    decoded_powershell: list[dict[str, Any]] = []
    archive_staging: list[dict[str, Any]] = []
    js_deobfuscation: list[dict[str, Any]] = []
    wmi_persistence: list[dict[str, Any]] = []
    lolbin_downloads: list[dict[str, Any]] = []

    obj_matches = list(re.finditer(rb"(\d+)\s+\d+\s+obj\b", data))
    for i, m in enumerate(obj_matches):
        oid = int(m.group(1))
        start = m.end()
        end = obj_matches[i + 1].start() if i + 1 < len(obj_matches) else len(data)
        body_bytes = data[start:end]
        body_txt = body_bytes.decode("latin1", errors="ignore")

        # 1. Inspect /Launch or /OpenAction dictionaries
        if "/Launch" in body_txt or "/OpenAction" in body_txt or "/Win" in body_txt:
            m_f = re.search(r"/F\s*'?\(([^)]*)\)'?", body_txt, re.DOTALL)
            m_p = re.search(r"/P\s*\((.*)\)\s*(?:/[A-Z]|>>|endobj)", body_txt, re.DOTALL)
            if not m_p:
                # Fallback for /P (...) containing nested parens (e.g. PowerShell scripts)
                idx_p = body_txt.find("/P")
                if idx_p != -1:
                    open_p = body_txt.find("(", idx_p)
                    if open_p != -1:
                        # Find last closing paren before `/Pages` / `/Type` / `>>`
                        tail_cut = re.search(r"\)\s*(?:/Pages|/Type|>>|endobj)", body_txt[open_p:])
                        if tail_cut:
                            p_raw = body_txt[open_p + 1 : open_p + tail_cut.start()]
                            m_p = re.match(r"(.*)", p_raw, re.DOTALL)

            f_val = _unescape_pdf_string(m_f.group(1)).strip() if m_f else None
            p_val = _unescape_pdf_string(m_p.group(1)).strip() if m_p else None

            if f_val or p_val:
                launch_actions.append(
                    {
                        "object_id": oid,
                        "action_type": "/Launch" if "/Launch" in body_txt else "/OpenAction",
                        "file_command": f_val,
                        "parameters_preview": (p_val[:220] + "...") if p_val and len(p_val) > 220 else p_val,
                    }
                )

            combined_action = "\n".join(x for x in (f_val, p_val) if x)
            if combined_action:
                # 1a. PowerShell -EncodedCommand / -Enc
                for em in re.finditer(
                    r"(?:-(?:EncodedCommand|Enc|e))\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?",
                    combined_action,
                    re.IGNORECASE,
                ):
                    dec = _decode_b64_smart(em.group(1))
                    if dec:
                        decoded_powershell.append(
                            {
                                "object_id": oid,
                                "technique": "encoded_command_base64",
                                "decoded_command": dec,
                            }
                        )

                # 1b. PowerShell format-string `-f` + optional [array]::Reverse + Base64
                fmt_strings = _reconstruct_ps_format_string(combined_action)
                has_reverse = bool(re.search(r"\[array\]::Reverse|\[\s*-1\s*\.\.", combined_action, re.IGNORECASE))
                for fs in fmt_strings:
                    dec = _decode_b64_smart(fs, force_reverse_before_b64=has_reverse)
                    if dec:
                        decoded_powershell.append(
                            {
                                "object_id": oid,
                                "technique": "format_string_reverse_base64" if has_reverse else "format_string_base64",
                                "decoded_command": dec,
                            }
                        )

        # 2. Inspect stream (decoded or raw) for obfuscated JavaScript (Dean Edwards Packer, etc.)
        stream_candidates: list[str] = []
        if oid in decoded_streams and decoded_streams[oid]:
            stream_candidates.append(decoded_streams[oid].decode("latin1", errors="ignore"))
        elif b"stream" in body_bytes:
            sm = re.search(rb"stream\r?\n(.*?)\r?\n?endstream", body_bytes, re.DOTALL)
            if sm:
                stream_candidates.append(sm.group(1).decode("latin1", errors="ignore"))

        for stxt in stream_candidates:
            packed = unpack_dean_edwards_packer(stxt)
            if packed:
                http_tel = _extract_js_http_telemetry(packed["unpacked_js"])
                packed["object_id"] = oid
                packed["http_telemetry"] = http_tel
                js_deobfuscation.append(packed)
                for u in http_tel["urls"]:
                    if u not in iocs["urls"]:
                        iocs["urls"].append(u)
                for d in http_tel["domains"]:
                    if d not in iocs["domains"]:
                        iocs["domains"].append(d)

    # 3. Analyze every decoded PowerShell command for staging, WMI persistence & LOLBin downloads
    for item in decoded_powershell:
        cmd = item["decoded_command"]
        arch = _parse_archive_staging(cmd)
        if arch:
            arch["object_id"] = item["object_id"]
            archive_staging.append(arch)

        wmi_info, lbs = _parse_wmi_persistence_and_lolbins(cmd)
        if wmi_info:
            wmi_info["object_id"] = item["object_id"]
            wmi_persistence.append(wmi_info)
        for lb in lbs:
            lb["object_id"] = item["object_id"]
            lolbin_downloads.append(lb)
            if lb.get("url") and lb["url"] not in iocs["urls"]:
                iocs["urls"].append(lb["url"])
            if lb.get("source_ip") and lb["source_ip"] not in iocs["ips"]:
                iocs["ips"].append(lb["source_ip"])
            elif lb.get("host") and not lb.get("source_ip") and lb["host"] not in iocs["domains"]:
                iocs["domains"].append(lb["host"])

        # Collect any additional URLs / public IPs from decoded commands
        for u in URL_RE.findall(cmd):
            if u not in iocs["urls"]:
                iocs["urls"].append(u)
        for ip in IPV4_RE.findall(cmd):
            if _is_routable_ip(ip) and ip not in iocs["ips"]:
                iocs["ips"].append(ip)

    # 4. Emit structured SOC indicators with MITRE ATT&CK mappings
    if launch_actions and decoded_powershell:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": f"PDF /Launch Action Executes Obfuscated PowerShell ({len(decoded_powershell)} payload(s))",
                "description": (
                    f"Decoded {len(decoded_powershell)} obfuscated PowerShell command(s) embedded inside "
                    f"PDF /Launch actions (objects {[p['object_id'] for p in decoded_powershell]})."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.001",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "objects": [p["object_id"] for p in decoded_powershell],
                    "techniques": [p["technique"] for p in decoded_powershell],
                },
            }
        )

    if archive_staging:
        first_arch = archive_staging[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Collection",
                "title": f"Data Staging via {first_arch['cmdlet']} ({first_arch.get('targeted_directory')})",
                "description": (
                    f"PowerShell stages files from {first_arch.get('targeted_directory')} into "
                    f"{first_arch.get('created_filename')} ({first_arch.get('inferred_file_type')})."
                ),
                "mitre_tactic": "Collection",
                "mitre_technique": "T1560.001",
                "score_weight": 65,
                "source": "static",
                "evidence": first_arch,
            }
        )

    if js_deobfuscation:
        first_js = js_deobfuscation[0]
        http_t = first_js.get("http_telemetry", {})
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": f"Obfuscated PDF JavaScript ({first_js['obfuscation_name']}) HTTP {http_t.get('primary_http_method') or 'Request'} to {http_t.get('primary_domain') or 'external host'}",
                "description": (
                    f"Unpacked {first_js['obfuscation_detail']} stream in object {first_js['object_id']}; "
                    f"contacts {http_t.get('urls')} via {http_t.get('http_methods')}."
                ),
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "object_id": first_js["object_id"],
                    "obfuscation_name": first_js["obfuscation_name"],
                    "http_telemetry": http_t,
                },
            }
        )

    if wmi_persistence:
        first_wmi = wmi_persistence[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"WMI Event Subscription Persistence via {first_wmi['persistence_tool']} (every {first_wmi.get('interval_hours_display') or 'N/A'})",
                "description": (
                    f"Creates WMI subscription in {first_wmi.get('namespace')} executing "
                    f"{first_wmi.get('lolbin') or first_wmi.get('executable_path')} every "
                    f"{first_wmi.get('within_seconds')}s ({first_wmi.get('interval_hours_display')})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1546.003",
                "score_weight": 90,
                "source": "static",
                "evidence": first_wmi,
            }
        )

    if lolbin_downloads:
        first_lb = lolbin_downloads[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f"LOLBin Payload Download ({first_lb.get('lolbin')} -> {first_lb.get('downloaded_filename')})",
                "description": (
                    f"Abuses {first_lb.get('lolbin')} to fetch {first_lb.get('downloaded_filename')} "
                    f"from {first_lb.get('url')}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 85,
                "source": "static",
                "evidence": first_lb,
            }
        )

    summary = {
        "triage_keywords": triage_keywords,
        "encryption": encryption_info,
        "launch_actions": launch_actions,
        "decoded_powershell": decoded_powershell,
        "archive_staging": archive_staging,
        "js_deobfuscation": js_deobfuscation,
        "wmi_persistence": wmi_persistence,
        "lolbin_downloads": lolbin_downloads,
    }
    return summary, indicators, iocs
