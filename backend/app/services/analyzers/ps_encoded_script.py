"""KacaBox Static PowerShell Encoded Command & Staged WebClient Analyzer.

Purely static analysis (NEVER executes PowerShell):
1. Parses PowerShell launch command-line flags (`-NoP`, `-NonI`, `-W Hidden`, `-sta`,
   `-ExecutionPolicy Bypass`, `-Enc`/`-EncodedCommand`), preserving exact original tokens
   and mapping their behavioral impact.
2. Decodes Base64 `-EncodedCommand` payloads (UTF-16LE null-byte removal + UTF-8 fallback)
   and optionally decompresses nested `GzipStream`/`DeflateStream` or `FromBase64String` layers.
3. Statically parses decoded PowerShell statements to extract:
   - `System.Net.WebClient` / `HttpClient` / `XMLHTTP` instantiation statements
   - Spoofed `User-Agent` strings (with PowerShell `$var` resolution)
   - Proxy discovery & credential authentication statements (`.Proxy.Credentials = ...`)
   - Staged download calls (`DownloadString`, `DownloadData`, `DownloadFile`) and resolved URLs
   - Execution sinks (`IEX`, `Invoke-Expression`, `Start-Process`)
"""

from __future__ import annotations

import base64
import gzip
import io
import re
import zlib
from typing import Any
from urllib.parse import urlparse


_PS_FLAG_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "window_hidden",
        re.compile(r"(?i)(-(?:w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+hidden)\b"),
        "Hides the PowerShell console window during execution (T1564.003).",
    ),
    (
        "non_interactive",
        re.compile(r"(?i)(-(?:noni|nonin|nonint|noninte|noninter|nonintera|noninterac|noninteract|noninteracti|noninteractiv|noninteractive))\b"),
        "Disables interactive prompts so the process runs without user interaction.",
    ),
    (
        "no_profile",
        re.compile(r"(?i)(-(?:nop|nopr|nopro|noprof|noprofi|noprofil|noprofile))\b"),
        "Skips loading the user PowerShell profile.",
    ),
    (
        "single_threaded_apartment",
        re.compile(r"(?i)(-sta)\b"),
        "Starts PowerShell using a single-threaded COM apartment.",
    ),
    (
        "execution_policy_bypass",
        re.compile(r"(?i)(-(?:ep|ex|exe|exec|execu|execut|executi|executio|execution|executionp|executionpo|executionpol|executionpoli|executionpolic|executionpolicy)\s+(?:bypass|unrestricted))\b"),
        "Bypasses local PowerShell script execution policy restrictions.",
    ),
    (
        "encoded_command",
        re.compile(r"(?i)(-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand))\s+"),
        "Accepts a Base64-encoded UTF-16LE command string.",
    ),
]


def _decode_b64_ps_payload(b64_text: str) -> tuple[str | None, str]:
    """Decode Base64 PowerShell command (UTF-16LE with null-byte stripping or UTF-8 fallback)."""
    cleaned = re.sub(r"\s+", "", b64_text.strip().strip("\"'"))
    if len(cleaned) < 16:
        return None, "none"
    pad = (-len(cleaned)) % 4
    cleaned_padded = cleaned + ("=" * pad)
    try:
        raw = base64.b64decode(cleaned_padded, validate=False)
    except Exception:
        return None, "none"
    if not raw:
        return None, "none"

    # Check if raw is GZip or raw Deflate compressed
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass

    # Standard PowerShell -EncodedCommand uses UTF-16LE (every second byte is 0x00 for ASCII)
    if len(raw) >= 4:
        odd_zeros = sum(1 for i in range(1, len(raw), 2) if raw[i] == 0)
        if odd_zeros / max(1, len(raw) // 2) >= 0.45:
            try:
                even_len = len(raw) - (len(raw) % 2)
                decoded = raw[:even_len].decode("utf-16-le", errors="ignore").replace("\x00", "")
                if decoded.strip():
                    return decoded, "Base64 (UTF-16LE)"
            except Exception:
                pass

    decoded_utf8 = raw.decode("utf-8", errors="ignore").replace("\x00", "")
    if decoded_utf8.strip():
        return decoded_utf8, "Base64 (UTF-8)"
    return None, "none"


def _maybe_decompress_nested_ps(script: str) -> list[str]:
    """Detect and decode nested FromBase64String + GzipStream/DeflateStream stagers."""
    layers: list[str] = []
    cur = script
    for _ in range(3):
        m_b64 = re.search(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=\s]{40,})['\"]\s*\)", cur, re.IGNORECASE)
        if not m_b64:
            break
        blob = re.sub(r"\s+", "", m_b64.group(1))
        pad = (-len(blob)) % 4
        try:
            raw = base64.b64decode(blob + "=" * pad)
        except Exception:
            break

        next_text: str | None = None
        if raw[:2] == b"\x1f\x8b" or "gzipstream" in cur.lower():
            try:
                next_text = gzip.GzipFile(fileobj=io.BytesIO(raw)).read().decode("utf-8", errors="ignore")
            except Exception:
                pass
        if next_text is None and "deflatestream" in cur.lower():
            try:
                next_text = zlib.decompress(raw, -15).decode("utf-8", errors="ignore")
            except Exception:
                pass
        if next_text is None:
            cand, _ = _decode_b64_ps_payload(blob)
            if cand and any(tok in cand.lower() for tok in ("http", "webclient", "invoke", "iex", "$")):
                next_text = cand
        if not next_text or next_text == cur:
            break
        layers.append(next_text)
        cur = next_text
    return layers


def _split_ps_statements(script: str) -> list[str]:
    """Split a PowerShell script into statements on `;` and newlines outside string literals."""
    stmts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if ch == "'" and not in_double:
            # PowerShell escapes '' inside single quotes
            if in_single and i + 1 < n and script[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            if in_double and i > 0 and script[i - 1] == "`":
                buf.append(ch)
            else:
                in_double = not in_double
                buf.append(ch)
        elif (ch == ";" or ch == "\n" or ch == "\r") and not in_single and not in_double:
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _extract_ps_string_vars(stmts: list[str]) -> dict[str, str]:
    """Resolve simple PowerShell string variable assignments ($var = 'literal' or concat)."""
    env: dict[str, str] = {}
    assign_re = re.compile(r"^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
    for stmt in stmts:
        m = assign_re.match(stmt)
        if not m:
            continue
        var_name = m.group(1).lower()
        rhs = m.group(2).strip()
        val = _eval_ps_string_expr(rhs, env)
        if val is not None:
            env[var_name] = val
    return env


def _eval_ps_string_expr(expr: str, env: dict[str, str]) -> str | None:
    """Evaluate simple PowerShell string literals, variable lookups, and `+` concatenations."""
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        expr = expr[1:-1].strip()
    # Split on + outside quotes
    parts: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    for ch in expr:
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
        elif ch == "+" and not in_s and not in_d:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    resolved: list[str] = []
    for p in parts:
        if not p:
            continue
        if (p.startswith("'") and p.endswith("'")) or (p.startswith('"') and p.endswith('"')):
            inner = p[1:-1]
            # Interpolate $var inside double-quoted strings
            if p.startswith('"'):
                inner = re.sub(
                    r"\$([A-Za-z_][A-Za-z0-9_]*)",
                    lambda mm: env.get(mm.group(1).lower(), mm.group(0)),
                    inner,
                )
            resolved.append(inner)
        elif re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", p):
            v = env.get(p[1:].lower())
            if v is None:
                return None
            resolved.append(v)
        else:
            return None
    return "".join(resolved) if resolved else None


def analyze_powershell_encoded_script(
    data: bytes, filename: str = "script.ps1"
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze PowerShell `-EncodedCommand` scripts and WebClient downloaders."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    try:
        src = data.decode("utf-8", errors="ignore")
    except Exception:
        return None, indicators, iocs

    lower = src.lower()
    has_enc_flag = bool(
        re.search(
            r"(?i)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['\"]?[A-Za-z0-9+/=]{20,}",
            src,
        )
    )
    has_ps_net = any(
        tok in lower
        for tok in (
            "system.net.webclient",
            "net.webclient",
            "downloadstring",
            "downloadfile",
            "downloaddata",
            "invoke-webrequest",
            "credentialcache",
        )
    )
    if not has_enc_flag and not has_ps_net:
        return None, indicators, iocs

    # 1) Parse CLI execution parameters
    flags_found: dict[str, str] = {}
    flag_details: list[dict[str, str]] = []
    for key, pat, desc in _PS_FLAG_PATTERNS:
        m = pat.search(src)
        if m:
            raw_tok = m.group(1).strip()
            flags_found[key] = raw_tok
            flag_details.append({"key": key, "raw": raw_tok, "meaning": desc})

    # 2) Extract & decode -Enc / -EncodedCommand Base64 payload
    decoded_layers: list[str] = []
    encoding_type: str | None = None
    encoding_detail: str | None = None
    m_enc_blob = re.search(
        r"(?i)-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['\"]?([A-Za-z0-9+/=\s]{20,})['\"]?",
        src,
    )
    if m_enc_blob:
        decoded_text, enc_detail = _decode_b64_ps_payload(m_enc_blob.group(1))
        if decoded_text:
            encoding_type = "Base64"
            encoding_detail = enc_detail
            decoded_layers.append(decoded_text)
            decoded_layers.extend(_maybe_decompress_nested_ps(decoded_text))

    analysis_corpus = decoded_layers[-1] if decoded_layers else src

    # 3) Parse statements & resolve simple variables
    stmts = _split_ps_statements(analysis_corpus)
    env = _extract_ps_string_vars(stmts)

    web_client_lines: list[str] = []
    proxy_config_lines: list[str] = []
    proxy_credentials_lines: list[str] = []
    user_agent_lines: list[str] = []
    spoofed_user_agents: list[str] = []
    download_lines: list[str] = []
    download_urls: list[str] = []
    execution_sinks: list[str] = []

    for stmt in stmts:
        sl = stmt.lower()
        if (
            ("new-object" in sl and ("webclient" in sl or "httpclient" in sl or "xmlhttp" in sl))
            or "invoke-webrequest" in sl
        ):
            web_client_lines.append(stmt)

        if ".proxy.credentials" in sl or ("credentialcache" in sl and "proxy" in sl):
            proxy_credentials_lines.append(stmt)
        elif ".proxy" in sl and "=" in stmt:
            proxy_config_lines.append(stmt)

        if "user-agent" in sl:
            user_agent_lines.append(stmt)
            # Match .Headers.Add('User-Agent', <expr>) or -UserAgent <expr>
            m_ua = re.search(r"(?i)['\"]user-agent['\"]\s*,\s*([^)]+)\)", stmt)
            if m_ua:
                ua_val = _eval_ps_string_expr(m_ua.group(1), env)
                if ua_val and ua_val not in spoofed_user_agents:
                    spoofed_user_agents.append(ua_val)
            else:
                m_ua2 = re.search(r"(?i)-UserAgent\s+(['\"][^'\"]+['\"]|\$[A-Za-z_][A-Za-z0-9_]*)", stmt)
                if m_ua2:
                    ua_val = _eval_ps_string_expr(m_ua2.group(1), env)
                    if ua_val and ua_val not in spoofed_user_agents:
                        spoofed_user_agents.append(ua_val)

        if any(fn in sl for fn in ("downloadstring", "downloaddata", "downloadfile", "openread")):
            download_lines.append(stmt)
            for m_arg in re.finditer(
                r"(?i)(?:downloadstring|downloaddata|downloadfile|openread)\s*\(([^)]+)\)", stmt
            ):
                arg_expr = m_arg.group(1).split(",")[0].strip()
                resolved_url = _eval_ps_string_expr(arg_expr, env)
                if resolved_url and resolved_url.startswith(("http://", "https://")):
                    if resolved_url not in download_urls:
                        download_urls.append(resolved_url)

        if re.search(r"(?i)\b(?:iex|invoke-expression|start-process)\b", stmt):
            execution_sinks.append(stmt)

    # Also capture any direct http/https URLs in the decoded script
    for m_u in re.finditer(r"https?://[^\s'\"`<>()]+", analysis_corpus, re.IGNORECASE):
        u = m_u.group(0).rstrip(";,)")
        if u not in download_urls:
            download_urls.append(u)

    # Populate IOCs
    for u in download_urls:
        if u not in iocs["urls"]:
            iocs["urls"].append(u)
        try:
            host = urlparse(u).hostname
            if host:
                if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
                    if host not in iocs["ips"]:
                        iocs["ips"].append(host)
                else:
                    if host not in iocs["domains"]:
                        iocs["domains"].append(host)
        except Exception:
            pass

    result: dict[str, Any] = {
        "filename": filename,
        "encoding": encoding_type,
        "encoding_detail": encoding_detail,
        "cli_flags": flags_found,
        "cli_flag_details": flag_details,
        "window_hidden_param": flags_found.get("window_hidden"),
        "non_interactive_param": flags_found.get("non_interactive"),
        "encoded_param": flags_found.get("encoded_command"),
        "decoded_layer_count": len(decoded_layers),
        "decoded_script_length": len(analysis_corpus),
        "statement_count": len(stmts),
        "web_client_lines": web_client_lines,
        "spoofed_user_agents": spoofed_user_agents,
        "user_agent_lines": user_agent_lines,
        "proxy_config_lines": proxy_config_lines,
        "proxy_credentials_lines": proxy_credentials_lines,
        "download_lines": download_lines,
        "download_urls": download_urls,
        "execution_sinks": execution_sinks,
        "resolved_variables": {k: v for k, v in env.items() if len(v) <= 256},
    }

    # Build MITRE indicators
    if encoding_type == "Base64":
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution / Defense Evasion",
                "title": f"Encoded PowerShell Command ({encoding_detail}) Statically Decoded",
                "description": (
                    f"Detected PowerShell {flags_found.get('encoded_command', '-Enc')} ({encoding_detail}) "
                    f"with {len(stmts)} decoded statements and {len(download_urls)} extracted URL(s)."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.001",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "encoding": encoding_type,
                    "cli_flags": flags_found,
                    "decoded_layer_count": len(decoded_layers),
                },
            }
        )

    if flags_found.get("window_hidden"):
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Hidden PowerShell Window Flag ({flags_found['window_hidden']})",
                "description": "PowerShell launched with hidden window style to conceal execution from the user.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1564.003",
                "score_weight": 35,
                "source": "static",
                "evidence": {"window_hidden_param": flags_found["window_hidden"]},
            }
        )

    if download_urls or web_client_lines:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control / Ingress Tool Transfer",
                "title": "PowerShell WebClient Staged Payload Downloader",
                "description": (
                    f"Recovered {len(web_client_lines)} WebClient setup statement(s), "
                    f"{len(spoofed_user_agents)} spoofed User-Agent(s), "
                    f"{len(proxy_credentials_lines)} proxy credential statement(s), "
                    f"and {len(download_urls)} download URL(s)."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "web_client_lines": web_client_lines[:5],
                    "spoofed_user_agents": spoofed_user_agents[:5],
                    "proxy_credentials_lines": proxy_credentials_lines[:5],
                    "download_urls": download_urls[:10],
                },
            }
        )

    return result, indicators, iocs


_PS_CONTENT_MARKERS = (
    b"add-type",
    b"dllimport",
    b"getasynckeystate",
    b"start-sleep",
    b"new-object",
    b"system.net.sockets",
    b"system.net.webclient",
    b"invoke-expression",
    b"-encodedcommand",
    b"$env:",
)


def is_powershell_script_content(data: bytes) -> bool:
    """Heuristically detect extensionless PowerShell scripts from text markers."""
    if not data or len(data) > 5 * 1024 * 1024:
        return False
    # Reject binary formats quickly
    if data[:4] in (b"MZ\x90\x00", b"\x7fELF", b"PK\x03\x04", b"%PDF", b"\xd0\xcf\x11\xe0"):
        return False
    sample = data[:65536].lower()
    hits = sum(1 for tok in _PS_CONTENT_MARKERS if tok in sample)
    if hits >= 2:
        return True
    if hits >= 1 and re.search(rb"(?im)^\s*function\s+[a-z]+-[a-z0-9_]+", sample):
        return True
    return False


def analyze_powershell_implant(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze plaintext PowerShell RATs, Tor/proxy implants & P/Invoke keyloggers."""
    if not data or len(data) > 5 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}

    text = data.decode("utf-8", errors="ignore")
    if not text.strip():
        return None, [], {"urls": [], "domains": [], "ips": []}

    def _add(lst: list[Any], val: Any) -> None:
        if val not in lst:
            lst.append(val)

    # 1. Functions & role classification
    functions: list[str] = []
    keylogger_functions: list[str] = []
    connection_functions: list[str] = []
    screenshot_functions: list[str] = []
    for m in re.finditer(r"(?im)^\s*function\s+([A-Za-z_][A-Za-z0-9_-]*)", text):
        fn = m.group(1)
        _add(functions, fn)
        fl = fn.lower()
        if any(k in fl for k in ("keylog", "keystroke", "keys")) and any(k in fl for k in ("start", "run", "capture", "hook")):
            _add(keylogger_functions, fn)
        elif any(k in fl for k in ("connect", "beacon", "c2", "session")):
            _add(connection_functions, fn)
        elif any(k in fl for k in ("screen", "cap-sc", "screenshot")):
            _add(screenshot_functions, fn)

    # 2. P/Invoke (`DllImport`) native DLLs & Win32 APIs
    imported_dlls: list[str] = []
    imported_apis: list[str] = []
    for m in re.finditer(r'(?i)DllImport\(\s*["\']([^"\']+)["\']', text):
        _add(imported_dlls, m.group(1))
    for m in re.finditer(r"(?i)public\s+static\s+extern\s+[A-Za-z0-9_<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
        _add(imported_apis, m.group(1))

    # 3. Network / proxy ports & IP filter regexes
    port_vars: dict[str, int] = {}
    proxy_ports: list[int] = []
    c2_ports: list[int] = []
    for m in re.finditer(r"(?i)\$([A-Za-z0-9_]*port[A-Za-z0-9_]*)\s*=\s*(\d{1,5})\b", text):
        vname, pval = m.group(1), int(m.group(2))
        if 1 <= pval <= 65535:
            port_vars[vname] = pval
            if "proxy" in vname.lower() or "tor" in vname.lower() or "socks" in vname.lower():
                _add(proxy_ports, pval)
            else:
                _add(c2_ports, pval)

    ip_filter_regexes: list[str] = []
    for m in re.finditer(r"""(?i)-(?:match|notmatch|cmatch|cnotmatch)\s+['"]([^'"]{4,80})['"]""", text):
        pat = m.group(1)
        if re.search(r"127|169\.254|10\\\.|192\\\.168|\\d\{1,3\}", pat):
            _add(ip_filter_regexes, pat)

    # 4. Keylog / staging file paths & basenames
    log_file_paths: list[str] = []
    log_file_names: list[str] = []
    for m in re.finditer(
        r"""(?i)(?:\$env:[A-Za-z0-9_]+[\\/][A-Za-z0-9_.-]+\.(?:txt|log|dat|bin)|[A-Za-z0-9_:$\\/-]*(?:keylog|keys|strokes|klg|capture|dump)[A-Za-z0-9_.-]*\.(?:txt|log|dat|bin))""",
        text,
    ):
        fp = m.group(0)
        _add(log_file_paths, fp)
        base = fp.replace("/", "\\").rsplit("\\", 1)[-1]
        _add(log_file_names, base)

    # 5. C2 command dispatcher inventory (`-eq`, `.StartsWith`, `-like`)
    all_commands: list[str] = []
    persistence_commands: list[str] = []
    upload_commands: list[str] = []
    download_commands: list[str] = []
    for m in re.finditer(r"""(?i)(?:elseif|if)\s*\([^)]*-(?:eq|ceq|ieq)\s+['"]([A-Za-z0-9_:-]{2,32})['"]""", text):
        cmd = m.group(1)
        _add(all_commands, cmd)
        if "persist" in cmd.lower() or "startup" in cmd.lower():
            _add(persistence_commands, cmd)
    for m in re.finditer(r"""(?i)(?:\.StartsWith|-like)\s*\(?\s*['"]([A-Za-z0-9_:-]{2,32})['"]""", text):
        cmd = m.group(1).rstrip("*")
        _add(all_commands, cmd)
        cl = cmd.lower()
        if "upload" in cl:
            _add(upload_commands, cmd)
        elif "download" in cl:
            _add(download_commands, cmd)
        elif "persist" in cl:
            _add(persistence_commands, cmd)

    # 6. Reconnect / beacon sleep intervals (seconds)
    reconnect_sleeps_sec: list[int] = []
    all_sleeps_sec: list[int] = []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        m_sl = re.search(r"(?i)Start-Sleep\s+(?:-Seconds\s+|-s\s+)?(\d+)\b", ln)
        if not m_sl or "-milliseconds" in ln.lower():
            continue
        sec = int(m_sl.group(1))
        _add(all_sleeps_sec, sec)
        ctx = " ".join(lines[max(0, i - 3) : min(len(lines), i + 2)]).lower()
        if any(k in ctx for k in ("reconn", "retry", "connect", "keylogger", "while")):
            if "fatal" not in ctx and "redémarrer" not in ctx and "restart" not in ctx:
                _add(reconnect_sleeps_sec, sec)
    if not reconnect_sleeps_sec and all_sleeps_sec:
        reconnect_sleeps_sec.append(all_sleeps_sec[0])

    has_implant_signal = any([
        keylogger_functions,
        imported_dlls,
        proxy_ports,
        persistence_commands,
        upload_commands,
        (len(all_commands) >= 3 and bool(c2_ports)),
    ])
    if not has_implant_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "filename": filename,
        "functions": functions,
        "keylogger_functions": keylogger_functions,
        "connection_functions": connection_functions,
        "screenshot_functions": screenshot_functions,
        "pinvoke_dlls": imported_dlls,
        "pinvoke_apis": imported_apis,
        "port_variables": port_vars,
        "proxy_ports": proxy_ports,
        "c2_ports": c2_ports,
        "ip_filter_regexes": ip_filter_regexes,
        "log_file_paths": log_file_paths,
        "log_file_names": log_file_names,
        "c2_commands": all_commands,
        "persistence_commands": persistence_commands,
        "upload_commands": upload_commands,
        "download_commands": download_commands,
        "reconnect_sleep_seconds": reconnect_sleeps_sec,
        "all_sleep_seconds": all_sleeps_sec,
    }

    indicators: list[dict[str, Any]] = []
    if keylogger_functions or any(a.lower() in ("getasynckeystate", "setwindowshookex") for a in imported_apis):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": "PowerShell P/Invoke Keylogger Capability",
                "description": (
                    f"Keylogger function(s) {', '.join(keylogger_functions) or 'inline'} import "
                    f"{', '.join(imported_dlls)} ({', '.join(imported_apis[:5])}) and log to "
                    f"{', '.join(log_file_names) or 'disk'}."
                ),
                "mitre_tactic": "Collection",
                "mitre_technique": "T1056.001",
                "score_weight": 45,
                "source": "static",
            }
        )
    if proxy_ports or c2_ports or all_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "PowerShell Remote Access / Proxy C2 Implant",
                "description": (
                    f"C2 port(s)={c2_ports}, proxy port(s)={proxy_ports}, "
                    f"reconnect sleep={reconnect_sleeps_sec}s, commands={all_commands[:8]}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1090",
                "score_weight": 40,
                "source": "static",
            }
        )
    if persistence_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": "PowerShell Implant Persistence Command",
                "description": f"Supports remote persistence command(s): {', '.join(persistence_commands)}.",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1547.001",
                "score_weight": 25,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": [], "domains": [], "ips": []}

