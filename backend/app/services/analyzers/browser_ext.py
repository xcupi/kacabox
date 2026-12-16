"""KacaBox Browser Extension (CRX/Manifest) & JavaScript Static Behavioral Analyzer.

Extracts manifest permissions, content scripts, Base64/Hex/CharCode decoded strings,
targeted domains, credential-theft event hooks, exfiltration HTML elements/functions,
cryptographic algorithms, anti-analysis/evasion conditions, and sensitive browser APIs.
"""

import base64
import io
import json
import re
import struct
import zipfile
from typing import Any

ATOB_RE = re.compile(r"atob\s*\(\s*['\"]([A-Za-z0-9+/=]{4,512})['\"]\s*\)")
B64_LITERAL_RE = re.compile(r"['\"]([A-Za-z0-9+/]{12,}={0,2})['\"]")
EVENT_LISTENER_RE = re.compile(r"addEventListener\s*\(\s*['\"]([a-zA-Z0-9_-]+)['\"]")
ON_EVENT_RE = re.compile(
    r"(?:\.on|\[['\"]on)(submit|keydown|keyup|keypress|input|change|click|load|paste)(?:['\"]\])?\s*="
)
CREATE_ELEM_RE = re.compile(r"createElement\s*\(\s*['\"]([a-zA-Z0-9_-]+)['\"]\s*\)")
NEW_IMAGE_RE = re.compile(r"\bnew\s+Image\s*\(")
FUNC_DECL_RE = re.compile(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)")
FUNC_CALL_EXFIL_RE = re.compile(
    r"([A-Za-z_$][\w$]*(?:exfil|steal|send|post|leak|transmit|upload|cred|harvest|capture)[A-Za-z0-9_$]*)\s*\(([^);]{0,160})\)",
    re.IGNORECASE,
)
XHR_OPEN_RE = re.compile(
    r"(?:\.open|\[['\"]open['\"]\])\s*\(\s*['\"](POST|GET|PUT)['\"]\s*,\s*['\"](https?://[^'\"]+)['\"]",
    re.IGNORECASE,
)
ANTI_ANALYSIS_RE = re.compile(
    r"(navigator\.[A-Za-z0-9_.]+(?:\s*(?:===|==|!==|!=|<=|>=|<|>)\s*[^&|)\n;]+)?)",
)
CRYPTO_PATTERNS = [
    ("AES", re.compile(r"\b(?:CryptoJS\.AES|AES-CBC|AES-GCM|AES-CTR|encryptAES|AES)\b", re.IGNORECASE)),
    ("RC4", re.compile(r"\b(?:CryptoJS\.RC4|RC4)\b", re.IGNORECASE)),
    ("RSA", re.compile(r"\b(?:RSA-OAEP|RSASSA|JSEncrypt)\b", re.IGNORECASE)),
    ("DES", re.compile(r"\b(?:CryptoJS\.DES|TripleDES)\b", re.IGNORECASE)),
    ("XOR", re.compile(r"\b(?:xorEncrypt|xorDecrypt|xor_decode)\b", re.IGNORECASE)),
]
BROWSER_DATA_APIS = [
    ("cookies", re.compile(r"\b(?:chrome\.cookies|browser\.cookies|document\.cookie|cookies)\b", re.IGNORECASE)),
    ("localStorage", re.compile(r"\blocalStorage\b")),
    ("sessionStorage", re.compile(r"\bsessionStorage\b")),
    ("webRequest", re.compile(r"(?:\b(?:chrome|browser)\.webRequest\b|chrome\s*\[\s*['\"]webRequest['\"]\s*\])")),
    ("tabs", re.compile(r"\b(?:chrome|browser)\.tabs\b")),
    ("history", re.compile(r"\b(?:chrome|browser)\.history\b")),
    ("processes", re.compile(r"\bchrome\.processes\b")),
]
URL_STR_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,256}")
DOMAIN_STR_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|info|biz|cc|pw|co|id|app|dev|site|online)\b")
HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_JS_ARR_ELEMS = r"""(?:[^\]"'\\]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"){1,8192}"""
STR_ARRAY_VAR_RE = re.compile(
    rf"\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*\[({_JS_ARR_ELEMS})\]",
    re.DOTALL,
)
STR_ARRAY_FUNC_RE = re.compile(
    rf"function\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\{{\s*(?:var|let|const)\s+[A-Za-z_$][\w$]*\s*=\s*\[({_JS_ARR_ELEMS})\]",
    re.DOTALL,
)
STR_ACCESSOR_FUNC_RE = re.compile(
    r"function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[^\}]{0,220}?\b([A-Za-z_$][\w$]*)\s*\(\s*\)[^\}]{0,220}?-\s*(0x[0-9a-fA-F]+|\d+)",
    re.DOTALL,
)
JS_STRING_LIT_RE = re.compile(r"'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\"")
STR_CONCAT_RE = re.compile(r"'([^'\\\n]{1,200})'\s*\+\s*'([^'\\\n]{1,200})'|\"([^\"\\\n]{1,200})\"\s*\+\s*\"([^\"\\\n]{1,200})\"")
INLINE_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
VM_EVASION_TOKENS_RE = re.compile(
    r"\b(swiftshader|llvmpipe|virtualbox|vmware|qemu|parallels|vbox|WEBGL_debug_renderer_info|UNMASKED_RENDERER_WEBGL)\b",
    re.IGNORECASE,
)
CHROME_PROC_TERM_RE = re.compile(r"(chrome\.processes\.terminate\s*\([^)]*\))")
LOGIN_PAGE_RE = re.compile(r"([a-zA-Z0-9_.-]*(?:login|signin|auth|passwd|password)[a-zA-Z0-9_.-]*\.(?:aspx|php|jsp|html?|do))", re.IGNORECASE)
ALARM_CREATE_RE = re.compile(
    r"chrome\.alarms\.create\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*\{([^}]{1,200})\}",
    re.DOTALL,
)
PERIOD_MINUTES_RE = re.compile(r"periodInMinutes\s*:\s*(\d+(?:\.\d+)?)")
HOST_INDEXOF_RE = re.compile(
    r"(?:window\.)?location\.host(?:name)?\.(?:indexOf|includes|match)\s*\(\s*['\"]([a-zA-Z0-9.-]{3,120})['\"]"
)
STORAGE_GET_RE = re.compile(r"chrome\.storage\.(?:local|sync)\.get\s*\(\s*\[([^\]]{1,200})\]")
ESM_IMPORT_RE = re.compile(r"import\s+[^;]{1,120}\s+from\s+['\"](https?://[^'\"]+)['\"]")
WEBSOCKET_PORT_RE = re.compile(r"new\s+WebSocket\s*\([^)]{0,160}:(\d{2,5})(?:/|['\"])")
REDIRECT_HTML_RE = re.compile(r"location\.origin[^;\n]{0,80}['\"]/([a-zA-Z0-9_.-]+\.html?)(?:\?[^'\"]*)?['\"]")
C2_UUID_PARAM_RE = re.compile(r"[?&]uuid=['\"]\s*\+\s*([A-Za-z_$][\w$]*)")
BASE58_RE = re.compile(
    r"\bBase58\b|123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    re.IGNORECASE,
)
BTC_BECH32_RE = re.compile(r"\b(bc1[a-z0-9]{25,62})\b")
ETH_WALLET_RE = re.compile(r"\b(0x[a-fA-F0-9]{40})\b")


def extract_crx_files(data: bytes) -> tuple[dict[str, Any], dict[str, bytes]] | None:
    """Parse a Chrome CRX2/CRX3 package header and safely unpack the embedded ZIP."""
    if len(data) < 16 or not data.startswith(b"Cr24"):
        return None
    version = struct.unpack("<I", data[4:8])[0]
    header_size = 0
    zip_offset = 0
    if version == 2:
        pub_len, sig_len = struct.unpack("<II", data[8:16])
        header_size = pub_len + sig_len
        zip_offset = 16 + header_size
    elif version == 3:
        header_size = struct.unpack("<I", data[8:12])[0]
        zip_offset = 12 + header_size
    else:
        pk_idx = data.find(b"PK\x03\x04", 0, min(len(data), 65536))
        if pk_idx < 0:
            return None
        zip_offset = pk_idx
        header_size = pk_idx

    if zip_offset >= len(data) or not data[zip_offset : zip_offset + 4].startswith(b"PK"):
        pk_idx = data.find(b"PK\x03\x04", 0, min(len(data), 65536))
        if pk_idx < 0:
            return None
        zip_offset = pk_idx

    files: dict[str, bytes] = {}
    total_read = 0
    max_total = 50 * 1024 * 1024
    max_single = 10 * 1024 * 1024
    try:
        with zipfile.ZipFile(io.BytesIO(data[zip_offset:]), "r") as zf:
            for info in zf.infolist()[:200]:
                if info.is_dir():
                    continue
                if info.file_size > max_single or total_read + info.file_size > max_total:
                    continue
                try:
                    raw = zf.read(info)
                except Exception:
                    continue
                total_read += len(raw)
                files[info.filename] = raw
    except Exception:
        return None

    if not files:
        return None
    meta = {
        "format": f"CRX{version}",
        "crx_version": version,
        "header_size": header_size,
        "zip_offset": zip_offset,
        "supported_browser": "Google Chrome",
        "file_count": len(files),
    }
    return meta, files


def _parse_js_string_array(array_body: str) -> list[str]:
    items: list[str] = []
    for m in JS_STRING_LIT_RE.finditer(array_body):
        val = m.group(1) if m.group(1) is not None else m.group(2)
        items.append(val)
    return items


def _js_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r")
    return f"'{escaped}'"


def _normalize_obfuscated_js(source: str) -> str:
    """Decode JS \\xNN/\\uNNNN escapes, resolve simple string-table arrays/accessors, and fold string concats."""
    text = HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), source)
    text = UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)

    # Resolve direct string-table array references: var _0x1234 = ["a", "b"]; _0x1234[0]
    var_tables: dict[str, list[str]] = {}
    for m in STR_ARRAY_VAR_RE.finditer(text):
        var_name, body = m.group(1), m.group(2)
        arr = _parse_js_string_array(body)
        if len(arr) >= 3:
            var_tables[var_name] = arr

    for var_name, arr in var_tables.items():
        ref_re = re.compile(rf"\b{re.escape(var_name)}\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]")

        def _repl_var(match: re.Match[str], table: list[str] = arr) -> str:
            idx = int(match.group(1), 0)
            if 0 <= idx < len(table):
                return _js_quote(table[idx])
            return match.group(0)

        text = ref_re.sub(_repl_var, text)

    # Resolve obfuscator.io-style function table + accessor: function c(){var o=[...]} + function d(a){... f=f-0x0; return e[f]}
    func_tables: dict[str, list[str]] = {}
    for m in STR_ARRAY_FUNC_RE.finditer(text):
        fn_name, body = m.group(1), m.group(2)
        arr = _parse_js_string_array(body)
        if arr:
            func_tables[fn_name] = arr

    if func_tables:
        for m in STR_ACCESSOR_FUNC_RE.finditer(text):
            acc_name, tbl_fn, off_str = m.group(1), m.group(2), m.group(3)
            if tbl_fn not in func_tables:
                continue
            table = func_tables[tbl_fn]
            offset = int(off_str, 0)
            call_re = re.compile(rf"\b{re.escape(acc_name)}\s*\(\s*(0x[0-9a-fA-F]+|\d+)(?:\s*,\s*[^)]*)?\)")

            def _repl_acc(match: re.Match[str], tbl: list[str] = table, off: int = offset) -> str:
                idx = int(match.group(1), 0) - off
                if 0 <= idx < len(tbl):
                    return _js_quote(tbl[idx])
                return match.group(0)

            text = call_re.sub(_repl_acc, text)

    # Fold adjacent string literal concatenations ('a' + 'b' -> 'ab')
    for _ in range(8):
        def _fold(match: re.Match[str]) -> str:
            if match.group(1) is not None:
                return f"'{match.group(1)}{match.group(2)}'"
            return f'"{match.group(3)}{match.group(4)}"'

        updated = STR_CONCAT_RE.sub(_fold, text)
        if updated == text:
            break
        text = updated

    return text


def _extract_wsh_comment_stego(source: str) -> dict[str, Any] | None:
    """Detect and extract WSH/JScript self-reading comment-steganography loaders (e.g., //////// lines)."""
    has_wsh = any(tok in source for tok in ("ActiveXObject", "WScript.", "Scripting.FileSystemObject", "winmgmts:"))
    if not has_wsh:
        return None

    prefix: str | None = None
    m_pref = re.search(r"(?:indexOf|startsWith)\s*\(\s*['\"](/{4,16})['\"]\s*\)", source)
    if m_pref:
        prefix = m_pref.group(1)
    elif "\n////////" in source or source.startswith("////////"):
        prefix = "////////"

    stego_lines: list[str] = []
    if prefix:
        plen = len(prefix)
        for line in source.splitlines():
            if line.startswith(prefix):
                stego_lines.append(line[plen:])

    payload = "\n".join(stego_lines).strip() if stego_lines else ""
    inspect_src = payload if payload else source

    activex_objects = sorted(
        set(re.findall(r"new\s+ActiveXObject\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", source + "\n" + payload))
    )
    wmi_namespaces = sorted(
        {
            re.sub(r"\\+", r"\\", ns)
            for ns in re.findall(r"winmgmts:[\\/]+(?:\.[\\/]+)?([A-Za-z0-9_\\]+)", inspect_src, re.IGNORECASE)
        }
    )
    wmi_classes = sorted(set(re.findall(r"\.Get\s*\(\s*['\"]([A-Za-z0-9_]+)['\"]\s*\)", inspect_src)))

    attempt_init: int | None = None
    m_att = re.search(r"\b(?:var|let|const)?\s*attempt\s*=\s*(\d+)", inspect_src)
    if m_att:
        attempt_init = int(m_att.group(1))

    drive_enum_calls = sorted(set(re.findall(r"\b([A-Za-z_$][\w$]*\.EnumNetworkDrives)\b", inspect_src)))
    wait_delays_ms = sorted(
        {
            int(ms)
            for ms in re.findall(
                r"(?:new\s+Date\s*\(\s*\)\s*-\s*[A-Za-z_$][\w$]*\s*<\s*(\d+)|WScript\.Sleep\s*\(\s*(\d+)\s*\))",
                inspect_src,
            )
            for ms in ms
            if ms
        }
    )
    unc_shares = sorted(
        {
            s.replace("\\\\", "\\")
            for s in re.findall(r"['\"]((?:\\\\\\\\|\\\\)[A-Za-z0-9._@-]+(?:\\\\|\\)[^'\"]+)['\"]", inspect_src)
        }
    )
    unc_hosts = sorted(
        {
            h.lower()
            for s in unc_shares
            for h in re.findall(r"^\\{1,2}([A-Za-z0-9.-]+)(?:@\d+)?\\", s)
            if "." in h
        }
    )
    msi_packages = sorted(set(re.findall(r"([A-Za-z0-9_.-]+\.msi)\b", inspect_src, re.IGNORECASE)))
    echo_messages = sorted(set(re.findall(r"WScript\.Echo\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", inspect_src)))
    payload_functions = [m.group(1) for m in FUNC_DECL_RE.finditer(inspect_src)]

    if not stego_lines and not activex_objects and not wmi_namespaces and not unc_shares:
        return None

    return {
        "comment_stego_detected": bool(stego_lines),
        "comment_stego_prefix": prefix if stego_lines else None,
        "stego_line_count": len(stego_lines),
        "authenticode_sig_block": "// SIG // Begin signature block" in source,
        "activex_objects": activex_objects,
        "wmi_namespaces": wmi_namespaces,
        "wmi_classes": wmi_classes,
        "attempt_init": attempt_init,
        "drive_enum_calls": drive_enum_calls,
        "wait_delays_ms": wait_delays_ms,
        "unc_shares": unc_shares,
        "unc_hosts": unc_hosts,
        "msi_packages": msi_packages,
        "echo_messages": echo_messages,
        "functions": payload_functions[:30],
        "decoded_payload": payload[:8000] if payload else None,
    }


def _try_decode_b64(token: str) -> str | None:
    if len(token) < 6 or len(token) % 4 == 1:
        return None
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-8")
        if text and all(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in text):
            return text
    except Exception:
        return None
    return None


def analyze_javascript_source(source: str, filename: str = "script.js") -> dict[str, Any]:
    """Perform deep static behavioral extraction on a single JavaScript file."""
    encodings_used: set[str] = set()
    decoded_strings: list[dict[str, str]] = []
    seen_b64: set[str] = set()

    if "\\x" in source and re.search(r"(?:\\x[0-9a-fA-F]{2}){4,}", source):
        encodings_used.add("Hex")

    wsh_analysis = _extract_wsh_comment_stego(source)
    effective_source = source
    if wsh_analysis and wsh_analysis.get("decoded_payload"):
        effective_source = source + "\n" + wsh_analysis["decoded_payload"]

    normalized = _normalize_obfuscated_js(effective_source)

    for m in ATOB_RE.finditer(normalized):
        encodings_used.add("Base64")
        tok = m.group(1)
        if tok not in seen_b64:
            seen_b64.add(tok)
            dec = _try_decode_b64(tok)
            if dec:
                decoded_strings.append({"encoding": "Base64", "encoded": tok, "decoded": dec})

    if "btoa(" in normalized or "atob(" in normalized or "base64" in normalized.lower():
        encodings_used.add("Base64")
    if BASE58_RE.search(normalized):
        encodings_used.add("Base58")
    if "String.fromCharCode" in normalized:
        encodings_used.add("CharCode")

    for m in B64_LITERAL_RE.finditer(normalized):
        tok = m.group(1)
        if tok in seen_b64:
            continue
        dec = _try_decode_b64(tok)
        if dec and ("." in dec or "/" in dec or "http" in dec.lower() or len(dec) >= 8):
            seen_b64.add(tok)
            encodings_used.add("Base64")
            decoded_strings.append({"encoding": "Base64", "encoded": tok, "decoded": dec})

    # Combine normalized source + decoded strings for domain/URL discovery
    combined = normalized + "\n" + "\n".join(d["decoded"] for d in decoded_strings)
    urls = sorted(set(URL_STR_RE.findall(combined)))
    domains = sorted(
        {d.lower() for d in DOMAIN_STR_RE.findall(combined)}
        | set((wsh_analysis or {}).get("unc_hosts", []))
    )

    events_captured = sorted(
        set(EVENT_LISTENER_RE.findall(normalized)) | set(ON_EVENT_RE.findall(normalized))
    )

    exfil_elements: list[str] = []
    for elem in CREATE_ELEM_RE.findall(normalized):
        tag = f"<{elem.lower()}>"
        if tag not in exfil_elements:
            exfil_elements.append(tag)
    if NEW_IMAGE_RE.search(normalized) and "<img>" not in exfil_elements:
        exfil_elements.append("<img>")

    functions = [
        {"name": m.group(1), "params": m.group(2).strip(), "signature": f"{m.group(1)}({m.group(2).strip()})"}
        for m in FUNC_DECL_RE.finditer(normalized)
    ]
    exfil_calls = [
        f"{m.group(1)}({m.group(2).strip()});"
        for m in FUNC_CALL_EXFIL_RE.finditer(normalized)
    ]
    xhr_endpoints: list[dict[str, str]] = []
    for m in XHR_OPEN_RE.finditer(normalized):
        method, endpoint = m.group(1).upper(), m.group(2)
        xhr_endpoints.append({"method": method, "url": endpoint})
        if method in ("POST", "PUT"):
            exfil_calls.append(f"XMLHttpRequest.open('{method}', '{endpoint}');")

    anti_analysis_conditions = [m.group(1).strip() for m in ANTI_ANALYSIS_RE.finditer(normalized)]
    vm_evasion_tokens = sorted({tok.lower() for tok in VM_EVASION_TOKENS_RE.findall(normalized)})
    termination_calls = sorted(set(CHROME_PROC_TERM_RE.findall(normalized)))
    targeted_login_pages = sorted(set(LOGIN_PAGE_RE.findall(normalized)))

    crypto_algos = [name for name, rx in CRYPTO_PATTERNS if rx.search(normalized)]
    browser_apis = [name for name, rx in BROWSER_DATA_APIS if rx.search(normalized)]

    # Advanced Chrome extension / stealer behavioral artifacts (Rilide-style)
    alarms: list[dict[str, Any]] = []
    for m in ALARM_CREATE_RE.finditer(normalized):
        pm = PERIOD_MINUTES_RE.search(m.group(2))
        alarms.append(
            {
                "name": m.group(1),
                "period_in_minutes": float(pm.group(1)) if pm else None,
            }
        )

    targeted_hosts = []
    for h in HOST_INDEXOF_RE.findall(normalized):
        if h not in targeted_hosts:
            targeted_hosts.append(h)

    storage_keys: list[str] = []
    for grp in STORAGE_GET_RE.findall(normalized):
        for k in re.findall(r"['\"]([^'\"]+)['\"]", grp):
            if k not in storage_keys:
                storage_keys.append(k)

    c2_uuid_vars = sorted(set(C2_UUID_PARAM_RE.findall(normalized)))
    esm_imports = sorted(set(ESM_IMPORT_RE.findall(normalized)))
    ws_ports = sorted({int(p) for p in WEBSOCKET_PORT_RE.findall(normalized)})
    redirect_filenames = sorted(set(REDIRECT_HTML_RE.findall(normalized)))

    crypto_wallets: list[dict[str, str]] = []
    seen_wallets: set[str] = set()
    for w in BTC_BECH32_RE.findall(combined):
        if w not in seen_wallets:
            seen_wallets.add(w)
            crypto_wallets.append({"address": w, "cryptocurrency": "Bitcoin", "format": "Bech32"})
    for w in ETH_WALLET_RE.findall(combined):
        if w not in seen_wallets:
            seen_wallets.add(w)
            crypto_wallets.append({"address": w, "cryptocurrency": "Ethereum", "format": "ERC20"})

    obfuscator_io_detected = bool(re.search(r"_0x[0-9a-fA-F]{4,8}", source))

    out: dict[str, Any] = {
        "filename": filename,
        "obfuscator_io_detected": obfuscator_io_detected,
        "encodings_used": sorted(encodings_used),
        "decoded_strings": decoded_strings[:50],
        "urls": urls[:50],
        "domains": domains[:50],
        "events_captured": events_captured,
        "html_elements_created": exfil_elements,
        "functions": functions[:50],
        "exfiltration_calls": sorted(set(exfil_calls))[:20],
        "xhr_endpoints": xhr_endpoints[:20],
        "anti_analysis_conditions": anti_analysis_conditions[:20],
        "vm_evasion_tokens": vm_evasion_tokens,
        "termination_calls": termination_calls,
        "targeted_login_pages": targeted_login_pages,
        "crypto_algorithms": crypto_algos,
        "browser_apis_accessed": browser_apis,
        "chrome_alarms": alarms,
        "targeted_hosts": targeted_hosts,
        "storage_keys": storage_keys,
        "c2_uuid_vars": c2_uuid_vars,
        "esm_imports": esm_imports,
        "websocket_ports": ws_ports,
        "redirect_filenames": redirect_filenames,
        "crypto_wallets": crypto_wallets,
    }
    if wsh_analysis:
        out["wsh_jscript_analysis"] = wsh_analysis
    return out


def analyze_browser_extension(
    files: dict[str, bytes],
    crx_meta: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Analyze an extracted browser extension bundle (manifest.json + JS/HTML files)."""
    manifest: dict[str, Any] = {}
    js_reports: list[dict[str, Any]] = []
    html_urls: set[str] = set()
    html_domains: set[str] = set()
    indicators: list[dict[str, Any]] = []
    js_file_count = 0

    for path, raw in files.items():
        base = path.split("/")[-1].lower()
        if base == "manifest.json":
            try:
                manifest = json.loads(raw.decode("utf-8", errors="ignore"))
            except Exception:
                pass
        elif base.endswith(".js"):
            js_file_count += 1
            src = raw.decode("utf-8", errors="ignore")
            js_reports.append(analyze_javascript_source(src, filename=path))
        elif base.endswith((".html", ".htm")):
            html_txt = raw.decode("utf-8", errors="ignore")
            html_urls.update(URL_STR_RE.findall(html_txt))
            html_domains.update(d.lower() for d in DOMAIN_STR_RE.findall(html_txt))
            for idx, m in enumerate(INLINE_SCRIPT_RE.finditer(html_txt)):
                inline_src = m.group(1).strip()
                if inline_src:
                    js_reports.append(
                        analyze_javascript_source(inline_src, filename=f"{path}#script{idx}")
                    )

    all_encodings = sorted({e for r in js_reports for e in r["encodings_used"]})
    all_decoded = [d for r in js_reports for d in r["decoded_strings"]]
    all_domains = sorted({d for r in js_reports for d in r["domains"]} | html_domains)
    all_urls = sorted({u for r in js_reports for u in r["urls"]} | html_urls)
    all_events = sorted({ev for r in js_reports for ev in r["events_captured"]})
    all_elements = sorted({el for r in js_reports for el in r["html_elements_created"]})
    all_anti = [c for r in js_reports for c in r["anti_analysis_conditions"]]
    all_vm_evasion = sorted({t for r in js_reports for t in r.get("vm_evasion_tokens", [])})
    all_term_calls = sorted({c for r in js_reports for c in r.get("termination_calls", [])})
    all_login_pages = sorted({p for r in js_reports for p in r.get("targeted_login_pages", [])})
    all_xhr = [x for r in js_reports for x in r.get("xhr_endpoints", [])]
    all_crypto = sorted({c for r in js_reports for c in r["crypto_algorithms"]})
    all_apis = sorted({a for r in js_reports for a in r["browser_apis_accessed"]})
    all_exfil_calls = sorted({c for r in js_reports for c in r["exfiltration_calls"]})
    all_functions = [f for r in js_reports for f in r["functions"]]
    all_alarms = [a for r in js_reports for a in r.get("chrome_alarms", [])]
    all_targeted_hosts: list[str] = []
    for r in js_reports:
        for h in r.get("targeted_hosts", []):
            if h not in all_targeted_hosts:
                all_targeted_hosts.append(h)
    all_storage_keys = sorted({k for r in js_reports for k in r.get("storage_keys", [])})
    all_c2_uuid_vars = sorted({v for r in js_reports for v in r.get("c2_uuid_vars", [])})
    all_esm_imports = sorted({u for r in js_reports for u in r.get("esm_imports", [])})
    all_ws_ports = sorted({p for r in js_reports for p in r.get("websocket_ports", [])})
    all_redirects = sorted({fn for r in js_reports for fn in r.get("redirect_filenames", [])})
    all_wallets: list[dict[str, str]] = []
    seen_w: set[str] = set()
    for r in js_reports:
        for w in r.get("crypto_wallets", []):
            if w["address"] not in seen_w:
                seen_w.add(w["address"])
                all_wallets.append(w)

    permissions = list(manifest.get("permissions", [])) + list(manifest.get("host_permissions", []))
    supported_browser = "Google Chrome" if (
        crx_meta
        or "chrome_url_overrides" in manifest
        or manifest.get("manifest_version") == 3
        or any(a in all_apis for a in ("processes", "webRequest", "cookies", "tabs"))
    ) else "Chromium / Unknown"

    if all_wallets:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": "Browser Extension Cryptocurrency Wallet / Blockchain C2 Detected",
                "description": f"Embedded wallet address(es): {[w['address'] for w in all_wallets]}",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1102",
                "score_weight": 55,
                "source": "static",
                "evidence": {"wallets": all_wallets, "encodings": all_encodings},
            }
        )

    if all_ws_ports or all_redirects:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Browser Extension WebSocket Reverse Proxy / Redirection Hook",
                "description": f"WebSocket proxy port(s) {all_ws_ports}, redirect target(s) {all_redirects}",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1090",
                "score_weight": 45,
                "source": "static",
                "evidence": {"websocket_ports": all_ws_ports, "redirect_filenames": all_redirects},
            }
        )

    if any((a.get("period_in_minutes") or 0) >= 60 for a in all_alarms):
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Anti-Detection/Stealthiness",
                "title": "Browser Extension Delayed Execution via chrome.alarms",
                "description": f"Schedules delayed injection/task alarms: {all_alarms}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497.003",
                "score_weight": 25,
                "source": "static",
                "evidence": {"alarms": all_alarms},
            }
        )

    if any(p in permissions for p in ("cookies", "webRequest", "webRequestBlocking", "<all_urls>", "*://*/*")):
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Collection",
                "title": "Over-Privileged Browser Extension Permissions",
                "description": f"Manifest requests sensitive browser permissions: {permissions}",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1539",
                "score_weight": 30,
                "source": "static",
                "evidence": {"permissions": permissions},
            }
        )

    if any(e in all_events for e in ("keydown", "keypress", "keyup", "submit")):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Spyware/Information Retrieval",
                "title": "Browser Extension Keylogging / Form Credential Capture",
                "description": f"Captures DOM input/credential events: {all_events}",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1056.001",
                "score_weight": 45,
                "source": "static",
                "evidence": {
                    "events": all_events,
                    "targeted_login_pages": all_login_pages,
                    "exfiltration_calls": all_exfil_calls,
                },
            }
        )

    if all_exfil_calls or all_xhr or ("<img>" in all_elements and all_domains):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": "Browser Extension Credential Exfiltration Channel",
                "description": f"Exfiltrates data via {all_elements} / {all_exfil_calls or all_xhr} to domains {all_domains}",
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "score_weight": 50,
                "source": "static",
                "evidence": {
                    "elements": all_elements,
                    "exfiltration_calls": all_exfil_calls,
                    "xhr_endpoints": all_xhr,
                    "domains": all_domains,
                    "crypto": all_crypto,
                },
            }
        )

    if all_vm_evasion or all_term_calls:
        indicators.append(
            {
                "severity": "malicious" if all_term_calls else "suspicious",
                "category": "Anti-Detection/Stealthiness",
                "title": "Browser Extension WebGL Virtual Machine Detection / Termination",
                "description": f"Checks VM/renderer markers {all_vm_evasion} and invokes {all_term_calls}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497.001",
                "score_weight": 35 if all_term_calls else 20,
                "source": "static",
                "evidence": {
                    "vm_evasion_tokens": all_vm_evasion,
                    "termination_calls": all_term_calls,
                },
            }
        )

    if all_anti:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Anti-Detection/Stealthiness",
                "title": "Browser Extension Anti-Analysis / Sandbox Evasion Check",
                "description": f"Checks browser environment conditions: {all_anti[:5]}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497",
                "score_weight": 20,
                "source": "static",
                "evidence": {"conditions": all_anti[:10]},
            }
        )

    result = {
        "manifest": {
            "name": manifest.get("name"),
            "version": manifest.get("version"),
            "manifest_version": manifest.get("manifest_version"),
            "author": manifest.get("author"),
            "has_author": bool(manifest.get("author")),
            "supported_browser": supported_browser,
            "key": manifest.get("key"),
            "permissions": permissions,
            "content_scripts": manifest.get("content_scripts", []),
            "background": manifest.get("background"),
            "chrome_url_overrides": manifest.get("chrome_url_overrides"),
            "js_file_count": js_file_count,
            "file_list": sorted(files.keys()),
            "crx_info": crx_meta,
        },
        "summary": {
            "encodings_used": all_encodings,
            "decoded_strings": all_decoded,
            "domains": all_domains,
            "urls": all_urls,
            "html_urls": sorted(html_urls),
            "events_captured": all_events,
            "html_elements_created": all_elements,
            "anti_analysis_conditions": all_anti,
            "vm_evasion_tokens": all_vm_evasion,
            "termination_calls": all_term_calls,
            "targeted_login_pages": all_login_pages,
            "xhr_endpoints": all_xhr,
            "crypto_algorithms": all_crypto,
            "browser_apis_accessed": all_apis,
            "exfiltration_calls": all_exfil_calls,
            "functions": all_functions,
            "chrome_alarms": all_alarms,
            "targeted_hosts": all_targeted_hosts,
            "storage_keys": all_storage_keys,
            "c2_uuid_vars": all_c2_uuid_vars,
            "esm_imports": all_esm_imports,
            "websocket_ports": all_ws_ports,
            "redirect_filenames": all_redirects,
            "crypto_wallets": all_wallets,
        },
        "scripts": js_reports,
    }
    return result, indicators
