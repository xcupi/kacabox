"""KacaBox Browser Extension (CRX/Manifest) & JavaScript Static Behavioral Analyzer.

Extracts manifest permissions, content scripts, Base64/Hex/CharCode decoded strings,
targeted domains, credential-theft event hooks, exfiltration HTML elements/functions,
cryptographic algorithms, anti-analysis/evasion conditions, and sensitive browser APIs.
"""

import base64
import json
import re
from typing import Any

ATOB_RE = re.compile(r"atob\s*\(\s*['\"]([A-Za-z0-9+/=]{4,512})['\"]\s*\)")
B64_LITERAL_RE = re.compile(r"['\"]([A-Za-z0-9+/]{12,}={0,2})['\"]")
EVENT_LISTENER_RE = re.compile(r"addEventListener\s*\(\s*['\"]([a-zA-Z0-9_-]+)['\"]")
ON_EVENT_RE = re.compile(r"\.on(submit|keydown|keyup|keypress|input|change|click|load|paste)\s*=")
CREATE_ELEM_RE = re.compile(r"createElement\s*\(\s*['\"]([a-zA-Z0-9_-]+)['\"]\s*\)")
NEW_IMAGE_RE = re.compile(r"\bnew\s+Image\s*\(")
FUNC_DECL_RE = re.compile(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)")
FUNC_CALL_EXFIL_RE = re.compile(
    r"([A-Za-z_$][\w$]*(?:exfil|steal|send|post|leak|transmit|upload|cred|harvest|capture)[A-Za-z0-9_$]*)\s*\(([^);]{0,160})\)",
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
    ("webRequest", re.compile(r"\b(?:chrome|browser)\.webRequest\b")),
    ("tabs", re.compile(r"\b(?:chrome|browser)\.tabs\b")),
    ("history", re.compile(r"\b(?:chrome|browser)\.history\b")),
]
URL_STR_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}")
DOMAIN_STR_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|info|biz|cc|pw|co|id|app|dev|site|online)\b")
HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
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


def _normalize_obfuscated_js(source: str) -> str:
    """Decode JS \\xNN and \\uNNNN string escapes to expose hidden IOCs & APIs."""
    text = HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), source)
    text = UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return text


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

    normalized = _normalize_obfuscated_js(source)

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
    domains = sorted({d.lower() for d in DOMAIN_STR_RE.findall(combined)})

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

    anti_analysis_conditions = [m.group(1).strip() for m in ANTI_ANALYSIS_RE.finditer(normalized)]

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

    return {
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
        "anti_analysis_conditions": anti_analysis_conditions[:20],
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


def analyze_browser_extension(files: dict[str, bytes]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Analyze an extracted browser extension bundle (manifest.json + JS files)."""
    manifest: dict[str, Any] = {}
    js_reports: list[dict[str, Any]] = []
    indicators: list[dict[str, Any]] = []

    for path, raw in files.items():
        base = path.split("/")[-1].lower()
        if base == "manifest.json":
            try:
                manifest = json.loads(raw.decode("utf-8", errors="ignore"))
            except Exception:
                pass
        elif base.endswith(".js"):
            src = raw.decode("utf-8", errors="ignore")
            js_reports.append(analyze_javascript_source(src, filename=path))

    all_encodings = sorted({e for r in js_reports for e in r["encodings_used"]})
    all_decoded = [d for r in js_reports for d in r["decoded_strings"]]
    all_domains = sorted({d for r in js_reports for d in r["domains"]})
    all_urls = sorted({u for r in js_reports for u in r["urls"]})
    all_events = sorted({ev for r in js_reports for ev in r["events_captured"]})
    all_elements = sorted({el for r in js_reports for el in r["html_elements_created"]})
    all_anti = [c for r in js_reports for c in r["anti_analysis_conditions"]]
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
                "evidence": {"events": all_events, "exfiltration_calls": all_exfil_calls},
            }
        )

    if all_exfil_calls or ("<img>" in all_elements and all_domains):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": "Browser Extension Credential Exfiltration Channel",
                "description": f"Exfiltrates data via {all_elements} / {all_exfil_calls} to domains {all_domains}",
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "score_weight": 50,
                "source": "static",
                "evidence": {
                    "elements": all_elements,
                    "exfiltration_calls": all_exfil_calls,
                    "domains": all_domains,
                    "crypto": all_crypto,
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
            "key": manifest.get("key"),
            "permissions": permissions,
            "content_scripts": manifest.get("content_scripts", []),
            "background": manifest.get("background"),
        },
        "summary": {
            "encodings_used": all_encodings,
            "decoded_strings": all_decoded,
            "domains": all_domains,
            "urls": all_urls,
            "events_captured": all_events,
            "html_elements_created": all_elements,
            "anti_analysis_conditions": all_anti,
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
