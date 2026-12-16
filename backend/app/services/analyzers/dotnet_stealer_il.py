"""KacaBox Static .NET (ECMA-335 CIL) Method-Level Infostealer Analyzer.

Purely static CIL bytecode & metadata analyzer using `dnfile` (NEVER executes
.NET assemblies):
1. Maps TypeDef -> MethodDef (`Owner::Method`) and MemberRef tokens, parses Tiny
   and Fat CIL method headers, and extracts ordered `ldstr` (`0x72`) user strings
   and `call`/`callvirt`/`newobj` (`0x28`/`0x6F`/`0x73`) targets per method.
2. Detects real-world .NET infostealer capabilities (Agniane, RedLine, Stealerium,
   Raccoon, AgentTesla, Silk, etc.):
   - Base64-encoded C2 URLs & build versions in `.cctor` / config classes
   - Anti-analysis orchestrator methods (`AntiAnalysis::Start`), exact invoked
     check count, debugger P/Invoke APIs (`CheckRemoteDebuggerPresent`), analyst
     process blacklists (`processhacker`, `wireshark`, ...), and sandbox DLLs
   - Dynamic runtime DLL downloads (`DownloadFile` + `.dll`)
   - Discord/OAuth token regexes (`FindTokens`)
   - Pipe-delimited credential domain targeting (`DomainDetection`)
   - WinSCP / FileZilla / Browser / CryptoWallet / Telegram / Steam theft modules
     & targeted registry keys (`Software\\Martin Prikryl\\WinSCP 2\\Sessions`)
   - Watermarks, Telegram handles (`@bot`), advertised projects, `.onion` links,
     and system-info output `.txt` filenames.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import struct
from typing import Any
from urllib.parse import urlparse

_DOTNET_CIPHER_MODES = {1: "CBC", 2: "ECB", 3: "OFB", 4: "CFB", 5: "CTS"}
_DOTNET_PADDING_MODES = {1: "None", 2: "PKCS7", 3: "Zeros", 4: "ANSIX923", 5: "ISO10126"}
_BENIGN_IP_SERVICES = frozenset({"ipinfo.io", "api.ipify.org", "ifconfig.me", "icanhazip.com", "checkip.amazonaws.com"})


def _read_us_raw_entry(raw_us: bytes, off: int) -> tuple[str | None, int]:
    """Read an ECMA-335 `#US` heap entry resiliently even when obfuscators omit the trailing flag."""
    if off <= 0 or off >= len(raw_us):
        return None, len(raw_us)
    b0 = raw_us[off]
    if (b0 & 0x80) == 0:
        ln, hdr = b0, 1
    elif (b0 & 0xC0) == 0x80 and off + 2 <= len(raw_us):
        ln, hdr = ((b0 & 0x3F) << 8) | raw_us[off + 1], 2
    elif off + 4 <= len(raw_us):
        ln, hdr = (
            ((b0 & 0x1F) << 24)
            | (raw_us[off + 1] << 16)
            | (raw_us[off + 2] << 8)
            | raw_us[off + 3]
        ), 4
    else:
        return None, len(raw_us)
    if ln == 0 or off + hdr + ln > len(raw_us):
        return None, off + hdr + max(ln, 1)
    u16_len = ln & ~1
    s = raw_us[off + hdr : off + hdr + u16_len].decode("utf-16le", errors="ignore")
    return s, off + hdr + ln


def _decrypt_dotnet_crypto_strings(dn: Any, data: bytes) -> dict[str, Any] | None:
    """Detect CIL cryptographic string-decryption helpers (Base64 + MD5/SHA256 + TripleDES/AES)
    and batch-decrypt all `#US` heap strings statically."""
    try:
        from Crypto.Cipher import AES, DES3
        from Crypto.Util.Padding import unpad
    except Exception:
        return None

    net = getattr(dn, "net", None)
    if net is None or not getattr(net, "mdtables", None) or not getattr(net, "user_strings", None):
        return None
    md = net.mdtables
    if not md.MethodDef:
        return None

    try:
        raw_us = net.user_strings.get_data_at_offset(0, net.user_strings.sizeof())
    except Exception:
        return None
    if not raw_us or len(raw_us) < 8:
        return None

    memberref_names: dict[int, str] = {}
    if md.MemberRef:
        for idx, r in enumerate(md.MemberRef.rows, 1):
            cls_name = ""
            if r.Class and r.Class.row and hasattr(r.Class.row, "TypeName"):
                cls_name = str(r.Class.row.TypeName)
            memberref_names[0x0A000000 | idx] = f"{cls_name}.{r.Name}"

    methoddef_names: dict[int, str] = {
        (0x06000000 | idx): str(r.Name) for idx, r in enumerate(md.MethodDef.rows, 1)
    }

    def _get_il(rva: int) -> bytes:
        if not rva:
            return b""
        try:
            off = dn.get_offset_from_rva(rva)
        except Exception:
            return b""
        if off is None or off < 0 or off >= len(data):
            return b""
        b0 = data[off]
        if (b0 & 3) == 2:
            sz = b0 >> 2
            return data[off + 1 : off + 1 + sz]
        if (b0 & 3) == 3 and off + 12 <= len(data):
            hdr_sz = (data[off + 1] >> 4) * 4
            sz = struct.unpack_from("<I", data, off + 4)[0]
            return data[off + hdr_sz : off + hdr_sz + sz]
        return b""

    for r in md.MethodDef.rows:
        il = _get_il(r.Rva)
        if not il or len(il) > 512:
            continue
        calls: list[tuple[int, str]] = []
        ldstrs: list[tuple[int, str]] = []
        ldsflds: list[int] = []
        ints: list[tuple[int, int]] = []
        i = 0
        while i < len(il):
            op = il[i]
            if op == 0x72 and i + 5 <= len(il):
                tok = struct.unpack_from("<I", il, i + 1)[0]
                s, _ = _read_us_raw_entry(raw_us, tok & 0x00FFFFFF)
                if s is not None:
                    ldstrs.append((i, s))
                i += 5
            elif op == 0x7E and i + 5 <= len(il):
                ldsflds.append(struct.unpack_from("<I", il, i + 1)[0])
                i += 5
            elif op in (0x28, 0x6F, 0x73) and i + 5 <= len(il):
                tok = struct.unpack_from("<I", il, i + 1)[0]
                nm = memberref_names.get(tok) or methoddef_names.get(tok) or ""
                calls.append((i, nm))
                i += 5
            elif 0x16 <= op <= 0x1E:
                ints.append((i, op - 0x16))
                i += 1
            elif op == 0x1F and i + 2 <= len(il):
                ints.append((i, struct.unpack_from("<b", il, i + 1)[0]))
                i += 2
            else:
                i += 1

        call_names = [nm for _, nm in calls]
        has_b64 = any("FromBase64" in n for n in call_names)
        algo = "TripleDES" if any("TripleDES" in n for n in call_names) else (
            "AES" if any("Aes" in n or "Rijndael" in n for n in call_names) else None
        )
        if not (has_b64 and algo):
            continue

        # Identify CipherMode & PaddingMode from `ldc.i4` immediately preceding `set_Mode`/`set_Padding`
        cipher_mode = "CBC"
        padding_mode = "PKCS7"
        for c_off, cname in calls:
            if cname.endswith("set_Mode"):
                prev = [v for ioff, v in ints if 0 < c_off - ioff <= 4]
                if prev:
                    cipher_mode = _DOTNET_CIPHER_MODES.get(prev[-1], str(prev[-1]))
            elif cname.endswith("set_Padding"):
                prev = [v for ioff, v in ints if 0 < c_off - ioff <= 4]
                if prev:
                    padding_mode = _DOTNET_PADDING_MODES.get(prev[-1], str(prev[-1]))

        kdf = "MD5" if any("MD5" in n for n in call_names) else (
            "SHA256" if any("SHA256" in n for n in call_names) else "raw"
        )

        # Recover passphrase from direct `ldstr` or static field initialized in `.cctor`
        key_str = ldstrs[0][1] if ldstrs else None
        if key_str is None and ldsflds:
            for ftok in ldsflds:
                pat = b"\x80" + struct.pack("<I", ftok)
                for m2 in md.MethodDef.rows:
                    mil = _get_il(m2.Rva)
                    p_idx = mil.find(pat)
                    if p_idx >= 5 and mil[p_idx - 5] == 0x72:
                        stok = struct.unpack_from("<I", mil, p_idx - 4)[0]
                        ks, _ = _read_us_raw_entry(raw_us, stok & 0x00FFFFFF)
                        if ks:
                            key_str = ks
                            break
                if key_str:
                    break

        if not key_str or cipher_mode != "ECB":
            return {
                "decryptor_method": str(r.Name),
                "algorithm": algo,
                "cipher_mode": cipher_mode,
                "padding_mode": padding_mode,
                "key_derivation": kdf,
                "key_passphrase": key_str,
                "decrypted_count": 0,
                "decrypted_strings": {},
            }

        raw_key = key_str.encode("utf-8")
        if kdf == "MD5":
            key_bytes = hashlib.md5(raw_key).digest()
        elif kdf == "SHA256":
            key_bytes = hashlib.sha256(raw_key).digest()
        else:
            key_bytes = raw_key

        block_sz = 8 if algo == "TripleDES" else 16
        if algo == "TripleDES":
            if len(key_bytes) == 16:
                key_bytes = key_bytes + key_bytes[:8]  # .NET 2-key 3DES layout
            elif len(key_bytes) < 24:
                continue

        decrypted_map: dict[str, str] = {}
        c2_urls: list[str] = []
        c2_ports: list[int] = []
        banner_lines: list[str] = []

        pos = 1
        while pos < len(raw_us):
            val, pos = _read_us_raw_entry(raw_us, pos)
            if not val or val == key_str or len(val) < 12 or len(val) % 4 != 0:
                continue
            try:
                ct = base64.b64decode(val, validate=True)
                if not ct or len(ct) % block_sz != 0:
                    continue
                cobj = DES3.new(key_bytes[:24], DES3.MODE_ECB) if algo == "TripleDES" else AES.new(key_bytes[:32], AES.MODE_ECB)
                pt_raw = cobj.decrypt(ct)
                pt_bytes = unpad(pt_raw, block_sz) if padding_mode == "PKCS7" else pt_raw.rstrip(b"\x00")
                pt = pt_bytes.decode("utf-8")
            except Exception:
                continue
            if not pt or any(ord(c) < 9 or (13 < ord(c) < 32) for c in pt):
                continue
            decrypted_map[val] = pt
            for um in URL_RE.findall(pt):
                u = um.rstrip("'\",;.)]>")
                parsed = urlparse(u)
                host = (parsed.hostname or "").lower()
                if host and host not in _BENIGN_IP_SERVICES:
                    if u not in c2_urls:
                        c2_urls.append(u)
                    if parsed.port and parsed.port not in c2_ports:
                        c2_ports.append(parsed.port)
            if any(ch in pt for ch in ("██", "╔═", "╚═", "░░")):
                banner_lines.append(pt)

        return {
            "decryptor_method": str(r.Name),
            "algorithm": algo,
            "cipher_mode": cipher_mode,
            "padding_mode": padding_mode,
            "key_derivation": kdf,
            "key_passphrase": key_str,
            "decrypted_count": len(decrypted_map),
            "decrypted_c2_urls": c2_urls,
            "decrypted_c2_ports": c2_ports,
            "decrypted_banner_lines": banner_lines[:16],
            "decrypted_strings": decrypted_map,
        }

    return None

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!&()*+,;=%-]{6,256}")
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:\s+(?:beta|alpha|rc\d*|final|release|dev))?$", re.IGNORECASE)

_ANALYST_TOOL_PROCS = frozenset(
    {
        "processhacker",
        "procmon",
        "procexp",
        "wireshark",
        "fiddler",
        "x64dbg",
        "x32dbg",
        "ollydbg",
        "ida",
        "ida64",
        "idag",
        "ghidra",
        "dnspy",
        "ilspy",
        "pestudio",
        "netstat",
        "netmon",
        "tcpview",
        "filemon",
        "regmon",
        "cain",
        "httpdebugger",
        "charles",
        "burpsuite",
        "autoruns",
    }
)

_DEBUGGER_APIS = (
    "CheckRemoteDebuggerPresent",
    "IsDebuggerPresent",
    "NtQueryInformationProcess",
    "OutputDebugString",
    "get_IsAttached",
)

_STEALER_CLASS_HINTS = (
    "stealer",
    "grabber",
    "cryptowallet",
    "wallet",
    "discord",
    "telegram",
    "winscp",
    "filezilla",
    "steam",
    "getpasswords",
    "getcookies",
    "domaindetection",
    "uploadlog",
    "antianalysis",
    "dpapi",
    "geckodecryptor",
    "blinkdecryptor",
)


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _is_routable_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False


def _get_cil_body(pe: Any, raw: bytes, rva: int) -> bytes:
    if not rva:
        return b""
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return b""
    if off is None or off < 0 or off >= len(raw):
        return b""
    b0 = raw[off]
    fmt = b0 & 0x03
    if fmt == 0x02:  # Tiny header
        sz = b0 >> 2
        return raw[off + 1 : off + 1 + sz]
    if fmt == 0x03 and off + 12 <= len(raw):  # Fat header
        hdr_sz = ((raw[off + 1] >> 4) & 0x0F) * 4
        if hdr_sz < 12:
            hdr_sz = 12
        sz = struct.unpack_from("<I", raw, off + 4)[0]
        return raw[off + hdr_sz : min(len(raw), off + hdr_sz + sz)]
    return b""


def _extract_il_ops(
    il: bytes,
    us_heap: Any,
    mdef_names: dict[int, str],
    mref_names: dict[int, str],
) -> tuple[list[str], list[str]]:
    """Extract ordered `ldstr` string literals and `call`/`callvirt`/`newobj` targets from CIL."""
    strs: list[str] = []
    calls: list[str] = []
    i = 0
    n = len(il)
    while i < n:
        op = il[i]
        if op == 0x72 and i + 5 <= n:  # ldstr
            tok = struct.unpack_from("<I", il, i + 1)[0]
            if (tok >> 24) == 0x70 and us_heap is not None:
                try:
                    entry = us_heap.get(tok & 0x00FFFFFF)
                    if entry is not None and entry.value is not None:
                        strs.append(str(entry.value))
                except Exception:
                    pass
                i += 5
                continue
        elif op in (0x28, 0x6F, 0x73) and i + 5 <= n:  # call / callvirt / newobj
            tok = struct.unpack_from("<I", il, i + 1)[0]
            nm = mdef_names.get(tok) or mref_names.get(tok)
            if nm:
                calls.append(nm)
                i += 5
                continue
        i += 1
    return strs, calls


def _extract_il_fields(il: bytes, fdef_names: dict[int, str]) -> list[str]:
    """Extract ordered `ldfld`/`ldsfld`/`stfld`/`stsfld` FieldDef references from CIL."""
    fields: list[str] = []
    i = 0
    n = len(il)
    while i + 5 <= n:
        if il[i] in (0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80):
            tok = struct.unpack_from("<I", il, i + 1)[0]
            nm = fdef_names.get(tok)
            if nm:
                fields.append(nm)
                i += 5
                continue
        i += 1
    return fields


def _extract_cctor_string_fields(
    il: bytes,
    us_heap: Any,
    fdef_names: dict[int, str],
    mdef_names: dict[int, str] | None = None,
    mref_names: dict[int, str] | None = None,
    encodings_out: dict[str, str] | None = None,
) -> dict[str, str]:
    """Extract `ldstr <val>; [FromBase64String/GetString/Decrypt]; stsfld <FieldDef>` from `.cctor`."""
    assigned: dict[str, str] = {}
    i = 0
    n = len(il)
    last_str: str | None = None
    last_str_end = -1
    saw_b64 = False
    while i < n:
        op = il[i]
        if op == 0x72 and i + 5 <= n:  # ldstr
            tok = struct.unpack_from("<I", il, i + 1)[0]
            if (tok >> 24) == 0x70 and us_heap is not None:
                try:
                    entry = us_heap.get(tok & 0x00FFFFFF)
                    if entry is not None and entry.value is not None:
                        last_str = str(entry.value)
                        last_str_end = i + 5
                        saw_b64 = False
                except Exception:
                    pass
                i += 5
                continue
        elif op in (0x28, 0x6F) and i + 5 <= n:  # call / callvirt
            tok = struct.unpack_from("<I", il, i + 1)[0]
            cname = (mdef_names or {}).get(tok) or (mref_names or {}).get(tok) or ""
            if "frombase64string" in cname.lower():
                saw_b64 = True
            i += 5
            continue
        elif op == 0x80 and i + 5 <= n:  # stsfld
            tok = struct.unpack_from("<I", il, i + 1)[0]
            fn = fdef_names.get(tok)
            if fn and last_str is not None and (i - last_str_end) <= 24:
                short_fn = fn.split("::", 1)[-1]
                assigned[short_fn] = last_str
                if saw_b64 and encodings_out is not None:
                    encodings_out[short_fn] = "Base64"
                last_str = None
                saw_b64 = False
                i += 5
                continue
            last_str = None
            saw_b64 = False
            i += 5
            continue
        i += 1
    return assigned


def _extract_il_call_args(
    il: bytes,
    us_heap: Any,
    mdef_names: dict[int, str],
    mref_names: dict[int, str],
) -> list[dict[str, Any]]:
    """Extract call-site string & int32 literal arguments preceding CIL `call`/`callvirt`."""
    events: list[dict[str, Any]] = []
    recent_strs: list[str] = []
    last_int: int | None = None
    i = 0
    n = len(il)
    while i < n:
        op = il[i]
        if op == 0x72 and i + 5 <= n:  # ldstr
            tok = struct.unpack_from("<I", il, i + 1)[0]
            if (tok >> 24) == 0x70 and us_heap is not None:
                try:
                    entry = us_heap.get(tok & 0x00FFFFFF)
                    if entry is not None and entry.value is not None:
                        recent_strs.append(str(entry.value))
                        if len(recent_strs) > 4:
                            recent_strs.pop(0)
                except Exception:
                    pass
            i += 5
            continue
        if op == 0x20 and i + 5 <= n:  # ldc.i4
            last_int = struct.unpack_from("<i", il, i + 1)[0]
            i += 5
            continue
        if op == 0x1F and i + 2 <= n:  # ldc.i4.s
            last_int = struct.unpack_from("<b", il, i + 1)[0]
            i += 2
            continue
        if op in (0x28, 0x6F) and i + 5 <= n:  # call / callvirt
            tok = struct.unpack_from("<I", il, i + 1)[0]
            cname = mdef_names.get(tok) or mref_names.get(tok)
            if cname:
                base = cname.split("::", 1)[-1]
                if base in ("CreateDirectory", "UrlEncode", "Sleep", "Delete", "Exists", "DownloadString", "DownloadFileAsync", "DownloadFile"):
                    events.append(
                        {
                            "callee": base,
                            "recent_strs": list(recent_strs),
                            "last_int": last_int,
                        }
                    )
                if base not in ("Concat", "get_CurrentDirectory", "GetFolderPath", "Combine"):
                    recent_strs.clear()
                    last_int = None
            i += 5
            continue
        i += 1
    return events


def _try_decode_b64_text(s: str) -> str | None:
    cand = s.strip()
    if len(cand) < 4 or len(cand) > 256 or not re.fullmatch(r"[A-Za-z0-9+/=]+", cand):
        return None
    if len(cand) % 4 != 0 and not cand.endswith("="):
        return None
    pad = (-len(cand)) % 4
    try:
        raw = base64.b64decode(cand + "=" * pad, validate=True)
        dec = raw.decode("utf-8", errors="strict").strip()
    except Exception:
        return None
    if len(dec) >= 3 and all(32 <= ord(c) < 127 for c in dec):
        return dec
    return None


def _try_decode_b64_url(s: str) -> str | None:
    cand = s.strip()
    if len(cand) < 16 or len(cand) > 300 or not re.fullmatch(r"[A-Za-z0-9+/=]+", cand):
        return None
    pad = (-len(cand)) % 4
    try:
        dec = base64.b64decode(cand + "=" * pad).decode("utf-8", errors="ignore").strip()
    except Exception:
        return None
    if re.fullmatch(r"https?://[A-Za-z0-9._~:/?#\[\]@!&()*+,;=%-]{6,220}", dec):
        return dec
    return None


def analyze_dotnet_stealer_il(
    data: bytes,
    filename: str = "sample.exe",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Perform static CIL method-level analysis for .NET infostealers & RATs."""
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
    stealer_modules: list[str] = []

    for td in md.TypeDef.rows:
        tname = f"{td.TypeNamespace}.{td.TypeName}".lstrip(".")
        tlow = tname.lower()
        if any(h in tlow for h in _STEALER_CLASS_HINTS):
            _add_unique(stealer_modules, tname)
        for mref in td.MethodList or []:
            mi = mref.row_index
            mdef_names[0x06000000 | mi] = f"{tname}::{mref.row.Name}"
            mdef_owners[mi] = tname
        for fref in td.FieldList or []:
            fi = fref.row_index
            fdef_names[0x04000000 | fi] = f"{tname}::{fref.row.Name}"

    mref_names: dict[int, str] = {}
    if md.MemberRef:
        for ri, r in enumerate(md.MemberRef.rows, 1):
            mref_names[0x0A000000 | ri] = str(r.Name)

    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    decoded_c2_urls: list[str] = []
    build_versions: list[str] = []
    anti_analysis_functions: list[str] = []
    anti_analysis_method_details: dict[str, dict[str, Any]] = {}
    static_config_encodings: dict[str, str] = {}
    debugger_detection_apis: list[str] = []
    analyst_process_blacklist: list[str] = []
    sandbox_dll_blacklist: list[str] = []
    downloaded_dlls: list[dict[str, str]] = []
    seen_dlls: set[str] = set()
    token_regexes: list[str] = []
    targeted_domains: list[str] = []
    targeted_registry_keys: list[str] = []
    sysinfo_output_files: list[str] = []
    telegram_handles: list[str] = []
    watermark_telegram_bot: str | None = None
    advertised_projects: list[str] = []
    onion_urls: list[str] = []
    pinvoke_imports: list[dict[str, str]] = []
    pinvoke_map: dict[str, str] = {}
    shell_execution: list[dict[str, Any]] = []
    c2_command_dispatch: list[dict[str, Any]] = []
    window_hiding: list[dict[str, Any]] = []
    http_get_methods: list[str] = []
    http_post_methods: list[str] = []
    tls_cert_validation_bypass = False
    c2_ips: list[str] = []
    reconstructed_c2_urls: list[str] = []
    discord_webhooks: list[str] = []
    vt_evasion_lists: list[str] = []
    staging_directories: list[str] = []
    uac_bypass_commands: list[str] = []
    uac_bypass_binaries: list[str] = []
    targeted_file_extensions: list[str] = []
    targeted_wallets: list[str] = []
    static_config: dict[str, str] = {}
    static_config_decoded: dict[str, str] = {}
    pinvoke_callers: dict[str, list[str]] = {}
    managed_to_pinvoke: dict[str, str] = {}
    recon_methods: dict[str, str] = {}
    anti_sleep_apis: list[str] = []
    urlencoded_urls: list[str] = []
    sleep_delays_ms: list[dict[str, Any]] = []
    loader_sleep_ms: list[int] = []
    deleted_files: list[str] = []
    checked_files: list[str] = []
    telegram_bot_c2 = False
    malware_banners: list[str] = []

    # Detect .NET compiler language from AssemblyRef metadata
    asm_refs = [str(r.Name) for r in (md.AssemblyRef.rows if md.AssemblyRef else []) if r.Name]
    if any(a == "Microsoft.VisualBasic" for a in asm_refs):
        dotnet_compiler = "VB.NET"
    elif any(a == "FSharp.Core" for a in asm_refs):
        dotnet_compiler = "F#"
    else:
        dotnet_compiler = "C#"

    # Extract full P/Invoke ImplMap table (`[DllImport("<dll>")]`) + parameter names & debugger APIs
    if md.ImplMap:
        for r in md.ImplMap.rows:
            imp = str(r.ImportName or "").strip()
            dll = str(r.ImportScope.row.Name).strip() if (r.ImportScope and r.ImportScope.row and r.ImportScope.row.Name) else ""
            m_row = r.MemberForwarded.row if (r.MemberForwarded and r.MemberForwarded.row) else None
            managed = str(m_row.Name).strip() if (m_row and m_row.Name) else ""
            params = [str(p.row.Name) for p in (getattr(m_row, "ParamList", None) or []) if p.row and p.row.Name]
            if imp and dll:
                pinvoke_imports.append({"api": imp, "dll": dll, "managed_name": managed, "params": params})
                pinvoke_map.setdefault(imp, dll)
                if managed:
                    managed_to_pinvoke[managed] = imp
            if imp in _DEBUGGER_APIS:
                _add_unique(debugger_detection_apis, imp)

    for mi, r in enumerate(md.MethodDef.rows, 1):
        owner = mdef_owners.get(mi, "")
        mname = str(r.Name or "")
        owner_low = owner.lower()
        mname_low = mname.lower()
        il = _get_cil_body(pe, data, r.Rva)
        if not il:
            continue
        strs, calls = _extract_il_ops(il, us, mdef_names, mref_names)
        fields = _extract_il_fields(il, fdef_names)

        # 1. Base64-encoded C2 URLs & build version (especially in `.cctor` / config / main)
        for s in strs:
            b64_url = _try_decode_b64_url(s)
            if b64_url:
                _add_unique(decoded_c2_urls, b64_url)
                _add_unique(iocs["urls"], b64_url)
                host = (urlparse(b64_url).hostname or "").lower()
                if _is_routable_ip(host):
                    _add_unique(iocs["ips"], host)
                elif "." in host:
                    _add_unique(iocs["domains"], host)

            if (mname == ".cctor" or "config" in owner_low or "info" in owner_low or "silk" in owner_low) and VERSION_RE.match(s.strip()):
                _add_unique(build_versions, s.strip())

            # Watermarks, Telegram handles, advertised projects, .onion addresses
            for on in ONION_RE.findall(s):
                _add_unique(onion_urls, on.lower())
            for tg in re.findall(r"@[A-Za-z0-9_]{4,32}", s):
                _add_unique(telegram_handles, tg)
                if (tg.lower().endswith("bot") or "telegram:" in s.lower()) and (
                    not watermark_telegram_bot or not watermark_telegram_bot.lower().endswith("bot")
                ):
                    watermark_telegram_bot = tg
            m_proj = re.search(r"^\s*([A-Z][A-Za-z0-9_-]{2,24})\s+is\s+a\s+(?:handy\s+)?tool\b", s)
            if m_proj:
                _add_unique(advertised_projects, m_proj.group(1))

            # Targeted registry keys (e.g. WinSCP Sessions, Microsoft FTP, PuTTY, FileZilla)
            if re.match(r"^(?:Software|SYSTEM|SOFTWARE)\\[A-Za-z0-9_ .\\-]{6,120}$", s) and any(
                k in s.lower() for k in ("winscp", "sessions", "putty", "filezilla", "\\ftp", "outlook", "terminal server")
            ):
                _add_unique(targeted_registry_keys, s)
            if "discord.com/api/webhooks/" in s.lower() or "discordapp.com/api/webhooks/" in s.lower():
                _add_unique(discord_webhooks, s.strip())

            # System info output text file (e.g. `PC Information.txt`)
            if s.lower().endswith(".txt") and any(k in s.lower() for k in ("pc information", "system info", "sysinfo", "userinformation", "machineinfo")):
                _add_unique(sysinfo_output_files, s.strip())

        # 2. Anti-Analysis orchestrator & individual checks
        if "antianalysis" in owner_low or "anti" in owner_low:
            if mname_low in ("start", "run", "check", "runall"):
                for c in calls:
                    if "::" in c and c.split("::", 1)[0].lower() == owner_low:
                        callee = c.split("::", 1)[1]
                        if callee != ".ctor":
                            _add_unique(anti_analysis_functions, callee)
            if "debugger" in mname_low:
                for c in calls:
                    base_c = c.split("::")[-1]
                    if base_c in _DEBUGGER_APIS:
                        _add_unique(debugger_detection_apis, base_c)
            # Analyst process blacklist method
            proc_hits = [s for s in strs if s.lower().replace(".exe", "") in _ANALYST_TOOL_PROCS]
            if len(proc_hits) >= 3:
                for s in strs:
                    if re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", s):
                        _add_unique(analyst_process_blacklist, s)
            # Sandbox DLL blacklist method
            if "sandbox" in mname_low or any(x in strs for x in ("SbieDll", "snxhk", "cmdvrt32")):
                for s in strs:
                    if re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", s):
                        _add_unique(sandbox_dll_blacklist, s)

        # 3. Dynamic runtime DLL downloader (`DownloadFile` + `.dll` strings)
        if any("DownloadFile" in c for c in calls) or "dynamiclinklibrary" in owner_low:
            for s in strs:
                if s.lower().endswith(".dll"):
                    base_dll = s.replace("\\", "/").rsplit("/", 1)[-1]
                    if base_dll and base_dll.lower() not in seen_dlls:
                        seen_dlls.add(base_dll.lower())
                        # Short suffix name (e.g. `System.Data.SQLite.dll` -> `SQLite.dll`)
                        parts = base_dll.split(".")
                        short_dll = ".".join(parts[-2:]) if len(parts) >= 2 else base_dll
                        downloaded_dlls.append(
                            {
                                "raw_path": s,
                                "filename": base_dll,
                                "short_name": short_dll,
                            }
                        )

        # 4. Discord / OAuth token regex extractor (`FindTokens` or `Regex` + token patterns)
        if "token" in mname_low or "discord" in owner_low:
            for s in strs:
                if ("{24}" in s and "{27}" in s) or s.startswith("mfa\\.") or ("\\." in s and "{" in s and "[" in s):
                    _add_unique(token_regexes, s)

        # 5. DomainDetection pipe-delimited credential domains (`vk.com|facebook.com|...`)
        if "domain" in owner_low or "domain" in mname_low:
            for s in strs:
                if "|" in s and "." in s and not s.startswith("|---"):
                    for dom in s.split("|"):
                        d = dom.strip().lower()
                        if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,15}", d):
                            _add_unique(targeted_domains, d)

        # 6. Plaintext / Concat-constructed C2 IPs & URLs (e.g. `.cctor`: `http://` + `192.168.31.10` + `/path`)
        method_ips: list[str] = []
        method_scheme: str | None = None
        method_path: str | None = None
        for s in strs:
            st = s.strip()
            if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", st) and _is_routable_ip(st):
                _add_unique(method_ips, st)
                _add_unique(c2_ips, st)
                _add_unique(iocs["ips"], st)
            elif st in ("http://", "https://"):
                method_scheme = st
            elif st.startswith("/") and len(st) >= 3 and " " not in st and not st.lower().startswith("/c "):
                if method_path is None:
                    method_path = st
            elif URL_RE.fullmatch(st):
                _add_unique(reconstructed_c2_urls, st)
                _add_unique(iocs["urls"], st)
        if method_ips and method_scheme:
            built_url = f"{method_scheme}{method_ips[0]}{method_path or ''}"
            _add_unique(reconstructed_c2_urls, built_url)
            _add_unique(iocs["urls"], built_url)

        # 7. Shell execution methods (`ProcessStartInfo::set_FileName` + `Start`)
        if "set_FileName" in calls and "Start" in calls:
            proc_raw: str | None = None
            proc_name: str | None = None
            shell_args: str | None = None
            for s in strs:
                sl = s.lower().strip()
                if sl.endswith((".exe", "cmd", "powershell", "/sh", "/bash")):
                    proc_raw = s.strip()
                    proc_name = proc_raw.replace("\\", "/").rsplit("/", 1)[-1]
                elif sl.startswith(("/c", "-c", "-enc", "-e ", "-w ", "-nop")):
                    shell_args = s
            if proc_name:
                shell_execution.append(
                    {
                        "method": mname,
                        "owner": owner,
                        "process_name": proc_name,
                        "raw_path": proc_raw,
                        "arguments": shell_args,
                        "create_no_window": "set_CreateNoWindow" in calls,
                    }
                )

        # 8. C2 command dispatcher methods (`Contains` / `op_Equality` on bracketed or verb command tokens)
        if calls.count("Contains") >= 2 or calls.count("op_Equality") >= 3:
            cmd_tokens: list[str] = []
            for s in strs:
                st = s.strip()
                if re.fullmatch(r"\[<[a-zA-Z0-9_-]{2,24}>\]", st) or re.fullmatch(r"(?:[!/@#$])[a-zA-Z0-9_-]{2,20}", st):
                    _add_unique(cmd_tokens, st)
            if len(cmd_tokens) >= 2:
                classified: dict[str, str | None] = {
                    "sleep_command": next((c for c in cmd_tokens if "sleep" in c.lower() or "delay" in c.lower()), None),
                    "shell_command": next((c for c in cmd_tokens if "shell" in c.lower() or "cmd" in c.lower() or "exec" in c.lower()), None),
                    "download_command": next((c for c in cmd_tokens if "download" in c.lower() or "exfil" in c.lower()), None),
                    "upload_command": next((c for c in cmd_tokens if "upload" in c.lower() or "put" in c.lower()), None),
                }
                c2_command_dispatch.append(
                    {
                        "method": mname,
                        "owner": owner,
                        "commands": cmd_tokens,
                        **classified,
                    }
                )

        # 9. Window hiding / stealth (`ShowWindow` + `get_MainWindowTitle` / `GetConsoleWindow`)
        if any(c.endswith("ShowWindow") for c in calls) and (
            "get_MainWindowTitle" in calls or any(c.endswith("GetConsoleWindow") for c in calls)
        ):
            m_parent = re.match(r"^<([^>]+)>b__", mname)
            parent_method = m_parent.group(1) if m_parent else mname
            targets = [s.strip() for s in strs if s.strip().lower().endswith(".exe") or len(s.strip()) >= 4]
            window_hiding.append(
                {
                    "method": mname,
                    "parent_method": parent_method,
                    "target_window_titles": targets,
                    "uses_get_console_window": any(c.endswith("GetConsoleWindow") for c in calls),
                }
            )

        # 10. HTTP GET / POST C2 transport methods & TLS validation bypass
        if "set_ServerCertificateValidationCallback" in calls:
            tls_cert_validation_bypass = True
        if "set_Method" in calls and ("GetResponse" in calls or "GetRequestStream" in calls):
            if "GET" in strs:
                _add_unique(http_get_methods, mname)
            if "POST" in strs:
                _add_unique(http_post_methods, mname)

        # 11. VirusTotal / sandbox evasion list field names (`IsVirusTotal` / `AntiVT`)
        if "virustotal" in mname_low or "antivt" in owner_low:
            for fld in fields:
                fname_only = fld.split("::", 1)[-1]
                _add_unique(vt_evasion_lists, fname_only)

        # 12. UAC bypass commands & LOLBins (`ms-settings`, `fodhelper.exe`, `eventvwr`, `DelegateExecute`)
        if "uac" in owner_low or "bypass" in mname_low or any("ms-settings" in s.lower() for s in strs):
            for s in strs:
                sl = s.lower()
                if any(k in sl for k in ("ms-settings", "delegateexecute", "new-item", "set-itemproperty", "reg add")):
                    _add_unique(uac_bypass_commands, s)
                elif sl.strip() in ("fodhelper.exe", "eventvwr.exe", "computerdefaults.exe", "sdclt.exe"):
                    _add_unique(uac_bypass_binaries, s.strip())

        # 13. Staging directory created via `CreateDirectory` in password/credential collection methods
        if "CreateDirectory" in calls and ("password" in owner_low or "wallet" in owner_low or "stealer" in owner_low):
            for s in strs:
                st = s.strip().strip("\\/")
                if re.fullmatch(r"[A-Za-z0-9_-]{3,32}", st) and st.lower() not in (
                    "default", "login", "data", "passwords", "wallets", "cookies", "history", "downloads",
                ) and "wallet" not in owner_low:
                    _add_unique(staging_directories, st)

        # 14. File grabber targeted extensions (`SupportedExtensions` in `FileStealer`)
        if "filestealer" in owner_low or any("extension" in f.lower() for f in fields):
            if mname in (".ctor", ".cctor") or "extension" in mname_low:
                ext_cands = [
                    s.strip().lstrip(".")
                    for s in strs
                    if re.fullmatch(r"\.?[a-z0-9]{1,5}", s.strip()) and s.strip().lower() not in ("downloads", "docs")
                ]
                if len(ext_cands) >= 5:
                    for ec in ext_cands:
                        _add_unique(targeted_file_extensions, ec)

        # 15. Targeted cryptocurrency wallet list (`Wallets` / `CryptoWallet`)
        if "wallet" in owner_low and mname_low in ("run", "steal", "getwallets", "grab", ".cctor", ".ctor"):
            has_wallet_paths = any(
                any(w in s.lower() for w in ("exodus", "electrum", "atomic", "zcash", "monero", "coinomi", "metamask"))
                and ("\\" in s or "/" in s)
                for s in strs
            )
            if has_wallet_paths:
                for s in strs:
                    st = s.strip()
                    if re.fullmatch(r"[a-z][a-z0-9_-]{2,20}", st):
                        # Exclude staging folder names referenced in CreateDirectory/folder-check logs
                        if any(f"'{st}' folder" in msg.lower() or f'"{st}" folder' in msg.lower() for msg in strs):
                            _add_unique(staging_directories, st)
                            continue
                        _add_unique(targeted_wallets, st)

        # 16. `.cctor` static configuration field binding (`ldstr <val>; [FromBase64String]; stsfld <field>`)
        if mname == ".cctor" and any(k in owner_low for k in ("config", "setting", "program", "stub", "client", "main")):
            assigned = _extract_cctor_string_fields(
                il, us, fdef_names, mdef_names, mref_names, encodings_out=static_config_encodings
            )
            for k, v in assigned.items():
                static_config[k] = v
                if k.lower() in ("host", "ip", "server", "c2", "domain") and _is_routable_ip(v.strip()):
                    _add_unique(c2_ips, v.strip())
                    _add_unique(iocs["ips"], v.strip())
                if (
                    static_config_encodings.get(k) == "Base64"
                    or k.lower() in ("id", "tag", "campaign", "mutex", "host", "key", "xorkey", "group")
                    or v.endswith("=")
                ):
                    dec = _try_decode_b64_text(v)
                    if dec and dec != v:
                        static_config_decoded[k] = dec
                        if k not in static_config_encodings and "FromBase64String" in calls:
                            static_config_encodings[k] = "Base64"

        # 17. P/Invoke caller resolution & anti-sleep / recon API mapping
        for c in calls:
            base_c = c.split("::", 1)[-1]
            resolved_imp = managed_to_pinvoke.get(base_c) or (base_c if base_c in pinvoke_map else None)
            if resolved_imp:
                pinvoke_callers.setdefault(resolved_imp, [])
                _add_unique(pinvoke_callers[resolved_imp], mname)
                if resolved_imp == "SetThreadExecutionState":
                    _add_unique(anti_sleep_apis, resolved_imp)
                if resolved_imp == "capGetDriverDescriptionA":
                    recon_methods.setdefault("webcam_info", mname)
                if resolved_imp in ("GetForegroundWindow", "GetWindowText"):
                    recon_methods.setdefault("active_window", mname)
                if resolved_imp == "GetVolumeInformationA":
                    recon_methods.setdefault("disk_volume_info", mname)

        # 18. System recon method classification (CPU / AV / OS)
        if any("centralprocessor" in s.lower() or "processornamestring" in s.lower() for s in strs):
            recon_methods.setdefault("cpu_info", mname)
        if any("antivirusproduct" in s.lower() or "securitycenter" in s.lower() for s in strs):
            recon_methods.setdefault("av_enum", mname)

        # 19. Per-method Anti-Analysis, Sandbox DLL, Timing & Connectivity Check Details (`T1497`)
        is_aa_owner = any(k in owner_low for k in ("antianalysis", "anti_analysis", "sandbox", "evasion", "antivm", "antidebug"))
        is_aa_method = any(
            k in mname_low
            for k in (
                "sandbox", "cuckoo", "emulat", "blacklisted", "virustotal", "anyrun", "vtoranyrun",
                "debugg", "virtualmachine", "antivm", "wine", "checkforaa", "checkprograms", "isconnected",
            )
        )
        if (is_aa_owner or is_aa_method) and mname not in (".ctor", ".cctor") and not mname.startswith("get_"):
            if mname not in ("IsConnected", "GetProcessExecutablePath", "RunAntiAnalysisCheck"):
                _add_unique(anti_analysis_functions, mname)

            uses_b64 = "FromBase64String" in calls
            decoded_in_method: list[str] = []
            dlls_in_method: list[str] = []
            urls_in_method: list[str] = []
            for s in strs:
                val = (_try_decode_b64_text(s) if uses_b64 else None) or s
                if uses_b64 and val != s:
                    decoded_in_method.append(val)
                if val.lower().endswith(".dll") and len(val) <= 64 and "\\" not in val and "/" not in val:
                    _add_unique(dlls_in_method, val)
                    _add_unique(sandbox_dll_blacklist, val)
                if val.lower().startswith(("http://", "https://")):
                    _add_unique(urls_in_method, val)

            # Extract timing check delay (e.g., get_TickCount + Sleep(500))
            timing_ms: int | None = None
            if ("get_TickCount" in calls or "get_Ticks" in calls) and "Sleep" in calls:
                for sd_e in sleep_delays_ms:
                    if sd_e.get("method") == mname and sd_e.get("class") == owner:
                        timing_ms = sd_e.get("ms")
                        break
                if timing_ms is None:
                    for ev in _extract_il_call_args(il, us, mdef_names, mref_names):
                        if ev["callee"] == "Sleep" and ev.get("last_int") is not None:
                            timing_ms = ev["last_int"]
                            break

            # Extract directory/process/registry anti-analysis program blacklist checked via Contains
            checked_progs: list[str] = []
            if "Contains" in calls and any(c in calls for c in ("GetFiles", "GetProcesses", "OpenSubKey", "GetSubKeyNames")):
                for s in strs:
                    st = s.strip()
                    if 2 <= len(st) <= 40 and "\\" not in st and not st.lower().startswith(("http://", "https://", "software\\")):
                        _add_unique(checked_progs, st)

            if dlls_in_method or urls_in_method or timing_ms is not None or checked_progs or decoded_in_method:
                anti_analysis_method_details[mname] = {
                    "owner": owner,
                    "uses_base64": uses_b64,
                    "decoded_strings": decoded_in_method,
                    "dlls": dlls_in_method,
                    "dlls_csv": ",".join(dlls_in_method) if dlls_in_method else None,
                    "urls": urls_in_method,
                    "timing_sleep_ms": timing_ms,
                    "checked_programs": checked_progs,
                    "checked_program_count": len(checked_progs),
                }

        # 19. Dropper / Loader behaviors (`CreateDirectory`, `UrlEncode`, `Thread.Sleep`, `File.Delete`, `File.Exists`, Telegram Bot C2)
        has_tg_bot_url = any("api.telegram.org/bot" in s.lower() for s in strs)
        if has_tg_bot_url:
            telegram_bot_c2 = True
            for s in strs:
                m_ban = re.match(r"^\s*([A-Za-z][A-Za-z0-9_-]{3,32})\s*[-|:]", s)
                if m_ban and not m_ban.group(1).lower().startswith("http"):
                    _add_unique(malware_banners, m_ban.group(1))

        if any(
            c in calls
            for c in ("CreateDirectory", "UrlEncode", "Sleep", "Delete", "Exists", "DownloadString", "DownloadFileAsync", "DownloadFile")
        ):
            ev_list = _extract_il_call_args(il, us, mdef_names, mref_names)
            is_loader_method = (
                has_tg_bot_url
                or any(c in calls for c in ("UrlEncode", "DownloadString", "DownloadFileAsync", "DownloadFile", "Start"))
            )
            for ev in ev_list:
                ce = ev["callee"]
                rstrs = ev["recent_strs"]
                li = ev["last_int"]
                if ce == "CreateDirectory" and rstrs:
                    st = rstrs[-1].strip().strip("\\/")
                    if re.fullmatch(r"[A-Za-z0-9_-]{3,32}", st) and st.lower() not in (
                        "default", "login", "data", "passwords", "wallets", "cookies", "history", "downloads",
                    ):
                        _add_unique(staging_directories, st)
                elif ce == "UrlEncode" and rstrs:
                    for rs in reversed(rstrs):
                        if URL_RE.match(rs.strip()):
                            u = rs.strip()
                            _add_unique(urlencoded_urls, u)
                            _add_unique(iocs["urls"], u)
                            host = (urlparse(u).hostname or "").lower()
                            if host:
                                _add_unique(iocs["domains"], host)
                            break
                elif ce == "Sleep" and isinstance(li, int) and li > 0:
                    entry = {"class": owner, "method": mname, "ms": li}
                    if entry not in sleep_delays_ms:
                        sleep_delays_ms.append(entry)
                    if is_loader_method:
                        _add_unique(loader_sleep_ms, li)
                elif ce == "Delete" and rstrs:
                    fn = rstrs[-1].strip().replace("/", "\\").rsplit("\\", 1)[-1]
                    if re.fullmatch(r"[A-Za-z0-9_.-]{3,64}\.[A-Za-z0-9]{1,8}", fn):
                        # Prioritize dropped executable deletions (`*.exe`/`*.dll`/`*.bat`) ahead of session logs
                        if is_loader_method and fn not in deleted_files:
                            deleted_files.insert(0, fn)
                        else:
                            _add_unique(deleted_files, fn)
                elif ce == "Exists" and rstrs:
                    fn = rstrs[-1].strip().replace("/", "\\").rsplit("\\", 1)[-1]
                    if re.fullmatch(r"[A-Za-z0-9_.-]{3,64}\.[A-Za-z0-9]{1,8}", fn):
                        _add_unique(checked_files, fn)

    if staging_directories:
        targeted_wallets = [w for w in targeted_wallets if w not in staging_directories]

    crypto_string_decryption = _decrypt_dotnet_crypto_strings(pe, data)
    if crypto_string_decryption:
        for cu in crypto_string_decryption.get("decrypted_c2_urls", []):
            if cu not in decoded_c2_urls:
                decoded_c2_urls.append(cu)
            if cu not in iocs["urls"]:
                iocs["urls"].append(cu)
            parsed_cu = urlparse(cu)
            chost = (parsed_cu.hostname or "").strip().lower()
            if chost:
                try:
                    ipaddress.ip_address(chost)
                    if chost not in iocs["ips"]:
                        iocs["ips"].append(chost)
                    if chost not in c2_ips:
                        c2_ips.append(chost)
                except ValueError:
                    if "." in chost and chost not in iocs["domains"]:
                        iocs["domains"].append(chost)

    has_rat_config = (
        any(k.lower() in ("host", "server", "ip") for k in static_config)
        and any(k.lower() in ("port", "mutex", "currentmutex", "splitter", "key") for k in static_config)
    )
    has_signal = (
        len(stealer_modules) >= 2
        or bool(decoded_c2_urls)
        or bool(anti_analysis_functions)
        or bool(token_regexes)
        or bool(downloaded_dlls)
        or bool(c2_command_dispatch)
        or (bool(shell_execution) and (bool(http_get_methods) or bool(http_post_methods) or bool(window_hiding)))
        or has_rat_config
        or (bool(anti_sleep_apis) and bool(recon_methods))
        or telegram_bot_c2
        or (bool(urlencoded_urls) and (bool(deleted_files) or bool(staging_directories)))
        or bool(crypto_string_decryption)
    )
    if not has_signal:
        return None, [], iocs

    # Emit structured real-world SOC MITRE ATT&CK indicators
    if crypto_string_decryption:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": (
                    f".NET CIL Cryptographic String Decryption "
                    f"({crypto_string_decryption['decryptor_method']}: "
                    f"{crypto_string_decryption['algorithm']}-{crypto_string_decryption['cipher_mode']}, "
                    f"{crypto_string_decryption['decrypted_count']} strings)"
                ),
                "description": (
                    f"Method `{crypto_string_decryption['decryptor_method']}` decrypts Base64 `#US` strings via "
                    f"{crypto_string_decryption['algorithm']} ({crypto_string_decryption['cipher_mode']}/"
                    f"{crypto_string_decryption['padding_mode']}, {crypto_string_decryption['key_derivation']} key). "
                    f"Recovered {crypto_string_decryption['decrypted_count']} strings and C2 URLs "
                    f"{crypto_string_decryption.get('decrypted_c2_urls', [])}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "decryptor_method": crypto_string_decryption["decryptor_method"],
                    "algorithm": crypto_string_decryption["algorithm"],
                    "cipher_mode": crypto_string_decryption["cipher_mode"],
                    "key_derivation": crypto_string_decryption["key_derivation"],
                    "decrypted_count": crypto_string_decryption["decrypted_count"],
                    "decrypted_c2_urls": crypto_string_decryption.get("decrypted_c2_urls", []),
                    "decrypted_c2_ports": crypto_string_decryption.get("decrypted_c2_ports", []),
                },
            }
        )
    if telegram_bot_c2:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f".NET Telegram Bot API C2 / Exfiltration ({malware_banners[0] if malware_banners else (telegram_handles[0] if telegram_handles else 'Telegram Bot')})",
                "description": (
                    f"Communicates with api.telegram.org/bot; banners={malware_banners}; "
                    f"handles={telegram_handles}; staging_dirs={staging_directories}; deleted_files={deleted_files}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1102.002",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "malware_banners": malware_banners,
                    "telegram_handles": telegram_handles,
                    "staging_directories": staging_directories,
                    "deleted_files": deleted_files,
                    "checked_files": checked_files,
                },
            }
        )

    if urlencoded_urls:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f".NET Staged Payload / Dead-Drop URL ({urlencoded_urls[0]})",
                "description": (
                    f"Encodes and fetches remote payload URL(s): {urlencoded_urls}; "
                    f"loader_sleep_ms={loader_sleep_ms}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1102.001",
                "score_weight": 55,
                "source": "static",
                "evidence": {
                    "urlencoded_urls": urlencoded_urls,
                    "loader_sleep_ms": loader_sleep_ms,
                },
            }
        )
    if stealer_modules or token_regexes or targeted_registry_keys:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": f".NET Infostealer Modules Detected ({len(stealer_modules)} modules, Discord/WinSCP/Browser theft)",
                "description": (
                    f"Modules={stealer_modules[:8]}; token_regexes={len(token_regexes)}; "
                    f"targeted_domains={len(targeted_domains)}; registry_keys={targeted_registry_keys}."
                ),
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1555",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "stealer_modules": stealer_modules[:15],
                    "token_regexes": token_regexes,
                    "targeted_domains": targeted_domains,
                    "targeted_registry_keys": targeted_registry_keys,
                    "sysinfo_output_files": sysinfo_output_files,
                },
            }
        )

    if anti_analysis_functions or analyst_process_blacklist:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f".NET Anti-Analysis Evasion Suite ({len(anti_analysis_functions)} checks, {len(analyst_process_blacklist)} analyst tools)",
                "description": (
                    f"Invokes {anti_analysis_functions}; debugger APIs={debugger_detection_apis}; "
                    f"process blacklist={analyst_process_blacklist}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497",
                "score_weight": 75,
                "source": "static",
                "evidence": {
                    "anti_analysis_functions": anti_analysis_functions,
                    "debugger_detection_apis": debugger_detection_apis,
                    "analyst_process_blacklist": analyst_process_blacklist,
                    "sandbox_dll_blacklist": sandbox_dll_blacklist,
                },
            }
        )

    if decoded_c2_urls:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f".NET Stealer Base64-Encoded C2 Endpoint ({decoded_c2_urls[0]})",
                "description": f"Decoded Base64 C2 URL(s) {decoded_c2_urls}; build_version={build_versions}; bot={watermark_telegram_bot}.",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "decoded_c2_urls": decoded_c2_urls,
                    "build_versions": build_versions,
                    "watermark_telegram_bot": watermark_telegram_bot,
                    "advertised_projects": advertised_projects,
                },
            }
        )

    if downloaded_dlls:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Command and Control",
                "title": f".NET Dynamic Runtime DLL Download ({downloaded_dlls[0]['filename']}, {len(downloaded_dlls)} DLLs)",
                "description": f"Downloads runtime dependencies: {[d['filename'] for d in downloaded_dlls[:6]]}.",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 45,
                "source": "static",
                "evidence": {"downloaded_dlls": downloaded_dlls[:10]},
            }
        )

    if c2_command_dispatch or (shell_execution and (http_get_methods or http_post_methods)):
        cmds = c2_command_dispatch[0]["commands"] if c2_command_dispatch else []
        shells = [s["process_name"] for s in shell_execution]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f".NET HTTP Backdoor / RAT Command Dispatcher ({', '.join(cmds[:4]) or ', '.join(shells[:2])})",
                "description": (
                    f"Shell execution via {shells}; HTTP GET={http_get_methods}, POST={http_post_methods}; "
                    f"C2 IPs={c2_ips}; commands={cmds}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "shell_execution": shell_execution,
                    "c2_command_dispatch": c2_command_dispatch,
                    "http_get_methods": http_get_methods,
                    "http_post_methods": http_post_methods,
                    "c2_ips": c2_ips,
                    "reconstructed_c2_urls": reconstructed_c2_urls,
                    "tls_cert_validation_bypass": tls_cert_validation_bypass,
                },
            }
        )

    hidden_titles = [t for w in window_hiding for t in w.get("target_window_titles", [])]
    if window_hiding:
        is_msbuild = any("msbuild" in t.lower() for t in hidden_titles)
        indicators.append(
            {
                "severity": "malicious" if is_msbuild else "suspicious",
                "category": "Defense Evasion",
                "title": (
                    "MSBuild Inline-Task Stealth Window Hiding (T1127.001 / T1564.003)"
                    if is_msbuild
                    else ".NET Console/Process Window Hiding via P/Invoke ShowWindow"
                ),
                "description": f"Hides window(s) {hidden_titles or ['console']} via P/Invoke {pinvoke_map}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1127.001" if is_msbuild else "T1564.003",
                "score_weight": 55 if is_msbuild else 35,
                "source": "static",
                "evidence": {
                    "window_hiding": window_hiding,
                    "pinvoke_map": pinvoke_map,
                },
            }
        )

    if uac_bypass_commands or uac_bypass_binaries:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Privilege Escalation",
                "title": f".NET UAC Bypass Routine Detected ({', '.join(uac_bypass_binaries[:3]) or 'ms-settings'})",
                "description": f"Invokes UAC bypass commands ({len(uac_bypass_commands)}) via {uac_bypass_binaries}.",
                "mitre_tactic": "Privilege Escalation",
                "mitre_technique": "T1548.002",
                "score_weight": 60,
                "source": "static",
                "evidence": {
                    "uac_bypass_commands": uac_bypass_commands,
                    "uac_bypass_binaries": uac_bypass_binaries,
                },
            }
        )

    if discord_webhooks:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": ".NET Infostealer Exfiltration via Discord Webhook",
                "description": f"Hardcoded Discord webhook endpoint(s): {discord_webhooks[:2]}",
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1567",
                "score_weight": 65,
                "source": "static",
                "evidence": {"discord_webhooks": discord_webhooks[:5]},
            }
        )

    if has_rat_config:
        cfg_vals_low = " ".join(str(v).lower() for v in static_config.values())
        rat_family = None
        if "revenge-rat" in cfg_vals_low or "revengerat" in cfg_vals_low:
            rat_family = "RevengeRAT"
        elif "asyncrat" in cfg_vals_low:
            rat_family = "AsyncRAT"
        elif "njrat" in cfg_vals_low:
            rat_family = "NjRAT"
        elif "quasar" in cfg_vals_low:
            rat_family = "QuasarRAT"
        elif "lime" in cfg_vals_low:
            rat_family = "LimeRAT"
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f".NET RAT Static Configuration Extracted{f' ({rat_family})' if rat_family else ''}",
                "description": (
                    f"Compiler={dotnet_compiler}; C2={static_config.get('host') or static_config.get('Host')}:{static_config.get('port') or static_config.get('Port')}; "
                    f"decoded={static_config_decoded}; recon={recon_methods}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071",
                "score_weight": 95,
                "source": "static",
                "evidence": {
                    "family": rat_family,
                    "dotnet_compiler": dotnet_compiler,
                    "static_config": static_config,
                    "static_config_decoded": static_config_decoded,
                    "recon_methods": recon_methods,
                    "anti_sleep_apis": anti_sleep_apis,
                },
            }
        )

    if "webcam_info" in recon_methods:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Collection",
                "title": f".NET Webcam / Video Capture Device Enumeration ({recon_methods['webcam_info']})",
                "description": "Calls `capGetDriverDescriptionA` (avicap32.dll) to detect victim camera hardware.",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1125",
                "score_weight": 40,
                "source": "static",
                "evidence": {"method": recon_methods["webcam_info"], "api": "capGetDriverDescriptionA"},
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "dotnet_compiler": dotnet_compiler,
        "stealer_modules": stealer_modules,
        "static_config": static_config,
        "static_config_encodings": static_config_encodings,
        "static_config_decoded": static_config_decoded,
        "decoded_c2_urls": decoded_c2_urls,
        "c2_ips": c2_ips,
        "reconstructed_c2_urls": reconstructed_c2_urls,
        "discord_webhooks": discord_webhooks,
        "build_versions": build_versions,
        "anti_analysis_functions": anti_analysis_functions,
        "anti_analysis_function_count": len(anti_analysis_functions),
        "anti_analysis_method_details": anti_analysis_method_details,
        "vt_evasion_lists": vt_evasion_lists,
        "debugger_detection_apis": debugger_detection_apis,
        "analyst_process_blacklist": analyst_process_blacklist,
        "analyst_process_count": len(analyst_process_blacklist),
        "sandbox_dll_blacklist": sandbox_dll_blacklist,
        "downloaded_dlls": downloaded_dlls,
        "token_regexes": token_regexes,
        "targeted_domains": targeted_domains,
        "targeted_domain_count": len(targeted_domains),
        "targeted_registry_keys": targeted_registry_keys,
        "staging_directories": staging_directories,
        "uac_bypass_commands": uac_bypass_commands,
        "uac_bypass_binaries": uac_bypass_binaries,
        "targeted_file_extensions": targeted_file_extensions,
        "targeted_file_extension_count": len(targeted_file_extensions),
        "targeted_wallets": targeted_wallets,
        "sysinfo_output_files": sysinfo_output_files,
        "telegram_handles": telegram_handles,
        "watermark_telegram_bot": watermark_telegram_bot,
        "advertised_projects": advertised_projects,
        "onion_urls": onion_urls,
        "pinvoke_imports": pinvoke_imports,
        "pinvoke_map": pinvoke_map,
        "pinvoke_callers": pinvoke_callers,
        "recon_methods": recon_methods,
        "anti_sleep_apis": anti_sleep_apis,
        "shell_execution": shell_execution,
        "c2_command_dispatch": c2_command_dispatch,
        "window_hiding": window_hiding,
        "http_get_methods": http_get_methods,
        "http_post_methods": http_post_methods,
        "tls_cert_validation_bypass": tls_cert_validation_bypass,
        "urlencoded_urls": urlencoded_urls,
        "sleep_delays_ms": sleep_delays_ms,
        "loader_sleep_ms": loader_sleep_ms,
        "deleted_files": deleted_files,
        "checked_files": checked_files,
        "telegram_bot_c2": telegram_bot_c2,
        "malware_banners": malware_banners,
        "crypto_string_decryption": crypto_string_decryption,
    }
    return meta, indicators, iocs
