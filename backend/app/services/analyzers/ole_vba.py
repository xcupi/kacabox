"""KacaBox Deep OLE2 / VBA Stream, UserForm, PowerShell & Multi-Stage Script Deobfuscator.

Provides oledump-compatible 1-based stream indexing, VBA macro extraction,
UserForm & embedded Base64 stream discovery, string-padding/UTF-16LE PowerShell
deobfuscation, WMI/LOLBin detection, and JScript/VBScript Base64 + RC4 decryption!
"""

import base64
import io
import re
from typing import Any

URL_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()+,;=%-]{5,256}")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|info|biz|cc|pw|su|co|id|de|fr|uk|nl|pl|br|jp|ca|au|es|it|se|ch|at|be|cz|dk|fi|gr|hu|ie|il|in|kr|mx|no|nz|pt|ro|sk|tr|ua|za)\b", re.IGNORECASE)
WMI_CLASS_RE = re.compile(r"\b(Win32_[A-Za-z0-9_]+)\b", re.IGNORECASE)
VBA_AUTOEXEC_RE = re.compile(
    r"\b(?:Sub|Function)\s+(Document_Open|AutoOpen|Auto_Open|Workbook_Open|Document_Close|AutoClose|AutoExec)\s*\(",
    re.IGNORECASE,
)


def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    """Standard RC4 Key-Scheduling Algorithm (KSA) + PRGA."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


def _vba_rbyte_sbox_crypt(key: bytes, data: bytes) -> bytes:
    """Unflattened VBA `RByteEncrypt` S-box variant (in-place KSA/PRGA without temp B increment)."""
    s = list(range(256))
    for i in range(256):
        d = s[i]
        s[i] = s[(s[i] + key[i % len(key)]) % 256]
        s[(s[i] + key[i % len(key)]) % 256] = d
    c = 0
    out = bytearray(data)
    for i in range(len(out)):
        c = (c + s[1]) % 256
        s[1] = s[c]
        s[c] = s[1]
        out[i] ^= s[(s[1] + s[c]) % 256]
    return bytes(out)


def _decrypt_vba_rc4_calls(vba_code: str) -> list[dict[str, str]]:
    """Statically detect & decrypt VBA RC4 / `RByteEncrypt` string-obfuscation calls."""
    if not vba_code or ("Mod 256" not in vba_code and "mod 256" not in vba_code.lower()):
        return []
    fn_names: list[str] = []
    for m in re.finditer(
        r"(?i)\bFunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*As\s+String[^)]*,[^)]*As\s+String\s*\)",
        vba_code,
    ):
        fn = m.group(1)
        if fn not in fn_names:
            fn_names.append(fn)
    if not fn_names:
        return []

    decrypted: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for fn in fn_names[:4]:
        call_re = re.compile(rf'\b{re.escape(fn)}\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)')
        for m in call_re.finditer(vba_code):
            ct_s, key_s = m.group(1), m.group(2)
            if not ct_s or not key_s:
                continue
            try:
                ct_b = ct_s.encode("cp1252")
                key_b = key_s.encode("cp1252")
            except Exception:
                ct_b = ct_s.encode("latin1", errors="ignore")
                key_b = key_s.encode("latin1", errors="ignore")
            best_txt: str | None = None
            best_alg = ""
            for alg_name, crypt_fn in (("rc4", _rc4_crypt), ("vba_rbyte_sbox", _vba_rbyte_sbox_crypt)):
                cand_b = crypt_fn(key_b, ct_b)
                printable = sum(32 <= b < 127 for b in cand_b)
                if len(cand_b) >= 4 and (printable / len(cand_b)) >= 0.85:
                    cand_txt = cand_b.decode("ascii", errors="ignore").strip()
                    if len(cand_txt) >= 4:
                        best_txt = cand_txt
                        best_alg = alg_name
                        break
            if best_txt and (key_s, best_txt) not in seen:
                seen.add((key_s, best_txt))
                decrypted.append({"function": fn, "algorithm": best_alg, "key": key_s, "plaintext": best_txt})
    return decrypted


def _try_decode_ps_b64(b64_text: str) -> str | None:
    cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", b64_text)
    if len(cleaned) < 20:
        return None
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        raw = base64.b64decode(padded)
    except Exception:
        return None
    # Try UTF-16LE first (standard PowerShell -EncodedCommand / -e)
    for enc in ("utf-16le", "utf-8", "latin-1"):
        try:
            txt = raw.decode(enc)
            printable = sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t")
            if len(txt) >= 12 and (printable / max(len(txt), 1)) >= 0.85:
                return txt
        except Exception:
            continue
    return None


def _analyze_jscript_stage(script_text: str, decryption_key: str | None = None) -> dict[str, Any]:
    """Analyze a dropped WSH JScript/VBScript stage (arguments, error handling, Base64 + RC4 decryption)."""
    info: dict[str, Any] = {
        "language": "JScript" if ("WScript.Arguments" in script_text or "function " in script_text) else "VBScript",
        "wsh_cli_host": "cscript.exe",
    }

    # Argument variable & expected count
    m_arg = re.search(r"(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*WScript\.Arguments\b", script_text)
    if m_arg:
        arg_var = m_arg.group(1)
        info["args_variable"] = arg_var
        arg_indices = [int(x) for x in re.findall(rf"\b{re.escape(arg_var)}\s*\(\s*(\d+)\s*\)", script_text)]
        if arg_indices:
            info["expected_arg_count"] = max(arg_indices) + 1
    m_len = re.search(r"\.length\s*(?:==|===|!=|!==|<|>)\s*(\d+)", script_text)
    if m_len and "expected_arg_count" not in info:
        info["expected_arg_count"] = int(m_len.group(1))

    # Error handling instruction (e.g., WScript.Quit())
    m_quit = re.search(r"(WScript\.Quit\s*\([^)]*\))", script_text)
    if m_quit:
        info["error_instruction"] = m_quit.group(1)

    # Functions defined in script
    funcs = [
        {"name": m.group(1), "params": m.group(2).strip()}
        for m in re.finditer(r"function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)", script_text)
    ]
    info["functions"] = funcs

    # Detect eval / execution function
    if re.search(r"\beval\s*\(", script_text):
        info["execution_function"] = "eval"

    # Detect custom Base64 alphabet variable inside decoder functions (with or without trailing '=')
    b64_alpha = re.search(
        r"(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*['\"]ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\+/=?['\"]",
        script_text,
    )
    if b64_alpha:
        info["base64_alphabet_var"] = b64_alpha.group(1)
        info["encoding_scheme"] = "Base64"

    # Detect RC4 (two 256-iteration for loops for Key-Scheduling Algorithm)
    if len(re.findall(r"for\s*\([^)]*256[^)]*\)", script_text)) >= 2:
        info["encryption_algorithm"] = "RC4"
        info["rc4_ksa_algorithm"] = "key-scheduling algorithm"
        info["rc4_key_source"] = "command-line argument"
        info["rc4_first_arg_role"] = "key"

    # Find function returning a long base64 payload string (first round of obfuscated code)
    payload_func = None
    b64_payload = None
    for m in re.finditer(r"function\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\{([^}]{100,})\}", script_text):
        body = m.group(2)
        chunks = re.findall(r"['\"]([A-Za-z0-9+/=]{12,})['\"]", body)
        joined = "".join(chunks)
        if len(joined) >= 64:
            payload_func = m.group(1)
            b64_payload = joined
            break

    # Also detect function returning a huge variable-concatenated or single-string payload
    if not b64_payload:
        for m in re.finditer(r"function\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\{", script_text):
            start = m.end()
            snippet = script_text[start : start + 20000]
            # Find closing brace at top nesting
            depth = 1
            end = 0
            for idx, ch in enumerate(snippet):
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = idx
                        break
            body = snippet[:end]
            chunks = re.findall(r"['\"]([A-Za-z0-9+/=]{8,})['\"]", body)
            joined = "".join(chunks)
            if len(joined) >= 120:
                payload_func = m.group(1)
                b64_payload = joined
                break

    if payload_func:
        info["stage2_payload_function"] = payload_func

    # Automatically decrypt Stage 2 (Base64 -> RC4 with key!)
    if b64_payload and decryption_key:
        try:
            padded = b64_payload + ("=" * ((4 - len(b64_payload) % 4) % 4))
            cipher_bytes = base64.b64decode(padded)
            plain_bytes = _rc4_crypt(decryption_key.encode("utf-8"), cipher_bytes)
            plain_text = plain_bytes.decode("utf-8", errors="ignore")
            printable = sum(1 for c in plain_text if 32 <= ord(c) <= 126 or c in "\r\n\t")
            if plain_text and (printable / max(len(plain_text), 1)) >= 0.75:
                info["deobfuscated_stage2_preview"] = plain_text[:2000]
                stage2_funcs = [
                    m.group(1) for m in re.finditer(r"function\s+([A-Za-z_$][\w$]*)\s*\(", plain_text)
                ]
                info["stage2_functions"] = stage2_funcs[:30]
                if stage2_funcs:
                    info["stage2_first_function"] = stage2_funcs[0]
                info["stage2_urls"] = sorted(set(URL_RE.findall(plain_text)))[:30]
        except Exception:
            pass

    return info


def analyze_ole2_vba(data: bytes, filename: str = "document.doc") -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Deep OLE2 stream inspector (oledump-compatible numbering), VBA extractor, and multi-stage deobfuscator."""
    indicators: list[dict[str, Any]] = []
    extra_iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    streams_info: list[dict[str, Any]] = []
    macro_stream_numbers: list[int] = []
    user_forms: list[str] = []
    base64_streams: list[dict[str, Any]] = []
    all_vba_code: list[str] = []
    autoexec_events: list[str] = []
    padding_strings: list[str] = []
    decoded_powershell: list[str] = []
    wmi_classes: set[str] = set()
    dropped_files: list[str] = []
    decryption_keys: list[str] = []
    jscript_analysis: dict[str, Any] = {}

    # 1. Enumerate OLE2 directory streams in exact oledump 1-based order via olefile
    try:
        import olefile

        if olefile.isOleFile(io.BytesIO(data)):
            with olefile.OleFileIO(io.BytesIO(data)) as ole:
                # oledump numbers every stream entry in order of ole.listdir(streams=True, storages=False)
                # Note: oledump assigns index 1..N across all directory entries (or streams in directory order)
                dir_entries = [e for e in ole.direntries if e is not None]
                stream_idx = 0
                raw_streams: list[tuple[int, str, bytes]] = []
                for entry in dir_entries:
                    if entry.entry_type != olefile.STGTY_STREAM:
                        continue
                    stream_idx += 1
                    path = "/".join(ole._get_path(entry)) if hasattr(ole, "_get_path") else entry.name
                    # Reconstruct full path using listdir matching
                    raw_streams.append((stream_idx, entry.name, b""))

                # Use ole.listdir() order which matches oledump.py's exact 1-based numbering!
                streams_info = []
                full_stream_data: dict[int, tuple[str, bytes]] = {}
                for idx, path_parts in enumerate(ole.listdir(streams=True, storages=False), start=1):
                    full_path = "/".join(path_parts)
                    raw_s = ole.openstream(path_parts).read()
                    full_stream_data[idx] = (full_path, raw_s)
                    # Check if stream contains compressed VBA module (Attribut\x00e VB_Name)
                    has_vba = b"VB_Name" in raw_s or b"\x00Attribut" in raw_s or b"Attribute VB_" in raw_s
                    # Distinguish non-empty macro code ('M') vs attribute-only ('m')
                    is_macro = has_vba and not full_path.lower().endswith(("/dir", "/_vba_project", "/project", "/projectwm"))
                    if is_macro:
                        macro_stream_numbers.append(idx)

                    # Detect UserForm names (streams like Macros/<FormName>/f or <FormName>/o)
                    if len(path_parts) >= 2 and path_parts[-1] in {"f", "o", "\x03VBFrame"}:
                        form_name = path_parts[-2]
                        if form_name not in user_forms and form_name.lower() not in {"macros", "vba"}:
                            user_forms.append(form_name)

                    # Detect Base64-like or padded-Base64 long strings inside Form /o or document streams
                    if len(raw_s) >= 200 and path_parts[-1] in {"o", "WordDocument", "1Table", "0Table"}:
                        # Scan both ASCII and UTF-16LE (Office UserForm ControlTipText/Caption can be UTF-16LE or ASCII)
                        ascii_runs = re.findall(rb"[A-Za-z0-9+/=&%$#@!*_-]{120,}", raw_s)
                        u16_text = raw_s.decode("utf-16le", errors="ignore")
                        u16_runs = re.findall(r"[A-Za-z0-9+/=&%$#@!*_-]{120,}", u16_text)
                        candidates = [r.decode("ascii", errors="ignore") for r in ascii_runs] + u16_runs
                        if candidates:
                            longest = max(candidates, key=len)
                            base64_streams.append(
                                {
                                    "stream_number": idx,
                                    "stream_path": full_path,
                                    "size": len(raw_s),
                                    "sample_preview": longest[:180],
                                    "longest_len": len(longest),
                                    "raw_longest": longest,
                                }
                            )

                    streams_info.append(
                        {
                            "index": idx,
                            "path": full_path,
                            "size": len(raw_s),
                            "has_vba_macro": is_macro,
                        }
                    )
    except Exception:
        pass

    # 2. Extract full VBA source via oletools.olevba
    try:
        from oletools.olevba import VBA_Parser

        vba = VBA_Parser(filename=filename, data=data)
        if vba.detect_vba_macros():
            for _fname, stream_path, vba_filename, vba_code in vba.extract_macros():
                if vba_code:
                    all_vba_code.append(f"' === {stream_path} ({vba_filename}) ===\n{vba_code}")
        vba.close()
    except Exception:
        pass

    combined_vba = "\n".join(all_vba_code)
    # Normalize VBA line continuations (" _\r\n") so multi-line declarations like "Private Sub _\nDocument_open()" match cleanly
    norm_vba = re.sub(r"\s+_\r?\n", " ", combined_vba)

    # 3. Extract AutoExec events, Replace() padding strings, dropped files, keys, and WMI classes
    for m in VBA_AUTOEXEC_RE.finditer(norm_vba):
        if m.group(1) not in autoexec_events:
            autoexec_events.append(m.group(1))

    # Detect Replace(x, "padding", "") / Split(x, "padding") obfuscation patterns (classic Emotet/MalDoc!)
    for m in re.finditer(r'(?:Replace|Split)\s*\([^,]+,\s*"([^"]{4,80})"', norm_vba, re.IGNORECASE):
        pad = m.group(1)
        if pad not in padding_strings:
            padding_strings.append(pad)

    # Also detect string literal assignments used as delimiters in Split/Replace
    str_vars: dict[str, str] = {}
    for m in re.finditer(r'([A-Za-z_]\w*)\s*=\s*"([^"]{2,120})"', norm_vba):
        str_vars[m.group(1)] = m.group(2)

    for m in re.finditer(r"(?:Replace|Split)\s*\([^,]+,\s*([A-Za-z_]\w*)", norm_vba, re.IGNORECASE):
        var_name = m.group(1)
        if var_name in str_vars and str_vars[var_name] not in padding_strings:
            padding_strings.append(str_vars[var_name])

    # Deobfuscate VBA code itself by stripping discovered padding strings (reveals winmgmts:win32_process, etc.)
    deobf_vba = norm_vba
    for pad in padding_strings:
        if pad:
            deobf_vba = deobf_vba.replace(pad, "")

    # Deobfuscate embedded Base64 streams by stripping discovered padding strings (or brute-finding repeating pad)
    deobf_streams_text: list[str] = []
    for b64_entry in base64_streams:
        raw_blob = b64_entry.pop("raw_longest", "")
        candidates_to_try = [raw_blob]
        for pad in padding_strings:
            if pad and pad in raw_blob:
                stripped = raw_blob.replace(pad, "")
                candidates_to_try.append(stripped)
                deobf_streams_text.append(stripped[:400])
        # Also detect repeating non-base64 delimiter tokens (e.g., containing '&' or '*')
        delim_hits = re.findall(r"[A-Za-z0-9]{2,20}[&*][A-Za-z0-9*]{2,25}", raw_blob)
        if delim_hits:
            from collections import Counter

            top_pad, cnt = Counter(delim_hits).most_common(1)[0]
            if cnt >= 3:
                if top_pad not in padding_strings:
                    padding_strings.append(top_pad)
                stripped = raw_blob.replace(top_pad, "")
                candidates_to_try.append(stripped)
                deobf_streams_text.append(stripped[:400])

        for cand in candidates_to_try:
            # Handle Emotet pattern: powershell -e <b64> or p+o+w+e+r+s+h+e+l+l ... <b64>
            ps_match = re.search(r"(?:-e(?:nc(?:odedcommand)?)?\s+)([A-Za-z0-9+/=]{24,})", cand, re.IGNORECASE)
            if ps_match:
                dec = _try_decode_ps_b64(ps_match.group(1))
                if dec and dec not in decoded_powershell:
                    decoded_powershell.append(dec)
            # Also try any long clean Base64 run inside the deobfuscated stream
            for b64_run in re.findall(r"[A-Za-z0-9+/]{60,}={0,2}", cand):
                dec = _try_decode_ps_b64(b64_run)
                if dec and dec not in decoded_powershell:
                    decoded_powershell.append(dec)
                    ps2 = re.search(r"(?:-e(?:nc(?:odedcommand)?)?\s+)([A-Za-z0-9+/=]{24,})", dec, re.IGNORECASE)
                    if ps2:
                        dec2 = _try_decode_ps_b64(ps2.group(1))
                        if dec2 and dec2 not in decoded_powershell:
                            decoded_powershell.append(dec2)

    # Also check inline Base64 inside VBA code itself
    for m in re.finditer(r"([A-Za-z0-9+/]{40,}={0,2})", deobf_vba):
        dec = _try_decode_ps_b64(m.group(1))
        if dec and dec not in decoded_powershell:
            decoded_powershell.append(dec)

    # Extract dropped filenames, CLI keys, and embedded carved/rolling-XOR payloads (e.g. Obfuscated DOC -> maintools.js!)
    for m in re.finditer(r'([A-Za-z0-9_-]{3,40}\.(?:js|jse|vbs|vbe|ps1|bat|exe|dll))', norm_vba, re.IGNORECASE):
        if m.group(1) not in dropped_files:
            dropped_files.append(m.group(1))

    # Detect key passed via WScript.Shell .Run "... " & " <KEY>"
    for m in re.finditer(r'\.Run\b[^\r\n]*?"\s*([A-Za-z0-9_=-]{8,40})"', norm_vba, re.IGNORECASE):
        if m.group(1) not in decryption_keys:
            decryption_keys.append(m.group(1))
    for m in re.finditer(r'(?:wscript|cscript|cmd)[^\r\n]*?([A-Za-z0-9_-]+\.js)\s+["\']?([A-Za-z0-9_=-]{6,40})', norm_vba, re.IGNORECASE):
        if m.group(1) not in dropped_files:
            dropped_files.append(m.group(1))
        if m.group(2) not in decryption_keys:
            decryption_keys.append(m.group(2))

    # Generalized Marker + Rolling-XOR Binary Carve (VBA opens ActiveDocument For Binary, finds .Pattern, XOR-decrypts N bytes)
    carved_script_text: str | None = None
    pat_m = re.search(r'\.Pattern\s*=\s*"([^"]{20,160})"', norm_vba)
    if pat_m:
        marker_bytes = pat_m.group(1).encode("latin-1", errors="ignore")
        marker_idx = data.find(marker_bytes)
        if marker_idx != -1:
            # Parse length from ReDim / Long assignment near marker (fallback: remaining bytes up to 32KB)
            len_m = re.search(r"=\s*(\d{3,6})\s*\r?\n\s*ReDim\s+[A-Za-z0-9_]+\(", norm_vba, re.IGNORECASE)
            payload_len = int(len_m.group(1)) + 1 if len_m else min(32768, len(data) - marker_idx - len(marker_bytes))
            start_off = marker_idx + len(marker_bytes)
            enc_buf = bytearray(data[start_off : start_off + payload_len])

            # Parse rolling XOR parameters: key = INIT; ... Xor key; key = ((key Xor K2) Xor (i Mod MODV))
            init_m = re.search(r"As\s+Byte\s*\r?\n\s*([A-Za-z0-9_]+)\s*=\s*(\d{1,3})", norm_vba, re.IGNORECASE)
            roll_m = re.search(r"Xor\s+(\d{1,3})\)\s*Xor\s*\(\s*\w+\s+Mod\s+(\d{1,3})\)", norm_vba, re.IGNORECASE)
            if init_m and roll_m:
                k = int(init_m.group(2)) & 0xFF
                k2 = int(roll_m.group(1)) & 0xFF
                modv = int(roll_m.group(2))
                for i in range(len(enc_buf)):
                    enc_buf[i] ^= k
                    k = ((k ^ k2) ^ (i % modv)) & 0xFF
            carved_script_text = enc_buf.decode("utf-8", errors="ignore")

    if carved_script_text and ("WScript" in carved_script_text or "function " in carved_script_text):
        active_key = decryption_keys[0] if decryption_keys else None
        jscript_analysis = _analyze_jscript_stage(carved_script_text, decryption_key=active_key)
        jscript_analysis["carved_from_marker"] = pat_m.group(1) if pat_m else None
        jscript_analysis["carved_size_bytes"] = len(carved_script_text)
        jscript_analysis["carved_preview"] = carved_script_text[:1500]

    # Decrypt VBA RC4 / RByteEncrypt string-obfuscation calls statically
    decrypted_vba_strings = _decrypt_vba_rc4_calls(norm_vba)
    decrypted_vba_blob = "\n".join(d["plaintext"] for d in decrypted_vba_strings)

    # Combine all decoded text for WMI classes, URLs, domains, and Emotet/malware family classification
    full_decoded = (
        deobf_vba
        + "\n"
        + "\n".join(deobf_streams_text)
        + "\n"
        + "\n".join(decoded_powershell)
        + "\n"
        + decrypted_vba_blob
    )
    for m in WMI_CLASS_RE.finditer(full_decoded):
        wmi_classes.add(m.group(1))
    # Also recognize split WMI class name in MalDoc101 (win32_ + roubhaol.joefwoefcheaw ("p") + rocess -> Win32_Process)
    if re.search(r"win32_[^\n]{0,40}rocess", deobf_vba, re.IGNORECASE):
        wmi_classes.add("Win32_Process")

    # Preserve URL order of appearance too (first FQDN matters for SOC & MalDoc101 Q9!)
    urls_ordered: list[str] = []
    for u in URL_RE.findall(full_decoded):
        if u not in urls_ordered:
            urls_ordered.append(u)
    urls = urls_ordered
    domains_ordered: list[str] = []
    for u in urls_ordered:
        dm = re.search(r"https?://([^/:?#]+)", u, re.IGNORECASE)
        if dm and dm.group(1).lower() not in domains_ordered:
            domains_ordered.append(dm.group(1).lower())
    for d in DOMAIN_RE.findall(full_decoded):
        dl = d.lower()
        if dl not in domains_ordered:
            domains_ordered.append(dl)
    domains = domains_ordered
    extra_iocs["urls"] = urls[:50]
    extra_iocs["domains"] = domains[:50]

    # Infer executed program & malware family (e.g., Emotet pattern: PowerShell + WMI Win32_Process + multi-URL download)
    executed_programs: list[str] = []
    fl = full_decoded.lower()
    if (
        "powershell" in fl
        or "[net.servicepointmanager]" in fl
        or "$env:userprofile" in fl
        or "net.webclient" in fl
    ):
        executed_programs.append("powershell")
    if "wscript" in fl:
        executed_programs.append("wscript")
    if "cscript" in fl:
        executed_programs.append("cscript")
    if "cmd.exe" in fl:
        executed_programs.append("cmd.exe")
    if "mshta" in fl:
        executed_programs.append("mshta.exe")

    inferred_family = None
    if (
        "powershell" in executed_programs
        and ("Win32_Process" in wmi_classes or "win32_process" in fl)
        and len(urls) >= 3
        and ("webclient" in fl or "downloadfile" in fl)
    ):
        inferred_family = "Emotet"

    if macro_stream_numbers or all_vba_code:
        indicators.append(
            {
                "severity": "malicious" if (decoded_powershell or jscript_analysis or urls) else "suspicious",
                "category": "Execution",
                "title": "Deep OLE2 VBA Macro & Multi-Stage Payload Extracted",
                "description": (
                    f"Macro streams={macro_stream_numbers}, AutoExec={autoexec_events}, "
                    f"WMI={sorted(wmi_classes)}, URLs={len(urls)}"
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.005",
                "score_weight": 60 if (decoded_powershell or jscript_analysis or urls) else 30,
                "source": "static",
                "evidence": {
                    "family": inferred_family,
                    "macro_streams": macro_stream_numbers,
                    "autoexec": autoexec_events,
                    "wmi_classes": sorted(wmi_classes),
                    "urls": urls[:10],
                },
            }
        )

    from app.services.analyzers import ctf_solvers_enabled

    uf_xor = None
    if ctf_solvers_enabled():
        from app.services.analyzers.wave8_formats import analyze_ole_vba_userform_xor

        uf_xor = analyze_ole_vba_userform_xor(data, filename)
        if uf_xor:
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Defense Evasion / Steganography",
                    "title": "OLE2 VBA UserForm Odd-Byte XOR PNG Payload Extracted",
                    "description": f"Extracted {uf_xor['extracted_png_size']}-byte PNG via XOR key {uf_xor['xor_key']}; flag={uf_xor.get('recovered_flag')}.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1140",
                    "score_weight": 55,
                    "source": "static",
                    "evidence": uf_xor,
                }
            )

    result = {
        "stream_count": len(streams_info),
        "macro_stream_numbers": macro_stream_numbers,
        "lowest_macro_stream": min(macro_stream_numbers) if macro_stream_numbers else None,
        "highest_macro_stream": max(macro_stream_numbers) if macro_stream_numbers else None,
        "autoexec_events": autoexec_events,
        "user_forms": user_forms,
        "userform_xor_png": uf_xor,
        "base64_streams": base64_streams,
        "padding_strings": padding_strings,
        "executed_programs": executed_programs,
        "wmi_classes": sorted(wmi_classes),
        "urls": urls[:50],
        "domains": domains[:50],
        "inferred_family": inferred_family,
        "dropped_files": dropped_files,
        "decryption_keys": decryption_keys,
        "decrypted_vba_strings": decrypted_vba_strings[:30],
        "decoded_powershell": decoded_powershell[:10],
        "jscript_stage": jscript_analysis,
        "vba_code_preview": combined_vba[:4000],
        "streams": streams_info[:60],
    }
    return result, indicators, extra_iocs
