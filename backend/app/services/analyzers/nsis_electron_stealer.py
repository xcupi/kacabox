"""KacaBox Authenticode, NSIS-3 Installer, Electron ASAR & Multi-Layer JS Infostealer Analyzer.

Purely static parsing & safe archive unpacking (NEVER executes installer or JS payloads):
1. PE Authenticode PKCS#7 `SpcSpOpusInfo` (OID 1.3.6.1.4.1.311.2.1.12) program name & info URL parser.
2. NSIS-3 raw-Deflate header decompressor & Install GUID extractor.
3. Safe 7-Zip extraction of nested `$PLUGINSDIR/app-*.7z` -> pure-Python Chromium Pickle `app.asar` parser.
4. Pure-Python 3-layer JS static deobfuscator:
   - Layer 1: `javascript-obfuscator` string-array + rotation checksum solver + call inliner
   - Layer 2: JSConfuser LZW + 91-char Base91 table & chunked ciphertext decoder
   - Layer 3: Node.js `crypto.pbkdf2Sync` + `createDecipheriv` AES-256-CBC payload decryptor
5. Node.js Discord/Browser infostealer IOC & TTP extractor (C2 domain/URL/endpoints, auth header key,
   public IP service URL, anti-VM hostnames & duplicate process checks, `%USERPROFILE%` fallback drop path,
   browser cookie/DB search commands, and Discord injection module + target filename).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SPC_SP_OPUS_INFO_OID = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x0c"
NSIS_MAGIC = b"\xef\xbe\xad\xdeNullsoftInst"
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
BASE91_ALPHABET = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    '!#$%&()*+,./:;<=>?@[]^_`{|}~"'
)


def _read_asn1_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int] | None:
    if pos >= len(buf):
        return None
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        return None
    length = buf[pos]
    pos += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            return None
        length = int.from_bytes(buf[pos : pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(buf):
        return None
    return tag, buf[pos : pos + length], pos + length


def parse_pe_authenticode_opus_info(pe: Any, data: bytes) -> dict[str, Any] | None:
    """Extract SpcSpOpusInfo programName and moreInfo from PE Authenticode PKCS#7 signature."""
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if not sec_dir.VirtualAddress or not sec_dir.Size:
            return None
        start = sec_dir.VirtualAddress
        end = min(len(data), start + sec_dir.Size)
        if start >= len(data) or end - start < 32:
            return None
        blob = data[start:end]
    except Exception:
        return None

    oid_idx = blob.find(SPC_SP_OPUS_INFO_OID)
    if oid_idx == -1:
        return None

    # After OID comes SET (0x31) -> SEQUENCE (0x30) -> [0] programName (0xA0), [1] moreInfo (0xA1)
    cursor = oid_idx + len(SPC_SP_OPUS_INFO_OID)
    set_tlv = _read_asn1_tlv(blob, cursor)
    if not set_tlv or set_tlv[0] != 0x31:
        return None
    seq_tlv = _read_asn1_tlv(set_tlv[1], 0)
    if not seq_tlv or seq_tlv[0] != 0x30:
        return None

    seq_body = seq_tlv[1]
    pos = 0
    program_name: str | None = None
    more_info_url: str | None = None
    while pos < len(seq_body):
        field = _read_asn1_tlv(seq_body, pos)
        if not field:
            break
        tag, val, pos = field
        if tag == 0xA0:  # programName [0] EXPLICIT SpcString
            inner = _read_asn1_tlv(val, 0)
            if inner:
                itag, ival, _ = inner
                if itag == 0x80:  # unicode [0] IMPLICIT BMPString (UTF-16BE)
                    program_name = ival.decode("utf-16-be", errors="ignore").rstrip("\x00")
                elif itag == 0x81:  # ascii [1] IMPLICIT IA5String
                    program_name = ival.decode("ascii", errors="ignore").rstrip("\x00")
        elif tag == 0xA1:  # moreInfo [1] EXPLICIT SpcLink
            inner = _read_asn1_tlv(val, 0)
            if inner and inner[0] == 0x80:  # url [0] IMPLICIT IA5String
                more_info_url = inner[1].decode("ascii", errors="ignore").rstrip("\x00")

    if not program_name and not more_info_url:
        return None
    return {
        "oid": "1.3.6.1.4.1.311.2.1.12",
        "program_name": program_name,
        "more_info_url": more_info_url,
        "security_dir_offset": f"0x{start:x}",
        "security_dir_size": end - start,
    }


def parse_nsis_header(data: bytes) -> dict[str, Any] | None:
    """Parse NSIS-3 header metadata and extract embedded Install GUIDs & strings statically."""
    idx = data.find(NSIS_MAGIC)
    if idx == -1 or idx < 4 or idx + 28 > len(data):
        return None

    flags = struct.unpack_from("<I", data, idx - 4)[0]
    header_size, archive_size = struct.unpack_from("<II", data, idx + 16)
    first_block = struct.unpack_from("<I", data, idx + 24)[0]
    is_compressed = bool(first_block & 0x80000000)
    comp_size = first_block & 0x7FFFFFFF

    decompressed = b""
    comp_method = "none"
    if is_compressed and 0 < comp_size <= 8 * 1024 * 1024 and idx + 28 + comp_size <= len(data):
        chunk = data[idx + 28 : idx + 28 + comp_size]
        # Try raw Deflate (NSIS zlib mode)
        try:
            decompressed = zlib.decompress(chunk, -15)
            comp_method = "deflate"
        except Exception:
            pass
    elif not is_compressed and 0 < header_size <= 4 * 1024 * 1024 and idx + 24 + header_size <= len(data):
        decompressed = data[idx + 24 : idx + 24 + header_size]
        comp_method = "uncompressed"

    guids: list[str] = []
    interesting_nsis_strings: list[str] = []
    if decompressed:
        # NSIS Unicode (UTF-16LE) and ANSI string scans
        for enc_name, text in (
            ("utf16le", decompressed.decode("utf-16-le", errors="ignore")),
            ("latin1", decompressed.decode("latin-1", errors="ignore")),
        ):
            for g in GUID_RE.findall(text):
                gl = g.lower()
                if gl not in guids:
                    guids.append(gl)
            for m in re.findall(r"(?:app-\d+\.7z|electron|discord|[A-Za-z0-9_.-]+\.(?:exe|dll|7z|asar))", text, re.I):
                if m not in interesting_nsis_strings and len(interesting_nsis_strings) < 25:
                    interesting_nsis_strings.append(m)

    return {
        "nsis_offset": f"0x{idx - 4:x}",
        "flags": f"0x{flags:x}",
        "header_size": header_size,
        "archive_size": archive_size,
        "compression": comp_method,
        "decompressed_header_bytes": len(decompressed),
        "install_guid": guids[0] if guids else None,
        "all_guids": guids[:10],
        "nsis_strings_sample": interesting_nsis_strings[:15],
    }


def _parse_asar_archive(asar_bytes: bytes) -> dict[str, bytes]:
    """Pure-Python Chromium Pickle Electron `app.asar` parser."""
    if len(asar_bytes) < 20:
        return {}
    try:
        header_pickle_size = struct.unpack_from("<I", asar_bytes, 4)[0]
        json_str_len = struct.unpack_from("<I", asar_bytes, 12)[0]
        if 16 + json_str_len > len(asar_bytes):
            return {}
        header = json.loads(asar_bytes[16 : 16 + json_str_len].decode("utf-8"))
        base_off = 8 + header_pickle_size
    except Exception:
        return {}

    extracted: dict[str, bytes] = {}

    def _walk(node: dict[str, Any], prefix: str = "") -> None:
        files = node.get("files") or {}
        for name, meta in files.items():
            full = f"{prefix}/{name}" if prefix else name
            if "files" in meta:
                if name != "node_modules":  # skip third-party node_modules bloat
                    _walk(meta, full)
            elif "offset" in meta and "size" in meta:
                off = base_off + int(meta["offset"])
                sz = int(meta["size"])
                if sz <= 10 * 1024 * 1024 and off + sz <= len(asar_bytes):
                    extracted[full] = asar_bytes[off : off + sz]

    _walk(header)
    return extracted


def _extract_asar_from_nsis(data: bytes) -> dict[str, bytes]:
    """Safely extract `resources/app.asar` from an NSIS installer via 7z in an isolated temp dir."""
    if NSIS_MAGIC not in data:
        return {}
    # Fast guard: only invoke 7z if NSIS header/body mentions electron/asar/app-32.7z/app-64.7z
    # (or if archive_size > 2MB and contains 7z signature `7z\xbc\xaf\x27\x1c` or `.asar`)
    with tempfile.TemporaryDirectory(prefix="kacabox_nsis_") as td:
        td_path = Path(td)
        nsis_path = td_path / "installer.exe"
        nsis_path.write_bytes(data)

        # List files in NSIS via 7z
        try:
            ls = subprocess.run(
                ["7z", "l", "-slt", str(nsis_path)],
                capture_output=True,
                text=True,
                timeout=20,
            )
        except Exception:
            return {}
        if ls.returncode != 0:
            return {}

        paths = re.findall(r"^Path = (.+)$", ls.stdout, re.M)
        target_7z = [p for p in paths if re.search(r"app-(?:32|64)\.7z$", p, re.I)]
        direct_asar = [p for p in paths if p.lower().endswith("app.asar")]

        asar_bytes: bytes | None = None
        if direct_asar:
            out_dir = td_path / "out_direct"
            out_dir.mkdir(exist_ok=True)
            subprocess.run(
                ["7z", "x", "-y", f"-o{out_dir}", str(nsis_path), direct_asar[0]],
                capture_output=True,
                timeout=30,
            )
            cand = out_dir / direct_asar[0]
            if cand.is_file():
                asar_bytes = cand.read_bytes()
        elif target_7z:
            out_stage1 = td_path / "stage1"
            out_stage1.mkdir(exist_ok=True)
            subprocess.run(
                ["7z", "x", "-y", f"-o{out_stage1}", str(nsis_path), target_7z[0]],
                capture_output=True,
                timeout=30,
            )
            inner_7z = out_stage1 / target_7z[0]
            if inner_7z.is_file():
                out_stage2 = td_path / "stage2"
                out_stage2.mkdir(exist_ok=True)
                subprocess.run(
                    ["7z", "x", "-y", f"-o{out_stage2}", str(inner_7z), "resources/app.asar"],
                    capture_output=True,
                    timeout=45,
                )
                cand = out_stage2 / "resources" / "app.asar"
                if cand.is_file():
                    asar_bytes = cand.read_bytes()

        if not asar_bytes:
            return {}
        return _parse_asar_archive(asar_bytes)


def _unescape_js_literal(raw: str) -> str:
    """Decode JS string escape sequences (\\xHH, \\uHHHH, \\n, \\', \\\", \\\\)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(raw[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            elif nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(raw[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            elif nxt == "n":
                out.append("\n")
                i += 2
                continue
            elif nxt == "r":
                out.append("\r")
                i += 2
                continue
            elif nxt == "t":
                out.append("\t")
                i += 2
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_js_string_array(src: str) -> tuple[str, list[str]] | None:
    """Locate and parse a large `javascript-obfuscator` string-array function."""
    for m in re.finditer(r"function\s+(_0x[0-9a-fA-F]+)\s*\(\)\s*\{(?:const|var|let)\s+_0x[0-9a-fA-F]+\s*=\s*\[", src):
        arr_start = m.end()
        items: list[str] = []
        i = arr_start
        n = len(src)
        while i < n:
            while i < n and src[i] in " \t\r\n,":
                i += 1
            if i >= n or src[i] == "]":
                break
            q = src[i]
            if q not in ("'", '"'):
                items = []
                break
            i += 1
            buf: list[str] = []
            while i < n:
                ch = src[i]
                if ch == "\\" and i + 1 < n:
                    buf.append(ch)
                    buf.append(src[i + 1])
                    i += 2
                    continue
                if ch == q:
                    i += 1
                    break
                buf.append(ch)
                i += 1
            items.append(_unescape_js_literal("".join(buf)))
        if len(items) >= 20:
            return m.group(1), items
    return None


def _fold_hex_math(src: str) -> str:
    """Safely fold multi-term JS hex arithmetic expressions (e.g. `-0x1c2+0x37a`) outside strings."""
    pat = re.compile(r"(?<![A-Za-z0-9_])(-?0x[0-9a-fA-F]+(?:[+\-*]+-?0x[0-9a-fA-F]+)+)")

    def _repl(m: re.Match[str]) -> str:
        expr = m.group(1)
        try:
            return str(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307
        except Exception:
            return expr

    return pat.sub(_repl, src)


def _deobfuscate_layer1_js_obfuscator(src: str) -> tuple[str, dict[str, Any]] | None:
    """Deobfuscate Layer 1 (`javascript-obfuscator` string-array + rotation + lookup aliases)."""
    parsed = _parse_js_string_array(src)
    if not parsed:
        return None
    arr_fn_name, arr = parsed

    # Find lookup function: `function _0x14c9(_0x..., _0x...) { const _0x... = _0x327a(); ... _0x... = _0x... - (<expr>);`
    m_lookup = re.search(
        rf"function\s+(_0x[0-9a-fA-F]+)\s*\([^)]*\)\s*\{{[^}}]*{re.escape(arr_fn_name)}\(\).*?=\s*_0x[0-9a-fA-F]+\s*-\s*\(?([0-9a-fA-FxX+\-*\s()]+?)\)?\s*;",
        src,
        re.S,
    )
    if not m_lookup:
        return None
    lookup_name = m_lookup.group(1)
    offset_expr = m_lookup.group(2).strip()
    if not re.fullmatch(r"[0-9a-fA-FxX+\-*\s()]+", offset_expr):
        return None
    offset = int(eval(offset_expr, {"__builtins__": {}}, {}))  # noqa: S307

    # Find rotation IIFE target & parseInt checksum expression
    rot_m = re.search(
        rf"\}}\s*\(\s*{re.escape(arr_fn_name)}\s*,\s*([0-9a-fA-FxX+\-*\s]+?)\s*\)\s*\)",
        src,
    )
    rotation = 0
    if rot_m:
        target_expr = rot_m.group(1).strip()
        target = int(eval(target_expr, {"__builtins__": {}}, {})) if re.fullmatch(r"[0-9a-fA-FxX+\-*\s()]+", target_expr) else None  # noqa: S307
        iife_start = src.rfind("(function(", 0, rot_m.start())
        iife_body = src[iife_start : rot_m.end()] if iife_start != -1 else ""
        expr_m = re.search(r"try\s*\{\s*(?:const|var|let)\s+_0x[0-9a-fA-F]+\s*=\s*([^;]+);\s*if\s*\(", iife_body, re.S)
        if expr_m and target is not None:
            raw_expr = _fold_hex_math(expr_m.group(1))

            def _js_parse_int(s: str) -> float:
                m_int = re.match(r"\s*([+-]?\d+)", s)
                return float(int(m_int.group(1))) if m_int else float("nan")

            # Normalize lookup calls inside checksum expression to `_p(idx)`
            norm_expr = re.sub(
                r"parseInt\s*\(\s*_0x[0-9a-fA-F]+\s*\(\s*([0-9a-fA-FxX+\-*\s]+)\s*\)\s*\)",
                lambda mm: f"_p({int(eval(mm.group(1), {'__builtins__': {}}, {}))})",
                raw_expr,
            )
            if re.fullmatch(r"[\s0-9a-fA-FxX+\-*/()_p]+", norm_expr):
                work = list(arr)
                for step in range(len(work)):
                    def _p(idx_val: int, _w: list[str] = work) -> float:
                        pos = idx_val - offset
                        if 0 <= pos < len(_w):
                            return _js_parse_int(_w[pos])
                        return float("nan")

                    try:
                        val = eval(norm_expr, {"__builtins__": {}}, {"_p": _p})  # noqa: S307
                        if val == target:
                            arr = work
                            rotation = step
                            break
                    except Exception:
                        pass
                    work.append(work.pop(0))

    # Find all alias variables of lookup_name (`const _0x... = _0x14c9` or `var _0x... = _0x...`)
    aliases = {lookup_name}
    changed = True
    while changed:
        changed = False
        for am in re.finditer(r"\b(_0x[0-9a-fA-F]+)\s*=\s*(_0x[0-9a-fA-F]+)\b", src):
            lhs, rhs = am.group(1), am.group(2)
            if rhs in aliases and lhs not in aliases:
                aliases.add(lhs)
                changed = True

    # Replace `alias(<hex-or-expr>)` calls with JSON-encoded string literals
    alias_pat = re.compile(
        r"\b("
        + "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True))
        + r")\(\s*(-?0x[0-9a-fA-F]+|\d+)\s*\)"
    )

    def _repl(m: re.Match[str]) -> str:
        idx = int(m.group(2), 0) - offset
        if 0 <= idx < len(arr):
            return json.dumps(arr[idx])
        return m.group(0)

    deob = alias_pat.sub(_repl, src)
    # Collapse adjacent double-quoted string concatenations (`"abc"+"def"` -> `"abcdef"`)
    # produced when javascript-obfuscator splits long strings into 10-char chunks.
    deob = re.sub(r'(?<!\\)"\s*\+\s*"', "", deob)
    return deob, {
        "string_array_fn": arr_fn_name,
        "string_array_size": len(arr),
        "lookup_fn": lookup_name,
        "lookup_offset": offset,
        "rotation_steps": rotation,
        "alias_count": len(aliases),
    }


def _lzw_decompress_jsconfuser(s: str) -> list[str]:
    if not s:
        return []
    dictionary: dict[int, str] = {}
    chars = list(s)
    c = old = chars[0]
    out = [c]
    code = 256
    for ch in chars[1:]:
        o = ord(ch)
        if o < 256:
            entry = ch
        elif o in dictionary:
            entry = dictionary[o]
        else:
            entry = old + c
        out.append(entry)
        c = entry[0]
        dictionary[code] = old + c
        code += 1
        old = entry
    return "".join(out).split("|")


def _base91_decode(s: str, alphabet: str = BASE91_ALPHABET) -> bytes:
    v = -1
    b = 0
    n = 0
    out = bytearray()
    for ch in s:
        p = alphabet.find(ch)
        if p == -1:
            continue
        if v < 0:
            v = p
        else:
            v += p * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n > 7:
                out.append(b & 0xFF)
                b >>= 8
                n -= 8
            v = -1
    if v >= 0:
        out.append((b | (v << n)) & 0xFF)
    return bytes(out)


def _extract_js_concat_string(expr: str) -> str:
    """Extract concatenated JS string literals (`"a"+"b"+'c'`) into one Python string."""
    parts: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in ('"', "'"):
            q = ch
            i += 1
            buf: list[str] = []
            while i < n:
                c = expr[i]
                if c == "\\" and i + 1 < n:
                    buf.append(c)
                    buf.append(expr[i + 1])
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                buf.append(c)
                i += 1
            parts.append(_unescape_js_literal("".join(buf)))
        else:
            i += 1
    return "".join(parts)


def _deobfuscate_layer2_and_3_pbkdf2_aes(deob1: str) -> tuple[str | None, dict[str, Any]]:
    """Decode JSConfuser LZW+Base91 string pool + large Base91 ciphertext, then decrypt PBKDF2-AES Stage 3."""
    info: dict[str, Any] = {}

    # 1) Find the LZW compressed pipe-delimited string (contains high Unicode codepoints >= 0x100)
    lzw_decoded: list[str] = []
    for m in re.finditer(r"function\s+_0x[0-9a-fA-F]+\(\)\s*\{[^}]{0,200}'[A-Za-z0-9_]{3,8}':\s*\"(?:[^\"\\]|\\.){200,}", deob1):
        # Capture entire property value up to `};`
        end_brace = deob1.find("};", m.start())
        if end_brace == -1:
            continue
        colon_pos = deob1.find(":", m.start())
        prop_expr = deob1[colon_pos + 1 : end_brace]
        raw_lzw = _extract_js_concat_string(prop_expr)
        if any(ord(c) >= 0x100 for c in raw_lzw):
            parts = _lzw_decompress_jsconfuser(raw_lzw)
            decoded = [_base91_decode(p).decode("utf-8", errors="replace") for p in parts]
            if any(k in decoded for k in ("pbkdf2Sync", "createDecipheriv", "require")):
                lzw_decoded = decoded
                info["lzw_string_count"] = len(decoded)
                break

    if not lzw_decoded:
        return None, info

    # 2) Extract all Base91-encoded string properties from the wrapper object containing the large ciphertext
    # Look for a very large concatenated string property (> 10 KB) in a JS object literal
    prop_strings: dict[str, str] = {}
    large_ct_b64: str | None = None
    for pm in re.finditer(r"'([A-Za-z0-9_]{5})':\s*\"", deob1):
        key = pm.group(1)
        val_start = pm.end() - 1
        # Scan until `,` followed by `'KEY':` or `};` (outside quotes)
        i = val_start
        n = len(deob1)
        in_q: str | None = None
        while i < n:
            c = deob1[i]
            if in_q:
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == in_q:
                    in_q = None
            else:
                if c in ('"', "'"):
                    in_q = c
                elif c in (",", "}"):
                    break
            i += 1
        val_expr = deob1[val_start:i]
        if len(val_expr) > 20000:
            raw_b91 = _extract_js_concat_string(val_expr)
            decoded_bytes = _base91_decode(raw_b91)
            decoded_txt = decoded_bytes.decode("ascii", errors="ignore").strip()
            if len(decoded_txt) > 1000 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", decoded_txt):
                large_ct_b64 = re.sub(r"\s+", "", decoded_txt)
                info["ciphertext_prop"] = key
                info["ciphertext_base64_len"] = len(large_ct_b64)
        elif 4 <= len(val_expr) <= 120:
            raw_s = _extract_js_concat_string(val_expr)
            if raw_s and all(c in BASE91_ALPHABET for c in raw_s):
                dec_s = _base91_decode(raw_s).decode("utf-8", errors="replace")
                if dec_s and all(32 <= ord(c) < 127 for c in dec_s):
                    prop_strings[key] = dec_s

    if not large_ct_b64:
        return None, info

    # 3) Reconstruct exact PBKDF2+AES parameters using the ordered LZW + extra prop_strings array
    # In JSConfuser AES-loader payloads, the consecutive chunks right before `require` hold:
    #   password chunks + salt_b64 chunks (ending in `==`, 24 chars -> 16B) + iv_b64 chunks (ending in `==`, 24 chars -> 16B)
    # Build the exact ordered element sequence from the array containing `ciphertext_prop`
    ct_key = info["ciphertext_prop"]
    use_pos = deob1.find(f'["{ct_key}"]')
    if use_pos == -1:
        use_pos = deob1.find(f"['{ct_key}']")

    ordered_after_ct: list[str] = []
    if use_pos != -1:
        window = deob1[use_pos : use_pos + 3000]
        # Walk element expressions right after ciphertext_prop until we hit `require`
        # Recognize either `_0x...(<num>)` / LZW index or `["<5charKey>"]`
        # Simpler & super resilient: parse comma-separated expressions starting right after `["ct_key"],`
        # Note: in `app_deob.js`, LZW indices after `ct_key` increment monotonically (21, 22, [extra], 23, 24, 25, [extra], 26, 27, 28, 29='require')
        # Find where `require` is in lzw_decoded
        req_idx = lzw_decoded.index("require") if "require" in lzw_decoded else -1
        # Collect tokens in order from window up to ~15 elements
        # Split top-level commas in window
        elems: list[str] = []
        depth = 0
        cur: list[str] = []
        for ch in window:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                elems.append("".join(cur))
                cur = []
                if len(elems) >= 22:
                    break
                continue
            cur.append(ch)
        if cur and len(elems) < 22:
            elems.append("".join(cur))

        # Walk elements after elems[0] (the ciphertext): each element is either an extra prop key or the next lzw_decoded entry!
        # Find the first lzw index referenced after ct_key (or backtrack from `require` index)
        # Count how many non-extra elements precede the `require` element or find explicit integer index
        next_lzw = 21  # default if 20 precedes ct_key
        prev_window = deob1[max(0, use_pos - 160) : use_pos]
        prev_nums = re.findall(r",\s*(0x[0-9a-fA-F]+|\d+)\s*\)", prev_window)
        if prev_nums:
            try:
                next_lzw = int(prev_nums[-1], 0) + 1
            except Exception:
                pass
        for el in elems[1:18]:
            # Extra string property reference like `_0x15798["ptgty"]` with NO call `(` right after it
            pm_ref = re.fullmatch(r"\s*_0x[0-9a-fA-F]+\[\s*\"([A-Za-z0-9_]{5})\"\s*\]\s*", el)
            if pm_ref and pm_ref.group(1) in prop_strings:
                ordered_after_ct.append(prop_strings[pm_ref.group(1)])
            else:
                if next_lzw < len(lzw_decoded):
                    val = lzw_decoded[next_lzw]
                    next_lzw += 1
                    if val == "require":
                        break
                    ordered_after_ct.append(val)

    # Partition ordered_after_ct into (password, salt_b64, iv_b64) using `==` Base64 terminators!
    password = salt_b64 = iv_b64 = None
    eq_indices = [i for i, s in enumerate(ordered_after_ct) if s.endswith("==")]
    if len(eq_indices) >= 2:
        # Last `==` chunk ends iv_b64; previous `==` chunk ends salt_b64
        i_salt_end = eq_indices[0]
        i_iv_end = eq_indices[1]
        # Walk backwards from i_iv_end to assemble 24-char Base64 IV (16 bytes)
        iv_acc = ""
        i_iv_start = i_iv_end
        for k in range(i_iv_end, i_salt_end, -1):
            iv_acc = ordered_after_ct[k] + iv_acc
            i_iv_start = k
            if len(iv_acc) == 24:
                break
        # Walk backwards from i_salt_end to assemble 24-char Base64 Salt (16 bytes)
        salt_acc = ""
        i_salt_start = i_salt_end
        for k in range(i_salt_end, -1, -1):
            salt_acc = ordered_after_ct[k] + salt_acc
            i_salt_start = k
            if len(salt_acc) == 24:
                break
        pwd_acc = "".join(ordered_after_ct[:i_salt_start])
        if pwd_acc and len(salt_acc) == 24 and len(iv_acc) == 24:
            password, salt_b64, iv_b64 = pwd_acc, salt_acc, iv_acc

    if not (password and salt_b64 and iv_b64):
        return None, info

    # Determine PBKDF2 digest, iterations, keylen, and AES mode
    digest = "sha512" if "sha512" in lzw_decoded else "sha256"
    iterations = 100000
    m_iter = re.search(r",\s*(0x[0-9a-fA-F]+|\d{4,7})\s*,\s*(?:0x20|32)\s*,", deob1)
    if m_iter:
        try:
            cand_iter = int(m_iter.group(1), 0)
            if 1000 <= cand_iter <= 1000000:
                iterations = cand_iter
        except Exception:
            pass

    try:
        from Crypto.Cipher import AES

        ct_bytes = base64.b64decode(large_ct_b64)
        salt_bytes = base64.b64decode(salt_b64)
        iv_bytes = base64.b64decode(iv_b64)
        key = hashlib.pbkdf2_hmac(digest, password.encode("utf-8"), salt_bytes, iterations, dklen=32)
        pt = AES.new(key, AES.MODE_CBC, iv_bytes).decrypt(ct_bytes)
        pad = pt[-1]
        if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad):
            pt = pt[:-pad]
        text = pt.decode("utf-8", errors="strict")
        info.update(
            {
                "crypto_scheme": f"PBKDF2-{digest.upper()} ({iterations} iters) + AES-256-CBC",
                "password": password,
                "salt_b64": salt_b64,
                "iv_b64": iv_b64,
                "decrypted_stage3_bytes": len(text),
            }
        )
        return text, info
    except Exception:
        return None, info


def analyze_js_infostealer(js_src: str) -> dict[str, Any]:
    """Extract C2 config, anti-VM artifacts, cmd.exe fallback, browser queries, and Discord injection details."""
    res: dict[str, Any] = {}

    # 1) Config object (`options = { api: '...', user_id: '...', ... }`)
    m_api = re.search(r"\bapi\s*:\s*['\"](https?://[^'\"\s]+)['\"]", js_src)
    c2_url = m_api.group(1) if m_api else None
    c2_domain = urlparse(c2_url).hostname if c2_url else None
    m_uid = re.search(r"\buser_id\s*:\s*['\"]([^'\"]+)['\"]", js_src)
    user_id = m_uid.group(1) if m_uid else None

    # Find header/body key carrying `options.user_id` or `options?.user_id`
    uid_keys: list[str] = []
    for km in re.finditer(r"['\"]?([A-Za-z0-9_-]{3,40})['\"]?\s*:\s*options\??\.user_id\b", js_src):
        if km.group(1) not in uid_keys:
            uid_keys.append(km.group(1))

    # C2 API sub-endpoints (`options.api + '...'`)
    c2_endpoints = sorted(set(re.findall(r"options\??\.api\s*\+\s*['\"]([^'\"]+)['\"]", js_src)))

    # 2) All URLs & Public IP lookup URL
    all_urls = sorted(set(re.findall(r"https?://[^\s'\"`]+", js_src)))
    ip_lookup_urls = [
        u
        for u in all_urls
        if any(
            h in u.lower()
            for h in ("ipinfo.io", "ipify.org", "icanhazip", "ifconfig.me", "ip-api.com", "checkip", "myip", "ident.me")
        )
    ]

    # 3) Anti-VM hostname blacklist & process kill list (including duplicate detection!)
    vm_hostnames: list[str] = []
    m_hosts = re.search(r"\[\s*([^\]]{10,4000})\s*\]\.includes\(\s*hostname\(\)", js_src, re.S)
    if m_hosts:
        vm_hostnames = re.findall(r"['\"]([^'\"]+)['\"]", m_hosts.group(1))

    vm_processes: list[str] = []
    duplicate_vm_processes: list[str] = []
    m_procs = re.search(r"\[\s*([^\]]{10,4000})\s*\]\.forEach\(\s*\(\s*\w+\s*\)\s*=>\s*\{[^}]*taskkill", js_src, re.S)
    if m_procs:
        vm_processes = re.findall(r"['\"]([^'\"]+)['\"]", m_procs.group(1))
        counts = Counter(p.lower() for p in vm_processes)
        duplicate_vm_processes = [p for p, cnt in counts.items() if cnt > 1]

    # 4) Unusual `%USERPROFILE%` fallback write path for missing `cmd.exe`
    cmd_fallback_path: str | None = None
    m_cmd = re.search(
        r"writeFileSync\(\s*join\(\s*process\.env\.USERPROFILE\s*,\s*([^)]+)\)",
        js_src,
    )
    if m_cmd:
        segs = re.findall(r"['\"]([^'\"]+)['\"]", m_cmd.group(1))
        if segs:
            cmd_fallback_path = "%USERPROFILE%\\" + "\\".join(segs)

    # 5) Browser cookie / Firefox search commands (`execSync('where /r . cookies.sqlite', ...)`)
    cookie_commands: list[str] = []
    for cm in re.finditer(r"execSync\(\s*['\"]([^'\"]*cookies\.sqlite[^'\"]*)['\"]", js_src, re.I):
        if cm.group(1) not in cookie_commands:
            cookie_commands.append(cm.group(1))

    # 6) Discord injection module & target filename
    discord_module: str | None = None
    discord_infected_file: str | None = None
    m_dmod = re.search(r"['\"]modules['\"]\s*,\s*['\"](discord_[a-z0-9_-]+)['\"]", js_src, re.I)
    if m_dmod:
        discord_module = m_dmod.group(1)
    m_dfile = re.search(r"execSync\(\s*['\"]where\s+/r\s+\.\s+([A-Za-z0-9_.-]+)['\"][^;\n]*discord_index|discord_index\s*=\s*execSync\(\s*['\"]where\s+/r\s+\.\s+([A-Za-z0-9_.-]+)['\"]", js_src, re.I)
    if m_dfile:
        discord_infected_file = m_dfile.group(1) or m_dfile.group(2)

    # 7) Electron BrowserWindow webPreferences security flags (e.g. `nodeIntegration: true`)
    enabled_web_prefs = re.findall(r"\b([A-Za-z0-9_]+)\s*:\s*true\b", js_src)

    res.update(
        {
            "c2_url": c2_url,
            "c2_domain": c2_domain,
            "c2_endpoints": c2_endpoints,
            "user_id": user_id,
            "user_id_header_keys": uid_keys,
            "public_ip_urls": ip_lookup_urls,
            "all_urls": all_urls,
            "vm_hostnames_count": len(vm_hostnames),
            "vm_hostnames": vm_hostnames,
            "vm_processes_count": len(vm_processes),
            "duplicate_vm_processes": duplicate_vm_processes,
            "cmd_fallback_write_path": cmd_fallback_path,
            "firefox_cookie_commands": cookie_commands,
            "discord_injection_module": discord_module,
            "discord_infected_file": discord_infected_file,
            "enabled_web_preferences": enabled_web_prefs,
        }
    )
    return res


def analyze_nsis_electron_stealer(pe: Any, data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Run Authenticode SpcSpOpusInfo + NSIS-3 + Electron ASAR + 3-Layer JS Stealer analysis on a PE."""
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    opus = parse_pe_authenticode_opus_info(pe, data)
    if opus:
        meta["authenticode_opus_info"] = opus

    nsis = parse_nsis_header(data)
    if not nsis:
        return meta, indicators, iocs
    meta["nsis_installer"] = nsis

    # Only attempt Electron ASAR extraction if NSIS looks like an Electron bundle
    looks_electron = any(
        any(tok in s.lower() for tok in ("app-32.7z", "app-64.7z", "electron", "asar"))
        for s in (nsis.get("nsis_strings_sample") or [])
    ) or (nsis.get("archive_size", 0) > 10 * 1024 * 1024)
    if not looks_electron:
        return meta, indicators, iocs

    asar_files = _extract_asar_from_nsis(data)
    if not asar_files:
        return meta, indicators, iocs

    electron_info: dict[str, Any] = {
        "asar_files_count": len(asar_files),
        "asar_files_sample": sorted(asar_files.keys())[:25],
    }

    pkg_bytes = asar_files.get("package.json")
    main_script = "index.js"
    if pkg_bytes:
        try:
            pkg = json.loads(pkg_bytes.decode("utf-8", errors="ignore"))
            electron_info["package_json"] = {
                "name": pkg.get("name"),
                "version": pkg.get("version"),
                "license": pkg.get("license"),
                "main": pkg.get("main"),
                "description": pkg.get("description"),
                "dependencies": sorted((pkg.get("dependencies") or {}).keys()),
            }
            if isinstance(pkg.get("main"), str) and pkg["main"]:
                main_script = pkg["main"].lstrip("./")
        except Exception:
            pass

    js_bytes = asar_files.get(main_script) or asar_files.get("app.js") or asar_files.get("index.js")
    if js_bytes:
        js_text = js_bytes.decode("utf-8", errors="replace")
        electron_info["main_script"] = main_script
        electron_info["main_script_bytes"] = len(js_text)

        l1 = _deobfuscate_layer1_js_obfuscator(js_text)
        stage3_src: str | None = None
        if l1:
            deob1, l1_info = l1
            electron_info["js_layer1_deobfuscation"] = l1_info
            stage3_src, l23_info = _deobfuscate_layer2_and_3_pbkdf2_aes(deob1)
            if l23_info:
                electron_info["js_layer2_3_decryption"] = l23_info
            if not stage3_src:
                stage3_src = deob1
        else:
            stage3_src = js_text

        if stage3_src:
            stealer = analyze_js_infostealer(stage3_src)
            electron_info["infostealer_analysis"] = stealer
            if stealer.get("c2_domain"):
                iocs["domains"].append(stealer["c2_domain"])
            for u in stealer.get("all_urls") or []:
                if u not in iocs["urls"]:
                    iocs["urls"].append(u)
            if stealer.get("c2_url") or stealer.get("discord_injection_module"):
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Credential Access / Collection",
                        "title": "Electron/NSIS Multi-Layer JS Infostealer Unpacked & Decrypted",
                        "description": (
                            f"Decrypted Electron {main_script} payload: C2={stealer.get('c2_url')}, "
                            f"user_id_key={stealer.get('user_id_header_keys')}, "
                            f"discord_module={stealer.get('discord_injection_module')}/{stealer.get('discord_infected_file')}."
                        ),
                        "mitre_tactic": "Credential Access",
                        "mitre_technique": "T1539",
                        "score_weight": 90,
                        "source": "static",
                        "evidence": {
                            "program_name": (opus or {}).get("program_name"),
                            "install_guid": nsis.get("install_guid"),
                            "c2_url": stealer.get("c2_url"),
                            "c2_domain": stealer.get("c2_domain"),
                            "discord_module": stealer.get("discord_injection_module"),
                        },
                    }
                )

    # Scan auxiliary non-node_modules JS & Bytenode .jsc files inside app.asar
    aux_js_findings: dict[str, Any] = {}
    ws_urls: list[str] = []
    vm_calls: list[dict[str, str]] = []
    bytenode_shellcodes: list[dict[str, Any]] = []
    for fname, fbytes in asar_files.items():
        if "node_modules" in fname:
            continue
        if fname.endswith(".jsc"):
            # Extract V8 64-bit Smi byte-array literals (lo_u32 == 0, hi_u32 <= 0xFF) & Win32 APIs
            jsc_apis = sorted(
                {
                    api
                    for api in ("VirtualAlloc", "RtlMoveMemory", "CreateThread", "WaitForSingleObject", "VirtualProtect")
                    if api.encode("ascii") in fbytes
                }
            )
            best_sc = b""
            for start in range(0, 8, 4):
                run: list[int] = []
                for off in range(start, len(fbytes) - 8, 8):
                    lo, hi = struct.unpack_from("<II", fbytes, off)
                    if lo == 0 and hi <= 0xFF:
                        run.append(hi)
                    else:
                        if len(run) > len(best_sc):
                            best_sc = bytes(run)
                        run = []
                if len(run) > len(best_sc):
                    best_sc = bytes(run)
            if len(best_sc) >= 64 or jsc_apis:
                sc_strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[A-Za-z0-9_.-]{5,40}", best_sc)]
                bytenode_shellcodes.append(
                    {
                        "file": fname,
                        "win32_apis": jsc_apis,
                        "shellcode_size": len(best_sc),
                        "shellcode_strings": sc_strs[-10:],
                    }
                )
            continue
        if not fname.endswith(".js"):
            continue
        src = fbytes.decode("utf-8", errors="ignore")
        for wu in re.findall(r"wss?://[^\s'\"`]+", src):
            if wu not in ws_urls:
                ws_urls.append(wu)
        if re.search(r"""require\(\s*['"]vm['"]\s*\)""", src):
            for fn_m in re.findall(r"\.(runIn(?:New|This)?Context|createContext)\s*\(", src):
                entry = {"file": fname, "module": "vm", "function": fn_m}
                if entry not in vm_calls:
                    vm_calls.append(entry)
    if ws_urls:
        aux_js_findings["websocket_urls"] = ws_urls
    if vm_calls:
        aux_js_findings["v8_vm_execution"] = vm_calls
    if bytenode_shellcodes:
        aux_js_findings["bytenode_shellcodes"] = bytenode_shellcodes
    if aux_js_findings:
        electron_info["auxiliary_js_findings"] = aux_js_findings

    meta["electron_asar_stealer"] = electron_info
    return meta, indicators, iocs
