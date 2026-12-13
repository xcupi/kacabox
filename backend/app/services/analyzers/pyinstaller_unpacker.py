"""Pure-Python PyInstaller CArchive (MEI) Unpacker & Static Deobfuscator.

Extracts embedded Python scripts, bytecode (.pyc), and data archives from
PyInstaller-packed PE/ELF binaries without executing any Python code.
Includes static deobfuscation for common variable-concatenation, reversed
base64, and marshal string layers.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
import zlib
from typing import Any

MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"

ASSIGN_STR_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]{1,64})\s*(\+?=)\s*(['\"])([^'\"\\]{1,256})\3")
CONCAT_LINE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,64}(?:[ \t]*\+[ \t]*[A-Za-z_][A-Za-z0-9_]{1,64})+")
REV_STR_RE = re.compile(r"['\"]([A-Za-z0-9._$+-]{2,20}@[A-Za-z0-9._$+-]{4,64}|[A-Za-z0-9.-]{2,32}@[A-Za-z0-9._$+-]{4,64})['\"]")
B64_CAND_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._$+-]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,256}")


def _parse_carchive(data: bytes) -> list[dict[str, Any]]:
    """Parse PyInstaller v2.0 (24B cookie) or v2.1+ (88B cookie) CArchive TOC."""
    magic_pos = data.rfind(MEI_MAGIC)
    if magic_pos < 0:
        return []

    tail_len = len(data) - magic_pos
    if tail_len >= 88:
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">IIII", data, magic_pos + 8)
    elif tail_len >= 24:
        pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">IIII", data, magic_pos + 8)
    else:
        return []

    # Overlay start = end of cookie - pkg_len
    cookie_size = 88 if tail_len >= 88 else 24
    overlay_start = (magic_pos + cookie_size) - pkg_len
    if overlay_start < 0:
        overlay_start = len(data) - pkg_len
    if overlay_start < 0 or overlay_start + toc_off + toc_len > len(data):
        return []

    entries: list[dict[str, Any]] = []
    pos = overlay_start + toc_off
    end = pos + toc_len
    while pos + 18 <= end:
        entry_len, dpos, dlen, ulen, cflag, typecode = struct.unpack_from(">IIIIBc", data, pos)
        if entry_len < 18 or pos + entry_len > end:
            break
        raw_name = data[pos + 18 : pos + entry_len].rstrip(b"\x00")
        name = raw_name.decode("utf-8", errors="replace")
        pos += entry_len

        abs_off = overlay_start + dpos
        if abs_off < 0 or abs_off + dlen > len(data):
            continue
        blob = data[abs_off : abs_off + dlen]
        if cflag == 1:
            try:
                blob = zlib.decompress(blob)
            except Exception:
                continue
        entries.append(
            {
                "name": name,
                "typecode": typecode.decode("ascii", errors="replace"),
                "size": len(blob),
                "compressed": bool(cflag),
                "pyver": pyver,
                "data": blob,
            }
        )
    return entries


def _static_unwrap_python_source(text: str) -> dict[str, Any]:
    """Statically evaluate simple variable-concat + base64/reverse obfuscation safely."""
    decoded_strings: list[str] = []
    found_emails: set[str] = set()
    found_urls: set[str] = set()

    # Collect string variable bindings (supports both `=` and `+=` accumulators)
    var_map: dict[str, str] = {}
    for m in ASSIGN_STR_RE.finditer(text):
        vname, op, val = m.group(1), m.group(2), m.group(4)
        if op == "+=":
            var_map[vname] = var_map.get(vname, "") + val
        else:
            var_map[vname] = val

    candidates: list[str] = []
    # Reassemble concatenation expressions (line-by-line to prevent regex backtracking)
    for line in text.splitlines():
        if "+" not in line:
            continue
        for cm in CONCAT_LINE_RE.finditer(line):
            parts = [p.strip() for p in cm.group(0).split("+")]
            if len(parts) >= 4 and all(p in var_map for p in parts):
                joined = "".join(var_map[p] for p in parts)
                if len(joined) >= 8:
                    candidates.append(joined)
                    if len(joined) <= 200:
                        decoded_strings.append(joined)

    # Also inspect raw base64-like literals directly (only if no giant concat found)
    if not candidates:
        for bm in B64_CAND_RE.finditer(text):
            if len(bm.group(0)) >= 16:
                candidates.append(bm.group(0))

    # Decode base64 (forward + reversed) and inspect decoded Python source / strings
    seen: set[str] = set()
    for cand in candidates[:20]:
        for variant in (cand, cand[::-1]):
            pad = variant + "=" * ((4 - len(variant) % 4) % 4)
            try:
                raw = base64.b64decode(pad, validate=True)
            except Exception:
                continue
            # Decode as UTF-8/ASCII text (even large multi-KB unwrapped Python scripts!)
            dec_txt = raw.decode("utf-8", errors="ignore")
            if len(dec_txt) >= 6:
                # Scan both forward and reversed string literals inside unwrapped source
                for em in EMAIL_RE.findall(dec_txt):
                    found_emails.add(em)
                for url in URL_RE.findall(dec_txt):
                    found_urls.add(url)
                for rm in REV_STR_RE.findall(dec_txt):
                    rev = rm[::-1]
                    if EMAIL_RE.fullmatch(rev):
                        found_emails.add(rev)
                        if rev not in seen:
                            seen.add(rev)
                            decoded_strings.append(rev)
                if len(raw) <= 200:
                    for dec_bytes in (raw, raw[::-1]):
                        if all(32 <= b < 127 or b in (9, 10, 13) for b in dec_bytes):
                            s = dec_bytes.decode("ascii", errors="ignore").strip()
                            if s and s not in seen:
                                seen.add(s)
                                decoded_strings.append(s)
                                for em in EMAIL_RE.findall(s):
                                    found_emails.add(em)
                                for url in URL_RE.findall(s):
                                    found_urls.add(url)

    # Also scan plain ASCII/UTF-8 inside the source or pyc string constants
    for em in EMAIL_RE.findall(text):
        found_emails.add(em)
    for url in URL_RE.findall(text):
        found_urls.add(url)

    return {
        "decoded_strings": decoded_strings[:30],
        "emails": sorted(found_emails),
        "urls": sorted(found_urls),
    }


def _extract_pyc_strings(blob: bytes) -> list[str]:
    """Extract readable ASCII string literals directly from raw .pyc marshal bytes."""
    return [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{6,200}", blob)]


def unpack_pyinstaller(binary_bytes: bytes) -> dict[str, Any]:
    """Inspect a PE/ELF binary for a PyInstaller CArchive and statically analyze scripts."""
    if MEI_MAGIC not in binary_bytes:
        return {}

    entries = _parse_carchive(binary_bytes)
    if not entries:
        return {}

    scripts_analyzed: list[dict[str, Any]] = []
    all_decoded: list[str] = []
    all_emails: set[str] = set()
    all_urls: set[str] = set()

    for ent in entries:
        tc = ent["typecode"]
        name = ent["name"]
        blob: bytes = ent["data"]
        if tc in ("s", "m", "M") or name.endswith((".py", ".pyc")):
            # Decode as text if script, or extract ASCII strings from marshal bytecode
            is_text = sum(32 <= b < 127 or b in (9, 10, 13) for b in blob[:512]) > 0.8 * min(512, max(1, len(blob)))
            if is_text:
                text = blob.decode("utf-8", errors="ignore")
            else:
                text = "\n".join(_extract_pyc_strings(blob))

            unwrapped = _static_unwrap_python_source(text)
            if unwrapped["decoded_strings"] or unwrapped["emails"] or unwrapped["urls"] or tc == "s":
                scripts_analyzed.append(
                    {
                        "name": name,
                        "typecode": tc,
                        "size": len(blob),
                        "decoded_strings": unwrapped["decoded_strings"][:15],
                        "emails": unwrapped["emails"],
                        "urls": unwrapped["urls"],
                    }
                )
                all_decoded.extend(unwrapped["decoded_strings"])
                all_emails.update(unwrapped["emails"])
                all_urls.update(unwrapped["urls"])

    return {
        "format": "PyInstaller CArchive (MEI)",
        "python_version": entries[0]["pyver"],
        "entry_count": len(entries),
        "entry_names": [e["name"] for e in entries[:40]],
        "scripts_analyzed": scripts_analyzed[:20],
        "decoded_strings": list(dict.fromkeys(all_decoded))[:30],
        "emails": sorted(all_emails),
        "urls": sorted(all_urls),
    }


def _parse_py2_marshal(buf: bytes, pos: int = 0) -> tuple[Any, int]:
    """Pure-Python Python 2.7 marshal deserializer (safe static parser, zero code execution)."""
    interned: list[bytes] = []

    def _read(p: int) -> tuple[Any, int]:
        if p >= len(buf):
            return None, p
        t = chr(buf[p])
        p += 1
        if t in ("0", "N"):
            return None, p
        if t == "F":
            return False, p
        if t == "T":
            return True, p
        if t == "S":
            return StopIteration, p
        if t == "i":
            return struct.unpack_from("<i", buf, p)[0], p + 4
        if t == "I":
            return struct.unpack_from("<q", buf, p)[0], p + 8
        if t == "f":
            ln = buf[p]
            return float(buf[p + 1 : p + 1 + ln].decode("ascii", errors="ignore") or 0.0), p + 1 + ln
        if t == "g":
            return struct.unpack_from("<d", buf, p)[0], p + 8
        if t in ("s", "t", "u"):
            ln = struct.unpack_from("<I", buf, p)[0]
            s = buf[p + 4 : p + 4 + ln]
            if t == "t":
                interned.append(s)
            return s, p + 4 + ln
        if t == "R":
            idx = struct.unpack_from("<I", buf, p)[0]
            return (interned[idx] if idx < len(interned) else b""), p + 4
        if t in ("(", "["):
            n = struct.unpack_from("<I", buf, p)[0]
            p += 4
            items = []
            for _ in range(min(n, 50000)):
                v, p = _read(p)
                items.append(v)
            return (tuple(items) if t == "(" else items), p
        if t == "{":
            d: dict[Any, Any] = {}
            while p < len(buf) and buf[p] != ord("0"):
                k, p = _read(p)
                v, p = _read(p)
                d[k] = v
            return d, p + 1
        if t == "c":
            argcnt, nlocals, stacksize, flags = struct.unpack_from("<IIII", buf, p)
            p += 16
            code, p = _read(p)
            consts, p = _read(p)
            names, p = _read(p)
            varnames, p = _read(p)
            freevars, p = _read(p)
            cellvars, p = _read(p)
            filename, p = _read(p)
            name, p = _read(p)
            firstlineno = struct.unpack_from("<I", buf, p)[0]
            p += 4
            lnotab, p = _read(p)
            return {
                "_type": "code",
                "name": name.decode("latin1", errors="ignore") if isinstance(name, bytes) else str(name),
                "filename": filename.decode("latin1", errors="ignore") if isinstance(filename, bytes) else str(filename),
                "code": code if isinstance(code, bytes) else b"",
                "consts": consts if isinstance(consts, tuple) else (),
                "names": names if isinstance(names, tuple) else (),
                "varnames": varnames if isinstance(varnames, tuple) else (),
                "firstlineno": firstlineno,
            }, p
        if t == "l":
            n = struct.unpack_from("<i", buf, p)[0]
            p += 4
            neg = n < 0
            cnt = abs(n)
            val = 0
            for i in range(cnt):
                d = struct.unpack_from("<H", buf, p + i * 2)[0]
                val |= d << (15 * i)
            return (-val if neg else val), p + cnt * 2
        return None, len(buf)

    return _read(pos)


def _walk_py2_code_objects(obj: Any, out: list[dict[str, Any]]) -> None:
    if isinstance(obj, dict) and obj.get("_type") == "code":
        out.append(obj)
        for c in obj.get("consts", ()):
            _walk_py2_code_objects(c, out)
    elif isinstance(obj, (tuple, list)):
        for item in obj:
            _walk_py2_code_objects(item, out)


def _extract_py2_byte_arrays_from_bytecode(co: dict[str, Any]) -> list[bytes]:
    """Statically recover integer-list payloads built via LOAD_CONST + BUILD_LIST in Python 2.7 bytecode.

    Tolerates junk-bytecode obfuscation (interleaved `LOAD_CONST -1`, `POP_TOP`, and forward jumps).
    """
    code: bytes = co.get("code", b"")
    consts: tuple[Any, ...] = co.get("consts", ())
    arrays: list[bytes] = []
    recent_ints: list[int] = []
    pos = 0
    while pos < len(code):
        op = code[pos]
        pos += 1
        arg = 0
        if op >= 90:  # HAVE_ARGUMENT in Python 2.7
            if pos + 2 > len(code):
                break
            arg = struct.unpack_from("<H", code, pos)[0]
            pos += 2
        if op == 100 and arg < len(consts):  # LOAD_CONST
            val = consts[arg]
            if isinstance(val, int) and 0 <= val <= 255:
                recent_ints.append(val)
            elif val == -1:
                pass  # Ignore dead obfuscation sentinel pushes
            else:
                recent_ints.clear()
        elif op == 103:  # BUILD_LIST
            if arg >= 8 and len(recent_ints) >= arg:
                arrays.append(bytes(recent_ints[-arg:]))
            recent_ints.clear()
        elif op in (1, 2, 3, 9, 101, 106, 107, 110, 113, 114, 131):
            # Tolerate obfuscation junk opcodes interleaved between LOAD_CONST pushes
            continue
        else:
            recent_ints.clear()
    return arrays


def unpack_py2exe(binary_bytes: bytes) -> dict[str, Any]:
    """Statically unpack py2exe PYTHONSCRIPT (0x78563412) PE resources and decode Python 2.7 marshal bytecode."""
    magic_sig = struct.pack("<I", 0x78563412)
    # Use rfind so we locate the RT_RCDATA PYTHONSCRIPT resource (not the .text stub check)
    off = binary_bytes.rfind(magic_sig)
    if off < 0 or off + 16 > len(binary_bytes):
        return {}

    try:
        _tag, _opt, _unbuf, data_len = struct.unpack_from("<IIII", binary_bytes, off)
        if data_len < 16 or data_len > 10_000_000:
            return {}
        # Skip null-terminated archive filename (e.g. "library.zip\x00" or "\x00")
        p = off + 16
        nul = binary_bytes.find(b"\x00", p, p + 512)
        if nul < 0:
            return {}
        arc_name = binary_bytes[p:nul].decode("latin1", errors="ignore")
        marshal_start = nul + 1
        marshal_blob = binary_bytes[marshal_start : marshal_start + data_len]
        root, _ = _parse_py2_marshal(marshal_blob, 0)
    except Exception:
        return {}

    code_objs: list[dict[str, Any]] = []
    _walk_py2_code_objects(root, code_objs)
    if not code_objs:
        return {}

    scripts: list[str] = []
    recovered_strings: list[str] = []
    found_emails: set[str] = set()
    found_urls: set[str] = set()

    for co in code_objs:
        fname = co.get("filename", "")
        if fname and fname not in scripts:
            scripts.append(fname)
        str_consts = [
            c.decode("latin1", errors="ignore")
            for c in co.get("consts", ())
            if isinstance(c, bytes) and len(c) >= 4
        ]
        for s in str_consts:
            for em in EMAIL_RE.findall(s):
                found_emails.add(em)
            for u in URL_RE.findall(s):
                found_urls.add(u)

        # Solve MD5(fmt_str % n + salt) XOR byte_array patterns (e.g. py2exe guesser / XOR dropper)
        byte_arrays = _extract_py2_byte_arrays_from_bytecode(co)
        fmt_strs = [s for s in str_consts if "%d" in s or "%s" in s]
        hex_salts = [s for s in str_consts if len(s) >= 16 and all(ch in "0123456789abcdefABCDEF" for ch in s)]
        # Also include XOR-decoded variants of hex salts using any small integer constant in child code objects
        salt_variants: list[str] = list(hex_salts)
        child_ints = [
            c
            for child in code_objs
            for c in child.get("consts", ())
            if isinstance(c, int) and 1 <= c <= 255
        ]
        for hs in hex_salts:
            if len(hs) % 2 == 0:
                try:
                    raw_hs = bytes.fromhex(hs)
                    for xk in set(child_ints):
                        dec_hs = bytes(b ^ xk for b in raw_hs)
                        if all(32 <= b < 127 or b in (9, 10, 13) for b in dec_hs):
                            sv = dec_hs.decode("ascii")
                            if sv not in salt_variants:
                                salt_variants.append(sv)
                except Exception:
                    pass
        if byte_arrays and (fmt_strs or salt_variants):
            for arr in byte_arrays:
                # Try MD5(fmt % n + salt) for small counters n in 0..100
                for fmt in (fmt_strs or [""]):
                    for salt in (salt_variants or [""]):
                        for n in range(1, 100):
                            try:
                                seed = (fmt % n if "%d" in fmt else fmt) + salt
                            except Exception:
                                seed = fmt + salt
                            digest = hashlib.md5(seed.encode("latin1")).digest()
                            # Try both raw 16-byte digest and hex 32-byte digest
                            for key_bytes in (digest, digest.hex().encode("ascii")):
                                pt = bytes(arr[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(arr)))
                                if all(32 <= b < 127 for b in pt):
                                    s_pt = pt.decode("ascii")
                                    if s_pt not in recovered_strings:
                                        recovered_strings.append(s_pt)
                                    for em in EMAIL_RE.findall(s_pt):
                                        found_emails.add(em)
                                    for u in URL_RE.findall(s_pt):
                                        found_urls.add(u)
                            if found_emails:
                                break
                        if found_emails:
                            break
                    if found_emails:
                        break

    return {
        "format": "py2exe PYTHONSCRIPT (Python 2.7 marshal)",
        "archive_name": arc_name,
        "code_object_count": len(code_objs),
        "scripts": scripts[:30],
        "decoded_strings": recovered_strings[:30],
        "emails": sorted(found_emails),
        "urls": sorted(found_urls),
    }
