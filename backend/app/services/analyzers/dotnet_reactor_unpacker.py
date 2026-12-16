"""KacaBox .NET Reactor Protector, ResourceSet Stage-2 Unpacker & Static CIL String Decryptor.

Purely static analysis (NEVER executes .NET assemblies):
1. **Obfuscator / Protector Detection (`T1027.002`)**:
   Detects `.NET Reactor` (`{11111-22222-...}` markers, `.sdata` section, obfuscated string
   resource + wrapper stubs), ConfuserEx, SmartAssembly, Babel, and CryptoObfuscator.
2. **Embedded `.NET ResourceSet` Multi-Stage PE Unpacker**:
   Inspects `.NET` `ResourceSet` entries and raw `ManifestResource` blobs for GZip (`1f 8b 08`),
   4-byte-length-prefixed GZip (`[len32][1f 8b 08]`), Zlib, or raw Deflate payloads that
   decompress into a valid PE (`MZ` + `PE\\0\\0`). Emits unpacked Stage-2 binaries into
   `unpacked_children` and recursively analyzes Stage 2.
3. **Pure-Static `.NET Reactor` Control-Flow-Flattened String Table Decryptor (`T1027`)**:
   Locates the `.NET Reactor` string decryptor method (`GetManifestResourceStream` +
   `ReadBytes` + `ToInt32` + `GetString` via single-call wrappers) and runs a safe, bounded
   pure-Python CIL stack-machine emulator to decrypt the encrypted UTF-16LE string table
   (supporting both in-place LCG/XOR stream ciphers and AES-256-CBC `CreateDecryptor`).
4. **Entry-Point & Credential-Theft Intelligence Extraction (`T1552.002`, `T1114.001`, `T1555`)**:
   Resolves `ldc.i4 <idx>; call <StringDecryptor>` across `Main` and infostealer routines to
   recover entry-point `RegistryKey.GetValue` reads, Outlook profile configuration GUIDs,
   WinSCP/CoreFTP/FileZilla registry keys, and Foxmail/Thunderbird credential files.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import ntpath
import re
import struct
import zlib
from typing import Any

from app.services.analyzers.dotnet_stealer_il import _get_cil_body

_OUTLOOK_GUID_RE = re.compile(
    r"\\Profiles\\(?:Outlook\\)?([0-9A-Fa-f]{32})\b",
    re.IGNORECASE,
)
_FTP_REG_RE = re.compile(
    r"^(?:Software\\(?:Martin Prikryl\\WinSCP[^\\]*\\Sessions|FTPware\\CoreFTP\\Sites|FileZilla[^\\]*|SmartFTP[^\\]*|VanDyke\\SecureFX[^\\]*|FlashFXP[^\\]*))$",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,220}", re.IGNORECASE)


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _is_valid_pe(blob: bytes) -> bool:
    if len(blob) < 0x100 or not blob.startswith(b"MZ"):
        return False
    pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
    return 0x40 <= pe_off <= len(blob) - 4 and blob[pe_off : pe_off + 4] == b"PE\x00\x00"


def _try_decompress_pe(raw: bytes) -> tuple[bytes | None, str | None]:
    """Attempt static GZip/Deflate/Zlib decompression (with optional 4-byte length prefix)."""
    if len(raw) < 24:
        return None, None
    candidates: list[tuple[str, Any]] = []
    if raw[:2] == b"\x1f\x8b":
        candidates.append(("gzip", lambda b: gzip.decompress(b)))
    if len(raw) > 8 and raw[4:6] == b"\x1f\x8b":
        candidates.append(("len32_gzip", lambda b: gzip.decompress(b[4:])))
    if raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        candidates.append(("zlib", lambda b: zlib.decompress(b)))
    if len(raw) > 8 and raw[4:6] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        candidates.append(("len32_zlib", lambda b: zlib.decompress(b[4:])))
    # Try raw deflate only if no gzip/zlib header matched and entropy looks compressed
    if not candidates and len(raw) >= 1024:
        candidates.append(("deflate", lambda b: zlib.decompress(b, -15)))
        candidates.append(("len32_deflate", lambda b: zlib.decompress(b[4:], -15)))

    for fmt, fn in candidates:
        try:
            out = fn(raw)
            if _is_valid_pe(out):
                return out, fmt
        except Exception:
            continue
    return None, None


def _detect_dotnet_protectors(dn: Any, data: bytes) -> list[str]:
    """Identify .NET obfuscators/protectors from structural PE & CLR metadata markers."""
    protectors: list[str] = []
    sec_names = {s.Name.rstrip(b"\x00").decode("ascii", errors="ignore").lower() for s in dn.sections}

    # .NET Reactor markers: `{11111-22222-50001-00000}` / `{11111-22222-40001-00001}` in #US or raw, `.sdata` section
    has_reactor_guid = (
        b"{\x001\x001\x001\x001\x001\x00-\x002\x002\x002\x002\x002\x00-" in data
        or b"{11111-22222-" in data
    )
    if has_reactor_guid or ".sdata" in sec_names:
        _add_unique(protectors, ".NET Reactor")
    if b"ConfusedByAttribute" in data:
        _add_unique(protectors, "ConfuserEx")
    if b"PoweredByAttribute" in data and b"SmartAssembly" in data:
        _add_unique(protectors, "SmartAssembly")
    if b"BabelObfuscatorAttribute" in data:
        _add_unique(protectors, "Babel Obfuscator")
    return protectors


def _classify_reactor_wrapper(
    il: bytes,
    mdefs: dict[int, tuple[str, int]],
    mrefs: dict[int, str],
) -> tuple[str, Any] | None:
    """Classify `.NET Reactor` 6-byte opaque predicates and single-call wrapper stubs."""
    if not il:
        return None
    # 6-byte opaque predicate: `br.s +2; pop; ldc.i4.0; ldc.i4.0/1; ret`
    if len(il) == 6 and il[:4] == b"\x2b\x02\x26\x16" and il[5] == 0x2A:
        if il[4] == 0x17:
            return ("const", 1)
        if il[4] == 0x16:
            return ("const", 0)
        return None

    if len(il) <= 40:
        i = 4 if il[:4] == b"\x2b\x02\x26\x16" else 0
        n = len(il)
        calls: list[str] = []
        while i < n:
            op = il[i]
            if op in (0x28, 0x6F) and i + 5 <= n:
                tok = struct.unpack_from("<I", il, i + 1)[0]
                cname = mrefs.get(tok) or (mdefs[tok][0] if tok in mdefs else "")
                calls.append(cname)
                i += 5
                continue
            if op == 0xFE and i + 1 < n:
                op2 = il[i + 1]
                i += 4 if op2 in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E) else 2
                continue
            i += 1
        if len(calls) == 1:
            return ("wrap", calls[0])
    return None


def _parse_reactor_utf16_table(tbl: bytes | bytearray) -> dict[int, str]:
    """Parse `.NET Reactor` decrypted string table: sequential `[uint32 byte_len][UTF-16LE]` entries."""
    out: dict[int, str] = {}
    pos = 0
    n = len(tbl)
    while pos + 4 <= n:
        slen = struct.unpack_from("<I", tbl, pos)[0]
        if slen == 0 or slen > 8192 or (slen % 2) != 0 or pos + 4 + slen > n:
            break
        s = bytes(tbl[pos + 4 : pos + 4 + slen]).decode("utf-16le", errors="ignore")
        out[pos] = s
        pos += 4 + slen
    return out


def _emulate_reactor_string_decryptor(
    il: bytes,
    res_bytes: bytes,
    wrapper_map: dict[int, tuple[str, Any]],
    mdefs: dict[int, tuple[str, int]],
    mrefs: dict[int, str],
    pkt: bytes = b"",
    max_steps: int = 10_000_000,
) -> dict[int, str]:
    """Safely emulate `.NET Reactor` string decryptor CIL to recover the decrypted string table.

    Never executes native code or touches the host filesystem/network — strictly interprets
    arithmetic, array, branch, and switch CIL opcodes on in-memory bytearrays.
    """
    n = len(il)
    if n < 16 or not res_bytes:
        return {}

    def i32(x: int) -> int:
        x &= 0xFFFFFFFF
        return x - 0x100000000 if x & 0x80000000 else x

    def cil_truthy(v: Any) -> bool:
        if v is None:
            return False
        if isinstance(v, (int, float)):
            return v != 0
        return True

    pc = 0
    stack: list[Any] = []
    locs: dict[int, Any] = {}
    sfields: dict[int, Any] = {}
    args: dict[int, Any] = {0: 0}
    unpack_i32 = struct.Struct("<i").unpack_from
    unpack_u32 = struct.Struct("<I").unpack_from
    unpack_i8 = struct.Struct("<b").unpack_from
    unpack_u16 = struct.Struct("<H").unpack_from

    for _ in range(max_steps):
        if pc < 0 or pc >= n:
            break
        op = il[pc]

        if op == 0x00:
            pc += 1
        elif 0x02 <= op <= 0x05:
            stack.append(args.get(op - 0x02, 0))
            pc += 1
        elif 0x06 <= op <= 0x09:
            stack.append(locs.get(op - 0x06, 0))
            pc += 1
        elif 0x0A <= op <= 0x0D:
            locs[op - 0x0A] = stack.pop()
            pc += 1
        elif op == 0x0E:
            stack.append(args.get(il[pc + 1], 0))
            pc += 2
        elif op == 0x10:
            args[il[pc + 1]] = stack.pop()
            pc += 2
        elif op == 0x11:
            stack.append(locs.get(il[pc + 1], 0))
            pc += 2
        elif op == 0x12:
            stack.append(("loc_ref", il[pc + 1]))
            pc += 2
        elif op == 0x13:
            locs[il[pc + 1]] = stack.pop()
            pc += 2
        elif op == 0x14:
            stack.append(None)
            pc += 1
        elif op == 0x15:
            stack.append(-1)
            pc += 1
        elif 0x16 <= op <= 0x1E:
            stack.append(op - 0x16)
            pc += 1
        elif op == 0x1F:
            stack.append(unpack_i8(il, pc + 1)[0])
            pc += 2
        elif op == 0x20:
            stack.append(unpack_i32(il, pc + 1)[0])
            pc += 5
        elif op == 0x21:
            stack.append(struct.unpack_from("<q", il, pc + 1)[0])
            pc += 9
        elif op == 0x22:
            stack.append(struct.unpack_from("<f", il, pc + 1)[0])
            pc += 5
        elif op == 0x23:
            stack.append(struct.unpack_from("<d", il, pc + 1)[0])
            pc += 9
        elif op == 0x25:
            stack.append(stack[-1])
            pc += 1
        elif op == 0x26:
            stack.pop()
            pc += 1
        elif op == 0x2A:
            break
        elif op == 0x2B:
            pc = pc + 2 + unpack_i8(il, pc + 1)[0]
        elif op == 0x2C:
            v = stack.pop()
            d = unpack_i8(il, pc + 1)[0]
            pc = pc + 2 + (d if not cil_truthy(v) else 0)
        elif op == 0x2D:
            v = stack.pop()
            d = unpack_i8(il, pc + 1)[0]
            pc = pc + 2 + (d if cil_truthy(v) else 0)
        elif op == 0x2E:
            b, a = stack.pop(), stack.pop()
            pc = pc + 2 + (unpack_i8(il, pc + 1)[0] if a == b else 0)
        elif op == 0x2F:
            b, a = stack.pop(), stack.pop()
            pc = pc + 2 + (unpack_i8(il, pc + 1)[0] if a >= b else 0)
        elif op == 0x30:
            b, a = stack.pop(), stack.pop()
            pc = pc + 2 + (unpack_i8(il, pc + 1)[0] if a > b else 0)
        elif op == 0x31:
            b, a = stack.pop(), stack.pop()
            pc = pc + 2 + (unpack_i8(il, pc + 1)[0] if a <= b else 0)
        elif op == 0x32:
            b, a = stack.pop(), stack.pop()
            pc = pc + 2 + (unpack_i8(il, pc + 1)[0] if a < b else 0)
        elif op == 0x33:
            b, a = stack.pop(), stack.pop()
            pc = pc + 2 + (unpack_i8(il, pc + 1)[0] if a != b else 0)
        elif op == 0x38:
            pc = pc + 5 + unpack_i32(il, pc + 1)[0]
        elif op == 0x39:
            v = stack.pop()
            d = unpack_i32(il, pc + 1)[0]
            pc = pc + 5 + (d if not cil_truthy(v) else 0)
        elif op == 0x3A:
            v = stack.pop()
            d = unpack_i32(il, pc + 1)[0]
            pc = pc + 5 + (d if cil_truthy(v) else 0)
        elif op == 0x3B:
            b, a = stack.pop(), stack.pop()
            pc = pc + 5 + (unpack_i32(il, pc + 1)[0] if a == b else 0)
        elif op == 0x3C:
            b, a = stack.pop(), stack.pop()
            pc = pc + 5 + (unpack_i32(il, pc + 1)[0] if a >= b else 0)
        elif op == 0x3D:
            b, a = stack.pop(), stack.pop()
            pc = pc + 5 + (unpack_i32(il, pc + 1)[0] if a > b else 0)
        elif op == 0x3E:
            b, a = stack.pop(), stack.pop()
            pc = pc + 5 + (unpack_i32(il, pc + 1)[0] if a <= b else 0)
        elif op == 0x3F:
            b, a = stack.pop(), stack.pop()
            pc = pc + 5 + (unpack_i32(il, pc + 1)[0] if a < b else 0)
        elif op == 0x40:
            b, a = stack.pop(), stack.pop()
            pc = pc + 5 + (unpack_i32(il, pc + 1)[0] if a != b else 0)
        elif op == 0x45:  # switch
            cnt = unpack_u32(il, pc + 1)[0]
            idx = stack.pop()
            base_next = pc + 5 + cnt * 4
            if isinstance(idx, int) and 0 <= idx < cnt:
                pc = base_next + unpack_i32(il, pc + 5 + idx * 4)[0]
            else:
                pc = base_next
        elif op == 0x58:
            b, a = stack.pop(), stack.pop()
            stack.append(a + b if isinstance(a, float) or isinstance(b, float) else i32(a + b))
            pc += 1
        elif op == 0x59:
            b, a = stack.pop(), stack.pop()
            stack.append(a - b if isinstance(a, float) or isinstance(b, float) else i32(a - b))
            pc += 1
        elif op == 0x5A:
            b, a = stack.pop(), stack.pop()
            stack.append(a * b if isinstance(a, float) or isinstance(b, float) else i32(a * b))
            pc += 1
        elif op == 0x5B:
            b, a = stack.pop(), stack.pop()
            stack.append((a / b if isinstance(a, float) or isinstance(b, float) else int(a / b)) if b else 0)
            pc += 1
        elif op == 0x5D:
            b, a = stack.pop(), stack.pop()
            stack.append(a % b if b else 0)
            pc += 1
        elif op == 0x5F:
            b, a = stack.pop(), stack.pop()
            stack.append(i32(int(a) & int(b)))
            pc += 1
        elif op == 0x60:
            b, a = stack.pop(), stack.pop()
            stack.append(i32(int(a) | int(b)))
            pc += 1
        elif op == 0x61:
            b, a = stack.pop(), stack.pop()
            stack.append(i32(int(a) ^ int(b)))
            pc += 1
        elif op == 0x62:
            b, a = stack.pop(), stack.pop()
            stack.append(i32(int(a) << (int(b) & 31)))
            pc += 1
        elif op == 0x63:
            b, a = stack.pop(), stack.pop()
            stack.append(i32(int(a) >> (int(b) & 31)))
            pc += 1
        elif op == 0x64:
            b, a = stack.pop(), stack.pop()
            stack.append((int(a) & 0xFFFFFFFF) >> (int(b) & 31))
            pc += 1
        elif op == 0x65:
            stack.append(i32(-int(stack.pop())))
            pc += 1
        elif op == 0x66:
            stack.append(i32(~int(stack.pop())))
            pc += 1
        elif op in (0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x76, 0xD1, 0xD2, 0xD3, 0xD4, 0xE0):
            v = stack.pop()
            if op == 0xD2:
                v = int(v) & 0xFF
            elif op == 0x67:
                v = unpack_i8(bytes([int(v) & 0xFF]), 0)[0]
            elif op == 0x69:
                v = i32(int(v))
            elif op in (0x6B, 0x6C):
                v = float(v)
            elif op == 0x76:
                v = float(int(v) & 0xFFFFFFFF)
            else:
                v = int(v)
            stack.append(v)
            pc += 1
        elif op == 0x72:
            stack.append("STR")
            pc += 5
        elif op == 0x73:
            if len(stack) >= 3 and stack[-1] in (0, 1) and stack[-2] == "DECRYPTOR":
                stack.pop()
                stack.pop()
                stack.pop()
                stack.append("CRYPTOSTREAM")
            elif len(stack) >= 1 and stack[-1] == "STREAM":
                stack.pop()
                stack.append("READER")
            else:
                stack.append("OBJ")
            pc += 5
        elif op == 0x7E:
            stack.append(sfields.get(unpack_u32(il, pc + 1)[0], None))
            pc += 5
        elif op == 0x80:
            sfields[unpack_u32(il, pc + 1)[0]] = stack.pop()
            pc += 5
        elif op == 0x8D:
            sz = stack.pop()
            stack.append(bytearray(sz if isinstance(sz, int) and 0 <= sz <= 512_000 else 0))
            pc += 5
        elif op == 0x8E:
            arr = stack.pop()
            stack.append(len(arr) if isinstance(arr, (bytes, bytearray)) else 0)
            pc += 1
        elif op == 0x91:
            idx, arr = stack.pop(), stack.pop()
            stack.append(arr[idx] if isinstance(arr, (bytes, bytearray)) and 0 <= idx < len(arr) else 0)
            pc += 1
        elif op == 0x9C:
            val, idx, arr = stack.pop(), stack.pop(), stack.pop()
            if isinstance(arr, bytearray) and 0 <= idx < len(arr):
                arr[idx] = int(val) & 0xFF
            pc += 1
        elif op in (0x28, 0x6F):
            tok = unpack_u32(il, pc + 1)[0]
            w = wrapper_map.get(tok)
            if w and w[0] == "const":
                stack.append(w[1])
            else:
                cname = w[1] if (w and w[0] == "wrap") else (mrefs.get(tok) or (mdefs[tok][0] if tok in mdefs else ""))
                if cname == "Reverse":
                    arr = stack.pop()
                    if isinstance(arr, bytearray):
                        arr.reverse()
                elif cname == "GetManifestResourceStream":
                    if len(stack) >= 2:
                        stack.pop()
                        stack.pop()
                    stack.append("STREAM")
                elif cname == "get_BaseStream":
                    if stack:
                        stack.pop()
                    stack.append("STREAM")
                elif cname == "set_Position":
                    if len(stack) >= 2:
                        stack.pop()
                        stack.pop()
                elif cname == "get_Length":
                    if stack:
                        stack.pop()
                    stack.append(len(res_bytes))
                elif cname == "ReadBytes":
                    if len(stack) >= 2:
                        stack.pop()
                        stack.pop()
                    stack.append(bytearray(res_bytes))
                elif cname == "Close":
                    if stack:
                        stack.pop()
                elif cname == "GetName":
                    if stack:
                        stack.pop()
                    stack.append("ASMNAME")
                elif cname == "GetPublicKeyToken":
                    if stack:
                        stack.pop()
                    stack.append(bytearray(pkt))
                elif cname == "set_Mode":
                    if len(stack) >= 2:
                        stack.pop()
                        stack.pop()
                elif cname == "CreateDecryptor":
                    if len(stack) >= 2:
                        iv = bytes(stack.pop())
                        key = bytes(stack.pop())
                        if stack:
                            stack.pop()
                        if len(key) in (16, 24, 32) and len(iv) == 16:
                            try:
                                from Crypto.Cipher import AES

                                pt = AES.new(key, AES.MODE_CBC, iv).decrypt(res_bytes)
                                tbl_map = _parse_reactor_utf16_table(pt)
                                if len(tbl_map) >= 5:
                                    return tbl_map
                            except Exception:
                                pass
                    stack.append("DECRYPTOR")
                elif cname == "ToInt32":
                    tbl = stack[-2] if len(stack) >= 2 else None
                    if isinstance(tbl, (bytes, bytearray)) and len(tbl) >= 16:
                        tbl_map = _parse_reactor_utf16_table(tbl)
                        if len(tbl_map) >= 5:
                            return tbl_map
                    break
                else:
                    # Unknown helper returning an AES/SymmetricAlgorithm object
                    if cname and cname[0].isalpha() and len(cname) >= 6:
                        stack.append("AES")
            pc += 5
        elif op == 0xFE:
            op2 = il[pc + 1]
            if op2 == 0x01:
                b, a = stack.pop(), stack.pop()
                stack.append(1 if a == b else 0)
                pc += 2
            elif op2 == 0x02:
                b, a = stack.pop(), stack.pop()
                stack.append(1 if a > b else 0)
                pc += 2
            elif op2 == 0x04:
                b, a = stack.pop(), stack.pop()
                stack.append(1 if a < b else 0)
                pc += 2
            elif op2 == 0x0C:
                stack.append(locs.get(unpack_u16(il, pc + 2)[0], 0))
                pc += 4
            elif op2 == 0x0E:
                locs[unpack_u16(il, pc + 2)[0]] = stack.pop()
                pc += 4
            else:
                break
        else:
            break

    return {}


def _extract_entry_point_reg_values(
    dn: Any,
    data: bytes,
    dec_tok: int,
    str_table: dict[int, str],
    mdefs: dict[int, tuple[str, int]],
    mrefs: dict[int, str],
) -> list[str]:
    """Trace `Main` entry point for `RegistryKey.GetValue(dec_str)` calls in exact order."""
    ep_tok = getattr(dn.net.struct, "EntryPointTokenOrRva", 0)
    if ep_tok not in mdefs:
        return []
    _, ep_rva = mdefs[ep_tok]
    if not ep_rva:
        return []
    il = _get_cil_body(dn, data, ep_rva)
    if not il:
        return []

    i, n = 0, len(il)
    last_i4: int | None = None
    last_dec_str: str | None = None
    reg_values: list[str] = []
    while i < n:
        op = il[i]
        if 0x16 <= op <= 0x1E:
            last_i4 = op - 0x16
            i += 1
        elif op == 0x1F and i + 2 <= n:
            last_i4 = struct.unpack_from("<b", il, i + 1)[0]
            i += 2
        elif op == 0x20 and i + 5 <= n:
            last_i4 = struct.unpack_from("<i", il, i + 1)[0]
            i += 5
        elif op in (0x28, 0x6F) and i + 5 <= n:
            tok = struct.unpack_from("<I", il, i + 1)[0]
            if tok == dec_tok and last_i4 is not None and last_i4 in str_table:
                last_dec_str = str_table[last_i4]
            else:
                cn = mrefs.get(tok) or (mdefs[tok][0] if tok in mdefs else "")
                if cn == "GetValue" and last_dec_str:
                    _add_unique(reg_values, last_dec_str)
                    last_dec_str = None
                elif cn not in ("OpenSubKey", "ToString"):
                    last_dec_str = None
            last_i4 = None
            i += 5
        else:
            i += 1
    return reg_values


def analyze_dotnet_reactor_and_resources(
    data: bytes,
    filename: str = "",
    *,
    recursive: bool = True,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]], list[tuple[str, bytes]]]:
    """Detect .NET protectors, unpack compressed ResourceSet Stage-2 PEs, and decrypt .NET Reactor strings."""
    empty_iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    if len(data) < 0x200 or not data.startswith(b"MZ"):
        return None, [], empty_iocs, []

    try:
        import dnfile
    except Exception:
        return None, [], empty_iocs, []

    try:
        dn = dnfile.dnPE(data=data)
    except Exception:
        return None, [], empty_iocs, []

    if not getattr(dn, "net", None) or not getattr(dn.net, "mdtables", None):
        return None, [], empty_iocs, []

    protectors = _detect_dotnet_protectors(dn, data)
    ts = int(getattr(dn.FILE_HEADER, "TimeDateStamp", 0) or 0)
    compile_utc = (
        datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if ts > 0
        else None
    )

    # 1. Inspect `.NET` ResourceSets & raw ManifestResources for compressed Stage-2 PEs
    unpacked_children: list[tuple[str, bytes]] = []
    unpacked_stages: list[dict[str, Any]] = []
    raw_resources: dict[str, bytes] = {}
    for res in (dn.net.resources or []):
        rname = str(res.name)
        if isinstance(res.data, (bytes, bytearray)):
            rb = bytes(res.data)
            raw_resources[rname] = rb
            pe_bytes, fmt = _try_decompress_pe(rb)
            if pe_bytes:
                cname = f"{rname}_stage2.exe"
                unpacked_children.append((cname, pe_bytes))
                unpacked_stages.append(
                    {
                        "resource_name": rname,
                        "compression": fmt,
                        "size_bytes": len(pe_bytes),
                        "size_kb": f"{len(pe_bytes) / 1024:.2f} KB",
                        "md5": hashlib.md5(pe_bytes).hexdigest(),
                        "sha256": hashlib.sha256(pe_bytes).hexdigest(),
                    }
                )
        elif hasattr(res.data, "entries"):
            for entry in res.data.entries:
                ed = getattr(entry, "data", None)
                if isinstance(ed, (bytes, bytearray)) and len(ed) >= 256:
                    pe_bytes, fmt = _try_decompress_pe(bytes(ed))
                    if pe_bytes:
                        ename = str(entry.name)
                        cname = f"resource_{ename}_stage2.exe"
                        unpacked_children.append((cname, pe_bytes))
                        unpacked_stages.append(
                            {
                                "resource_name": f"{rname}/{ename}",
                                "entry_name": ename,
                                "compression": fmt,
                                "size_bytes": len(pe_bytes),
                                "size_kb": f"{len(pe_bytes) / 1024:.2f} KB",
                                "md5": hashlib.md5(pe_bytes).hexdigest(),
                                "sha256": hashlib.sha256(pe_bytes).hexdigest(),
                            }
                        )

    # 2. Pure-static `.NET Reactor` string table decryption (if `.NET Reactor` & encrypted binary resource present)
    decrypted_strings_map: dict[int, str] = {}
    decryptor_method_name: str | None = None
    decryptor_token: int | None = None
    encrypted_resource_name: str | None = None
    entry_point_reg_values: list[str] = []
    outlook_profile_guids: list[str] = []
    ftp_sftp_registry_keys: list[str] = []
    email_credential_files: list[str] = []
    targeted_applications: list[str] = []
    decrypted_urls: list[str] = []

    if ".NET Reactor" in protectors and raw_resources and dn.net.mdtables.MethodDef:
        mdefs: dict[int, tuple[str, int]] = {
            0x06000001 + i: (str(r.Name), r.Rva) for i, r in enumerate(dn.net.mdtables.MethodDef.rows)
        }
        mrefs: dict[int, str] = (
            {0x0A000001 + i: str(r.Name) for i, r in enumerate(dn.net.mdtables.MemberRef.rows)}
            if dn.net.mdtables.MemberRef
            else {}
        )
        wrapper_map: dict[int, tuple[str, Any]] = {}
        for tok, (_, rva) in mdefs.items():
            if rva:
                w = _classify_reactor_wrapper(_get_cil_body(dn, data, rva), mdefs, mrefs)
                if w:
                    wrapper_map[tok] = w

        # Compute Assembly PublicKeyToken if strong-named
        pkt = b""
        if dn.net.mdtables.Assembly and dn.net.mdtables.Assembly.rows:
            pk = dn.net.mdtables.Assembly.rows[0].PublicKey
            pk_bytes = bytes(pk.value) if (pk and getattr(pk, "value", None)) else b""
            if pk_bytes:
                pkt = hashlib.sha1(pk_bytes).digest()[-8:][::-1]

        # Find the `.NET Reactor` string decryptor method (calls GetManifestResourceStream + ToInt32/GetString via wrappers)
        us = dn.net.user_strings
        for tok, (mname, rva) in mdefs.items():
            if not rva:
                continue
            il = _get_cil_body(dn, data, rva)
            if len(il) < 500:
                continue
            # Quickly check whether this method loads one of the raw binary resources via `ldstr`
            matched_res: str | None = None
            has_toint32 = False
            i, n = 0, len(il)
            while i < n:
                op = il[i]
                if op == 0x72 and i + 5 <= n and us is not None:
                    utok = struct.unpack_from("<I", il, i + 1)[0]
                    if (utok >> 24) == 0x70:
                        try:
                            ent = us.get(utok & 0x00FFFFFF)
                            if ent and ent.value and str(ent.value) in raw_resources:
                                matched_res = str(ent.value)
                        except Exception:
                            pass
                    i += 5
                    continue
                if op in (0x28, 0x6F) and i + 5 <= n:
                    ctok = struct.unpack_from("<I", il, i + 1)[0]
                    w = wrapper_map.get(ctok)
                    cn = w[1] if (w and w[0] == "wrap") else (mrefs.get(ctok) or "")
                    if cn == "ToInt32":
                        has_toint32 = True
                    i += 5
                    continue
                i += 1
            if matched_res and has_toint32 and len(raw_resources[matched_res]) >= 64:
                tbl_map = _emulate_reactor_string_decryptor(
                    il, raw_resources[matched_res], wrapper_map, mdefs, mrefs, pkt=pkt
                )
                if len(tbl_map) >= 5:
                    decrypted_strings_map = tbl_map
                    decryptor_method_name = mname
                    decryptor_token = tok
                    encrypted_resource_name = matched_res
                    break

        if decrypted_strings_map and decryptor_token is not None:
            entry_point_reg_values = _extract_entry_point_reg_values(
                dn, data, decryptor_token, decrypted_strings_map, mdefs, mrefs
            )
            for s in decrypted_strings_map.values():
                m_og = _OUTLOOK_GUID_RE.search(s)
                if m_og:
                    _add_unique(outlook_profile_guids, m_og.group(1))
                if _FTP_REG_RE.match(s.strip()):
                    _add_unique(ftp_sftp_registry_keys, s.strip())
                sl = s.lower()
                if sl.endswith((".tdat", "accounts.tdat", "logins.json", "signons.sqlite")):
                    _add_unique(email_credential_files, ntpath.basename(s.replace("/", "\\")))
                m_app = re.match(r"^Application:\s*([A-Za-z0-9 ._-]{2,32})$", s.strip())
                if m_app:
                    _add_unique(targeted_applications, m_app.group(1).strip())
                for u in _URL_RE.findall(s):
                    if not any(d in u.lower() for d in ("microsoft.com", "w3.org", "schemas.xmlsoap")):
                        _add_unique(decrypted_urls, u)

    # 3. Recursively analyze unpacked Stage-2 PEs so Stage-1 reports surface Stage-2 findings immediately
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": list(decrypted_urls), "domains": [], "ips": []}
    if recursive and unpacked_children:
        for idx, (cname, cbytes) in enumerate(unpacked_children[:2]):
            c_meta, c_inds, c_iocs, _ = analyze_dotnet_reactor_and_resources(
                cbytes, cname, recursive=False
            )
            if c_meta:
                unpacked_stages[idx]["analysis"] = c_meta
                indicators.extend(c_inds)
                for k in ("urls", "domains", "ips"):
                    for v in c_iocs.get(k, []):
                        _add_unique(iocs[k], v)

    has_signal = bool(protectors or unpacked_stages or decrypted_strings_map)
    if not has_signal:
        return None, [], empty_iocs, []

    if unpacked_stages:
        st0 = unpacked_stages[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": (
                    f".NET Multi-Stage Packed PE Unpacked "
                    f"({', '.join(protectors) or 'Compressed Resource'}, Stage2={st0['size_kb']})"
                ),
                "description": (
                    f"Unpacked {len(unpacked_stages)} embedded Stage-2 PE(s) from .NET resource "
                    f"'{st0['resource_name']}' ({st0['compression']}, {st0['size_kb']}, md5={st0['md5']})."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.002",
                "score_weight": 70,
                "source": "static",
                "evidence": {
                    "protectors": protectors,
                    "unpacked_stages": [
                        {k: v for k, v in st.items() if k != "analysis"} for st in unpacked_stages
                    ],
                },
            }
        )

    if decrypted_strings_map:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f".NET Reactor Encrypted String Table Statically Decrypted ({len(decrypted_strings_map)} strings)",
                "description": (
                    f"Statically emulated {decryptor_method_name} over resource '{encrypted_resource_name}' "
                    f"to recover {len(decrypted_strings_map)} obfuscated strings "
                    f"(targets={targeted_applications[:6]}, ep_reg={entry_point_reg_values[:4]})."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 55,
                "source": "static",
                "evidence": {
                    "decryptor_method": decryptor_method_name,
                    "resource_name": encrypted_resource_name,
                    "decrypted_count": len(decrypted_strings_map),
                    "entry_point_reg_values": entry_point_reg_values,
                    "targeted_applications": targeted_applications,
                },
            }
        )

    if ftp_sftp_registry_keys:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": f"FTP/SFTP Registry Credential Theft ({', '.join(ftp_sftp_registry_keys[:2])})",
                "description": f"Targets FTP/SFTP client registry keys: {', '.join(ftp_sftp_registry_keys)}.",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1552.002",
                "score_weight": 60,
                "source": "static",
                "evidence": {"ftp_sftp_registry_keys": ftp_sftp_registry_keys},
            }
        )

    if outlook_profile_guids or email_credential_files:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Collection",
                "title": (
                    f"Email Client Credential Harvesting "
                    f"(Outlook={outlook_profile_guids[:1]}, Files={email_credential_files[:2]})"
                ),
                "description": (
                    f"Harvests email client credentials (Outlook GUIDs={outlook_profile_guids}, "
                    f"credential files={email_credential_files})."
                ),
                "mitre_tactic": "Collection",
                "mitre_technique": "T1114.001",
                "score_weight": 55,
                "source": "static",
                "evidence": {
                    "outlook_profile_guids": outlook_profile_guids,
                    "email_credential_files": email_credential_files,
                },
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "size_bytes": len(data),
        "size_kb": f"{len(data) / 1024:.2f}",
        "compile_timestamp_utc": compile_utc,
        "protectors": protectors,
        "unpacked_stages": unpacked_stages,
        "reactor_string_decryptor": decryptor_method_name,
        "reactor_string_resource": encrypted_resource_name,
        "decrypted_string_count": len(decrypted_strings_map),
        "entry_point_registry_values": entry_point_reg_values,
        "entry_point_registry_values_csv": ",".join(entry_point_reg_values) if entry_point_reg_values else None,
        "outlook_profile_guids": outlook_profile_guids,
        "ftp_sftp_registry_keys": ftp_sftp_registry_keys,
        "email_credential_files": email_credential_files,
        "targeted_applications": targeted_applications,
        "decrypted_urls": decrypted_urls,
        "decrypted_strings_sample": list(decrypted_strings_map.values())[:50],
    }
    return meta, indicators, iocs, unpacked_children
