"""Pure-Python AutoIt3 AU3!EA06 Unpacker & Resource Extractor.

Safely unpacks compiled AutoIt3 v3.x executables (commonly abused by DarkGate,
AsyncRAT, RedLine, Lumma, and Flare-On kernel loaders) without executing them.
Implements Agner Fog's RanRot-B stream PRNG and the EA06 LZSS bitstream decoder.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any

AU3_EA06_MAGIC = b"AU3!EA06"

_AU3_OPS: dict[int, str] = {
    0x40: ",",
    0x41: "=",
    0x42: ">",
    0x43: "<",
    0x44: "<>",
    0x45: ">=",
    0x46: "<=",
    0x47: "(",
    0x48: ")",
    0x49: "+",
    0x4A: "-",
    0x4B: "/",
    0x4C: "*",
    0x4D: "&",
    0x4E: "[",
    0x4F: "]",
    0x50: "==",
    0x51: "^",
    0x52: "+=",
    0x53: "-=",
    0x54: "/=",
    0x55: "*=",
    0x56: "&=",
    0x57: "?",
    0x58: ":",
}
_AU3_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,256}")
_AU3_DOMAIN_RE = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,24})")
_AU3_HEX_STR_RE = re.compile(r"0x([0-9a-fA-F]{8,512})")
_AU3_DLLCALL_RE = re.compile(
    r'DllCall\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"',
    re.IGNORECASE,
)


def decompile_autoit_tok(tok_bytes: bytes) -> dict[str, Any] | None:
    """Detokenize an AutoIt3 EA06 .tok script stream and extract URLs, hex strings, and DllCall targets."""
    if len(tok_bytes) < 8:
        return None
    line_count = struct.unpack_from("<I", tok_bytes, 0)[0]
    if line_count == 0 or line_count > 500_000:
        return None

    pos = 4
    lines: list[str] = []
    cur: list[str] = []
    string_literals: list[str] = []
    total = len(tok_bytes)

    def _read_u16_xor(n_chars: int) -> str | None:
        nonlocal pos
        byte_len = n_chars * 2
        if n_chars > 65536 or pos + byte_len > total:
            return None
        chars = [
            chr((struct.unpack_from("<H", tok_bytes, pos + i * 2)[0] ^ n_chars) & 0xFFFF)
            for i in range(n_chars)
        ]
        pos += byte_len
        return "".join(chars)

    while pos < total and len(lines) <= line_count + 5:
        op = tok_bytes[pos]
        pos += 1
        if op == 0x7F:
            lines.append(" ".join(cur))
            cur = []
        elif op == 0x05:
            if pos + 4 > total:
                break
            cur.append(str(struct.unpack_from("<i", tok_bytes, pos)[0]))
            pos += 4
        elif op == 0x10:
            if pos + 8 > total:
                break
            cur.append(str(struct.unpack_from("<q", tok_bytes, pos)[0]))
            pos += 8
        elif op == 0x20:
            if pos + 8 > total:
                break
            cur.append(str(struct.unpack_from("<d", tok_bytes, pos)[0]))
            pos += 8
        elif op in (0x00, 0x01):
            if pos + 4 > total:
                break
            idx = struct.unpack_from("<I", tok_bytes, pos)[0]
            pos += 4
            cur.append(f"__au3_id_{op}_{idx}")
        elif 0x30 <= op <= 0x37:
            if pos + 4 > total:
                break
            n = struct.unpack_from("<I", tok_bytes, pos)[0]
            pos += 4
            s = _read_u16_xor(n)
            if s is None:
                break
            if op == 0x32:
                cur.append(f"@{s}")
            elif op == 0x33:
                cur.append(f"${s}")
            elif op == 0x35:
                cur.append(f".{s}")
            elif op == 0x36:
                string_literals.append(s)
                escaped = s.replace('"', '""')
                cur.append(f'"{escaped}"')
            else:
                cur.append(s)
        elif op in _AU3_OPS:
            cur.append(_AU3_OPS[op])
        else:
            # Unknown opcode: stop gracefully while preserving everything decoded so far
            break

    if cur:
        lines.append(" ".join(cur))

    source = "\n".join(lines)
    if not source.strip():
        return None

    urls = sorted({u for s in string_literals for u in _AU3_URL_RE.findall(s)} | set(_AU3_URL_RE.findall(source)))
    domains = sorted({m.group(1).lower() for u in urls if (m := _AU3_DOMAIN_RE.match(u))})

    hex_decoded: list[dict[str, str]] = []
    seen_hex: set[str] = set()
    for s in string_literals:
        for m in _AU3_HEX_STR_RE.finditer(s):
            hx = m.group(1)
            if len(hx) % 2 != 0 or hx in seen_hex:
                continue
            try:
                raw = bytes.fromhex(hx)
                txt = raw.decode("utf-8")
                if txt and all(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in txt):
                    seen_hex.add(hx)
                    hex_decoded.append({"hex": f"0x{hx}", "decoded": txt})
            except Exception:
                continue

    dll_calls: list[dict[str, str]] = []
    dlls_called: list[str] = []
    for m in _AU3_DLLCALL_RE.finditer(source):
        dll, ret_t, fn = m.group(1), m.group(2), m.group(3)
        dll_calls.append({"dll": dll, "return_type": ret_t, "function": fn})
        if dll not in dlls_called:
            dlls_called.append(dll)

    return {
        "line_count": len(lines),
        "urls": urls[:50],
        "domains": domains[:50],
        "hex_decoded_strings": hex_decoded[:30],
        "dll_calls": dll_calls[:30],
        "dlls_called": dlls_called[:30],
        "decompiled_source": source[:12000],
    }


class _RanRotB:
    """Agner Fog RanRot-B PRNG used by AutoIt3 EA06 compiled scripts."""

    def __init__(self, seed: int) -> None:
        self.s = [0] * 17
        c = seed & 0xFFFFFFFF
        for i in range(17):
            c = (1 - (c * 0x53A9B4FB)) & 0xFFFFFFFF
            self.s[i] = c
        self.p1 = 0
        self.p2 = 10
        for _ in range(9):
            self._step()

    @staticmethod
    def _rol32(v: int, n: int) -> int:
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def _step(self) -> int:
        v = (self._rol32(self.s[self.p1], 9) + self._rol32(self.s[self.p2], 13)) & 0xFFFFFFFF
        self.s[self.p1] = v
        self.p1 = (self.p1 - 1) % 17
        self.p2 = (self.p2 - 1) % 17
        return v

    def next_byte(self) -> int:
        self._step()
        v = self._step()
        return (v >> 24) & 0xFF

    def decrypt(self, data: bytes) -> bytes:
        return bytes(b ^ self.next_byte() for b in data)


def _ea06_decompress(data: bytes, expected_size: int) -> bytes:
    """Decompress an AutoIt3 EA06 LZSS payload."""
    if len(data) < 8 or data[:4] != b"EA06":
        return data
    unpacked_size = struct.unpack_from(">I", data, 4)[0]
    target_size = unpacked_size or expected_size
    out = bytearray()
    bit_pos = 64  # skip 8-byte header
    total_bits = len(data) * 8

    def get_bits(n: int) -> int:
        nonlocal bit_pos
        val = 0
        for _ in range(n):
            if bit_pos >= total_bits:
                return val
            byte_val = data[bit_pos >> 3]
            bit = (byte_val >> (7 - (bit_pos & 7))) & 1
            val = (val << 1) | bit
            bit_pos += 1
        return val

    while len(out) < target_size and bit_pos < total_bits:
        flag = get_bits(1)
        if flag == 1:
            out.append(get_bits(8))
        else:
            dist = get_bits(15)
            # Variable-length match length encoding
            length = get_bits(2)
            if length == 3:
                extra = get_bits(3)
                length += extra
                if extra == 7:
                    extra = get_bits(5)
                    length += extra
                    if extra == 31:
                        while True:
                            extra = get_bits(8)
                            length += extra
                            if extra != 255:
                                break
            length += 3
            if dist == 0 or dist > len(out):
                break
            for _ in range(length):
                if len(out) >= target_size:
                    break
                out.append(out[-dist])
    return bytes(out)


def _find_au3_blob(pe_bytes: bytes) -> bytes | None:
    """Locate the AU3!EA06 script container in PE resources or overlay."""
    try:
        import pefile

        pe = pefile.PE(data=pe_bytes, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                for re_entry in rt.directory.entries:
                    if str(re_entry.name or "").upper() == "SCRIPT":
                        for rl in re_entry.directory.entries:
                            blob = pe.get_data(rl.data.struct.OffsetToData, rl.data.struct.Size)
                            if AU3_EA06_MAGIC in blob[:64]:
                                return blob
    except Exception:
        pass

    idx = pe_bytes.find(AU3_EA06_MAGIC)
    if idx >= 16:
        return pe_bytes[idx - 16 :]
    return None


def unpack_autoit_ea06(pe_bytes: bytes) -> tuple[dict[str, Any], list[tuple[str, bytes]]]:
    """Extract all embedded files and tokenized scripts from an AutoIt3 EA06 PE.

    Returns (metadata_dict, list_of_(filename, raw_bytes)).
    """
    blob = _find_au3_blob(pe_bytes)
    if not blob:
        return {}, []

    magic_idx = blob.find(AU3_EA06_MAGIC)
    if magic_idx < 0 or magic_idx + 24 > len(blob):
        return {}, []

    # 8-byte AU3!EA06 magic + 16-byte script MD5
    pos = magic_idx + 24
    extracted: list[tuple[str, bytes]] = []
    entries_meta: list[dict[str, Any]] = []

    while pos + 4 <= len(blob):
        tag = _RanRotB(0x18EE).decrypt(blob[pos : pos + 4])
        if tag != b"FILE":
            break
        pos += 4
        if pos + 4 > len(blob):
            break
        tlen = struct.unpack_from("<I", blob, pos)[0] ^ 0xADBC
        pos += 4
        if tlen > 4096 or pos + tlen * 2 > len(blob):
            break
        type_str = _RanRotB(0xB33F + tlen).decrypt(blob[pos : pos + tlen * 2]).decode("utf-16le", errors="replace")
        pos += tlen * 2

        if pos + 4 > len(blob):
            break
        nlen = struct.unpack_from("<I", blob, pos)[0] ^ 0xF820
        pos += 4
        if nlen > 4096 or pos + nlen * 2 > len(blob):
            break
        name_str = _RanRotB(0xF479 + nlen).decrypt(blob[pos : pos + nlen * 2]).decode("utf-16le", errors="replace")
        pos += nlen * 2

        if pos + 1 + 12 + 16 > len(blob):
            break
        comp_flag = blob[pos]
        pos += 1
        csz = struct.unpack_from("<I", blob, pos)[0] ^ 0x87BC
        usz = struct.unpack_from("<I", blob, pos + 4)[0] ^ 0x87BC
        crc = struct.unpack_from("<I", blob, pos + 8)[0] ^ 0xA685
        pos += 12 + 16  # skip 16 bytes of FILETIME timestamps

        if csz > len(blob) - pos or usz > 64 * 1024 * 1024:
            break
        raw_enc = blob[pos : pos + csz]
        pos += csz

        dec = _RanRotB(0x2477).decrypt(raw_enc)
        payload = _ea06_decompress(dec, usz) if comp_flag == 1 else dec

        clean_name = name_str.replace("\\", "/").split("/")[-1] or f"au3_entry_{len(extracted)}"
        extracted.append((clean_name, payload))
        entries_meta.append(
            {
                "type_tag": type_str,
                "original_path": name_str,
                "filename": clean_name,
                "compressed": bool(comp_flag),
                "compressed_size": csz,
                "uncompressed_size": len(payload),
                "crc32": hex(crc),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "is_pe": payload[:2] == b"MZ",
            }
        )

    if not entries_meta:
        return {}, []

    script_analysis: dict[str, Any] | None = None
    for entry_meta, (_, raw_payload) in zip(entries_meta, extracted):
        if "AUTOIT SCRIPT" in entry_meta.get("type_tag", "").upper() or entry_meta.get("filename", "").lower().endswith(".tok"):
            parsed = decompile_autoit_tok(raw_payload)
            if parsed:
                script_analysis = parsed
                break

    res: dict[str, Any] = {
        "format": "AutoIt3 AU3!EA06",
        "embedded_count": len(entries_meta),
        "entries": entries_meta,
    }
    if script_analysis:
        res["script_analysis"] = script_analysis
    return res, extracted
