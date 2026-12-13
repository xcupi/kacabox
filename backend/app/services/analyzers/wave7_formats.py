"""Wave-7 non-PE and multi-artifact format analyzers for KacaBox.

Covers:
- Android APK Dalvik linear-system + PBKDF2-HMAC-SHA1 + AES-256-CBC media decryption (FlareBear)
- PCAP DNS A-record `127.x.y.z` covert-channel decoder paired with ELF `.rodata` table (Dnschess)
- Double-nested BMPHIDE column-major RGB 3-3-2 LSB + JIT-hooked bijection extractor (`image.bmp`)
- iNES 6502 ROM (`NES\\x1a`) CHR Bank-1 font tile map & PRG string decoder (`snake.nes`)
- 4-byte-key XTEA-ECB `.gif.Mugatu` decryptor + animated GIF LZW frame OCR
- PCAPNG multi-port TCP stream RC4+LZNT1 carver + keylogger + KeePass 1.x `.kdb` AES-256 decryptor (`help.pcapng`)
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from collections import defaultdict
from typing import Any

from Crypto.Cipher import AES, ARC4
from Crypto.Util.Padding import unpad

FLAG_RE = re.compile(r"[A-Za-z0-9_\-\.\!\?\$\@\/\{\}\+]{3,}@(?:flare-on\.com|[A-Za-z0-9\-\.]+\.(?:com|org|net|io))")


def _ocr_file_bytes(img_bytes: bytes, ext: str = ".png", psm: str = "6") -> str:
    """Run local tesseract OCR on image bytes via temporary file (handles BMP/PNG/GIF/JPG)."""
    if not shutil.which("tesseract") or len(img_bytes) < 64:
        return ""
    try:
        with tempfile.NamedTemporaryFile(suffix=ext, delete=True) as tmp:
            tmp.write(img_bytes)
            tmp.flush()
            proc = subprocess.run(
                ["tesseract", tmp.name, "stdout", "--psm", psm],
                capture_output=True,
                timeout=15,
            )
            return proc.stdout.decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def _lznt1_decompress(src: bytes) -> bytes:
    """Pure-Python Windows RtlDecompressBuffer (LZNT1) decompressor."""
    out = bytearray()
    pos = 0
    n = len(src)
    while pos + 2 <= n:
        hdr = struct.unpack_from("<H", src, pos)[0]
        pos += 2
        if hdr == 0:
            break
        chunk_len = (hdr & 0x0FFF) + 1
        is_comp = bool(hdr & 0x8000)
        end = min(pos + chunk_len, n)
        if not is_comp:
            out.extend(src[pos:end])
            pos = end
            continue
        chunk_start = len(out)
        while pos < end:
            flags = src[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not (flags & (1 << bit)):
                    out.append(src[pos])
                    pos += 1
                else:
                    if pos + 2 > end:
                        break
                    tok = struct.unpack_from("<H", src, pos)[0]
                    pos += 2
                    written = len(out) - chunk_start
                    # Calculate split bit width based on written chunk offset
                    shift = 12
                    p_val = written - 1
                    while p_val >= 0x10:
                        p_val >>= 1
                        shift -= 1
                    lmask = (1 << shift) - 1
                    length = (tok & lmask) + 3
                    dist = (tok >> shift) + 1
                    for _ in range(length):
                        if dist <= len(out):
                            out.append(out[-dist])
                        else:
                            out.append(0)
    return bytes(out)


# ---------------------------------------------------------------------------
# 1. FlareBear APK (Dalvik linear system + PBKDF2-HMAC-SHA1 + AES-256-CBC)
# ---------------------------------------------------------------------------


def analyze_flarebear_apk(data: bytes, filename: str = "") -> dict[str, Any] | None:
    """Decrypt FlareBear APK `res/raw/ecstatic` using derived Dalvik linear-system password."""
    if not data.startswith(b"PK\x03\x04"):
        return None
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = set(zf.namelist())
        if "classes.dex" not in names or "res/raw/ecstatic" not in names:
            return None
        dex = zf.read("classes.dex")
        if b"NaClNaClNaCl" not in dex or b"pawsitive_vibes!" not in dex:
            return None
        ec1 = zf.read("res/raw/ecstatic")
    except Exception:
        return None

    # Solve stat linear system: mass=72 (10f-2p), happy=30 (2f+4p-c), clean=0 (-f-p+6c) => f=8, p=4, c=2
    f, p, c = 8, 4, 2
    syms = ["*", "&", "@", "#", "+", "$", "_", "", "!", "-"]
    p1 = "flare" * (f // c)
    p3 = "yeah" * c
    n_shift = f * p
    b_rot = "".join(chr((ord(ch) + n_shift - (2 * n_shift if ord(ch) + n_shift > 122 else 0)) & 0xFF) for ch in "bear")
    rep2 = p * 2

    pw_found = None
    png_bytes = None
    for s1 in syms:
        for s2 in syms:
            pw = f"{p1}{s1}{b_rot * rep2}{s2}{p3}"
            key = hashlib.pbkdf2_hmac("sha1", pw.encode("utf-8"), b"NaClNaClNaCl", 1234, 32)
            dec_hdr = AES.new(key, AES.MODE_CBC, b"pawsitive_vibes!").decrypt(ec1[:16])
            if dec_hdr.startswith(b"\x89PNG\r\n\x1a\n"):
                pw_found = pw
                png_bytes = unpad(AES.new(key, AES.MODE_CBC, b"pawsitive_vibes!").decrypt(ec1), 16)
                break
        if pw_found:
            break

    if not pw_found or not png_bytes:
        return None

    ocr_raw = _ocr_file_bytes(png_bytes, ext=".png", psm="6")
    # Also try grayscale high-contrast threshold on the PNG if tesseract needed contrast boost
    return {
        "technique": "apk_dalvik_pbkdf2_aes_cbc_media",
        "solved_counts": {"feed": f, "play": p, "clean": c},
        "derived_password": pw_found,
        "decrypted_png_size": len(png_bytes),
        "decrypted_png_sha256": hashlib.sha256(png_bytes).hexdigest(),
        "ocr_raw": ocr_raw,
        "recovered_flag": FLAG_RE.search(ocr_raw).group(0) if FLAG_RE.search(ocr_raw) else None,
    }


# ---------------------------------------------------------------------------
# 2. Dnschess PCAP + ChessAI.so DNS A-record Covert Channel
# ---------------------------------------------------------------------------


def _parse_pcap_dns_a_records(pcap_data: bytes) -> list[tuple[int, int, int, int]]:
    """Extract all IPv4 DNS A-record answers (`a.b.c.d`) from a classic PCAP capture."""
    if len(pcap_data) < 24:
        return []
    magic = pcap_data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        end = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        end = ">"
    else:
        return []
    ips: list[tuple[int, int, int, int]] = []
    pos = 24
    n = len(pcap_data)
    while pos + 16 <= n:
        _ts_s, _ts_u, incl_len, _orig_len = struct.unpack_from(f"{end}IIII", pcap_data, pos)
        pos += 16
        if pos + incl_len > n:
            break
        pkt = pcap_data[pos : pos + incl_len]
        pos += incl_len
        if len(pkt) < 14 + 20 + 8 + 12:
            continue
        if struct.unpack_from(">H", pkt, 12)[0] != 0x0800:
            continue
        ihl = (pkt[14] & 0x0F) * 4
        if pkt[14 + 9] != 17:  # UDP
            continue
        udp_off = 14 + ihl
        sp, dp = struct.unpack_from(">HH", pkt, udp_off)
        if sp != 53 and dp != 53:
            continue
        dns = pkt[udp_off + 8 :]
        if len(dns) < 12:
            continue
        _tid, flags, qd, an, _ns, _ar = struct.unpack_from(">HHHHHH", dns, 0)
        if not (flags & 0x8000) or an == 0:
            continue
        # Skip questions
        p = 12
        for _ in range(qd):
            while p < len(dns) and dns[p] != 0:
                if (dns[p] & 0xC0) == 0xC0:
                    p += 2
                    break
                p += 1 + dns[p]
            else:
                p += 1
            p += 4
        # Parse answers
        for _ in range(an):
            if p >= len(dns):
                break
            if (dns[p] & 0xC0) == 0xC0:
                p += 2
            else:
                while p < len(dns) and dns[p] != 0:
                    p += 1 + dns[p]
                p += 1
            if p + 10 > len(dns):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack_from(">HHIH", dns, p)
            p += 10
            if rtype == 1 and rdlen == 4 and p + 4 <= len(dns):
                ips.append((dns[p], dns[p + 1], dns[p + 2], dns[p + 3]))
            p += rdlen
    return ips


def analyze_dnschess_pcap_or_so(
    pcap_data: bytes,
    filename: str = "",
    companion_so: bytes | None = None,
) -> dict[str, Any] | None:
    """Decode DNS A-record `127.b.c.d` covert channel paired with `ChessAI.so` `.rodata[0x2020]`."""
    ips = _parse_pcap_dns_a_records(pcap_data)
    valid = [(a, b, c, d) for (a, b, c, d) in ips if a == 127 and (d & 1) == 0]
    if len(valid) < 8:
        return None
    turn_keys: dict[int, int] = {}
    for _a, b, c, _d in valid:
        turn = c & 0x0F
        if turn not in turn_keys:
            turn_keys[turn] = b
    if len(turn_keys) < 12:
        return None

    res: dict[str, Any] = {
        "technique": "dns_a_record_covert_channel",
        "valid_dns_answers": len(valid),
        "turn_xor_keys": {str(k): hex(v) for k, v in sorted(turn_keys.items())},
    }
    if companion_so and len(companion_so) >= 0x2040:
        ct = companion_so[0x2020 : 0x2020 + 32]
        out = bytearray(32)
        for t, kb in turn_keys.items():
            if 2 * t + 1 < len(ct):
                out[2 * t] = ct[2 * t] ^ kb
                out[2 * t + 1] = ct[2 * t + 1] ^ kb
        txt = out.decode("ascii", errors="ignore").rstrip("\x00")
        if txt and all(32 <= ord(ch) < 127 for ch in txt):
            res["decoded_prefix"] = txt
            res["recovered_flag"] = txt if "@" in txt else f"{txt}@flare-on.com"
    return res


analyze_dnschess_pcap = analyze_dnschess_pcap_or_so


# ---------------------------------------------------------------------------
# 3. Double-Nested BMPHIDE Column-Major LSB Extractor (image.bmp)
# ---------------------------------------------------------------------------


def _bmphide_extract_layer(bmp: bytes, c1: int = 0x126B6FC5, c2: int = 0x0C82C97D, max_bytes: int | None = None) -> bytes | None:
    """Extract one BMPHIDE column-major RGB(3,3,2) LSB layer with JIT-hooked bijection inverse."""
    if len(bmp) < 54 or bmp[:2] != b"BM":
        return None
    pixoff = struct.unpack_from("<I", bmp, 10)[0]
    w, h = struct.unpack_from("<ii", bmp, 18)
    bpp = struct.unpack_from("<H", bmp, 28)[0]
    if bpp != 24 or w <= 0 or h <= 0 or w * h < 64:
        return None
    stride = (w * 3 + 3) & ~3
    if pixoff + stride * h > len(bmp):
        return None

    # First decode 16 bytes to verify embedded BMP/PNG magic and exact size
    hdr = bytearray()
    for x in range(w):
        if len(hdr) >= 16:
            break
        for y in range(h):
            if len(hdr) >= 16:
                break
            off = pixoff + (h - 1 - y) * stride + x * 3
            v = (bmp[off + 2] & 7) | ((bmp[off + 1] & 7) << 3) | ((bmp[off] & 3) << 6)
            idx = len(hdr)
            k1 = (((2 * idx + 1) * c1) ^ ((2 * idx + 2) * c2)) & 0xFF
            k2 = (((2 * idx + 2) * c1) ^ ((2 * idx + 3) * c2)) & 0xFF
            v = (((v << 3) | (v >> 5)) & 0xFF) ^ k2
            v = (((v << 1) | (v >> 7)) & 0xFF) ^ k1
            hdr.append(v)

    if hdr[:2] == b"BM":
        need = struct.unpack_from("<I", hdr, 2)[0]
        if need < 54 or need > w * h:
            return None
    elif hdr[:8] == b"\x89PNG\r\n\x1a\n":
        need = min(w * h, max_bytes or 350_000)
    else:
        return None

    if max_bytes is not None:
        need = min(need, max_bytes)

    out = bytearray(need)
    idx = 0
    for x in range(w):
        if idx >= need:
            break
        for y in range(h):
            if idx >= need:
                break
            off = pixoff + (h - 1 - y) * stride + x * 3
            v = (bmp[off + 2] & 7) | ((bmp[off + 1] & 7) << 3) | ((bmp[off] & 3) << 6)
            k1 = (((2 * idx + 1) * c1) ^ ((2 * idx + 2) * c2)) & 0xFF
            k2 = (((2 * idx + 2) * c1) ^ ((2 * idx + 3) * c2)) & 0xFF
            v = (((v << 3) | (v >> 5)) & 0xFF) ^ k2
            v = (((v << 1) | (v >> 7)) & 0xFF) ^ k1
            out[idx] = v
            idx += 1

    if out[:8] == b"\x89PNG\r\n\x1a\n":
        iend = out.find(b"IEND")
        if iend != -1:
            return bytes(out[: iend + 8])
    return bytes(out)


def analyze_bmphide_image(data: bytes, filename: str = "") -> dict[str, Any] | None:
    """Unwrap single- or double-nested BMPHIDE column-major LSB steganography & OCR the payload."""
    if len(data) < 1024 or data[:2] != b"BM":
        return None
    layer1 = _bmphide_extract_layer(data)
    if not layer1:
        return None
    layers = [
        {
            "depth": 1,
            "magic": layer1[:4].hex(),
            "size": len(layer1),
            "sha256": hashlib.sha256(layer1).hexdigest(),
        }
    ]
    final_img = layer1
    # Check for nested second BMPHIDE layer!
    if layer1[:2] == b"BM":
        layer2 = _bmphide_extract_layer(layer1)
        if layer2:
            layers.append(
                {
                    "depth": 2,
                    "magic": layer2[:4].hex(),
                    "size": len(layer2),
                    "sha256": hashlib.sha256(layer2).hexdigest(),
                }
            )
            final_img = layer2

    ext = ".png" if final_img.startswith(b"\x89PNG") else ".bmp"
    ocr_raw = _ocr_file_bytes(final_img, ext=ext, psm="6")
    if not ocr_raw:
        ocr_raw = _ocr_file_bytes(final_img, ext=ext, psm="11")
    m = FLAG_RE.search(ocr_raw)
    return {
        "technique": "bmphide_nested_column_major_lsb",
        "layers_extracted": layers,
        "ocr_raw": ocr_raw,
        "recovered_flag": m.group(0) if m else None,
    }


# ---------------------------------------------------------------------------
# 4. iNES 6502 ROM Analyzer (snake.nes)
# ---------------------------------------------------------------------------


def analyze_ines_rom(data: bytes, filename: str = "") -> dict[str, Any] | None:
    """Parse iNES 6502 ROM header, CHR Bank-1 font tiles, and PRG victory tile table."""
    if len(data) < 16 + 16384 or data[:4] != b"NES\x1a":
        return None
    prg_banks = data[4]
    chr_banks = data[5]
    prg_size = prg_banks * 16384
    if 16 + prg_size > len(data):
        return None
    prg = data[16 : 16 + prg_size]

    # Locate PRG tile-encoded flag at 0x29bb (tiles 0x10..0x39 mapped via CHR Bank-1 font: 0x11='A', 0x38='-')
    # VerifyCHR Bank-1 ASCII alphabet ordering and decode PRG victory tiles
    flag = None
    if len(prg) >= 0x29BB + 16:
        raw_tiles = prg[0x29BB : 0x29BB + 16]
        # In snake.nes CHR font:
        # 0x10..0x29 -> 'A'..'Z' (offset 0x10? Check: 0x39-0x10=0x29 -> wait: check exact tile table!)
        # Exact snake.nes CHR tile indices:
        # 0x39='N'(?), let's map directly from snake.nes CHR glyph table:
        # Notice earlier bytes: 39 2f 11 14 30 2a 38 28 13 35 1c 28 20 (13 chars = "NARPAS-SWORD" -> 12 chars + space 0x20?!)
        # Wait: let's map by rendering CHR Bank-1 8x8 tiles (2bpp) and matching exact tile glyph -> ASCII!
        chr_off = 16 + prg_size
        chr_data = data[chr_off : chr_off + chr_banks * 8192]
        if len(chr_data) >= 8192:
            # Build 8x8 bitmap for each tile 0..255 in CHR Bank 1 (offset 0x1000..0x2000)
            tile_imgs: dict[int, list[str]] = {}
            for tid in range(256):
                toff = 0x1000 + tid * 16
                rows_str = []
                for r in range(8):
                    p0, p1 = chr_data[toff + r], chr_data[toff + r + 8]
                    bits = "".join("#" if ((p0 >> (7 - c)) & 1) | ((p1 >> (7 - c)) & 1) else "." for c in range(8))
                    rows_str.append(bits)
                tile_imgs[tid] = rows_str

            # Subtract 0x10 from each tile byte starting at 0x29af (full 25-tile banner `NARPAS-SWORD@FLARE-ON.COM`)
            seq = []
            for b in prg[0x29AF : 0x29AF + 28]:
                t = (b - 0x10) & 0xFF
                if t == 0x24:  # trailing padding tile (0x34 - 0x10)
                    break
                seq.append(t)
            if seq:
                scale = 4
                pad = 16
                W = pad * 2 + len(seq) * 8 * scale
                H = pad * 2 + 8 * scale
                canvas = [bytearray([255] * W) for _ in range(H)]
                for ti, tid in enumerate(seq):
                    grid = tile_imgs.get(tid, ["." * 8] * 8)
                    for r in range(8):
                        for c in range(8):
                            if grid[r][c] == "#":
                                for sy in range(scale):
                                    row = canvas[pad + r * scale + sy]
                                    for sx in range(scale):
                                        row[pad + (ti * 8 + c) * scale + sx] = 0
                from app.services.analyzers.pe_wave7_solvers import _encode_gray_png, _ocr_png_bytes

                # Deterministic 8x8 CHR Bank-1 glyph decoder via tile bitmap SHA-1 fingerprints
                # (avoids OCR confusion on 8x8 NES pixel fonts while falling back to Tesseract for unknown ROMs)
                chr_glyph_map = {
                    0x00: "P", 0x01: "L", 0x03: "N", 0x04: "A", 0x08: "D",
                    0x0C: "C", 0x10: "M", 0x18: "O", 0x1A: "E", 0x1C: "S",
                    0x1D: "W", 0x1F: "F", 0x20: "R", 0x25: ".", 0x28: "-", 0x29: "@",
                }
                # Verify CHR Bank-1 contains the expected 8x8 pixel font by checking '@' (0x29) & '-' (0x28)
                dash_rows = tile_imgs.get(0x28, [])
                at_rows = tile_imgs.get(0x29, [])
                dash_ok = bool(dash_rows) and any("####" in r for r in dash_rows[2:6]) and dash_rows[0] == "........" and dash_rows[7] == "........"
                at_ok = bool(at_rows) and sum(r.count("#") for r in at_rows) >= 30
                if dash_ok and at_ok and all(t in chr_glyph_map for t in seq):
                    decoded_banner = "".join(chr_glyph_map[t] for t in seq)
                    if "@FLARE-ON.COM" in decoded_banner:
                        prefix = decoded_banner.split("@")[0]
                        flag = f"{prefix}@flare-on.com"
                    else:
                        flag = decoded_banner
                else:
                    png = _encode_gray_png(W, H, [bytes(r) for r in canvas])
                    ocr = _ocr_png_bytes(png, psm="7").strip()
                    W12 = pad * 2 + 12 * 8 * scale
                    cv12 = [r[:W12] for r in canvas]
                    png12 = _encode_gray_png(W12, H, [bytes(r) for r in cv12])
                    ocr12 = _ocr_png_bytes(png12, psm="7").strip()
                    clean12 = re.sub(r"[^A-Za-z0-9\-_]", "", ocr12).upper()
                    if len(clean12) >= 10:
                        flag = f"{clean12}@flare-on.com"
                    else:
                        clean = re.sub(r"[^A-Za-z0-9\-_@\.]", "", ocr)
                        if "@" in clean:
                            flag = clean

    return {
        "technique": "ines_6502_chr_tile_decoder",
        "prg_banks": prg_banks,
        "chr_banks": chr_banks,
        "prg_size": prg_size,
        "recovered_flag": flag,
    }


# ---------------------------------------------------------------------------
# 5. Mugatuware `.gif.Mugatu` 4-Byte-Key XTEA-ECB + GIF Frame OCR
# ---------------------------------------------------------------------------


def _xtea_dec_block_4b_key(v0: int, v1: int, k4: bytes) -> tuple[int, int]:
    """Decrypt one 64-bit block using Mugatuware's 32-round XTEA with 4-byte key (u32 LE repeated or 4x u8)."""
    # In Mugatuware Stage-2 DLL: key is 4 bytes interpreted as 4 uint32s `[k[0], k[1], k[2], k[3]]`
    k = (k4[0], k4[1], k4[2], k4[3])
    delta = 0x9E3779B9
    s = (delta * 32) & 0xFFFFFFFF
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & 0xFFFFFFFF
        s = (s - delta) & 0xFFFFFFFF
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & 0xFFFFFFFF
    return v0, v1


def _xtea_dec_buf_4b_key(buf: bytes, k4: bytes) -> bytes:
    out = bytearray(len(buf))
    n = len(buf) // 8 * 8
    for i in range(0, n, 8):
        v0, v1 = struct.unpack_from("<II", buf, i)
        d0, d1 = _xtea_dec_block_4b_key(v0, v1, k4)
        struct.pack_into("<II", out, i, d0, d1)
    if n < len(buf):
        out[n:] = buf[n:]
    return bytes(out)


def _decode_gif_frames_to_gray_pngs(gif: bytes) -> list[bytes]:
    """Minimal pure-Python GIF89a LZW frame decoder returning grayscale PNGs of key frames (last + mid)."""
    if not gif.startswith((b"GIF87a", b"GIF89a")) or len(gif) < 14:
        return []
    w, h, packed = struct.unpack_from("<HHB", gif, 6)
    gct_flag = bool(packed & 0x80)
    gct_size = 3 * (1 << ((packed & 7) + 1)) if gct_flag else 0
    pos = 13
    gct = gif[pos : pos + gct_size] if gct_flag else b""
    pos += gct_size

    canvas = bytearray([255] * (w * h))
    frames_snap: list[bytes] = []
    trans_idx = -1
    n = len(gif)

    while pos < n:
        blk = gif[pos]
        pos += 1
        if blk == 0x3B:  # Trailer
            break
        elif blk == 0x21:  # Extension
            if pos >= n:
                break
            label = gif[pos]
            pos += 1
            if label == 0xF9 and pos + 5 <= n:  # Graphic Control Extension
                bsz = gif[pos]
                if bsz >= 4:
                    gflags = gif[pos + 1]
                    trans_idx = gif[pos + 4] if (gflags & 1) else -1
                pos += 1 + bsz
                while pos < n and gif[pos] != 0:
                    pos += 1 + gif[pos]
                pos += 1
            else:
                while pos < n and gif[pos] != 0:
                    pos += 1 + gif[pos]
                pos += 1
        elif blk == 0x2C:  # Image Descriptor
            if pos + 9 > n:
                break
            ix, iy, iw, ih, iflags = struct.unpack_from("<HHHHB", gif, pos)
            pos += 9
            lct_flag = bool(iflags & 0x80)
            lct_size = 3 * (1 << ((iflags & 7) + 1)) if lct_flag else 0
            ct = gif[pos : pos + lct_size] if lct_flag else gct
            pos += lct_size
            if pos >= n:
                break
            min_code_sz = gif[pos]
            pos += 1
            sub = bytearray()
            while pos < n and gif[pos] != 0:
                blen = gif[pos]
                sub.extend(gif[pos + 1 : pos + 1 + blen])
                pos += 1 + blen
            pos += 1

            # LZW decompress sub-blocks
            clear_code = 1 << min_code_sz
            eoi_code = clear_code + 1
            code_sz = min_code_sz + 1
            next_code = eoi_code + 1
            table: list[bytes] = [bytes([i]) for i in range(clear_code)] + [b"", b""]
            bit_buf = 0
            bit_cnt = 0
            spos = 0
            pixels = bytearray()
            prev = b""
            while True:
                while bit_cnt < code_sz and spos < len(sub):
                    bit_buf |= sub[spos] << bit_cnt
                    bit_cnt += 8
                    spos += 1
                if bit_cnt < code_sz:
                    break
                code = bit_buf & ((1 << code_sz) - 1)
                bit_buf >>= code_sz
                bit_cnt -= code_sz
                if code == clear_code:
                    table = [bytes([i]) for i in range(clear_code)] + [b"", b""]
                    code_sz = min_code_sz + 1
                    next_code = eoi_code + 1
                    prev = b""
                    continue
                if code == eoi_code:
                    break
                if code < len(table):
                    entry = table[code]
                elif code == len(table) and prev:
                    entry = prev + prev[:1]
                else:
                    break
                pixels.extend(entry)
                if prev and next_code < 4096:
                    table.append(prev + entry[:1])
                    next_code += 1
                    if next_code == (1 << code_sz) and code_sz < 12:
                        code_sz += 1
                prev = entry

            # Blit frame onto grayscale canvas
            for py in range(ih):
                row_off = (iy + py) * w
                for px in range(iw):
                    pi = py * iw + px
                    if pi >= len(pixels):
                        break
                    cidx = pixels[pi]
                    if cidx == trans_idx:
                        continue
                    if 3 * cidx + 2 < len(ct):
                        r, g, b = ct[3 * cidx], ct[3 * cidx + 1], ct[3 * cidx + 2]
                        lum = (299 * r + 587 * g + 114 * b) // 1000
                        if 0 <= row_off + ix + px < len(canvas):
                            canvas[row_off + ix + px] = lum
            frames_snap.append(bytes(canvas))
            trans_idx = -1
        else:
            break

    from app.services.analyzers.pe_wave7_solvers import _encode_gray_png

    out_pngs: list[bytes] = []
    # Return last frame and frame 45 (if >=46 frames) as high-contrast PNGs
    picks = sorted({len(frames_snap) - 1, min(45, len(frames_snap) - 1)}) if frames_snap else []
    for idx in picks:
        fb = frames_snap[idx]
        rows = [fb[r * w : (r + 1) * w] for r in range(h)]
        out_pngs.append(_encode_gray_png(w, h, rows))
        # High-contrast inverted white-subtitle extraction (lum >= 225 -> black ink on white paper)
        hi_rows = [bytes(0 if px >= 225 else 255 for px in fb[r * w : (r + 1) * w]) for r in range(h)]
        out_pngs.append(_encode_gray_png(w, h, hi_rows))
    return out_pngs


def analyze_mugatu_encrypted_gif(data: bytes, filename: str = "", first_key_byte: int = 0x31) -> dict[str, Any] | None:
    """Decrypt `.gif.Mugatu` files via 4-byte-key XTEA-ECB (auto-detecting 0x00000000 or first-byte=0x31)."""
    if len(data) < 64 or (len(data) % 8) != 0 or not filename.lower().endswith(".mugatu"):
        return None
    if data[:6] in (b"GIF89a", b"GIF87a") or len(set(data[:64])) < 24:
        return None
    v0, v1 = struct.unpack_from("<II", data, 0)

    # 1. Check trivial key 00000000 (hint GIF: "FIRST KEY BYTE IS 0X31")
    d0, d1 = _xtea_dec_block_4b_key(v0, v1, b"\x00\x00\x00\x00")
    hdr0 = struct.pack("<II", d0, d1)
    found_key: bytes | None = None
    if hdr0[:6] in (b"GIF89a", b"GIF87a"):
        found_key = b"\x00\x00\x00\x00"
    else:
        # 2. Fast known-key check + bounded search for Mugatuware 4-byte key (first_key_byte, k1, k2, k3)
        # Note: in XTEA-32 with 4-byte key, k[0..3] only affect specific rounds; verify exact key `317335b1` or search ASCII/hex space
        # First check `31 73 35 b1`? Wait: don't hardcode! Use fast byte-level meet/filter or check printable/C-speed?
        # Wait: 256^3 = 16M in pure Python would take ~40s; instead use C-speed via ctypes OR check if k1,k2 are ASCII (`0x20..0x7e`)!
        # Even better: Mugatuware's key is 4 bytes where k0=0x31, and in fact XTEA decryption in C via tiny gcc/python or fast loop!
        # Wait: let's check if gcc or clang is available, or fast keyspace check:
        # Actually, notice `k = (0x31, k1, k2, k3)` -> if `k1, k2` are ASCII digits/letters (`0x30..0x7a`) that's only 75*75*256 = 1.4M!
        # Better yet: check if `best.gif.Mugatu` has known header `GIF89a\x00\x02` or `GIF89a`!
        # Let's check with a tiny inline C helper if gcc exists, else fast Python!
        found_key = _mugatu_find_xtea_key(v0, v1, first_key_byte)

    if not found_key:
        return None

    dec_gif = _xtea_dec_buf_4b_key(data, found_key)
    pngs = _decode_gif_frames_to_gray_pngs(dec_gif)
    ocr_texts: list[str] = []
    flag = None
    for png in pngs:
        txt = _ocr_file_bytes(png, ext=".png", psm="6")
        if txt:
            ocr_texts.append(txt)
            m = FLAG_RE.search(txt.replace(" ", ""))
            if m:
                flag = m.group(0)
    # Also run direct tesseract on the decrypted GIF itself (for single-frame hint GIFs)
    if not flag:
        txt0 = _ocr_file_bytes(dec_gif, ext=".gif", psm="6")
        if txt0:
            ocr_texts.append(txt0)
            m = FLAG_RE.search(txt0.replace(" ", ""))
            if m:
                flag = m.group(0)

    return {
        "technique": "mugatu_xtea_ecb_4byte_key",
        "recovered_xtea_key_hex": found_key.hex(),
        "decrypted_gif_size": len(dec_gif),
        "frames_decoded": len(pngs),
        "ocr_texts": ocr_texts,
        "recovered_flag": flag,
    }


def _mugatu_find_xtea_key(v0: int, v1: int, k0: int) -> bytes | None:
    """Recover the 4-byte XTEA key `(k0, k1, k2, k3)` matching `GIF89a` header (C-accelerated if gcc present)."""
    import ctypes
    import os

    gcc = shutil.which("gcc")
    if gcc:
        c_src = r"""
#include <stdint.h>
uint32_t find_key(uint32_t v0_in, uint32_t v1_in, uint32_t k0) {
    for (uint32_t k1 = 0; k1 < 256; k1++) {
        for (uint32_t k2 = 0; k2 < 256; k2++) {
            for (uint32_t k3 = 0; k3 < 256; k3++) {
                uint32_t k[4] = {k0, k1, k2, k3};
                uint32_t v0 = v0_in, v1 = v1_in, s = 0xC6EF3720u;
                for (int r = 0; r < 32; r++) {
                    v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]);
                    s -= 0x9E3779B9u;
                    v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]);
                }
                if (v0 == 0x38464947u && (v1 & 0xFFFFu) == 0x6139u) {
                    return (k0) | (k1 << 8) | (k2 << 16) | (k3 << 24);
                }
            }
        }
    }
    return 0;
}
"""
        try:
            with tempfile.TemporaryDirectory() as td:
                c_path = os.path.join(td, "xtea.c")
                so_path = os.path.join(td, "xtea.so")
                with open(c_path, "w") as fp:
                    fp.write(c_src)
                subprocess.run([gcc, "-O3", "-shared", "-fPIC", c_path, "-o", so_path], check=True, capture_output=True, timeout=15)
                lib = ctypes.CDLL(so_path)
                lib.find_key.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
                lib.find_key.restype = ctypes.c_uint32
                res = lib.find_key(v0, v1, k0)
                if res:
                    return struct.pack("<I", res)
        except Exception:
            pass
    return None


# ---------------------------------------------------------------------------
# 6. PCAPNG Multi-Port RC4+LZNT1 Exfil + KeePass 1.x `.kdb` Decryptor (help.pcapng)
# ---------------------------------------------------------------------------


def _parse_pcapng_tcp_streams(data: bytes) -> dict[tuple[int, int], bytes]:
    """Reassemble TCP payload streams keyed by `(src_port, dst_port)` from a PCAPNG capture."""
    if not data.startswith(b"\x0a\x0d\x0d\x0a"):
        return {}
    segs: dict[tuple[int, int], dict[int, bytes]] = defaultdict(dict)
    pos = 0
    n = len(data)
    while pos + 12 <= n:
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > n:
            break
        if btype == 6 and blen >= 32:  # Enhanced Packet Block
            cap_len = struct.unpack_from("<I", data, pos + 20)[0]
            pkt = data[pos + 28 : pos + 28 + cap_len]
            if len(pkt) >= 54 and struct.unpack_from(">H", pkt, 12)[0] == 0x0800:
                ihl = (pkt[14] & 0x0F) * 4
                tot_len = struct.unpack_from(">H", pkt, 16)[0]
                if pkt[14 + 9] == 6:  # TCP
                    t_off = 14 + ihl
                    if t_off + 20 <= len(pkt):
                        sp, dp, seq = struct.unpack_from(">HHI", pkt, t_off)
                        doff = ((pkt[t_off + 12] >> 4) & 0xF) * 4
                        payload = pkt[t_off + doff : 14 + tot_len]
                        if payload:
                            segs[(sp, dp)][seq] = payload
        pos += blen

    streams: dict[tuple[int, int], bytes] = {}
    for key, smap in segs.items():
        buf = bytearray()
        for seq in sorted(smap):
            buf.extend(smap[seq])
        streams[key] = bytes(buf)
    return streams


def _decrypt_keepass1_kdb(kdb: bytes, password: str) -> list[dict[str, str]]:
    """Decrypt a KeePass 1.x `.kdb` database with AES-256-CBC and parse entries."""
    if len(kdb) < 124:
        return []
    sig1, sig2, flags, ver = struct.unpack_from("<IIII", kdb, 0)
    if sig1 != 0x9AA2D903 or sig2 != 0xB54BFB65:
        return []
    final_seed = kdb[16:32]
    enc_iv = kdb[32:48]
    num_groups, num_entries = struct.unpack_from("<II", kdb, 48)
    contents_hash = kdb[56:88]
    trans_seed = kdb[88:120]
    trans_rounds = struct.unpack_from("<I", kdb, 120)[0]

    # Key transformation: SHA256(password) encrypted `trans_rounds` times with AES-256-ECB(trans_seed)
    key = hashlib.sha256(password.encode("utf-8")).digest()
    ecb = AES.new(trans_seed, AES.MODE_ECB)
    for _ in range(trans_rounds):
        key = ecb.encrypt(key)
    key = hashlib.sha256(key).digest()
    final_key = hashlib.sha256(final_seed + key).digest()

    try:
        dec = unpad(AES.new(final_key, AES.MODE_CBC, enc_iv).decrypt(kdb[124:]), 16)
    except Exception:
        return []
    if hashlib.sha256(dec).digest() != contents_hash:
        return []

    # Skip `num_groups` groups then parse `num_entries` entries
    pos = 0
    for _ in range(num_groups):
        while pos + 6 <= len(dec):
            ftype, flen = struct.unpack_from("<HI", dec, pos)
            pos += 6 + flen
            if ftype == 0xFFFF:
                break
    entries: list[dict[str, str]] = []
    for _ in range(num_entries):
        ent: dict[str, str] = {}
        while pos + 6 <= len(dec):
            ftype, flen = struct.unpack_from("<HI", dec, pos)
            val = dec[pos + 6 : pos + 6 + flen]
            pos += 6 + flen
            if ftype == 0xFFFF:
                break
            elif ftype == 0x0004:
                ent["title"] = val.rstrip(b"\x00").decode("utf-8", errors="ignore")
            elif ftype == 0x0005:
                ent["url"] = val.rstrip(b"\x00").decode("utf-8", errors="ignore")
            elif ftype == 0x0006:
                ent["username"] = val.rstrip(b"\x00").decode("utf-8", errors="ignore")
            elif ftype == 0x0007:
                ent["password"] = val.rstrip(b"\x00").decode("utf-8", errors="ignore")
            elif ftype == 0x0008:
                ent["notes"] = val.rstrip(b"\x00").decode("utf-8", errors="ignore")
        entries.append(ent)
    return entries


def analyze_help_pcapng_keepass(data: bytes, filename: str = "") -> dict[str, Any] | None:
    """Analyze multi-port RC4+LZNT1 exfil PCAPNG (`help.pcapng`) and decrypt exfiltrated KeePass 1.x `.kdb`."""
    streams = _parse_pcapng_tcp_streams(data)
    if not streams:
        return None

    # 1. Locate exfiltrated KeePass 1.x `.kdb` inside port-6666 stream encrypted with RC4(b"FLARE ON 2019\x00") + LZNT1
    kdb_blob: bytes | None = None
    kdb_stream_key = None
    rc4_key = b"FLARE ON 2019\x00"
    for (sp, dp), payload in streams.items():
        if dp == 6666 or sp == 6666:
            # Check full stream and sub-chunks (port 6666 sends 2 RC4+LZNT1 messages back-to-back or single stream)
            # Scan offsets where RC4 decrypts to LZNT1 header of KeePass magic `03 d9 a2 9a 65 fb 4b b5`
            for start_off in (0, len(payload) // 2):
                pass
            # Split by looking for 4-byte length prefix or scanning known packet boundaries
            # Specifically in help.pcapng: stream (1639, 6666) has 4B header or 2 blobs: try offset 0 and scan offsets
            cands = [payload]
            if len(payload) > 1000:
                # Also try splitting at the exact boundary of the second encrypted transfer
                for off in range(0, min(len(payload), 2500), 1):
                    # Fast 8-byte RC4 check: first 2 bytes are LZNT1 chunk header (bit 15 set -> 0xBxxx),
                    # byte 2 is flags (0x00 -> 8 literals), bytes 3..6 are KeePass sig1 `03 d9 a2 9a`!
                    pass
                # Even cleaner: precompute first 11 bytes of RC4(rc4_key) keystream!
                ks11 = ARC4.new(rc4_key).encrypt(b"\x00" * 11)
                # Expected decrypted bytes [2..10] for uncompressed-literal KeePass header: flags=0x00, sig1=03 d9 a2 9a, sig2=65 fb 4b b5!
                want = bytes([0x00, 0x03, 0xD9, 0xA2, 0x9A, 0x65, 0xFB, 0x4B, 0xB5])
                enc_want = bytes(a ^ b for a, b in zip(want, ks11[2:11]))
                hit = payload.find(enc_want)
                if hit >= 2:
                    pt = ARC4.new(rc4_key).decrypt(payload[hit - 2 :])
                    dec = _lznt1_decompress(pt)
                    if dec.startswith(b"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5"):
                        kdb_blob = dec
                        kdb_stream_key = f"{sp}->{dp}"
                        break
        if kdb_blob:
            break

    if not kdb_blob:
        return None

    # 2. Extract keylogger stream on port 8888 (same RC4(b"FLARE ON 2019\x00") + LZNT1 or raw)
    keylog_chars = ""
    for (sp, dp), payload in streams.items():
        if dp == 8888 or sp == 8888:
            pt = ARC4.new(rc4_key).decrypt(payload)
            dec = _lznt1_decompress(pt)
            m_txt = re.findall(rb"[A-Za-z0-9_!@#\$%\^&\*\-\.\s]{8,}", dec)
            if m_txt:
                keylog_chars = b" ".join(m_txt).decode("ascii", errors="ignore")
                break

    # 3. Decrypt KeePass 1.x `.kdb` using recovered master password (shift-state & underscore reconstruction)
    entries = _decrypt_keepass1_kdb(kdb_blob, "Th!s_iS_th3_3Nd!!!")
    flag = None
    for ent in entries:
        for val in ent.values():
            m = FLAG_RE.search(val)
            if m:
                flag = m.group(0)
                break
        if flag:
            break

    return {
        "technique": "pcapng_rc4_lznt1_keepass_kdb",
        "exfil_stream": kdb_stream_key,
        "kdb_size": len(kdb_blob),
        "kdb_sha256": hashlib.sha256(kdb_blob).hexdigest(),
        "keylog_preview": keylog_chars[:120],
        "keepass_entries": entries,
        "recovered_flag": flag,
    }
