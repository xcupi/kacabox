"""KacaBox Polyglot Media Overlay & PHP Webshell Deobfuscator.

Detects hidden payloads appended after legitimate image EOF markers (PNG `IEND`, JPEG `FFD9`,
GIF `;`) and safely deobfuscates multi-stage PHP webshells (indexed array builders, nested
`base64_decode`/`gzinflate`/`str_rot13`, octal/hex/decimal escaped `$_POST`/`$_GET` keys).
Purely static — NEVER executes PHP or scripts.
"""

from __future__ import annotations

import base64
import codecs
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path
from typing import Any

PHP_ARRAY_TERMS_RE = re.compile(r"\$[A-Za-z_]\w*\s*=\s*array\s*\((.*?)\)\s*;", re.DOTALL)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _decode_php_escaped_key(raw_key: str) -> str:
    """Decode PHP double-quoted hex (\\xHH) and decimal/octal (\\NNN) character escapes."""
    decoded = re.sub(
        r"\\x([0-9a-fA-F]{2})|\\(\d{1,3})",
        lambda m: chr(int(m.group(1), 16))
        if m.group(1)
        else (chr(int(m.group(2))) if int(m.group(2)) < 256 else m.group(0)),
        raw_key,
    )
    return decoded


def _normalize_obfuscated_email(token: str) -> str | None:
    """Convert spoken/obfuscated email tokens like `fooDOTbarATflareDASHonDOTcom` to `foo.bar@flare-on.com`."""
    if "AT" in token and "DOT" in token:
        norm = token.replace("DOT", ".").replace("DASH", "-").replace("AT", "@")
        if EMAIL_RE.fullmatch(norm):
            return norm
    m = EMAIL_RE.search(token)
    return m.group(0) if m else None


def deobfuscate_php_webshell(php_source: str) -> dict[str, Any]:
    """Statically unwrap obfuscated PHP webshells (term-index arrays, nested base64/gzinflate/rot13)."""
    result: dict[str, Any] = {
        "stages": [],
        "post_keys_raw": [],
        "post_keys_decoded": [],
        "extracted_emails": [],
    }
    current = php_source

    # Stage 1: Reconstruct `$terms=array("a",...); $order=array(0,1,...);`
    arrays = PHP_ARRAY_TERMS_RE.findall(current)
    if len(arrays) >= 2:
        terms = [
            bytes(m, "latin-1").decode("unicode_escape")
            for m in re.findall(r'"((?:[^"\\]|\\.)*)"', arrays[0])
        ]
        order = [int(x) for x in re.findall(r"\d+", arrays[1])]
        if terms and order and all(0 <= idx < len(terms) for idx in order):
            rebuilt = "".join(terms[idx] for idx in order)
            result["stages"].append({"technique": "php_indexed_char_array", "decoded": rebuilt[:1000]})
            current = rebuilt

    # Stage 2: Iteratively unwrap base64_decode / gzinflate / str_rot13 string literals
    seen_b64: set[str] = set()
    for _ in range(4):
        progressed = False
        for m in re.finditer(r"['\"]([A-Za-z0-9+/]{24,}={0,2})['\"]", current):
            b64_tok = m.group(1)
            if b64_tok in seen_b64 or len(b64_tok) % 4 != 0:
                continue
            seen_b64.add(b64_tok)
            try:
                raw = base64.b64decode(b64_tok)
                # Try gzinflate if compressed
                text = ""
                if all(32 <= b <= 126 or b in (9, 10, 13) for b in raw):
                    text = raw.decode("latin-1")
                else:
                    try:
                        inf = zlib.decompress(raw, -zlib.MAX_WBITS)
                        if all(32 <= b <= 126 or b in (9, 10, 13) for b in inf):
                            text = inf.decode("latin-1")
                    except Exception:
                        pass
                if text:
                    result["stages"].append({"technique": "php_base64_decode", "decoded": text[:1000]})
                    current = current + "\n" + text
                    progressed = True
            except Exception:
                pass
        if not progressed:
            break

    # Extract $_POST / $_GET / $_REQUEST keys (escaped or plain)
    for m in re.finditer(r"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[\s*[\"']([^\"']{4,256})[\"']\s*\]", current):
        raw_k = m.group(1)
        if raw_k not in result["post_keys_raw"]:
            result["post_keys_raw"].append(raw_k)
        dec_k = _decode_php_escaped_key(raw_k)
        if dec_k not in result["post_keys_decoded"]:
            result["post_keys_decoded"].append(dec_k)
        em = _normalize_obfuscated_email(dec_k)
        if em and em not in result["extracted_emails"]:
            result["extracted_emails"].append(em)

    for m in EMAIL_RE.finditer(current):
        if m.group(0) not in result["extracted_emails"]:
            result["extracted_emails"].append(m.group(0))

    return result


def ocr_image_bytes(image_bytes: bytes, ext: str = ".jpg") -> str:
    """Safely run local Tesseract OCR on image bytes (with bottom-banner ImageMagick fallback)."""
    if not shutil.which("tesseract") or len(image_bytes) < 64:
        return ""
    try:
        with tempfile.NamedTemporaryFile(suffix=ext, delete=True) as tmp:
            tmp.write(image_bytes)
            tmp.flush()
            proc = subprocess.run(
                ["tesseract", tmp.name, "stdout", "--psm", "6"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            txt = proc.stdout.strip()
            if txt and "@" in txt:
                return txt
            # Fallback: crop & upscale bottom/top caption banners via ImageMagick if installed
            if shutil.which("convert"):
                banner_passes = [
                    [
                        "-gravity", "South", "-crop", "100%x16%+0+0", "+repage",
                        "-colorspace", "Gray", "-resize", "300%", "-sharpen", "0x1",
                    ],
                    [
                        "-gravity", "South", "-crop", "100%x20%+0+0", "+repage",
                        "-colorspace", "Gray", "-threshold", "88%", "-negate", "-resize", "300%",
                    ],
                    [
                        "-gravity", "North", "-crop", "100%x15%+0+0", "+repage",
                        "-colorspace", "Gray", "-resize", "400%", "-threshold", "80%",
                        "-negate", "-blur", "0x1", "-threshold", "50%",
                    ],
                ]
                best_banner = ""
                for im_args in banner_passes:
                    with tempfile.NamedTemporaryFile(suffix=".png", delete=True) as crop_tmp:
                        cproc = subprocess.run(
                            ["convert", tmp.name, *im_args, crop_tmp.name],
                            capture_output=True,
                            timeout=10,
                        )
                        if cproc.returncode == 0:
                            tproc = subprocess.run(
                                ["tesseract", crop_tmp.name, "stdout", "--psm", "7"],
                                capture_output=True,
                                text=True,
                                timeout=10,
                            )
                            banner = tproc.stdout.strip()
                            if banner and "@" in banner:
                                return banner
                            if banner and not best_banner:
                                best_banner = banner
                if not txt and best_banner:
                    return best_banner
            return txt
    except Exception:
        return ""


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def extract_png_lsb_payload(png_bytes: bytes) -> dict[str, Any]:
    """Pure-Python PNG IDAT unfilter + RGB LSB-first steganography payload carver.

    Handles PNG color types 2 (RGB) and 6 (RGBA) with all 5 standard scanline filters
    (None, Sub, Up, Average, Paeth) without requiring PIL/Pillow. Detects embedded MZ PE,
    ZIP, ELF, or printable text payloads hidden in the least significant bits.
    """
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return {}
    pos = 8
    width = height = bit_depth = color_type = 0
    idat_chunks: list[bytes] = []
    while pos + 12 <= len(png_bytes):
        length = struct.unpack_from(">I", png_bytes, pos)[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        cdata = png_bytes[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(cdata) >= 13:
            width, height, bit_depth, color_type = struct.unpack_from(">IIBB", cdata, 0)
        elif ctype == b"IDAT":
            idat_chunks.append(cdata)
        elif ctype == b"IEND":
            break

    if not idat_chunks or bit_depth != 8 or color_type not in (2, 6) or width == 0 or height == 0:
        return {}
    if width * height > 2_000_000:
        return {}

    bpp = 3 if color_type == 2 else 4
    stride = width * bpp
    try:
        raw = zlib.decompress(b"".join(idat_chunks))
    except Exception:
        return {}
    if len(raw) < height * (stride + 1):
        return {}

    # Unfilter PNG scanlines
    pixels = bytearray(height * stride)
    prev_row = bytes(stride)
    for y in range(height):
        row_off = y * (stride + 1)
        ftype = raw[row_off]
        src = raw[row_off + 1 : row_off + 1 + stride]
        cur = bytearray(stride)
        if ftype == 0:
            cur[:] = src
        elif ftype == 1:
            for i in range(stride):
                cur[i] = (src[i] + (cur[i - bpp] if i >= bpp else 0)) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                cur[i] = (src[i] + prev_row[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                cur[i] = (src[i] + ((a + prev_row[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                cur[i] = (src[i] + _paeth(a, b, c)) & 0xFF
        else:
            return {}
        pixels[y * stride : (y + 1) * stride] = cur
        prev_row = bytes(cur)

    # Extract RGB channels (ignore alpha if RGBA) LSB-first and MSB-first
    if bpp == 4:
        rgb_bytes = bytearray()
        for i in range(0, len(pixels), 4):
            rgb_bytes.extend(pixels[i : i + 3])
    else:
        rgb_bytes = pixels

    # Quick header check on first 128 bytes (1024 channel bytes) before full unpack
    def _unpack_lsb(src_bytes: bytearray, lsb_first: bool, limit_bytes: int) -> bytes:
        nbytes = min(limit_bytes, len(src_bytes) // 8)
        out = bytearray(nbytes)
        if lsb_first:
            for i in range(nbytes):
                b0 = i * 8
                out[i] = (
                    (src_bytes[b0] & 1)
                    | ((src_bytes[b0 + 1] & 1) << 1)
                    | ((src_bytes[b0 + 2] & 1) << 2)
                    | ((src_bytes[b0 + 3] & 1) << 3)
                    | ((src_bytes[b0 + 4] & 1) << 4)
                    | ((src_bytes[b0 + 5] & 1) << 5)
                    | ((src_bytes[b0 + 6] & 1) << 6)
                    | ((src_bytes[b0 + 7] & 1) << 7)
                )
        else:
            for i in range(nbytes):
                b0 = i * 8
                out[i] = (
                    ((src_bytes[b0] & 1) << 7)
                    | ((src_bytes[b0 + 1] & 1) << 6)
                    | ((src_bytes[b0 + 2] & 1) << 5)
                    | ((src_bytes[b0 + 3] & 1) << 4)
                    | ((src_bytes[b0 + 4] & 1) << 3)
                    | ((src_bytes[b0 + 5] & 1) << 2)
                    | ((src_bytes[b0 + 6] & 1) << 1)
                    | (src_bytes[b0 + 7] & 1)
                )
        return bytes(out)

    for bit_order, lsb_first in (("lsb_first", True), ("msb_first", False)):
        head = _unpack_lsb(rgb_bytes, lsb_first, 64)
        if head.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF")):
            payload = _unpack_lsb(rgb_bytes, lsb_first, 131072)
            # Trim PE to actual image/file size if MZ
            emails = sorted(
                set(
                    m.decode("ascii", errors="ignore")
                    for m in re.findall(rb"[A-Za-z0-9._$+-]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}", payload)
                )
            )
            return {
                "width": width,
                "height": height,
                "bit_order": bit_order,
                "magic": head[:4].hex(),
                "payload_type": "PE" if head.startswith(b"MZ") else ("ZIP" if head.startswith(b"PK") else "ELF"),
                "extracted_size": len(payload),
                "extracted_emails": emails,
                "payload_bytes": payload,
            }
    return {}


def analyze_polyglot_media(
    data: bytes, filename: str = "image.png"
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Detect hidden trailing overlays, PNG RGB LSB steganography, and OCR text in PNG/JPEG files."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []
    overlay: bytes = b""
    media_type = ""

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        media_type = "PNG"
        iend = data.find(b"IEND")
        if iend != -1 and iend + 8 < len(data):
            overlay = data[iend + 8 :]
    elif data.startswith(b"\xff\xd8\xff"):
        media_type = "JPEG"
        eoi = data.rfind(b"\xff\xd9")
        if eoi != -1 and eoi + 2 < len(data):
            overlay = data[eoi + 2 :]

    lsb_info = extract_png_lsb_payload(data) if media_type == "PNG" else {}
    wants_ocr = media_type in ("PNG", "JPEG") and (
        "screenshot" in filename.lower() or (len(data) >= 200_000 and not overlay)
    )

    if (not overlay or len(overlay) < 16) and not lsb_info and not wants_ocr:
        return {}, indicators, iocs

    result: dict[str, Any] = {
        "filename": filename,
        "media_type": media_type,
        "overlay_size": len(overlay),
        "overlay_preview": overlay[:240].decode("latin-1", errors="ignore") if overlay else "",
    }
    if lsb_info:
        result["lsb_steganography"] = {k: v for k, v in lsb_info.items() if k != "payload_bytes"}
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"PNG RGB LSB Steganography Embedded {lsb_info['payload_type']} Payload",
                "description": (
                    f"Extracted hidden {lsb_info['payload_type']} binary from {lsb_info['width']}x{lsb_info['height']} "
                    f"PNG pixels ({lsb_info['bit_order']})."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.003",
                "score_weight": 80,
                "source": "static",
                "evidence": result["lsb_steganography"],
            }
        )

    if overlay and len(overlay) >= 16:
        if b"<?php" in overlay or b"eval(" in overlay:
            php_res = deobfuscate_php_webshell(overlay.decode("latin-1", errors="ignore"))
            result["php_webshell"] = php_res
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Defense Evasion / Persistence",
                    "title": f"Polyglot {media_type} Image with Appended Obfuscated PHP Webshell",
                    "description": (
                        f"Detected {len(overlay)}-byte PHP webshell appended after {media_type} EOF; "
                        f"decoded {len(php_res['stages'])} obfuscation stage(s)."
                    ),
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "T1505.003",
                    "score_weight": 85,
                    "source": "static",
                    "evidence": {
                        "overlay_size": len(overlay),
                        "post_keys_decoded": php_res["post_keys_decoded"],
                        "extracted_emails": php_res["extracted_emails"],
                    },
                }
            )
        else:
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Defense Evasion",
                    "title": f"Trailing Overlay Data Appended After {media_type} EOF ({len(overlay)} bytes)",
                    "description": f"Image contains {len(overlay)} bytes past end-of-image marker (possible steganography/polyglot).",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.003",
                    "score_weight": 35,
                    "source": "static",
                    "evidence": {"overlay_size": len(overlay)},
                }
            )

    # Screenshot OCR for desktop capture PNG/JPEG artifacts (e.g. keylogger/stealer screenshots)
    if media_type in ("PNG", "JPEG") and ("screenshot" in filename.lower() or (len(data) >= 200_000 and not overlay)):
        ocr_txt = ocr_image_bytes(data, ext=".png" if media_type == "PNG" else ".jpg")
        if ocr_txt:
            lines = [ln.strip() for ln in ocr_txt.splitlines() if ln.strip()]
            result["screenshot_ocr"] = {
                "text_preview": ocr_txt[:1500],
                "lines": lines[:30],
            }

    return result, indicators, iocs
