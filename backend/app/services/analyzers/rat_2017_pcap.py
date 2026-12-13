"""KacaBox Dual-Layer `2017`-Framed Modular RAT PCAP Decryptor & Forensics Unpacker.

Dynamically decrypts multi-plugin C2 protocols framed with magic `2017`:
- Extracts plugin DLLs transmitted via `cmd=6` (`LM`/`NOP\x00`-patched PE headers) to dynamically
  recover S-box tables (`38be0f62`) and custom Base64 alphabets (`ba0504fc`).
- Decrypts outer C2 (RC4, S-box, Custom-Base64, Big-Endian XTEA-CBC) + zlib compression.
- Reconstructs exfiltrated 8-bit paletted & 32-bit BGRA desktop screenshots (DIB -> PNG) and runs OCR.
- Reassembles tunneled pivot C2 sessions (`77d6ce92`) and decrypts inner crypto/compression plugins
  (Blowfish-CBC, 4-byte XOR, 3DES-CBC, Camellia-128-ECB + aPLib `AP32`, LZO1X, zlib).
- Recovers exfiltrated `.cry` AES-256-CBC archives (`cf.exe` format), decrypts them using observed C2
  command-line keys, unlocks password-protected ZIPs using OCR'd desktop passwords, and statically
  analyzes recovered ELF/PE payloads (e.g., Go `main.statictmp_*` index-XOR).
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import struct
import zipfile
import zlib
from typing import Any


def _lzo1x_decompress(src: bytes) -> bytes:
    out = bytearray()
    ip = 0
    n = len(src)
    if not src:
        return b""
    if src[ip] > 17:
        t = src[ip] - 17
        ip += 1
        out.extend(src[ip : ip + t])
        ip += t
        state = "match_next" if t < 4 else "first_literal_run"
    else:
        state = "loop"
    while ip < n:
        if state == "loop":
            t = src[ip]
            ip += 1
            if t >= 16:
                state = "match"
                continue
            if t == 0:
                while src[ip] == 0:
                    t += 255
                    ip += 1
                t += 15 + src[ip]
                ip += 1
            out.extend(src[ip : ip + t + 3])
            ip += t + 3
            state = "first_literal_run"
        elif state == "first_literal_run":
            t = src[ip]
            ip += 1
            if t >= 16:
                state = "match"
                continue
            m_pos = len(out) - (1 + 0x0800) - (t >> 2) - (src[ip] << 2)
            ip += 1
            for _ in range(3):
                out.append(out[m_pos])
                m_pos += 1
            state = "match_done"
        elif state == "match":
            if t >= 64:
                m_pos = len(out) - 1 - ((t >> 2) & 7) - (src[ip] << 3)
                ip += 1
                for _ in range((t >> 5) + 1):
                    out.append(out[m_pos])
                    m_pos += 1
            elif t >= 32:
                t &= 31
                if t == 0:
                    while src[ip] == 0:
                        t += 255
                        ip += 1
                    t += 31 + src[ip]
                    ip += 1
                m_pos = len(out) - 1 - ((src[ip] >> 2) + (src[ip + 1] << 6))
                ip += 2
                for _ in range(t + 2):
                    out.append(out[m_pos])
                    m_pos += 1
            elif t >= 16:
                m_pos = len(out) - ((t & 8) << 11)
                t &= 7
                if t == 0:
                    while src[ip] == 0:
                        t += 255
                        ip += 1
                    t += 7 + src[ip]
                    ip += 1
                m_pos -= (src[ip] >> 2) + (src[ip + 1] << 6)
                ip += 2
                if m_pos == len(out):
                    break
                m_pos -= 0x4000
                for _ in range(t + 2):
                    out.append(out[m_pos])
                    m_pos += 1
            else:
                m_pos = len(out) - 1 - (t >> 2) - (src[ip] << 2)
                ip += 1
                for _ in range(2):
                    out.append(out[m_pos])
                    m_pos += 1
            state = "match_done"
        elif state == "match_done":
            t = src[ip - 2] & 3
            if t == 0:
                state = "loop"
            else:
                out.extend(src[ip : ip + t])
                ip += t
                t = src[ip]
                ip += 1
                state = "match"
        elif state == "match_next":
            t = src[ip]
            ip += 1
            state = "match"
    return bytes(out)


def _aplib_decompress(data: bytes) -> bytes:
    src = data[struct.unpack_from("<I", data, 4)[0] :] if data[:4] == b"AP32" else data
    out = bytearray()
    pos = 0
    tag = 0
    bitcount = 0

    def getbit() -> int:
        nonlocal pos, tag, bitcount
        if bitcount == 0:
            tag = src[pos]
            pos += 1
            bitcount = 8
        bitcount -= 1
        b = (tag >> 7) & 1
        tag = (tag << 1) & 0xFF
        return b

    def getgamma() -> int:
        res = 1
        while True:
            res = (res << 1) | getbit()
            if not getbit():
                break
        return res

    out.append(src[pos])
    pos += 1
    r0 = 0
    lwm = 0
    while pos < len(src):
        if getbit():
            if getbit():
                if getbit():
                    offs = 0
                    for _ in range(4):
                        offs = (offs << 1) | getbit()
                    out.append(out[-offs] if offs else 0)
                    lwm = 0
                else:
                    b = src[pos]
                    pos += 1
                    length = 2 + (b & 1)
                    offs = b >> 1
                    if offs == 0:
                        break
                    for _ in range(length):
                        out.append(out[-offs])
                    r0 = offs
                    lwm = 1
            else:
                offs = getgamma()
                if lwm == 0 and offs == 2:
                    offs = r0
                    length = getgamma()
                    for _ in range(length):
                        out.append(out[-offs])
                else:
                    offs = ((offs - (3 if lwm == 0 else 2)) << 8) | src[pos]
                    pos += 1
                    length = getgamma()
                    if offs >= 32000:
                        length += 1
                    if offs >= 1280:
                        length += 1
                    if offs < 128:
                        length += 2
                    for _ in range(length):
                        out.append(out[-offs])
                    r0 = offs
                lwm = 1
        else:
            out.append(src[pos])
            pos += 1
            lwm = 0
    return bytes(out)


def _xtea_cbc_dec(data: bytes, key: bytes, iv: bytes) -> bytes:
    k = struct.unpack(">4I", key)
    p0, p1 = struct.unpack(">2I", iv)
    out = bytearray()
    delta = 0x9E3779B9
    for off in range(0, len(data) & ~7, 8):
        c0, c1 = struct.unpack_from(">2I", data, off)
        v0, v1 = c0, c1
        s = (delta * 32) & 0xFFFFFFFF
        for _ in range(32):
            v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & 0xFFFFFFFF
        out += struct.pack(">2I", v0 ^ p0, v1 ^ p1)
        p0, p1 = c0, c1
    return bytes(out)


def _dib_to_png(hdr_p: bytes, chunks: list[bytes]) -> bytes:
    biSize, w, h, planes, bpp, comp, imgSize = struct.unpack_from("<IiiHHII", hdr_p, 40)
    if w <= 0 or h <= 0 or w > 4096 or h > 4096:
        return b""
    stride = ((w * bpp // 8) + 3) & ~3
    dib = bytearray(max(imgSize, stride * h))
    for p in chunks:
        if len(p) >= 48:
            off, tot, csz = struct.unpack_from("<III", p, 36)
            if off + csz <= len(dib):
                dib[off : off + csz] = p[48 : 48 + csz]
    raw = bytearray()
    if bpp == 8 and len(hdr_p) >= 80 + 1024:
        palette = hdr_p[80 : 80 + 1024]
        for y in range(h - 1, -1, -1):
            raw.append(0)
            row = dib[y * stride : y * stride + w]
            rgb = bytearray(w * 3)
            for x, px in enumerate(row):
                rgb[3 * x] = palette[4 * px + 2]
                rgb[3 * x + 1] = palette[4 * px + 1]
                rgb[3 * x + 2] = palette[4 * px]
            raw.extend(rgb)
    elif bpp == 32:
        for y in range(h - 1, -1, -1):
            raw.append(0)
            row = dib[y * stride : y * stride + w * 4]
            rgb = bytearray(w * 3)
            rgb[0::3] = row[2::4]
            rgb[1::3] = row[1::4]
            rgb[2::3] = row[0::4]
            raw.extend(rgb)
    else:
        return b""

    def _chunk(ct: bytes, dt: bytes) -> bytes:
        return struct.pack(">I", len(dt)) + ct + dt + struct.pack(">I", zlib.crc32(ct + dt) & 0xFFFFFFFF)

    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + _chunk(b"IEND", b"")
    )


def analyze_rat_2017_pcap(
    all_client_streams: list[bytes],
    all_server_streams: list[bytes],
) -> dict[str, Any]:
    """Decrypt dual-layer `2017`-framed modular RAT C2 PCAPs and recover exfiltrated payloads & flags."""
    cand_2017 = [s for s in all_server_streams if s.startswith(b"2017") and len(s) > 10000]
    if len(cand_2017) < 2:
        return {}
    # Identify S2C (contains plugin uploads `cmd=6` / `LM` PE headers) vs C2S
    s2c_raw = next((s for s in cand_2017 if b"LM\x00" in s or b"CRPT" in s[:65536]), cand_2017[0])
    c2s_raw = next((s for s in cand_2017 if s is not s2c_raw), cand_2017[1])

    try:
        import pefile
        from Crypto.Cipher import AES, ARC4, Blowfish, DES3
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from app.services.analyzers.polyglot_media import ocr_image_bytes
    except Exception:
        return {}

    # Pass 1: Dynamically extract S-box (`38be0f62`) and custom Base64 alphabet (`ba0504fc`)
    # directly from the plugin-load `cmd=6` chunks in s2c_raw!
    # The first 29 packets of s2c_raw load the 4 crypto plugins (sent using NULL or already-loaded RC4).
    std_b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sbox_dec: bytes | None = None
    b64_trans: dict[int, int] | None = None
    plugin_bufs: dict[str, bytearray] = {}

    def _parse_stream(buf: bytes, allow_partial: bool = False) -> list[bytes]:
        pos = 0
        pkts: list[bytes] = []
        while pos + 36 <= len(buf):
            if buf[pos : pos + 4] != b"2017":
                break
            _, hsz, eps, pps = struct.unpack_from("<IIII", buf, pos + 4)
            if pos + hsz + eps > len(buf):
                break
            guid = buf[pos + 20 : pos + 36].hex()[:8]
            hdr_extra = buf[pos + 36 : pos + hsz]
            enc = buf[pos + hsz : pos + hsz + eps]
            dec: bytes | None = None
            if guid in ("51298f74", "00000000"):
                dec = enc
            elif guid == "c30b1a2d":
                dec = ARC4.new(hdr_extra[:16]).decrypt(enc)
            elif guid == "38be0f62" and sbox_dec is not None:
                dec = bytes(sbox_dec[b] for b in enc)
            elif guid == "ba0504fc" and b64_trans is not None:
                s = enc.decode("ascii", errors="ignore").rstrip("\x00")
                dec = base64.b64decode(s.translate(b64_trans))
            elif guid == "b2e5490d":
                dec = _xtea_cbc_dec(enc, hdr_extra[:16], hdr_extra[16:24])
            elif guid == "2965e4a1":
                dec = Blowfish.new(hdr_extra[:16], Blowfish.MODE_CBC, hdr_extra[16:24]).decrypt(enc)
            elif guid == "8746e7b7":
                k4 = hdr_extra[:4]
                dec = bytes(enc[i] ^ k4[i & 3] for i in range(len(enc)))
            elif guid == "46c55259":
                dec = DES3.new(hdr_extra[:24], DES3.MODE_CBC, hdr_extra[24:32]).decrypt(enc)
            elif guid == "9b1f6ec7":
                c = Cipher(algorithms.Camellia(hdr_extra[:16]), modes.ECB()).decryptor()
                dec = c.update(enc) + c.finalize()

            pos += hsz + eps
            if dec is None:
                if allow_partial:
                    continue
                break
            dec = dec[:pps]
            if len(dec) < 28:
                continue
            ihs, csz, _ = struct.unpack_from("<III", dec, 0)
            cguid = dec[12:28].hex()[:8]
            cdata = dec[ihs : ihs + csz]
            if cguid == "5fd8ea0e":
                plain = zlib.decompress(cdata)
            elif cguid == "503b6412":
                plain = _aplib_decompress(cdata)
            elif cguid == "0a7874d2":
                plain = _lzo1x_decompress(cdata)
            else:
                plain = cdata
            pkts.append(plain)
        return pkts

    # Bootstrap S-box & custom Base64 from initial S2C plugin chunks (`cmd=6`, `pguid=155bbf4a`)
    for _pass in range(3):
        boot_pkts = _parse_stream(s2c_raw, allow_partial=True)
        plugin_bufs.clear()
        for p in boot_pkts:
            if len(p) > 84 and struct.unpack_from("<I", p, 4)[0] == 6 and p[20:36].hex()[:8] == "155bbf4a":
                # Plugin upload chunk: GUID at +36..+52, 4B tag ('CRPT'/'COMP'/'CMD ') at +52..+56,
                # offset at +56, total_len at +60, chunk_len at +64, payload at +68!
                p_id = p[36:52].hex()[:8]
                off_c, tot_c, csz_c = struct.unpack_from("<III", p, 56)
                if tot_c > 0 and tot_c <= 2_000_000:
                    if p_id not in plugin_bufs:
                        plugin_bufs[p_id] = bytearray(tot_c)
                    if off_c + csz_c <= len(plugin_bufs[p_id]):
                        plugin_bufs[p_id][off_c : off_c + csz_c] = p[68 : 68 + csz_c]
        if sbox_dec is None and "38be0f62" in plugin_bufs:
            raw_dll = bytearray(plugin_bufs["38be0f62"])
            if raw_dll[:2] == b"LM":
                raw_dll[:2] = b"MZ"
                pe_off = struct.unpack_from("<I", raw_dll, 0x3C)[0]
                raw_dll[pe_off : pe_off + 4] = b"PE\x00\x00"
            try:
                pe_sb = pefile.PE(data=bytes(raw_dll))
                o_sb = pe_sb.get_offset_from_rva(0x12010)
                if o_sb and o_sb + 256 <= len(raw_dll):
                    sbox_dec = bytes(raw_dll[o_sb : o_sb + 256])
            except Exception:
                pass
        if b64_trans is None and "ba0504fc" in plugin_bufs:
            raw_dll = bytes(plugin_bufs["ba0504fc"])
            for m in re.finditer(rb"[A-Za-z0-9+/]{64}", raw_dll):
                cand = m.group(0).decode("ascii")
                if len(set(cand)) == 64 and cand != std_b64:
                    b64_trans = str.maketrans(cand, std_b64)
                    break
        if sbox_dec is not None and b64_trans is not None:
            break

    if sbox_dec is None or b64_trans is None:
        return {}

    outer_s2c = _parse_stream(s2c_raw)
    outer_c2s = _parse_stream(c2s_raw)

    # 1. Reconstruct outer screenshot (`a3aecca1`) and OCR to recover ZIP password
    outer_scr = [p for p in outer_c2s if len(p) >= 36 and p[20:36].hex()[:8] == "a3aecca1"]
    zip_passwords: list[str] = []
    outer_ocr_text = ""
    if len(outer_scr) >= 2:
        png_bytes = _dib_to_png(outer_scr[0], outer_scr[1:])
        if png_bytes:
            outer_ocr_text = ocr_image_bytes(png_bytes, ext=".png")
            for m in re.finditer(r'password\s+is\s+["\']([^"\']{6,80})["\']', outer_ocr_text, re.IGNORECASE):
                pw = m.group(1).strip()
                if pw not in zip_passwords:
                    zip_passwords.append(pw)

    # Also capture any PsExec `-p <password>` from outer shell commands
    shell_cmds: list[str] = []
    for p in outer_s2c:
        if len(p) >= 40 and p[20:36].hex()[:8] == "f46d0970":
            for m in re.findall(rb"[\x20-\x7e]{4,}", p[36:]):
                s = m.decode("ascii", errors="ignore")
                if s not in shell_cmds:
                    shell_cmds.append(s)

    # 2. Reassemble inner tunneled pivot stream (`77d6ce92`, cmd=3, payload starts at +36)
    piv_s2c_buf = bytearray()
    for p in outer_s2c:
        if len(p) > 36 and p[20:36].hex()[:8] == "77d6ce92" and struct.unpack_from("<I", p, 4)[0] == 3:
            piv_s2c_buf.extend(p[36:])
    piv_c2s_buf = bytearray()
    for p in outer_c2s:
        if len(p) > 36 and p[20:36].hex()[:8] == "77d6ce92" and struct.unpack_from("<I", p, 4)[0] == 3:
            piv_c2s_buf.extend(p[36:])

    piv_s2c = _parse_stream(bytes(piv_s2c_buf))
    piv_c2s = _parse_stream(bytes(piv_c2s_buf))

    # 3. Extract `cf.exe <file> <base64_aes256_key>` command from pivot S2C
    cf_aes_key: bytes | None = None
    cf_cmd = ""
    for p in piv_s2c:
        if len(p) >= 40 and p[20:36].hex()[:8] == "f46d0970":
            for m in re.findall(rb"[\x20-\x7e]{8,}", p[36:]):
                s = m.decode("ascii", errors="ignore")
                if "cf.exe" in s.lower():
                    cf_cmd = s
                    parts = s.split()
                    for tok in parts:
                        if len(tok) == 44 and tok.endswith("="):
                            try:
                                kb = base64.b64decode(tok)
                                if len(kb) == 32:
                                    cf_aes_key = kb
                            except Exception:
                                pass

    # 4. Reassemble `lab10.zip.cry` from pivot C2S (`f47c5107`, cmd=4)
    cry_chunks: list[tuple[int, bytes]] = []
    for p in piv_c2s:
        if len(p) >= 48 and p[20:36].hex()[:8] == "f47c5107" and struct.unpack_from("<I", p, 4)[0] == 4:
            # File exfil chunk header inside f47c5107: skip until payload (offset at +40 or sequential)
            cry_chunks.append((len(cry_chunks), p))
    cry_data = b""
    if cry_chunks:
        # Find chunk starting with b'cryp'
        start_idx = next((i for i, (_, p) in enumerate(cry_chunks) if b"cryp" in p[36:80]), None)
        if start_idx is not None:
            p0 = cry_chunks[start_idx][1]
            hdr_off = p0.find(b"cryp", 36)
            buf = bytearray()
            for _, p in cry_chunks[start_idx:]:
                if len(p) > hdr_off:
                    buf.extend(p[hdr_off:])
            cry_data = bytes(buf)

    # 5. Decrypt `.cry` (`cryp` + IV(16) + SHA256(32) + AES-256-CBC(plen(4)+path+flen(8)+bytes))
    recovered_flag = ""
    decrypted_zip_path = ""
    decrypted_zip_entries: list[str] = []
    if cf_aes_key and cry_data.startswith(b"cryp") and len(cry_data) > 68:
        iv = cry_data[4:20]
        expected_sha = cry_data[20:52]
        # Determine exact ciphertext length from decrypted header block!
        head_pt = AES.new(cf_aes_key, AES.MODE_CBC, iv).decrypt(cry_data[52 : 52 + 64])
        plen = struct.unpack_from("<I", head_pt, 0)[0]
        if 1 <= plen <= 260 and 12 + plen <= len(head_pt):
            decrypted_zip_path = head_pt[4 : 4 + plen].decode("utf-8", errors="ignore")
            flen = struct.unpack_from("<Q", head_pt, 4 + plen)[0]
            ct_len = ((12 + plen + flen) // 16 + 1) * 16
            if 52 + ct_len <= len(cry_data):
                full_pt = AES.new(cf_aes_key, AES.MODE_CBC, iv).decrypt(cry_data[52 : 52 + ct_len])
                pad = full_pt[-1]
                if 1 <= pad <= 16:
                    full_pt = full_pt[:-pad]
                zip_bytes = full_pt[12 + plen : 12 + plen + flen]
                if hashlib.sha256(zip_bytes).digest() == expected_sha:
                    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                        decrypted_zip_entries = zf.namelist()
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            for pw in zip_passwords:
                                try:
                                    inner_bytes = zf.read(info, pwd=pw.encode("utf-8"))
                                except Exception:
                                    continue
                                if inner_bytes.startswith(b"\x7fELF"):
                                    from elftools.elf.elffile import ELFFile
                                    from app.services.analyzers.native_elf import _solve_go_index_xor_statictmp

                                    go_res = _solve_go_index_xor_statictmp(ELFFile(io.BytesIO(inner_bytes)), inner_bytes)
                                    if go_res and go_res.get("decoded"):
                                        recovered_flag = go_res["decoded"]
                                        break
                            if recovered_flag:
                                break

    return {
        "protocol": "2017_modular_rat_dual_layer",
        "outer_packets_decrypted": len(outer_s2c) + len(outer_c2s),
        "pivot_packets_decrypted": len(piv_s2c) + len(piv_c2s),
        "outer_screenshot_passwords": zip_passwords,
        "cf_command": cf_cmd,
        "decrypted_archive_path": decrypted_zip_path,
        "decrypted_archive_entries": decrypted_zip_entries,
        "recovered_flag": recovered_flag,
    }
