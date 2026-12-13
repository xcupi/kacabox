"""KacaBox ConfuserEx v1.0.0 Static Unpacker & Shamir's Secret Sharing (ssss-0.5) Combiner.

Pure-Python static analyzer (zero .NET execution):
1. ConfuserEx v1.0.0 Anti-Tamper normal + CFG-flattened section decryptor.
2. ConfuserEx Xorshift32-CBC + LZMA constant/resource stream unpacker.
3. Recursive Russian-Doll layered assembly unpacker (XOR + raw deflate + MD5 dictionary
   cracking via `/usr/share/dict/words` + PBKDF2-SHA1 AES-256-CBC + PNG OCR).
4. Exact `ssss-0.5` Shamir's Secret Sharing combiner over GF(2^256) (monic degree-t
   polynomial `x^t + sum a_k x^k` + 640-step XTEA reverse diffusion).
"""

from __future__ import annotations

import base64
import hashlib
import lzma
import os
import re
import struct
import zlib
from typing import Any

import pefile

from app.services.analyzers.polyglot_media import ocr_image_bytes

SHARE_RE = re.compile(r"\b([1-9]\d?)-([0-9a-fA-F]{64})\b")
MD5_HEX_RE = re.compile(r"\b[0-9a-f]{32}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._$+\-&]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")
POLY256 = (1 << 256) | 0x425


def _ror32(v: int, r: int) -> int:
    return ((v >> r) | ((v << (32 - r)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def decrypt_confuserex_antitamper(pe_bytes: bytes) -> bytes:
    """Statically decrypt ConfuserEx v1.0.0 Anti-Tamper encrypted .text/method section (incl. CFG-flattened)."""
    try:
        pe = pefile.PE(data=pe_bytes, fast_load=True)
    except Exception:
        return pe_bytes

    sec_hashes: dict[int, Any] = {}
    for sec in pe.sections:
        nm = sec.Name.ljust(8, b"\x00")
        nh = (struct.unpack_from("<I", nm, 0)[0] * struct.unpack_from("<I", nm, 4)[0]) & 0xFFFFFFFF
        if nh != 0:
            sec_hashes[nh] = sec

    target_sec = None
    target_nh = 0
    win_pos = -1
    for nh, sec in sec_hashes.items():
        m = re.search(rb"\x11\x0f\x20" + re.escape(struct.pack("<I", nh)), pe_bytes)
        if m:
            target_sec = sec
            target_nh = nh
            win_pos = m.start()
            break
    if target_sec is None:
        return pe_bytes

    window = pe_bytes[max(0, win_pos - 0x1000) : min(len(pe_bytes), win_pos + 0x1400)]

    def _find_var(loc: int) -> int | None:
        mv = re.search(rb"\x20(....)\x13" + bytes([loc]), window, re.S)
        return struct.unpack("<I", mv.group(1))[0] if mv else None

    z_, x_, c_, v_ = _find_var(0x0A), _find_var(0x0B), _find_var(0x0C), _find_var(0x0D)
    if z_ is None or x_ is None or c_ is None or v_ is None:
        return pe_bytes

    ops_map: dict[int, int] = {}
    for idx in range(16):
        ib = bytes([0x16 + idx]) if idx <= 8 else bytes([0x1F, idx])
        pat = b"\x11\x14" + ib + b"\x11\x14" + ib + b"\x95\x11\x15" + ib + b"\x95"
        p = window.find(pat)
        if p >= 0 and p + len(pat) + 1 < len(window) and window[p + len(pat) + 1] == 0x9E:
            ops_map[idx] = window[p + len(pat)]
    m_fb = re.search(rb"\x4b\x61\x20(....)\x58\x9e", window, re.S)
    if len(ops_map) != 16 or not m_fb:
        return pe_bytes

    fb_const = struct.unpack("<I", m_fb.group(1))[0]
    for sec in pe.sections:
        nm = sec.Name.ljust(8, b"\x00")
        nh = (struct.unpack_from("<I", nm, 0)[0] * struct.unpack_from("<I", nm, 4)[0]) & 0xFFFFFFFF
        if nh != target_nh and nh != 0:
            raw = pe_bytes[sec.PointerToRawData : sec.PointerToRawData + (sec.SizeOfRawData & ~3)]
            for w in struct.unpack(f"<{len(raw) // 4}I", raw):
                t = ((z_ ^ w) + x_ + ((c_ * v_) & 0xFFFFFFFF)) & 0xFFFFFFFF
                # ConfuserEx v1.0.0 AntiTamperNormal double stloc.s 0x0b quirk
                z_, x_, v_ = x_, v_, t

    dst = [0] * 16
    src_k = [0] * 16
    for i in range(16):
        dst[i] = v_
        src_k[i] = x_
        z_ = _ror32(x_, 5)
        x_ = _ror32(c_, 3)
        c_ = _ror32(v_, 7)
        v_ = _ror32(z_, 11)

    for i in range(16):
        op = ops_map[i]
        if op == 0x61:
            dst[i] ^= src_k[i]
        elif op == 0x5A:
            dst[i] = (dst[i] * src_k[i]) & 0xFFFFFFFF
        elif op == 0x58:
            dst[i] = (dst[i] + src_k[i]) & 0xFFFFFFFF

    enc = pe_bytes[target_sec.PointerToRawData : target_sec.PointerToRawData + (target_sec.SizeOfRawData & ~3)]
    words = struct.unpack(f"<{len(enc) // 4}I", enc)
    k = list(dst)
    dec = bytearray(len(enc))
    for i, w in enumerate(words):
        j = i & 15
        pw = w ^ k[j]
        dec[i * 4 : i * 4 + 4] = struct.pack("<I", pw)
        k[j] = ((k[j] ^ pw) + fb_const) & 0xFFFFFFFF

    out = bytearray(pe_bytes)
    out[target_sec.PointerToRawData : target_sec.PointerToRawData + len(dec)] = dec
    return bytes(out)


def unpack_confuserex_lzma_blobs(pe_bytes: bytes) -> list[bytes]:
    """Decrypt ConfuserEx Anti-Tamper and unpack Xorshift32-CBC + LZMA constant/resource blobs (incl. CFG-flattened)."""
    pe_bytes = decrypt_confuserex_antitamper(pe_bytes)
    raw_tuples: list[tuple[int, int, int, int]] = []
    xs_core = re.compile(
        rb"\x09\x09\x1f(.)\x64\x61\x0d.{0,80}\x09\x09\x1f(.)\x62\x61\x0d.{0,80}\x09\x09\x1f(.)\x64\x61\x0d",
        re.S,
    )
    for m in xs_core.finditer(pe_bytes):
        s1, s2, s3 = m.group(1)[0], m.group(2)[0], m.group(3)[0]
        win = pe_bytes[max(0, m.start() - 0x800) : min(len(pe_bytes), m.end() + 0x800)]
        for ms in re.finditer(rb"\x20(....)\x0d", win, re.S):
            seed = struct.unpack("<I", ms.group(1))[0]
            tup = (seed, s1, s2, s3)
            if tup not in raw_tuples:
                raw_tuples.append(tup)
    # Fallback for heavily CFG-flattened Xorshift32 init where shift statements live in separate switch blocks
    if not raw_tuples:
        for m1 in re.finditer(rb"\x09\x09\x1f(.)\x64\x61\x0d", pe_bytes, re.S):
            win = pe_bytes[max(0, m1.start() - 0x600) : min(len(pe_bytes), m1.end() + 0x600)]
            s_shr = list(dict.fromkeys(x.group(1)[0] for x in re.finditer(rb"\x09\x09\x1f(.)\x64\x61\x0d", win, re.S)))
            s_shl = list(dict.fromkeys(x.group(1)[0] for x in re.finditer(rb"\x09\x09\x1f(.)\x62\x61\x0d", win, re.S)))
            seeds = list(dict.fromkeys(struct.unpack("<I", x.group(1))[0] for x in re.finditer(rb"\x20(....)\x0d", win, re.S)))
            for sd in seeds[:16]:
                for s1 in s_shr[:4]:
                    for s2 in s_shl[:4]:
                        for s3 in s_shr[:4]:
                            tup = (sd, s1, s2, s3)
                            if tup not in raw_tuples:
                                raw_tuples.append(tup)

    params: list[tuple[int, list[int]]] = []
    for seed, s1, s2, s3 in raw_tuples:
        s = seed
        q: list[int] = []
        for _ in range(16):
            s = (s ^ (s >> s1)) & 0xFFFFFFFF
            s = (s ^ ((s << s2) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s ^ (s >> s3)) & 0xFFFFFFFF
            q.append(s)
        params.append((seed, q))

    if not params:
        return []

    out_blobs: list[bytes] = []
    seen_hashes: set[bytes] = set()
    try:
        pe = pefile.PE(data=pe_bytes, fast_load=True)
    except Exception:
        return []

    for sec in pe.sections:
        buf_s = pe_bytes[sec.PointerToRawData : sec.PointerToRawData + sec.SizeOfRawData]
        for _seed, q0 in params:
            pat3 = struct.pack("<I", q0[0] ^ 0x00005D)[:3]
            start = 0
            while True:
                idx = buf_s.find(pat3, start)
                if idx < 0:
                    break
                start = idx + 1
                if idx % 4 != 0:
                    continue
                avail = ((len(buf_s) - idx) // 64) * 64
                if avail < 64:
                    continue
                w0, w1, w2, w3 = struct.unpack_from("<4I", buf_s, idx)
                hdr16 = struct.pack("<4I", w0 ^ q0[0], w1 ^ q0[1], w2 ^ q0[2], w3 ^ q0[3])
                if hdr16[0] != 0x5D or hdr16[4] != 0:
                    continue
                u_sz = struct.unpack_from("<Q", hdr16, 5)[0]
                if not (16 <= u_sz <= 10_000_000):
                    continue
                q = list(q0)
                decomp = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
                buf = bytearray()
                ok = False
                for blk_off in range(0, avail, 64):
                    words = struct.unpack_from("<16I", buf_s, idx + blk_off)
                    chunk = bytearray(64)
                    for j in range(16):
                        w = words[j] ^ q[j]
                        chunk[j * 4 : j * 4 + 4] = struct.pack("<I", w)
                        q[j] ^= w
                    try:
                        buf.extend(decomp.decompress(bytes(chunk)))
                        if decomp.eof:
                            ok = True
                            break
                    except Exception:
                        break
                if ok and buf:
                    raw_out = bytes(buf)
                    h = hashlib.md5(raw_out).digest()
                    if h not in seen_hashes:
                        seen_hashes.add(h)
                        out_blobs.append(raw_out)
    return out_blobs


def _extract_manifest_resources_raw(pe_bytes: bytes) -> dict[str, bytes]:
    """Extract .NET ManifestResources from an assembly using dnfile."""
    res_map: dict[str, bytes] = {}
    try:
        import dnfile

        dn = dnfile.dnPE(data=pe_bytes)
        cor20 = dn.get_data(dn.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress, 0x48)
        rrva, rsz = struct.unpack_from("<II", cor20, 24)
        rb = dn.get_data(rrva, rsz)
        for r in dn.net.mdtables.ManifestResource.rows:
            sz = struct.unpack_from("<I", rb, r.Offset)[0]
            res_map[str(r.Name)] = rb[r.Offset + 4 : r.Offset + 4 + sz]
    except Exception:
        pass
    return res_map


def _gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & (1 << 256):
            a ^= POLY256
        b >>= 1
    return r


def _gf_pow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _ssss_xtea_decipher_block(v0: int, v1: int) -> tuple[int, int]:
    delta = 0x9E3779B9
    s = (delta * 32) & 0xFFFFFFFF
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ s)) & 0xFFFFFFFF
        s = (s - delta) & 0xFFFFFFFF
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ s)) & 0xFFFFFFFF
    return v0, v1


def ssss_combine_256(shares: list[tuple[int, int]]) -> bytes:
    """Exact ssss-0.5 Shamir Secret Sharing combiner over GF(2^256) with XTEA reverse diffusion.

    Note: ssss-0.5 evaluates the monic degree-t polynomial `y = x^t + a_{t-1}x^{t-1} + ... + a_0`,
    so `a_0 = lagrange_at_0(shares) ^ prod_GF(x_i)`.
    """
    if len(shares) < 2:
        return b""
    inv_exp = (1 << 256) - 2
    lagrange_0 = 0
    prod_x = 1
    for i, (xi, yi) in enumerate(shares):
        prod_x = _gf_mul(prod_x, xi)
        num = 1
        den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)
        li = _gf_mul(num, _gf_pow(den, inv_exp))
        lagrange_0 ^= _gf_mul(yi, li)

    a0 = lagrange_0 ^ prod_x
    # Reverse 40-round (640-step) XTEA diffusion on 16 little-endian 16-bit words
    n = 16
    w = [(a0 >> (16 * i)) & 0xFFFF for i in range(n)]
    for edi in range(40 * n - 1, -1, -1):
        i0, i1, i2, i3 = edi % n, (edi + 1) % n, (edi + 2) % n, (edi + 3) % n
        v0 = (w[i0] << 16) | w[i1]
        v1 = (w[i2] << 16) | w[i3]
        v0, v1 = _ssss_xtea_decipher_block(v0, v1)
        w[i0] = (v0 >> 16) & 0xFFFF
        w[i1] = v0 & 0xFFFF
        w[i2] = (v1 >> 16) & 0xFFFF
        w[i3] = v1 & 0xFFFF
    res = 0
    for i in range(n):
        res |= w[i] << (16 * i)
    return res.to_bytes(32, "big").lstrip(b"\x00")


def _crack_md5_dict(target_hashes: set[str], extra_words: set[str] | None = None) -> dict[str, str]:
    """Crack lowercase alphabetic MD5 hashes using harvested sample words + `/usr/share/dict/words`."""
    if not target_hashes:
        return {}
    found: dict[str, str] = {}
    for w in extra_words or ():
        h = hashlib.md5(w.encode("ascii")).hexdigest()
        if h in target_hashes:
            found[h] = w
    if len(found) == len(target_hashes):
        return found
    dict_path = "/usr/share/dict/words"
    if not os.path.exists(dict_path):
        return found
    with open(dict_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip().lower()
            if not w or not w.isascii() or not w.isalpha():
                continue
            h = hashlib.md5(w.encode("ascii")).hexdigest()
            if h in target_hashes:
                found[h] = w
                if len(found) == len(target_hashes):
                    break
    return found


def analyze_confuserex_and_shamir(pe_bytes: bytes) -> dict[str, Any]:
    """Unpack ConfuserEx v1.0.0 multi-layer .NET binaries and reconstruct Shamir shares if present."""
    # Quick fingerprint for ConfuserEx (ConfuserEx v1.0.0 attribute or Xorshift32-CBC pattern)
    if b"ConfuserEx" not in pe_bytes and not re.search(
        rb"\x20....\x13\x0a\x20....\x13\x0b\x20....\x13\x0c\x20....\x13\x0d", pe_bytes, re.S
    ):
        return {}

    blobs = unpack_confuserex_lzma_blobs(pe_bytes)
    if not blobs:
        return {}

    shares: dict[int, str] = {}
    layer_keys: list[str] = []
    unpacked_layers: list[str] = []

    def _harvest_shares(raw: bytes) -> None:
        for txt in (raw.decode("utf-8", errors="ignore"), raw.decode("utf-16-le", errors="ignore")):
            for m in SHARE_RE.finditer(txt):
                idx = int(m.group(1))
                hx = m.group(2).lower()
                if idx not in shares:
                    shares[idx] = hx

    _harvest_shares(pe_bytes)
    resources: dict[str, bytes] = {}
    start_xor_keys: list[bytes] = []

    for b in blobs:
        _harvest_shares(b)
        if b.startswith(b"MZ"):
            res_map = _extract_manifest_resources_raw(b)
            resources.update(res_map)
        else:
            for m in re.finditer(rb"[A-Za-z0-9_-]{8,32}", b):
                tok = m.group(0)
                if b"StartKey" in tok or b"startkey" in tok.lower():
                    start_xor_keys.append(tok)

    # Unwrap layered resources (layer1 -> Layer2 -> Layer3 -> share6 PNG)
    try:
        from Crypto.Cipher import AES
    except Exception:
        AES = None  # type: ignore[assignment]

    def _decrypt_pbkdf2_aes(blob: bytes, password: str) -> bytes | None:
        if AES is None or len(blob) < 16 or len(blob) % 16 != 0:
            return None
        salt = bytes(range(1, 9))
        km = hashlib.pbkdf2_hmac("sha1", password.encode("ascii"), salt, 1000, dklen=48)
        pt = AES.new(km[:32], AES.MODE_CBC, km[32:48]).decrypt(blob)
        pad = pt[-1]
        if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
            pt = pt[:-pad]
        if pt.startswith((b"\x89PNG\r\n\x1a\n", b"MZ")):
            return pt
        if len(pt) > 12:
            for off in (8, 0):
                try:
                    inf = zlib.decompress(pt[off:], -zlib.MAX_WBITS)
                    if inf.startswith((b"MZ", b"\x89PNG\r\n\x1a\n")):
                        return inf
                except Exception:
                    pass
        return None

    # Step 1: Decrypt layer1 via XOR key + raw deflate
    cur_layer_pe: bytes | None = None
    if "layer1" in resources and start_xor_keys:
        raw_l1 = resources["layer1"]
        for xk in start_xor_keys:
            dec1 = bytes(raw_l1[i] ^ xk[i % len(xk)] for i in range(len(raw_l1)))
            try:
                inf = zlib.decompress(dec1[8:], -zlib.MAX_WBITS)
                if inf.startswith(b"MZ"):
                    cur_layer_pe = inf
                    unpacked_layers.append("layer1")
                    break
            except Exception:
                pass

    # Harvest lowercase alphabetic words from unpacked resources (e.g. combine.exe strings like "Shamir")
    sample_words: set[str] = set()
    for rbytes in resources.values():
        if rbytes.startswith(b"MZ"):
            for wm in re.finditer(rb"[A-Za-z]{4,16}", rbytes):
                sample_words.add(wm.group(0).decode("ascii").lower())

    # Step 2..N: Iteratively unpack ConfuserEx constants, crack MD5 password (hex or Base64 raw MD5), decrypt next resource
    pending_res = [k for k in ("layer2", "layer3", "share6") if k in resources]
    while cur_layer_pe is not None:
        l_blobs = unpack_confuserex_lzma_blobs(cur_layer_pe)
        _harvest_shares(cur_layer_pe)
        md5_cands: set[str] = set()
        for lb in l_blobs:
            _harvest_shares(lb)
            txt_lb = lb.decode("latin1", errors="ignore")
            for m in MD5_HEX_RE.finditer(txt_lb):
                md5_cands.add(m.group(0))
            for mb64 in re.finditer(r"[A-Za-z0-9+/]{22}==", txt_lb):
                try:
                    raw_h = base64.b64decode(mb64.group(0))
                    if len(raw_h) == 16:
                        md5_cands.add(raw_h.hex())
                except Exception:
                    pass
        cracked = _crack_md5_dict(md5_cands, extra_words=sample_words)
        next_pe: bytes | None = None
        for _h, word in cracked.items():
            pw = f"flare-{word}"
            if pw not in layer_keys:
                layer_keys.append(pw)
            for rname in list(pending_res):
                dec_r = _decrypt_pbkdf2_aes(resources[rname], pw)
                if dec_r is not None:
                    pending_res.remove(rname)
                    unpacked_layers.append(f"{rname} ({pw})")
                    if dec_r.startswith(b"MZ"):
                        next_pe = dec_r
                    elif dec_r.startswith(b"\x89PNG\r\n\x1a\n"):
                        ocr_txt = ocr_image_bytes(dec_r, ext=".png")
                        for sm in SHARE_RE.finditer(ocr_txt):
                            shares[int(sm.group(1))] = sm.group(2).lower()
        cur_layer_pe = next_pe

    if not shares and not unpacked_layers:
        return {
            "packer": "ConfuserEx v1.0.0",
            "unpacked_blob_count": len(blobs),
            "manifest_resources": sorted(resources.keys()),
        }

    recovered_secret = ""
    emails: list[str] = []
    if len(shares) >= 6:
        share_list = [(k, int(v, 16)) for k, v in sorted(shares.items())]
        sec_bytes = ssss_combine_256(share_list)
        if sec_bytes and all(32 <= b < 127 for b in sec_bytes):
            recovered_secret = sec_bytes.decode("ascii")
            emails = EMAIL_RE.findall(recovered_secret)

    return {
        "packer": "ConfuserEx v1.0.0",
        "unpacked_blob_count": len(blobs),
        "manifest_resources": sorted(resources.keys()),
        "unpacked_layers": unpacked_layers,
        "cracked_layer_keys": layer_keys,
        "shamir_shares_recovered": [f"{k}-{v}" for k, v in sorted(shares.items())],
        "shamir_share_count": len(shares),
        "recovered_secret": recovered_secret,
        "emails": emails,
    }
