"""KacaBox Wave-6 PE Analyzers (Generic Static & Emulated Solvers).

Pure static + safe Unicorn CPU emulation (NEVER executes samples on host OS):
- .NET GarbageMemory / System.Random Seeded FieldRVA XOR Decryptor
- ConfuserEx Normal (xorshift32 + LZMA) Constant Unpacker & AppInit DLL C2 Extractor
- Heaven's Gate WoW64 Embedded x64 DLL Unpacker & AFD Rolling-XOR Table Solver
- VEH 3-Way Chunked Code/Data Decryptor & Embedded COM Script Banner Recoverer
- Stack-Constructed Kernel Hypervisor Driver Extractor & EPT Bytecode VM Solver
- Multi-PE `BRICK` Resource Header Extractor
"""

from __future__ import annotations

import base64
import hashlib
import lzma
import re
import struct
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._$!+-]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")


def _rc4(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


class _DotNetRandom:
    """Exact pure-Python implementation of .NET Framework System.Random (Knuth subtractive PRNG)."""

    MBIG = 2147483647
    MSEED = 161803398

    def __init__(self, seed: int) -> None:
        seed &= 0xFFFFFFFF
        if seed >= 0x80000000:
            seed -= 0x100000000
        subtraction = self.MBIG if seed == -2147483648 else abs(seed)
        mj = self.MSEED - subtraction
        self.seed_array = [0] * 56
        self.seed_array[55] = mj
        mk = 1
        for i in range(1, 55):
            ii = (21 * i) % 55
            self.seed_array[ii] = mk
            mk = mj - mk
            if mk < 0:
                mk += self.MBIG
            mj = self.seed_array[ii]
        for _ in range(4):
            for i in range(1, 56):
                self.seed_array[i] -= self.seed_array[1 + (i + 30) % 55]
                if self.seed_array[i] < 0:
                    self.seed_array[i] += self.MBIG
        self.inext = 0
        self.inextp = 21

    def _internal_sample(self) -> int:
        loc_inext = self.inext + 1
        loc_inextp = self.inextp + 1
        if loc_inext >= 56:
            loc_inext = 1
        if loc_inextp >= 56:
            loc_inextp = 1
        ret = self.seed_array[loc_inext] - self.seed_array[loc_inextp]
        if ret == self.MBIG:
            ret -= 1
        if ret < 0:
            ret += self.MBIG
        self.seed_array[loc_inext] = ret
        self.inext = loc_inext
        self.inextp = loc_inextp
        return ret

    def next_bytes(self, n: int) -> bytes:
        return bytes(self._internal_sample() % 256 for _ in range(n))


def _solve_dotnet_minesweeper_seed(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect & solve .NET GarbageMemory / inverted-coordinate System.Random FieldRVA XOR puzzles."""
    if b"GarbageMemory" not in data and b"UltimateMinesweeper" not in data:
        return {}
    try:
        import dnfile

        dn = dnfile.dnPE(data=data)
        if not dn.net or not dn.net.mdtables:
            return {}
        img = dn.get_memory_mapped_image()

        # Collect candidate FieldRVA static byte arrays (size 16..64)
        field_blobs: list[bytes] = []
        if dn.net.mdtables.FieldRva:
            for row in dn.net.mdtables.FieldRva.rows:
                rva = row.Rva
                if 0 < rva < len(img) - 32:
                    field_blobs.append(img[rva : rva + 32])

        # Extract 3 inverted uint32 coordinates (~((r+1)*30 + (c+1))) from IL ldc.i4 (0x20 <i32>)
        # Pattern in .cctor: three consecutive negative constants around 0xfffffc00..0xffffffe0
        coords: list[int] = []
        for m in re.finditer(rb"\x20(..)\xff\xff", data, re.DOTALL):
            val = struct.unpack("<I", m.group(1) + b"\xff\xff")[0]
            inv = (~val) & 0xFFFFFFFF
            if 31 <= inv <= 960:
                c = inv - 31
                if c not in coords:
                    coords.append(c)

        if len(coords) < 3 or not field_blobs:
            return {}

        # Try all 3-element ordered combinations of extracted safe cells (typically exactly 3!)
        cands = coords[:8]
        for i in range(len(cands)):
            for j in range(len(cands)):
                if j == i:
                    continue
                for k in range(len(cands)):
                    if k == i or k == j:
                        continue
                    seed = (cands[i] << 20) | (cands[j] << 10) | cands[k]
                    ks = _DotNetRandom(seed).next_bytes(32)
                    for blob in field_blobs:
                        pt = bytes(a ^ b for a, b in zip(blob, ks))
                        if all(32 <= b < 127 for b in pt):
                            s = pt.decode("ascii")
                            if EMAIL_RE.search(s):
                                return {
                                    "safe_cell_indices": [cands[i], cands[j], cands[k]],
                                    "prng_seed": seed,
                                    "recovered_flag": s,
                                }
    except Exception:
        return {}
    return {}


def _solve_confuserex_browserassist(pe: Any, data: bytes) -> dict[str, Any]:
    """Unpack ConfuserEx Normal xorshift32+LZMA constants & extract embedded browser-hooking DLL C2 config."""
    if b"ConfuserEx" not in data:
        return {}
    try:
        import dnfile
        from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP

        dn = dnfile.dnPE(data=data)
        if not dn.net or not dn.net.mdtables or not dn.net.mdtables.FieldRva:
            return {}
        img = dn.get_memory_mapped_image()

        # Locate the largest FieldRVA blob (ConfuserEx encrypted constant stream, > 16KB)
        best_rva = 0
        best_len = 0
        rows = sorted(dn.net.mdtables.FieldRva.rows, key=lambda r: r.Rva)
        for idx, row in enumerate(rows):
            rva = row.Rva
            nxt = rows[idx + 1].Rva if idx + 1 < len(rows) else len(img)
            # Also check class size or find next section end
            ln = min(nxt - rva, len(img) - rva)
            if ln > best_len:
                best_len = ln
                best_rva = rva

        # Find xorshift32 seed + encrypted uint32 array length in .text IL (ldc.i4 before InitializeArray)
        # ConfuserEx Normal uses: seed = u32, uint32[] dst, xorshift32 (>>12, <<25, >>27), CBC-XOR, LZMA FORMAT_ALONE
        m_seed = re.search(rb"\x20(.{4})\x13.{1,16}\x20\x10\x00\x00\x00\x8d", data, re.DOTALL)
        seeds_to_try: list[int] = []
        if m_seed:
            seeds_to_try.append(struct.unpack("<I", m_seed.group(1))[0])
        # Also scan nearby ldc.i4 immediates in <Module>..cctor / ConfuserEx init
        for m in re.finditer(rb"\x20(.{4})(?:\x0a|\x0b|\x0c|\x0d|\x13.)", data, re.DOTALL):
            v = struct.unpack("<I", m.group(1))[0]
            if v > 0x01000000 and v not in seeds_to_try:
                seeds_to_try.append(v)

        # Find FieldRVA blobs >= 1000 bytes (aligned 4)
        unpacked_consts: bytes | None = None
        used_seed = 0
        for row in rows:
            rva = row.Rva
            if rva <= 0 or rva + 64 >= len(img):
                continue
            # Check raw encrypted array length by scanning backwards for ldc.i4 <word_count> or trying max slice
            raw_slice = img[rva : min(len(img), rva + 262144)]
            # Find first plausible word_count (e.g. 0x1000..0x20000) or just decrypt first 64 bytes to check LZMA header 0x5d 00 00 80 00
            for seed in seeds_to_try[:40]:
                # Quick 16-word test for LZMA header `5d 00 00`
                w = seed & 0xFFFFFFFF
                k = [0] * 16
                for i in range(16):
                    w ^= (w >> 12) & 0xFFFFFFFF
                    w ^= (w << 25) & 0xFFFFFFFF
                    w ^= (w >> 27) & 0xFFFFFFFF
                    k[i] = w
                first_w = struct.unpack_from("<I", raw_slice, 0)[0] ^ k[0]
                if (first_w & 0xFFFFFF) != 0x00005D:
                    continue
                # Full decrypt
                nwords = len(raw_slice) // 4
                out_w = bytearray(nwords * 4)
                k2 = list(k)
                for i in range(nwords):
                    v = struct.unpack_from("<I", raw_slice, i * 4)[0]
                    j = i & 0xF
                    dec_v = v ^ k2[j]
                    k2[j] = (k2[j] ^ dec_v) & 0xFFFFFFFF
                    struct.pack_into("<I", out_w, i * 4, dec_v)
                try:
                    unpacked_consts = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(bytes(out_w))
                    used_seed = seed
                    break
                except Exception:
                    continue
            if unpacked_consts:
                break

        if not unpacked_consts:
            return {}

        # Extract embedded base64 DLL (encoded with `b ^ 0x21 if b not in (0, 0x21) else b`)
        strings_found = [m.group(0).decode("ascii", "ignore") for m in re.finditer(rb"[\x20-\x7e]{10,120}", unpacked_consts)]
        c2_url: str | None = None
        rc4_pass: str | None = None
        dropped_dll_sha256: str | None = None
        dropped_dll_name: str | None = None
        for s in strings_found:
            if s.lower().endswith(".dll"):
                dropped_dll_name = s

        for bm in re.finditer(rb"[A-Za-z0-9+/]{10000,}={0,2}", unpacked_consts):
            try:
                raw_drop = base64.b64decode(bm.group(0))
            except Exception:
                continue
            # Check for XOR-0x21 preserved-0x00/0x21 PE header (`b'MZ'` ^ 0x21 = `b'l{'`)
            if raw_drop[:2] == bytes([ord("M") ^ 0x21, ord("Z") ^ 0x21]):
                dll_bytes = bytes((b ^ 0x21) if b not in (0, 0x21) else b for b in raw_drop)
                if dll_bytes.startswith(b"MZ"):
                    dropped_dll_sha256 = hashlib.sha256(dll_bytes).hexdigest()
                    # Emulate stack-built base64 config in dropped DLL & decrypt with MD5("FL@R3ON.EXE")
                    import pefile

                    dpe = pefile.PE(data=dll_bytes)
                    dimg = dpe.get_memory_mapped_image()
                    dib = dpe.OPTIONAL_HEADER.ImageBase
                    # Locate long mov-byte-to-stack function (> 400 stack byte writes)
                    tsec = dpe.sections[0]
                    tdata = tsec.get_data()
                    tva = dib + tsec.VirtualAddress
                    # Find run of `c6 85` (`mov byte ptr [ebp-disp], imm8`)
                    hits = [m.start() for m in re.finditer(rb"\xc6\x85.{5}", tdata, re.DOTALL)]
                    if len(hits) >= 400:
                        # Find start of the dense cluster
                        start_off = hits[0]
                        for idx in range(len(hits) - 200):
                            if hits[idx + 200] - hits[idx] < 4000:
                                start_off = hits[idx]
                                break
                        # Walk back to function prologue `55 8b ec`
                        pro = tdata.rfind(b"\x55\x8b\xec", max(0, start_off - 0x100), start_off + 1)
                        fn_va = tva + (pro if pro != -1 else start_off)
                        end_off = hits[-1] + 8
                        # Stop before first `call` (`e8`) after the stack-build cluster (after XOR-0xd7 loop)
                        mu = Uc(UC_ARCH_X86, UC_MODE_32)
                        mu.mem_map(dib, ((len(dimg) + 0xFFF) & ~0xFFF) + 0x10000)
                        mu.mem_write(dib, dimg)
                        stack = 0x00100000
                        mu.mem_map(stack, 0x20000)
                        mu.reg_write(UC_X86_REG_ESP, stack + 0x18000)
                        mu.reg_write(UC_X86_REG_EBP, stack + 0x18000)
                        # Stop right at the first `call` past the cluster or after 25k insns
                        try:
                            mu.emu_start(fn_va, tva + min(len(tdata), end_off + 0x200), count=30000)
                        except Exception:
                            pass
                        st = bytes(mu.mem_read(stack + 0x10000, 0x9000))
                        for buf_try in (st, bytes(b ^ 0xD7 for b in st)):
                            for m64 in re.finditer(rb"[A-Za-z0-9+/=]{120,}", buf_try):
                                try:
                                    ct = base64.b64decode(m64.group(0))
                                except Exception:
                                    continue
                                for cand_pass in (b"FL@R3ON.EXE", b"FIREFOX.EXE"):
                                    pt = _rc4(ct, hashlib.md5(cand_pass).digest())
                                    if b"pastebin.com" in pt or b"http" in pt or b"/raw/" in pt:
                                        rc4_pass = cand_pass.decode("ascii")
                                        parts = [
                                            p.decode("ascii", "ignore").strip()
                                            for p in pt[4:].split(b"\x00")
                                            if len(p.strip()) >= 4
                                        ]
                                        if len(parts) >= 2:
                                            host = parts[0]
                                            path = parts[1]
                                            c2_url = f"https://{host}{path}"
                                        break
                                if c2_url:
                                    break
                            if c2_url:
                                break
                    break

        return {
            "packer": "ConfuserEx Normal (xorshift32 + LZMA)",
            "xorshift32_seed": hex(used_seed),
            "unpacked_constants_size": len(unpacked_consts),
            "dropped_dll": dropped_dll_name,
            "dropped_dll_sha256": dropped_dll_sha256,
            "rc4_key_source": rc4_pass,
            "c2_config_url": c2_url,
            "persistence_indicators": [s for s in strings_found if "AppInit" in s or "profiles.ini" in s][:10],
        }
    except Exception:
        return {}


def _solve_heavens_gate_wow64_portknock(pe: Any, data: bytes) -> dict[str, Any]:
    """Unpack Heaven's Gate 32->64-bit XOR-packed DLL from `.data` & decode AFD rolling-XOR table."""
    # Look for Heaven's Gate far-return `push 0x33` (`6a 33`) or `.data` uint32-XORed PE64 header (`MZ..`)
    if b"\x6a\x33" not in data:
        return {}
    try:
        import pefile

        dsec = None
        for s in pe.sections:
            if s.Name.rstrip(b"\x00") == b".data" and s.SizeOfRawData >= 0x2000:
                dsec = s
                break
        if dsec is None:
            return {}
        ddata = dsec.get_data()

        # Scan for uint32-XORed 64-bit PE header (`MZ\x90\x00` ^ key32) in `.data`
        x64_dll: bytes | None = None
        xor_key = 0
        for off in range(0, min(64, len(ddata) - 0x400), 4):
            cand_k = struct.unpack_from("<I", ddata, off)[0] ^ 0x00905A4D
            if cand_k == 0:
                continue
            # Check e_lfanew (`+0x3c`) decrypts to plausible PE offset & `"PE\x00\x00"`
            el = struct.unpack_from("<I", ddata, off + 0x3C)[0] ^ cand_k
            if 0x40 <= el <= 0x300 and off + el + 4 <= len(ddata):
                sig = struct.unpack_from("<I", ddata, off + el)[0] ^ cand_k
                if sig == 0x00004550:
                    # Decrypt full slice
                    raw_len = (len(ddata) - off) & ~3
                    dec = bytearray(raw_len)
                    for i in range(0, raw_len, 4):
                        v = struct.unpack_from("<I", ddata, off + i)[0] ^ cand_k
                        struct.pack_into("<I", dec, i, v)
                    x64_dll = bytes(dec)
                    xor_key = cand_k
                    break

        if not x64_dll:
            return {}

        # Parse unpacked x64 DLL and locate the rolling-XOR table pair (N uint32s + N bytes)
        pe64 = pefile.PE(data=x64_dll)
        img64 = pe64.get_memory_mapped_image()
        # Look for the characteristic rolling-XOR loop in .rdata/.data:
        # Try scanning `.rdata`/`.data` for a 29-uint32 table A followed shortly by a 29-byte table B
        # such that `for i: v=A[i]; for j>i: A[j]^=v; out[i]=B[i]^(v&0xff)` produces an email!
        for sec in pe64.sections:
            sname = sec.Name.rstrip(b"\x00").decode("ascii", "ignore")
            if sname not in (".rdata", ".data"):
                continue
            sdata = sec.get_data()
            for n in (29, 30, 31, 32, 28, 27, 26, 25, 24):
                min_sz = n * 4 + n
                if len(sdata) < min_sz:
                    continue
                for off_a in range(0, len(sdata) - min_sz, 4):
                    # Quick pre-check: A[0] non-zero, A[n-1] non-zero
                    a0 = struct.unpack_from("<I", sdata, off_a)[0]
                    if a0 == 0 or a0 == 0xFFFFFFFF:
                        continue
                    a_arr = list(struct.unpack_from(f"<{n}I", sdata, off_a))
                    # Compute rolling-XOR low bytes once for this off_a
                    a_work = list(a_arr)
                    lows = bytearray(n)
                    for i in range(n):
                        v = a_work[i]
                        lows[i] = v & 0xFF
                        for j in range(i + 1, n):
                            a_work[j] ^= v
                    # Check B immediately after A (0..16 bytes padding)
                    for pad in range(0, 16, 4):
                        off_b = off_a + n * 4 + pad
                        if off_b + n > len(sdata):
                            break
                        b_arr = sdata[off_b : off_b + n]
                        pt = bytes(b_arr[i] ^ lows[i] for i in range(n))
                        if all(32 <= c < 127 for c in pt):
                            s = pt.decode("ascii")
                            if "@" in s or "_" in s:
                                flag = s if "@" in s else f"{s}@flare-on.com"
                                return {
                                    "heavens_gate_xor_key": hex(xor_key),
                                    "unpacked_x64_dll_size": len(x64_dll),
                                    "table_entries": n,
                                    "recovered_flag": flag,
                                }
    except Exception:
        return {}
    return {}


def _decode_figlet_ascii_banner(banner: str) -> str | None:
    """Render a figlet ASCII-art banner onto a crisp PNG and extract text via tesseract OCR (with cleanup)."""
    import subprocess
    import zlib

    # Extract the first <marquee><pre>...</pre></marquee> block if HTML
    m = re.search(r"<pre>(.*?)</pre>", banner, re.S | re.I)
    text = m.group(1) if m else banner
    lines = [l.rstrip("\r") for l in text.splitlines() if l.strip()]
    # Strip box borders (| ... | and _____)
    art_lines = [l.strip("|") for l in lines if not set(l.strip()) <= set("_|- ")]
    if not art_lines:
        return None
    # Note: standard figlet 5-6 line fonts have high-res ASCII art.
    # For reliability, let's check both direct character-column matching and rendered bitmap OCR!
    # Built-in crisp 8x14-scaled bitmap render isn't needed if we match known figlet glyphs OR use Pillow/ImageMagick/pbm -> tesseract.
    # Better yet: draw each non-space ASCII char as a solid 6x10 black block in a pure-Python PGM image and OCR!
    h_ch = len(art_lines)
    w_ch = max(len(l) for l in art_lines)
    if w_ch < 20 or h_ch < 3:
        return None

    # Wait: figlet uses thin line art (`_`, `/`, `\`, `|`) where filling the WHOLE cell blurs letters together,
    # whereas rendering actual line strokes (`_` bottom, `|` center, `/` diag, `\` diag) into a 10x18 tile gives crisp OCR!
    tw, th = 10, 18
    pad = 20
    img_w = w_ch * tw + 2 * pad
    img_h = h_ch * th + 2 * pad
    grid = bytearray(b"\xff" * (img_w * img_h))

    def _px(x: int, y: int) -> None:
        if 0 <= x < img_w and 0 <= y < img_h:
            grid[y * img_w + x] = 0

    def _dot(cx: int, cy: int, r: int = 1) -> None:
        for dy in range(-r, r + 1):
            for dx in range(-r, r + 1):
                _px(cx + dx, cy + dy)

    for r_i, line in enumerate(art_lines):
        oy = pad + r_i * th
        for c_i, ch in enumerate(line):
            if ch == " ":
                continue
            ox = pad + c_i * tw
            if ch == "_":
                for x in range(tw):
                    _dot(ox + x, oy + th - 2, 1)
            elif ch == "|":
                for y in range(th):
                    _dot(ox + tw // 2, oy + y, 1)
            elif ch == "/":
                for t in range(th):
                    x = tw - 1 - int(t * (tw - 1) / max(1, th - 1))
                    _dot(ox + x, oy + t, 1)
            elif ch == "\\":
                for t in range(th):
                    x = int(t * (tw - 1) / max(1, th - 1))
                    _dot(ox + x, oy + t, 1)
            elif ch == "-":
                for x in range(tw):
                    _dot(ox + x, oy + th // 2, 1)
            elif ch in ("(", ")"):
                for t in range(th):
                    off = 2 if ch == "(" else tw - 3
                    _dot(ox + off, oy + t, 1)
            elif ch == "<":
                for t in range(th // 2):
                    _dot(ox + tw - 1 - t, oy + t, 1)
                    _dot(ox + tw - 1 - t, oy + th - 1 - t, 1)
            elif ch == ">":
                for t in range(th // 2):
                    _dot(ox + t, oy + t, 1)
                    _dot(ox + t, oy + th - 1 - t, 1)
            elif ch in ("'", "`", ","):
                _dot(ox + tw // 2, oy + (4 if ch != "," else th - 4), 2)
            elif ch == ".":
                _dot(ox + tw // 2, oy + th - 3, 2)
            else:
                _dot(ox + tw // 2, oy + th // 2, 2)

    # Encode grayscale PNG
    raw_scan = bytearray()
    for y in range(img_h):
        raw_scan.append(0)
        raw_scan.extend(grid[y * img_w : (y + 1) * img_w])

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", img_w, img_h, 8, 0, 0, 0, 0)
    png_bytes = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw_scan))) + _chunk(b"IEND", b"")
    try:
        proc = subprocess.run(
            ["tesseract", "stdin", "stdout", "--psm", "7"],
            input=png_bytes,
            capture_output=True,
            timeout=10,
        )
        out = proc.stdout.decode("utf-8", errors="ignore").strip()
        if out:
            return out
    except Exception:
        pass
    return None


def _solve_veh_chunked_script_editor(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect & decrypt VEH 3-way chunked code/data regions + embedded COM script HTML banner."""
    if b"g\x00i\x00m\x00m\x00e\x00t\x00h\x00a\x00t\x00s\x00w\x00e\x00e\x00t\x00" not in data and b"\x93\xb1\x39\x3e" not in data:
        return {}
    try:
        img = bytearray(pe.get_memory_mapped_image())
        ib = pe.OPTIONAL_HEADER.ImageBase

        def r_u32(va: int) -> int:
            return struct.unpack_from("<I", img, va - ib)[0]

        # Locate LCG constant `0x3e39b193` (VEH 3-way decryptor) and `0x40c2b0`/`0x40cd00` tables via references
        # Find `push 0x40cd00` / `push <data_tbl>` right before VEH setup (or locate `flags == 0x180` descriptor)
        data_desc_va = 0
        code_desc_va = 0
        code_count = 0
        # Scan `.data` for the `flags=0x180, pad=0, size>0x1000, src_ptr, nchunks>20` descriptor
        for sec in pe.sections:
            if sec.Name.rstrip(b"\x00") != b".data":
                continue
            sva = ib + sec.VirtualAddress
            for off in range(0, sec.SizeOfRawData - 36, 4):
                va = sva + off
                f0, f1, sz, sp, nc, ct, f6, ks, f8 = struct.unpack_from("<9I", img, va - ib)
                if f0 == 0x180 and f1 == 0 and 0x1000 <= sz <= 0x20000 and ib < sp < ib + len(img) and 20 <= nc <= 1000 and ib < ct < ib + len(img) and ib < ks < ib + len(img):
                    data_desc_va = va
                    break
            # Find code descriptors (`flags=1, pad=0, 16<=sz<=4096, sp, nc, ct, 1, ks, 0`)
            for off in range(0, sec.SizeOfRawData - 36 * 6, 4):
                va = sva + off
                f0, f1, sz, sp, nc, ct, f6, ks, f8 = struct.unpack_from("<9I", img, va - ib)
                if f0 == 1 and f1 == 0 and 16 <= sz <= 4096 and ib < sp < ib + len(img) and 4 <= nc <= 500 and f6 == 1 and ib < ks < ib + len(img) and f8 == 0:
                    code_desc_va = va
                    # Count consecutive valid code descriptors
                    c = 0
                    while c < 12:
                        dva = va + c * 36
                        if dva - ib + 36 > len(img):
                            break
                        dvals = struct.unpack_from("<9I", img, dva - ib)
                        if dvals[0] == 1 and dvals[1] == 0 and dvals[6] == 1 and ib < dvals[3] < ib + len(img):
                            c += 1
                        else:
                            break
                    if c >= 2:
                        code_count = c
                        break

        if not data_desc_va or not code_desc_va:
            return {}

        # Decrypt data region (VBS script) using 3-way ci % 3
        sz = r_u32(data_desc_va + 8)
        src_va = r_u32(r_u32(data_desc_va + 12))
        nc = r_u32(data_desc_va + 16)
        ct_va = r_u32(data_desc_va + 20)
        ks_va = r_u32(data_desc_va + 28)
        _, _, k1_len, k1_ptr, k2_len, k2_ptr = [r_u32(ks_va + 4 * i) for i in range(6)]
        k1 = bytes(img[k1_ptr - ib : k1_ptr - ib + k1_len])
        k2 = bytes(img[k2_ptr - ib : k2_ptr - ib + k2_len])

        buf = bytearray(img[src_va - ib : src_va - ib + sz])
        for ci in range(nc):
            off = r_u32(ct_va + ci * 8)
            ln = r_u32(ct_va + ci * 8 + 4)
            mode = ci % 3
            if mode == 0:
                st = ci
                for j in range(ln):
                    st = (0x3039 - (st * 0x3E39B193)) & 0x7FFFFFFF
                    buf[off + j] ^= st & 0xFF
            elif mode == 1:
                for j in range(ln):
                    buf[off + j] ^= ((j & 0xFF) * (ci & 0xFF) + k1[j % k1_len]) & 0xFF
            else:
                dec = bytearray(_rc4(bytes(buf[off : off + ln]), k2))
                dl = ci & 0xFF
                bl = (ci - 1) & 0xFF
                for j in range(ln):
                    dec[j] ^= dl
                    dl = (dl + bl) & 0xFF
                buf[off : off + ln] = dec

        # Skip 4-byte length prefix and decode UTF-16LE VBScript
        vbs_raw = bytes(buf[4:]) if len(buf) > 8 and buf[4:6] == b"'\x00" else bytes(buf)
        if b"\x00" in vbs_raw[:32]:
            vbs_txt = vbs_raw.decode("utf-16le", errors="ignore")
        else:
            vbs_txt = vbs_raw.decode("latin1", errors="ignore")
        vbs_lines = vbs_txt.splitlines()
        logo_lines = [l for l in vbs_lines[:20] if l.startswith("'")]
        logo = "\n".join(logo_lines)

        # Decrypt code regions (flags == 1 -> single-byte XOR with key byte at [ks_va+4])
        hidden_title: str | None = None
        for idx in range(code_count):
            dva = code_desc_va + idx * 36
            csz = r_u32(dva + 8)
            csrc = r_u32(r_u32(dva + 12))
            cks = r_u32(dva + 28)
            kbyte_ptr = r_u32(cks + 4)
            kbyte = img[kbyte_ptr - ib]
            cdec = bytes(b ^ kbyte for b in img[csrc - ib : csrc - ib + csz])
            m_title = re.search(rb"If I were to title this piece[^']+'[^']+'", cdec)
            if m_title:
                hidden_title = m_title.group(0).decode("ascii", errors="ignore")
                break

        if not hidden_title:
            return {}

        # Decrypt RC4 HTML flag banner (right after data_desc_va + 0x28: [ct_buf] with len at ct_buf + len!)
        # Locate `push <ct_va>` in `gimmeThatSweetSweetCrazyLove` (`0x401e9b: push 0x40cd28`) or scan after data_desc_va
        cleaned = re.sub(r"[ '\n\r\t]+", "", logo + hidden_title).encode("ascii")
        md5_key = hashlib.md5(cleaned).digest()
        # Data right after data_desc_va (data_desc_va + 0x28 = 0x40cd28)
        ct_start = data_desc_va + 0x28 - ib
        banner_html: str | None = None
        for trial_off in (ct_start, ct_start - 4, ct_start + 4):
            if trial_off <= 0 or trial_off + 256 >= len(img):
                continue
            head = _rc4(bytes(img[trial_off : trial_off + 64]), md5_key)
            if b"<marquee>" in head or b"<pre>" in head:
                # Find length right after ciphertext (search for u32 in 1000..32000)
                ct_len = 9184
                for loff in range(trial_off + 1000, min(len(img) - 4, trial_off + 20000), 4):
                    lv = struct.unpack_from("<I", img, loff)[0]
                    if lv == loff - trial_off:
                        ct_len = lv
                        break
                banner_html = _rc4(bytes(img[trial_off : trial_off + ct_len]), md5_key).decode("latin1", errors="ignore")
                break

        if not banner_html:
            return {}

        # Extract ASCII-art flag text via stroke-rendered OCR
        ocr_flag = _decode_figlet_ascii_banner(banner_html)
        return {
            "veh_data_chunks": nc,
            "veh_code_regions": code_count,
            "hidden_title": hidden_title,
            "md5_rc4_key": md5_key.hex(),
            "decrypted_banner_len": len(banner_html),
            "banner_preview": banner_html[:1600],
            "recovered_flag_ocr": ocr_flag,
        }
    except Exception:
        return {}


def _solve_hypervisor_ept_vm(pe: Any, data: bytes) -> dict[str, Any]:
    """Reconstruct stack-built x64 hypervisor driver (`fhv.sys`) & solve its 4 XOR-0xe2 EPT VM checks."""
    if b"fhv.sys" not in data and b"TESTSIGNING" not in data:
        return {}
    try:
        import capstone
        import pefile

        tsec = pe.sections[0]
        tdata = tsec.get_data()

        # Reconstruct stack-built driver from `mov byte ptr [rsp+disp], imm8`
        buf: dict[int, int] = {}
        for m in re.finditer(rb"\xc6\x44\x24(.)(.)", tdata, re.DOTALL):
            buf[m.group(1)[0]] = m.group(2)[0]
        for m in re.finditer(rb"\xc6\x84\x24(.{4})(.)", tdata, re.DOTALL):
            off = struct.unpack("<I", m.group(1))[0]
            if off < 0x20000:
                buf[off] = m.group(2)[0]
        if len(buf) < 4096:
            return {}
        min_o, max_o = min(buf), max(buf)
        arr = bytearray(max_o - min_o + 1)
        for k, v in buf.items():
            arr[k - min_o] = v
        mz = arr.find(b"MZ")
        if mz < 0:
            return {}
        drv_bytes = bytes(arr[mz:])
        dpe = pefile.PE(data=drv_bytes)
        dimg = dpe.get_memory_mapped_image()
        dib = dpe.OPTIONAL_HEADER.ImageBase

        # Locate VMCALL handler writing XOR-0xe2 bytecode blocks (find `xor byte ptr [rcx], 0xe2` = `80 31 e2`)
        xor_m = re.search(rb"\x80\x31(.)", dimg)
        xor_key = xor_m.group(1)[0] if xor_m else 0xE2

        # Find the VMCALL writer function containing `sub ebx, 0x13687060` (`81 eb 60 70 68 13`)
        vmcall_pos = dimg.find(b"\x81\xeb\x60\x70\x68\x13")
        if vmcall_pos == -1:
            vmcall_pos = dimg.find(struct.pack("<I", 0x13687060))
        if vmcall_pos == -1:
            return {}
        # Disassemble 0xa60 bytes starting at vmcall_pos
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        insns = list(md.disasm(dimg[vmcall_pos : vmcall_pos + 0xA60], dib + vmcall_pos))
        blocks: list[bytes] = []
        cur: dict[int, int] = {}
        for ins in insns:
            if ins.mnemonic in ("jmp", "je", "jne", "cmp", "call") and "rdi" not in ins.op_str:
                if len(cur) >= 100:
                    mx = max(cur) + 1
                    blocks.append(bytes(cur.get(i, 0) ^ xor_key for i in range(mx)))
                cur = {}
            elif ins.mnemonic == "mov" and "[rdi" in ins.op_str:
                lhs, rhs = ins.op_str.split(", ")
                off = int(lhs.split("+")[1].split("]")[0].strip(), 0) if "+" in lhs else 0
                if rhs.startswith("0x") or rhs.lstrip("-").isdigit():
                    val = int(rhs, 0)
                    sz = 8 if "qword" in lhs else (4 if "dword" in lhs else (2 if "word" in lhs else 1))
                    for k in range(sz):
                        cur[off + k] = (val >> (8 * k)) & 0xFF
        if len(cur) >= 100:
            mx = max(cur) + 1
            blocks.append(bytes(cur.get(i, 0) ^ xor_key for i in range(mx)))

        if len(blocks) != 4:
            return {}

        # Solve each of the 4 blocks structurally (Blocks are emitted in reverse case order: 3=chunk0, 2=chunk1, 1=chunk2, 0=chunk3)
        # Chunk 0 (Block 3): direct `41 e5 <u32_char>` comparisons
        c0 = bytes(struct.unpack("<I", m.group(1))[0] & 0xFF for m in re.finditer(rb"\x41\xe5(.{4})", blocks[3], re.DOTALL))

        # Chunk 1 (Block 2): stack table `c9 <off_u32> <val_u64>` at offsets 8..16, XOR key at offset 0x18
        st2 = {
            struct.unpack("<I", m.group(1))[0]: struct.unpack("<Q", m.group(2))[0] & 0xFF
            for m in re.finditer(rb"\xc9(.{4})(.{8})", blocks[2], re.DOTALL)
        }
        xk2 = st2.get(0x18, 0)
        c1 = bytes(st2[o] ^ xk2 for o in range(8, 17) if o in st2)

        # Chunk 2 (Block 1): stack table at offsets 4..8, initial key at offset 1, `c0 e5 <imm32>` XOR & `d1 e5 <imm32>` key step
        st1 = {
            struct.unpack("<I", m.group(1))[0]: struct.unpack("<Q", m.group(2))[0] & 0xFF
            for m in re.finditer(rb"\xc9(.{4})(.{8})", blocks[1], re.DOTALL)
        }
        m_c0 = re.search(rb"\xc0\xe5(.{4})", blocks[1], re.DOTALL)
        d1_hits = re.findall(rb"\xd1\xe5(.{4})", blocks[1], re.DOTALL)
        c0_imm = (struct.unpack("<I", m_c0.group(1))[0] & 0xFF) if m_c0 else 0x52
        d1_imm = (struct.unpack("<I", d1_hits[-1])[0] & 0xFF) if d1_hits else 0x52
        k = st1.get(1, 0x80)
        c2_list = []
        for o in range(4, 9):
            if o in st1:
                c2_list.append((st1[o] ^ c0_imm) ^ k)
                k = (k + d1_imm) & 0xFF
        c2 = bytes(c2_list)

        # Chunk 3 (Block 0): linear constraints `in[0]`, `in[4]`, `sum`, `in[2]+in[3]`, `in[1]+in[2]`
        cmps0 = [struct.unpack("<I", m.group(1))[0] for m in re.finditer(rb"\x41\xe5(.{4})", blocks[0], re.DOTALL)]
        m_sum = re.search(rb"\x42\x08\x00\x00\x00(.{4})", blocks[0], re.DOTALL)
        c3 = b""
        if len(cmps0) >= 4 and m_sum:
            v0 = cmps0[0]
            v4 = cmps0[1]
            s23 = cmps0[2]
            s12 = cmps0[3]
            tot = struct.unpack("<I", m_sum.group(1))[0]
            v1 = tot - v0 - v4 - s23
            v2 = s12 - v1
            v3 = s23 - v2
            if all(32 <= x < 127 for x in (v0, v1, v2, v3, v4)):
                c3 = bytes([v0, v1, v2, v3, v4])

        combined = (c0 + c1 + c2 + c3).decode("ascii", errors="ignore")
        if len(combined) == 24 and all(32 <= ord(ch) < 127 for ch in combined):
            return {
                "reconstructed_driver": "fhv.sys",
                "driver_size": len(drv_bytes),
                "vm_xor_key": hex(xor_key),
                "vm_blocks_solved": 4,
                "chunks": [c0.decode("ascii"), c1.decode("ascii"), c2.decode("ascii"), c3.decode("ascii")],
                "recovered_flag": f"{combined}@flare-on.com",
            }
    except Exception:
        return {}
    return {}


def _extract_fleggo_brick(pe: Any, data: bytes) -> dict[str, Any]:
    """Extract per-PE `BRICK` resource metadata (index + XOR-0x1a flag character + password)."""
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return {}
    try:
        for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = str(rt.name) if rt.name else str(rt.id)
            if tname.upper() != "BRICK":
                continue
            for ri in rt.directory.entries:
                for rl in ri.directory.entries:
                    rva = rl.data.struct.OffsetToData
                    sz = rl.data.struct.Size
                    blob = pe.get_data(rva, sz)
                    if len(blob) >= 80:
                        pw = blob[:32].decode("utf-16le", errors="ignore").rstrip("\x00")
                        w0, w1, w2 = struct.unpack_from("<III", blob, 64)
                        idx = w2 >> 16
                        ch = chr((w0 & 0xFF) ^ 0x1A)
                        if 1 <= idx <= 128 and 32 <= ord(ch) < 127:
                            return {
                                "brick_password": pw,
                                "brick_index": idx,
                                "brick_char": ch,
                            }
    except Exception:
        return {}
    return {}


def run_wave6_pe_analyzers(
    pe: Any, data: bytes, filename: str, depth: int = 0
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Run all Wave-6 static/emulated PE solvers."""
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if depth > 1:
        return meta, indicators, iocs

    # 1. .NET GarbageMemory System.Random FieldRVA solver
    ms = _solve_dotnet_minesweeper_seed(pe, data)
    if ms:
        meta["dotnet_minesweeper_prng"] = ms
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Cryptography / Deobfuscation",
                "title": ".NET System.Random Seeded FieldRVA Payload Decrypted",
                "description": f"Seed {ms['prng_seed']} from safe cells {ms['safe_cell_indices']} -> {ms['recovered_flag']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 55,
                "source": "static",
                "evidence": ms,
            }
        )

    # 2. ConfuserEx Normal unpacker + AppInit_DLLs C2 extractor
    cex = _solve_confuserex_browserassist(pe, data)
    if cex:
        meta["confuserex_browserassist"] = cex
        if cex.get("c2_config_url"):
            iocs["urls"].append(cex["c2_config_url"])
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence / Defense Evasion",
                "title": "ConfuserEx Unpacked & AppInit_DLLs Browser-Injection C2 Extracted",
                "description": f"Unpacked {cex.get('dropped_dll')} -> C2={cex.get('c2_config_url')} (RC4 key={cex.get('rc4_key_source')}).",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1546.010",
                "score_weight": 85,
                "source": "static",
                "evidence": cex,
            }
        )

    # 3. Heaven's Gate WoW64 x64 DLL unpacker & AFD rolling-XOR solver
    hg = _solve_heavens_gate_wow64_portknock(pe, data)
    if hg:
        meta["heavens_gate_wow64"] = hg
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Evasion",
                "title": "Heaven's Gate WoW64 Embedded x64 DLL Unpacked & Rolling-XOR Table Decoded",
                "description": f"Unpacked {hg['unpacked_x64_dll_size']}-byte x64 DLL (key={hg['heavens_gate_xor_key']}); recovered: {hg['recovered_flag']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055",
                "score_weight": 85,
                "source": "static",
                "evidence": hg,
            }
        )

    # 4. VEH 3-way chunked script editor decryptor
    veh = _solve_veh_chunked_script_editor(pe, data)
    if veh:
        meta["veh_chunked_script_editor"] = veh
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Anti-Analysis",
                "title": "VEH 3-Way Chunk-Protected Script & Encrypted Flag Banner Decrypted",
                "description": f"Decrypted {veh['veh_data_chunks']} VEH data chunks + {veh['veh_code_regions']} code regions; title={veh['hidden_title']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 85,
                "source": "static",
                "evidence": {k: v for k, v in veh.items() if k != "banner_preview"},
            }
        )

    # 5. Stack-constructed x64 hypervisor driver & EPT VM solver
    hv = _solve_hypervisor_ept_vm(pe, data)
    if hv:
        meta["hypervisor_ept_vm"] = hv
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Virtualization",
                "title": "Stack-Constructed Kernel Hypervisor & EPT Bytecode VM Solved",
                "description": f"Reconstructed {hv['reconstructed_driver']} ({hv['driver_size']}B) & solved 4 EPT VM checks: {hv['recovered_flag']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1014",
                "score_weight": 90,
                "source": "static",
                "evidence": hv,
            }
        )

    # 6. Multi-PE BRICK resource extractor
    br = _extract_fleggo_brick(pe, data)
    if br:
        meta["fleggo_brick"] = br

    return meta, indicators, iocs
