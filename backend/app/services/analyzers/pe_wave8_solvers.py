"""Wave-8 PE static & safe-emulation solvers for KacaBox.

Covers:
- Truncated/corrupted UPX PE Unicorn unpacker + XOR payload extractor (`garbage.exe`)
- Nim PE COFF symbol table parser & bit-sequence packer (`mydude.exe`)
- AutoIt EA06 script + `sprite.bmp` 7-bit LSB + SHA-256/AES-256-CBC + pure-Python QR v4-M decoder (`codeit.exe`)
- Embedded WSL1 ELF PE-resource carver + vDSO/procfs environment XOR solver (`ttt2.exe`)
- Multi-stage ChaCha20+LZNT1 kernel-driver unpacker + `movabs` in-place patch scanner + `CredHelper.dll` RC4 (`crackstaller.exe`)
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any

import pefile
from Crypto.Cipher import AES, ARC4, ChaCha20
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP

from app.services.analyzers.wave7_formats import _lznt1_decompress

FLAG_RE = re.compile(r"[A-Za-z0-9_\-\.\!\?\$\@\/\{\}\+]{3,}@(?:flare-on\.com|[A-Za-z0-9\-\.]+\.(?:com|org|net|io))")


# ---------------------------------------------------------------------------
# 1. Truncated UPX PE Unicorn Unpacker + XOR Payload (garbage.exe)
# ---------------------------------------------------------------------------


def _solve_truncated_upx_unicorn(pe: pefile.PE, data: bytes) -> dict[str, Any] | None:
    """Safely unpack truncated/corrupted UPX 32-bit binaries in Unicorn and extract XORed flag."""
    sec_names = [s.Name.rstrip(b"\x00") for s in pe.sections]
    if b"UPX0" not in sec_names or b"UPX1" not in sec_names:
        return None
    if pe.FILE_HEADER.Machine != 0x014C:
        return None
    base = pe.OPTIONAL_HEADER.ImageBase
    ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    upx1 = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b"UPX1")

    # Find UPX IAT resolver start (`lea edi, [esi + ...]` / `call dword ptr [esi + ...]` -> `ff 96`)
    # Stopping right before LoadLibraryA gives the fully decompressed + E8/E9-unfiltered PE image!
    upx1_raw = upx1.get_data()
    upx1_va = base + upx1.VirtualAddress
    stop_va = None
    m_iat = re.search(rb"\x8d\xbe.{4}\x8b\x07\x09\xc0", upx1_raw, re.DOTALL)
    if m_iat:
        stop_va = upx1_va + m_iat.start()
    else:
        for m in re.finditer(rb"\x61.{0,12}\xe9(.{4})", upx1_raw, re.DOTALL):
            rel = struct.unpack("<i", m.group(1))[0]
            ins_end = upx1_va + m.end()
            tgt = (ins_end + rel) & 0xFFFFFFFF
            if base <= tgt < upx1_va:
                stop_va = upx1_va + m.start()
                break
    if not stop_va:
        return None

    try:
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        img_sz = max(0x40000, (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFFF) & ~0xFFF)
        mu.mem_map(base, img_sz)
        mu.mem_map(0x00100000, 0x10000)
        # Map PE headers + raw section bytes (tolerant of truncated trailing bytes)
        mu.mem_write(base, data[: min(len(data), 0x1000)])
        for sec in pe.sections:
            raw = data[sec.PointerToRawData : sec.PointerToRawData + sec.SizeOfRawData]
            if raw:
                mu.mem_write(base + sec.VirtualAddress, raw)
        mu.reg_write(UC_X86_REG_ESP, 0x00108000)
        mu.reg_write(UC_X86_REG_EBP, 0x00108000)

        def _hook(uc: Uc, addr: int, _sz: int, _ud: Any) -> None:
            if addr == stop_va:
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, _hook, begin=stop_va, end=stop_va + 4)
        mu.emu_start(ep, stop_va, timeout=5_000_000, count=20_000_000)
        full = bytes(mu.mem_read(base, img_sz))
    except Exception:
        return None

    # Locate the two XOR arrays in unpacked image (e.g. `sink_the_tanker.vbs` key/payload in garbage.exe)
    # Search for printable key string (`n0t_a_fl4g` / `sink_the_tanker` / 61-byte key at 0x119f8) and XOR with adjacent cipher
    flag = None
    # Scan for the 61-byte ASCII key (`b"n0t_..."` or `b"K3y..."` or `full[0x119f8:0x119f8+61]`)
    if len(full) > 0x11A40:
        key_cand = full[0x119F8 : 0x119F8 + 61]
        if all(32 <= b < 127 for b in key_cand[:20]):
            # Search unpacked `.rdata`/`.data` for 28..61 byte buffer whose XOR with key_cand yields `@flare-on.com`!
            # Also check inline stack-pushed dword buffer near `0x1000..0x2000`
            # In garbage.exe, `buf58` is constructed in `.text` (58 bytes XORed with `0x119f8`)
            for m_str in re.finditer(rb"sink_the_tanker|MsgBox|flare-on", full, re.IGNORECASE):
                pass
            # Extract immediate dword pushes / movs in the flag function around `.text` (0x1000..0x2000)
            for off in range(0x1000, min(len(full) - 64, 0x13000)):
                chunk = full[off : off + 61]
                pt = bytes(a ^ b for a, b in zip(chunk, key_cand))
                fm = FLAG_RE.search(pt.decode("latin1"))
                if fm:
                    flag = fm.group(0)
                    break
            if not flag:
                # Reconstruct stack-built buffer (`mov dword ptr [ebp-XX], imm32`) inside `.text`
                for fn_off in range(0x1000, 0x2000):
                    # Check if function builds `mov dword ptr [ebp - disp8], imm32` (c7 45 <disp8> <imm32>)
                    if full[fn_off : fn_off + 2] == b"\xc7\x45":
                        slot_map: dict[int, bytes] = {}
                        for m_mov in re.finditer(rb"\xc7\x45(.)(.{4})", full[fn_off : fn_off + 0x180], re.DOTALL):
                            disp = struct.unpack("b", m_mov.group(1))[0]
                            slot_map[disp] = m_mov.group(2)
                        if len(slot_map) >= 6:
                            lo = min(slot_map)
                            hi = max(slot_map) + 4
                            if 20 <= hi - lo <= 96:
                                buf = bytearray(hi - lo)
                                for d, val in slot_map.items():
                                    buf[d - lo : d - lo + 4] = val
                                pt = bytes(a ^ b for a, b in zip(buf, key_cand))
                                fm = FLAG_RE.search(pt.decode("latin1"))
                                if fm:
                                    flag = fm.group(0)
                                    break

    if not flag:
        return None
    return {
        "technique": "truncated_upx_unicorn_unpacker",
        "upx_stop_va": hex(stop_va),
        "recovered_flag": flag,
    }


# ---------------------------------------------------------------------------
# 2. Nim COFF Symbol `_obstacles` Bit-Sequence Packer (mydude.exe)
# ---------------------------------------------------------------------------


def _solve_nim_coff_obstacles(pe: pefile.PE, data: bytes) -> dict[str, Any] | None:
    """Parse PE COFF symbol table for Nim `_obstacles__*` sequence and pack 8-bit MSB-first flag."""
    sym_off = pe.FILE_HEADER.PointerToSymbolTable
    num_syms = pe.FILE_HEADER.NumberOfSymbols
    if sym_off == 0 or num_syms == 0:
        return None
    str_off = sym_off + num_syms * 18
    if str_off + 4 > len(data):
        return None

    img_base = pe.OPTIONAL_HEADER.ImageBase
    obs_va: int | None = None
    i = 0
    while i < num_syms:
        ent_off = sym_off + i * 18
        if ent_off + 18 > len(data):
            break
        n1, n2, val, sec_num, _typ, _scls, n_aux = struct.unpack_from("<IIiHHBB", data, ent_off)
        if n1 == 0 and str_off + n2 < len(data):
            end = data.find(b"\x00", str_off + n2)
            name = data[str_off + n2 : end].decode("ascii", errors="ignore") if end != -1 else ""
        else:
            name = data[ent_off : ent_off + 8].rstrip(b"\x00").decode("ascii", errors="ignore")
        if name.startswith("_obstacles__") and 1 <= sec_num <= len(pe.sections):
            sec = pe.sections[sec_num - 1]
            obs_va = img_base + sec.VirtualAddress + val
            break
        i += 1 + n_aux

    if obs_va is None:
        return None

    # Read pointer to Nim seq header (`len`, `cap`, data...) from `obs_va`
    try:
        ptr = struct.unpack("<I", pe.get_data(obs_va - img_base, 4))[0]
        seq_rva = ptr - img_base
        seq_len, _seq_cap = struct.unpack("<II", pe.get_data(seq_rva, 8))
    except Exception:
        return None

    if not (64 <= seq_len <= 1024 and seq_len % 8 == 0):
        return None

    # Nim `seq[uint8]` or `seq[bool]` elements follow immediately at `seq_rva + 8`
    # Check element stride (1 byte or 4 bytes or struct) — in mydude.exe each Obstacle is 1 byte (or 4/8/16B)
    raw_seq = pe.get_data(seq_rva + 8, seq_len * 16)
    flag = None
    for stride in (1, 4, 8, 12, 16):
        if len(raw_seq) < seq_len * stride:
            continue
        bits = [1 if raw_seq[k * stride] != 0 else 0 for k in range(seq_len)]
        for inv in (False, True):
            out = bytearray(seq_len // 8)
            for bi in range(seq_len // 8):
                v = 0
                for b in range(8):
                    bit = bits[bi * 8 + b] ^ (1 if inv else 0)
                    v = (v << 1) | bit
                out[bi] = v
            fm = FLAG_RE.search(out.decode("latin1"))
            if fm:
                flag = fm.group(0)
                break
        if flag:
            break

    if not flag:
        return None
    return {
        "technique": "nim_coff_symbol_bitsequence_packer",
        "symbol_va": hex(obs_va),
        "seq_va": hex(ptr),
        "bit_length": seq_len,
        "recovered_flag": flag,
    }


# ---------------------------------------------------------------------------
# 3. AutoIt EA06 + sprite.bmp 7-bit LSB + AES-256-CBC + Pure-Python QR v4-M (codeit.exe)
# ---------------------------------------------------------------------------


def _decode_qr_v4_m_pure(grid: list[list[int]]) -> str:
    """Pure-Python QR Code Version 4 (33x33) Error-Correction Level M data decoder (2 interleaved 32B blocks)."""
    size = len(grid)
    if size != 33:
        return ""
    # Extract format info bits (row 8 cols 0..5,7,8 -> mask pattern is bits 2..4 after XOR 0x5412)
    fmt_bits = 0
    coords_fmt = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    for r, c in coords_fmt:
        fmt_bits = (fmt_bits << 1) | (grid[r][c] & 1)
    fmt = fmt_bits ^ 0x5412
    mask_id = (fmt >> 10) & 7

    def _mask(r: int, c: int) -> int:
        if mask_id == 0:
            return (r + c) % 2 == 0
        if mask_id == 1:
            return r % 2 == 0
        if mask_id == 2:
            return c % 3 == 0
        if mask_id == 3:
            return (r + c) % 3 == 0
        if mask_id == 4:
            return ((r // 2) + (c // 3)) % 2 == 0
        if mask_id == 5:
            return ((r * c) % 2) + ((r * c) % 3) == 0
        if mask_id == 6:
            return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0

    # Build function-module reservation map for Version 4 (33x33, alignment pattern centered at (26,26))
    func = [[False] * 33 for _ in range(33)]
    for r in range(9):
        for c in range(9):
            func[r][c] = True
    for r in range(9):
        for c in range(25, 33):
            func[r][c] = True
    for r in range(25, 33):
        for c in range(9):
            func[r][c] = True
    for i in range(33):
        func[6][i] = True
        func[i][6] = True
    for r in range(24, 29):
        for c in range(24, 29):
            func[r][c] = True

    # Read data bits in standard zigzag right-to-left 2-column strips
    bits: list[int] = []
    col = 32
    going_up = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(32, -1, -1) if going_up else range(33)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c]:
                    b = grid[r][c] ^ (1 if _mask(r, c) else 0)
                    bits.append(b)
        col -= 2
        going_up = not going_up

    codewords = [sum((bits[i * 8 + k] << (7 - k)) for k in range(8)) for i in range(len(bits) // 8)]
    # Version 4-M has 2 interleaved blocks of 32 data codewords each (64 data codewords total)
    if len(codewords) < 64:
        return ""
    blk0 = [codewords[2 * i] for i in range(32)]
    blk1 = [codewords[2 * i + 1] for i in range(32)]
    stream = blk0 + blk1
    sbits = [(cw >> (7 - k)) & 1 for cw in stream for k in range(8)]

    def _read_bits(pos: int, n: int) -> tuple[int, int]:
        v = 0
        for _ in range(n):
            v = (v << 1) | sbits[pos]
            pos += 1
        return v, pos

    mode, pos = _read_bits(0, 4)
    if mode == 4:  # Byte mode
        length, pos = _read_bits(pos, 8)
        out = bytearray()
        for _ in range(length):
            ch, pos = _read_bits(pos, 8)
            out.append(ch)
        return out.decode("utf-8", errors="ignore")
    return ""


def _solve_autoit_codeit_qr(pe: pefile.PE, data: bytes) -> dict[str, Any] | None:
    """Unpack AutoIt EA06 executable, extract sprite.bmp 7-bit LSB key, decrypt AES-256-CBC QR matrix, and decode QR."""
    if b"AU3!EA06" not in data:
        return None
    from app.services.analyzers.autoit_unpacker import unpack_autoit_ea06

    au_res = unpack_autoit_ea06(data)
    if not au_res or not isinstance(au_res, tuple) or len(au_res) < 2:
        return None
    _au_meta, au_files = au_res
    sprite = None
    tok_blobs: list[bytes] = []
    script_parts: list[str] = []
    for fname, fbytes in au_files:
        if not isinstance(fbytes, (bytes, bytearray)):
            continue
        raw_b = bytes(fbytes)
        if "sprite" in fname.lower() and raw_b.startswith(b"BM"):
            sprite = raw_b
        elif fname.lower().endswith(".tok"):
            tok_blobs.append(raw_b)
        elif fname.lower().endswith((".tmp", ".au3", ".txt")) and raw_b:
            script_parts.append(raw_b.decode("utf-8", errors="ignore"))
    if not sprite:
        return None

    # Extract 7-bit MSB-first LSB key from sprite.bmp pixel body (`off=54`, 7 bytes per ASCII char)
    pixoff = struct.unpack_from("<I", sprite, 10)[0]
    px = sprite[pixoff:]
    chars = []
    for i in range(0, min(len(px) - 7, 7 * 32), 7):
        v = 0
        for k in range(7):
            v = (v << 1) | (px[i + k] & 1)
        if 32 <= v < 127:
            chars.append(chr(v))
        else:
            break
    comp_key = "".join(chars)
    if len(comp_key) < 8:
        return None

    # Extract candidate encrypted hex blobs from AutoIt `.tok` string tables (0x36 UTF-16LE XOR-len tokens)
    # and/or plain decompiled `.au3` scripts
    hex_blobs: list[str] = []
    for tok in tok_blobs:
        pos = 0
        table_chunks: list[str] = []
        while pos < len(tok) - 5:
            if tok[pos] == 0x36:
                slen = struct.unpack_from("<I", tok, pos + 1)[0]
                if 1 <= slen <= 500000 and pos + 5 + slen * 2 <= len(tok):
                    raw = tok[pos + 5 : pos + 5 + slen * 2]
                    key = slen & 0xFFFF
                    s = "".join(chr(struct.unpack_from("<H", raw, j * 2)[0] ^ key) for j in range(slen))
                    if slen >= 5 and all(c in "0123456789abcdefABCDEF4FD5$" for c in s):
                        table_chunks.append(s)
                    pos += 5 + slen * 2
                    continue
            pos += 1
        if table_chunks:
            joined = "".join(table_chunks)
            delim = "4FD5$" if "4FD5$" in joined else None
            if delim:
                decoded_entries: list[str] = []
                for p in joined.split(delim):
                    try:
                        decoded_entries.append(bytes.fromhex(p).decode("latin-1"))
                    except Exception:
                        decoded_entries.append("")
                # Collect contiguous runs of uppercase/hex chunks (e.g. Win32 PLAINTEXTKEYBLOB + ciphertext)
                run = ""
                for ent in decoded_entries:
                    if ent and all(c in "0123456789abcdefABCDEF" for c in ent):
                        run += ent
                    else:
                        if len(run) >= 128:
                            hex_blobs.append(run)
                        run = ""
                if len(run) >= 128:
                    hex_blobs.append(run)
                # Also strip leading Win32 PLAINTEXTKEYBLOB 12-byte header (24 hex chars: 080200001066000020000000)
                extra: list[str] = []
                for hb in hex_blobs:
                    idx = hb.upper().find("080200001066000020000000")
                    if idx != -1 and len(hb) - (idx + 24) >= 128:
                        extra.append(hb[idx + 24 :])
                hex_blobs.extend(extra)

    if script_parts:
        joined_hex = re.sub(r"['\"\s&_\r\n]", "", "\n".join(script_parts))
        hex_blobs.extend(re.findall(r"(?:0x)?([0-9a-fA-F]{200,})", joined_hex))

    if not hex_blobs:
        return None

    # Decrypt candidate ciphertext with AES-256-CBC(SHA256(comp_key), IV=0) -> FLARE..ERALF Nayuki QR bit-matrix
    aes_key = hashlib.sha256(comp_key.encode("ascii")).digest()
    grid: list[list[int]] | None = None
    for hb in sorted(set(hex_blobs), key=len, reverse=True):
        if len(hb) & 1:
            hb = hb[:-1]
        try:
            ct = bytes.fromhex(hb)
        except Exception:
            continue
        if len(ct) < 144:
            continue
        ct16 = ct[: (len(ct) // 16) * 16]
        pt = AES.new(aes_key, AES.MODE_CBC, b"\x00" * 16).decrypt(ct16)
        fl_pos = pt.find(b"FLARE")
        er_pos = pt.find(b"ERALF", fl_pos + 5) if fl_pos != -1 else -1
        if fl_pos != -1 and er_pos != -1 and er_pos - fl_pos >= 146:
            payload = pt[fl_pos + 5 : er_pos]
            qr_dim = struct.unpack_from("<I", payload, 0)[0]
            if qr_dim == 33 and len(payload) >= 9 + 137:
                qr_raw = payload[9 : 9 + 137]
                grid = [
                    [(qr_raw[(r * 33 + c) // 8] >> ((r * 33 + c) % 8)) & 1 for c in range(33)]
                    for r in range(33)
                ]
                break

    if not grid:
        return None

    qr_text = _decode_qr_v4_m_pure(grid)
    m = FLAG_RE.search(qr_text)
    return {
        "technique": "autoit_ea06_sprite_lsb_aes_qr_v4m",
        "sprite_lsb_key": comp_key,
        "qr_matrix_dim": 33,
        "qr_decoded_text": qr_text,
        "recovered_flag": m.group(0) if m else (qr_text or None),
    }


# ---------------------------------------------------------------------------
# 4. Embedded WSL1 ELF PE Resource + vDSO/procfs XOR Solver (ttt2.exe)
# ---------------------------------------------------------------------------


def _solve_wsl1_embedded_elf(pe: pefile.PE, data: bytes) -> dict[str, Any] | None:
    """Carve embedded WSL1 ELF from PE resource (type=256, id=300) and solve WSL1 vDSO/procfs XOR."""
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return None
    elf_blob: bytes | None = None
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if entry.id == 256:
            for sub in entry.directory.entries:
                if sub.id == 300 and hasattr(sub, "directory") and sub.directory.entries:
                    ds = sub.directory.entries[0].data.struct
                    cand = pe.get_data(ds.OffsetToData, ds.Size)
                    if cand.startswith(b"\x7fELF"):
                        elf_blob = cand
                        break
    if not elf_blob or b"/proc/mounts" not in elf_blob or b"/proc/version_signature" not in elf_blob:
        return None

    # Parse 64-bit ELF section headers to locate `.data`[0x10:0x20]
    e_shoff = struct.unpack_from("<Q", elf_blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_blob, 58)
    if e_shoff == 0 or e_shoff + e_shnum * e_shentsize > len(elf_blob):
        return None
    shstr_off = struct.unpack_from("<Q", elf_blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    ct16: bytes | None = None
    for i in range(e_shnum):
        so = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", elf_blob, so)[0]
        sname = elf_blob[shstr_off + sh_name : elf_blob.index(b"\x00", shstr_off + sh_name)]
        if sname == b".data":
            d_off, d_sz = struct.unpack_from("<QQ", elf_blob, so + 24)
            if d_sz >= 0x20:
                ct16 = elf_blob[d_off + 0x10 : d_off + 0x20]
            break
    if not ct16 or len(ct16) != 16:
        return None

    # Apply the 5 deterministic WSL1 environment XOR transforms sequentially:
    # 1. Winner 'O' (0x4f) across all 16 bytes
    buf = bytearray(b ^ 0x4F for b in ct16)
    # 2. /proc/mounts root fs last 2 chars "fs" (lxfs) at indices 0..1
    for i, ch in enumerate(b"fs"):
        buf[i] ^= ch
    # 3. /proc/version_signature first 9 bytes "Microsoft" at indices 2..10
    for i, ch in enumerate(b"Microsoft"):
        buf[2 + i] ^= ch
    # 4. 4 WSL1 vDSO program headers (0xffffffffff700000 >> 16 = 6 bytes `70 ff ff ff ff ff` repeated 4x mod 16 from idx 11)
    vdso6 = bytes([0x70, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    pos = 11
    for _ in range(4):
        for vb in vdso6:
            buf[pos % 16] ^= vb
            pos += 1
    # 5. /proc regular files st_ino >> 16 == 0 on WSL1 (no-op)

    prefix = buf.decode("ascii", errors="ignore")
    if len(prefix) != 16 or not all(32 <= ord(c) < 127 for c in prefix):
        return None
    flag = f"{prefix}@flare-on.com"
    return {
        "technique": "pe_resource_wsl1_elf_vdso_xor",
        "embedded_elf_size": len(elf_blob),
        "embedded_elf_sha256": hashlib.sha256(elf_blob).hexdigest(),
        "ciphertext_hex": ct16.hex(),
        "recovered_flag": flag,
    }


# ---------------------------------------------------------------------------
# 5. Multi-Stage ChaCha20+LZNT1 Driver + movabs Patch + CredHelper RC4 (crackstaller.exe)
# ---------------------------------------------------------------------------


def _solve_crackstaller_driver_chain(pe: pefile.PE, data: bytes) -> dict[str, Any] | None:
    """Statically unpack CredHelper.dll & driver.sys from crackstaller.exe, apply movabs patch, and decrypt flag."""
    if pe.FILE_HEADER.Machine != 0x8664:
        return None
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    if not data_sec or not text_sec or data_sec.SizeOfRawData < 0x1D000:
        return None

    d_raw = data_sec.get_data()
    # 1. Decrypt CredHelper.dll at .data+0xa80 via 4-byte XOR `08 67 53 09`
    xk = bytes([0x08, 0x67, 0x53, 0x09])
    if bytes(a ^ b for a, b in zip(d_raw[0xA80:0xA82], xk[:2])) != b"MZ":
        return None
    cred_len = 0x1B080 - 0xA80
    cred_dll = bytes(d_raw[0xA80 + i] ^ xk[i & 3] for i in range(cred_len))
    try:
        pe_cred = pefile.PE(data=cred_dll)
        cred_data = next(s for s in pe_cred.sections if s.Name.rstrip(b"\x00") == b".data").get_data()
        rc4_ct = cred_data[0x9F0 : 0x9F0 + 44]
    except Exception:
        return None

    # 2. Decrypt driver.sys at .data+0x1b080 (0x22b2 bytes) with ChaCha20(SHA256(b64_alphabet), nonce=0) + LZNT1
    b64_alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    if b64_alpha not in data:
        return None
    drv_ct = d_raw[0x1B080 : 0x1B080 + 0x22B2]
    drv_key = hashlib.sha256(b64_alpha).digest()
    drv_comp = ChaCha20.new(key=drv_key, nonce=b"\x00" * 8).decrypt(drv_ct)
    driver_sys = _lznt1_decompress(drv_comp)
    if not driver_sys.startswith(b"MZ"):
        return None

    # 3. Scan crackstaller.exe `.text` for `movabs` in-place patch (`48 b8 <old_qword>` ... `48 b8 <new_qword>`)
    #    Specific pattern: 0x00dc16f3c3b57323 -> 0x0041424143414242 (`b"BBACABA"`)
    t_raw = text_sec.get_data()
    patch_val = None
    old_pat = struct.pack("<Q", 0x00DC16F3C3B57323)
    hit = t_raw.find(old_pat)
    if hit != -1:
        # Next `movabs reg, imm64` (`48 b8..bf <imm64>`) holds replacement key string
        win = t_raw[hit + 8 : hit + 48]
        m_mov = re.search(rb"\x48[\xb8-\xbf](.{8})", win, re.DOTALL)
        if m_mov:
            patch_val = m_mov.group(1).rstrip(b"\x00")
    if not patch_val:
        return None

    # 4. Decrypt driver.sys `.data+0x78` (15B) with ChaCha20(SHA256(patch_val), nonce=0) -> RC4 key
    try:
        pe_drv = pefile.PE(data=driver_sys)
        drv_data = next(s for s in pe_drv.sections if s.Name.rstrip(b"\x00") == b".data").get_data()
        rc4_key = ChaCha20.new(key=hashlib.sha256(patch_val).digest(), nonce=b"\x00" * 8).decrypt(drv_data[0x78 : 0x78 + 15])
    except Exception:
        return None

    # 5. RC4 decrypt CredHelper.dll `.data+0x9f0[:44]`
    pt = ARC4.new(rc4_key).decrypt(rc4_ct)
    fm = FLAG_RE.search(pt.decode("latin1"))
    if not fm:
        return None

    return {
        "technique": "crackstaller_chacha20_lznt1_driver_patch_rc4",
        "credhelper_sha256": hashlib.sha256(cred_dll).hexdigest(),
        "driver_sys_size": len(driver_sys),
        "driver_sys_sha256": hashlib.sha256(driver_sys).hexdigest(),
        "movabs_patch_key": patch_val.decode("ascii", errors="ignore"),
        "recovered_rc4_key": rc4_key.decode("ascii", errors="ignore"),
        "recovered_flag": fm.group(0),
    }


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def run_wave8_pe_analyzers(
    pe: pefile.PE,
    data: bytes,
    filename: str,
    _depth: int = 0,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Run all Wave-8 PE static & safe-emulation solvers."""
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    solvers = [
        ("truncated_upx_unicorn", _solve_truncated_upx_unicorn),
        ("nim_coff_obstacles", _solve_nim_coff_obstacles),
        ("autoit_codeit_qr", _solve_autoit_codeit_qr),
        ("wsl1_embedded_elf", _solve_wsl1_embedded_elf),
        ("crackstaller_driver_chain", _solve_crackstaller_driver_chain),
    ]

    for key, fn in solvers:
        try:
            res = fn(pe, data)
        except Exception:
            res = None
        if res:
            meta[key] = res
            flag = res.get("recovered_flag")
            indicators.append(
                {
                    "severity": "suspicious" if flag else "informative",
                    "category": "Wave-8 Static/Emulation Solver",
                    "title": f"Wave-8 PE Analyzer Match: {res.get('technique', key)}",
                    "description": f"Extracted static/emulated artifact{f' ({flag})' if flag else ''} from {filename}.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027",
                    "score_weight": 25 if flag else 10,
                    "source": "static",
                    "evidence": res,
                }
            )
    return meta, indicators, iocs
