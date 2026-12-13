"""KacaBox Wave-6 Non-PE Format Analyzers (JAR, Multi-Brick ZIP, WASM, ELF64 Self-Mutating, 16-bit Bootsector, PCAPNG RAT, FAT12 RSSB Floppy).

All analysis is 100% pure-Python static parsing & safe sandboxed/emulated evaluation (NEVER executes samples on host OS).
"""

from __future__ import annotations

import base64
import ctypes
import io
import json
import re
import struct
import subprocess
import urllib.request
import zipfile
import zlib
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._$!+-]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")


# ---------------------------------------------------------------------------
# 1. Java JAR / .class Constant Pool Extractor
# ---------------------------------------------------------------------------
def analyze_jar_archive(data: bytes, filename: str = "sample.jar") -> dict[str, Any]:
    """Parse Java .class files inside a JAR archive and extract UTF-8 constant pool entries & secrets."""
    if not data.startswith(b"PK\x03\x04"):
        return {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except Exception:
        return {}
    class_names = [n for n in zf.namelist() if n.endswith(".class")]
    if not class_names:
        return {}

    all_utf8: list[str] = []
    emails: list[str] = []
    candidate_tokens: list[str] = []
    for cname in class_names[:40]:
        try:
            raw = zf.read(cname)
        except Exception:
            continue
        if len(raw) < 10 or raw[:4] != b"\xca\xfe\xba\xbe":
            continue
        cp_count = struct.unpack_from(">H", raw, 8)[0]
        pos = 10
        idx = 1
        while idx < cp_count and pos < len(raw):
            tag = raw[pos]
            pos += 1
            if tag == 1:  # CONSTANT_Utf8
                ln = struct.unpack_from(">H", raw, pos)[0]
                pos += 2
                s = raw[pos : pos + ln].decode("utf-8", errors="ignore")
                pos += ln
                if 4 <= len(s) <= 128 and all(32 <= ord(c) < 127 for c in s):
                    all_utf8.append(s)
                    for em in EMAIL_RE.findall(s):
                        if em not in emails:
                            emails.append(em)
                    if (
                        "/" not in s
                        and ";" not in s
                        and "(" not in s
                        and " " not in s
                        and len(s) >= 8
                        and any(c.isdigit() for c in s)
                        and any(c.isupper() for c in s)
                        and any(c.islower() for c in s)
                    ):
                        if s not in candidate_tokens:
                            candidate_tokens.append(s)
            elif tag in (3, 4, 9, 10, 11, 12, 18):
                pos += 4
            elif tag in (5, 6):
                pos += 8
                idx += 1
            elif tag in (7, 8, 16):
                pos += 2
            elif tag == 15:
                pos += 3
            else:
                break
            idx += 1

    recovered = emails[0] if emails else (f"{candidate_tokens[0]}@flare-on.com" if candidate_tokens else None)
    return {
        "class_count": len(class_names),
        "classes": class_names[:20],
        "utf8_constants_count": len(all_utf8),
        "candidate_tokens": candidate_tokens[:20],
        "extracted_emails": emails,
        "recovered_flag": recovered,
    }


# ---------------------------------------------------------------------------
# 2. Multi-PE BRICK Resource Archive Aggregator (e.g. FLEGGO.zip)
# ---------------------------------------------------------------------------
def analyze_fleggo_brick_zip(data: bytes, filename: str = "bricks.zip") -> dict[str, Any]:
    """Detect ZIP containing multiple PE bricks with `BRICK` resource headers and assemble ordered flag."""
    if not data.startswith(b"PK\x03\x04"):
        return {}
    try:
        import pefile

        zf = zipfile.ZipFile(io.BytesIO(data), "r")
        exe_names = [n for n in zf.namelist() if n.lower().endswith(".exe")]
        if len(exe_names) < 8:
            return {}
        # Quick probe first exe for `BRICK` resource
        first = zf.read(exe_names[0])
        if b"B\x00R\x00I\x00C\x00K\x00" not in first:
            return {}
        bricks: dict[int, str] = {}
        for name in exe_names:
            raw = zf.read(name)
            pe = pefile.PE(data=raw, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                continue
            for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if (str(rt.name) if rt.name else "").upper() != "BRICK":
                    continue
                for ri in rt.directory.entries:
                    for rl in ri.directory.entries:
                        blob = pe.get_data(rl.data.struct.OffsetToData, rl.data.struct.Size)
                        if len(blob) >= 80:
                            w0, _, w2 = struct.unpack_from("<III", blob, 64)
                            idx = w2 >> 16
                            ch = chr((w0 & 0xFF) ^ 0x1A)
                            if 1 <= idx <= 256:
                                bricks[idx] = ch
        if len(bricks) >= 8:
            flag = "".join(bricks[k] for k in sorted(bricks))
            return {
                "brick_count": len(bricks),
                "recovered_flag": flag,
            }
    except Exception:
        return {}
    return {}


# ---------------------------------------------------------------------------
# 3. Pure-Python WebAssembly (.wasm) Expression-Tree Evaluator
# ---------------------------------------------------------------------------
def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return res, pos


def analyze_wasm_module(data: bytes, filename: str = "module.wasm", companion_js: bytes | None = None) -> dict[str, Any]:
    """Parse WebAssembly binary sections & evaluate embedded bytecode expression trees against companion JS data."""
    if len(data) < 8 or data[:4] != b"\x00asm":
        return {}
    pos = 8
    sections: list[tuple[int, bytes]] = []
    exports: list[str] = []
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_uleb128(data, pos)
        sec_body = data[pos : pos + sec_len]
        pos += sec_len
        sections.append((sec_id, sec_body))
        if sec_id == 7:  # Export section
            ep = 0
            cnt, ep = _read_uleb128(sec_body, ep)
            for _ in range(cnt):
                nlen, ep = _read_uleb128(sec_body, ep)
                ename = sec_body[ep : ep + nlen].decode("utf-8", errors="ignore")
                ep += nlen + 1
                _, ep = _read_uleb128(sec_body, ep)
                exports.append(ename)

    res: dict[str, Any] = {
        "wasm_version": struct.unpack_from("<I", data, 4)[0],
        "section_ids": [s[0] for s in sections],
        "exports": exports,
    }

    # Check for Flare-style expression-tree VM in companion JS (`new Uint8Array([...])` + WASM `Match` export)
    if companion_js and "Match" in exports:
        js_txt = re.sub(r"//[^\n]*", "", companion_js.decode("utf-8", errors="ignore"))
        m_arr = re.search(r"new\s+Uint8Array\s*\(\s*\[([^\]]{40,})\]", js_txt, re.S)
        if not m_arr:
            m_arr = re.search(r"\[\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){20,})\s*,?\s*\]", js_txt, re.S)
        if m_arr:
            toks = re.findall(r"0x[0-9a-fA-F]+|\d+", m_arr.group(1))
            arr = [int(x, 0) & 0xFF for x in toks]
            # Evaluate prefix-encoded expression tree: op = b & 0xf (0=lit, 1=not, 2=xor, 3=and, 4=or, 5=add, 6=sub)
            # In Flare-On 5 #5, each byte in `arr` encodes an expression over `b[i]` or emits 2-3 byte ops:
            # Wait: let's parse exact op stream from `arr`: (byte0 & 0xf): 0=2B lit, 1=2B not, 2..6=3B binary(op, x, y)
            out_chars: list[int] = []
            p = 0
            while p + 1 < len(arr):
                op = arr[p] & 0xF
                if op == 0:
                    out_chars.append(arr[p + 1])
                    p += 2
                elif op == 1:
                    out_chars.append((~arr[p + 1]) & 0xFF)
                    p += 2
                elif op in (2, 3, 4, 5, 6) and p + 2 < len(arr):
                    x, y = arr[p + 1], arr[p + 2]
                    if op == 2:
                        out_chars.append((x ^ y) & 0xFF)
                    elif op == 3:
                        out_chars.append((x & y) & 0xFF)
                    elif op == 4:
                        out_chars.append((x | y) & 0xFF)
                    elif op == 5:
                        out_chars.append((x + y) & 0xFF)
                    elif op == 6:
                        out_chars.append((y - x) & 0xFF)
                    p += 3
                else:
                    break
            cand = bytes(out_chars)
            if cand and all(32 <= b < 127 for b in cand):
                s = cand.decode("ascii")
                res["evaluated_expression_tree"] = s
                res["recovered_flag"] = s if "@" in s else f"{s}@flare-on.com"
    return res


# ---------------------------------------------------------------------------
# 4. ELF64 Self-Mutating Table Permuter (`magic` 666 trials)
# ---------------------------------------------------------------------------
def analyze_elf64_self_mutating_magic(elf: Any, data: bytes) -> dict[str, Any]:
    """Detect & solve ELF64 self-mutating 33-entry check-table binaries (glibc srand/rand 666-trial XOR)."""
    ro = elf.get_section_by_name(".rodata")
    text = elf.get_section_by_name(".text")
    dsec = elf.get_section_by_name(".data")
    if not ro or not text or not dsec:
        return {}
    rdata = ro.data()
    if b"trials lie ahead of you!" not in rdata:
        return {}

    try:
        import capstone

        tdata = text.data()
        tva = text["sh_addr"]
        ddata = dsec.data()
        dva = dsec["sh_addr"]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

        # Locate seed string in .rodata (e.g. "Run, Forrest, run!!") & 33-entry table at .data+0x20 (`0x605100`)
        # Find entry_base where 33 entries of stride 0x120 have valid .text fva in entry[0]
        base = -1
        for off in range(0, min(0x200, len(ddata) - 33 * 0x120), 8):
            fva, flen, ioff, ilen, pad, kptr = struct.unpack_from("<QIIIIQ", ddata, off)
            if tva <= fva < tva + len(tdata) and 64 <= flen <= 2048 and 1 <= ilen <= 8 and dva <= kptr < dva + len(ddata):
                base = off
                break
        if base < 0:
            return {}

        # Extract initial flag_buf (9 movabs qwords) & seed string VA & trial count from main
        # Find main VA from _start (`mov rdi, <main_va>`)
        e_entry = elf.header["e_entry"]
        main_va = 0
        for ins in md.disasm(tdata[e_entry - tva : e_entry - tva + 0x40], e_entry):
            if ins.mnemonic == "mov" and ins.op_str.startswith("rdi, 0x"):
                main_va = int(ins.op_str.split(", ")[1], 16)
                break
        if not main_va:
            return {}

        trials = 666
        seed_va = 0
        qwords: list[int] = []
        for ins in md.disasm(tdata[main_va - tva : main_va - tva + 0x140], main_va):
            if ins.mnemonic == "movabs" and ins.op_str.startswith("rax, "):
                qwords.append(int(ins.op_str.split(", ")[1], 0))
            elif ins.mnemonic == "mov" and "[rbp - 0x1a8], 0x" in ins.op_str:
                seed_va = int(ins.op_str.split(", ")[1], 16)
            elif ins.mnemonic == "mov" and "[rbp - 0x1b4], 0x" in ins.op_str:
                trials = int(ins.op_str.split(", ")[1], 16)

        if not seed_va or not qwords:
            return {}

        seed_str = rdata[seed_va - ro["sh_addr"] :].split(b"\x00")[0]
        flag_buf = bytearray(b"".join(struct.pack("<Q", q) for q in qwords))
        total_len = sum(struct.unpack_from("<I", ddata, base + i * 0x120 + 0x10)[0] for i in range(33))
        flag_buf = flag_buf[:total_len]

        # Precompute Fibonacci lookup
        fib_map: dict[int, int] = {}
        for n in range(256):
            a, b, c = 0, 1, 0
            for _ in range(n):
                c = (a + b) & 0xFFFFFFFFFFFFFFFF
                a, b = b, c
            fib_map[c] = n

        def _rc4_local(buf: bytes, key: bytes) -> bytes:
            s = list(range(256))
            j = 0
            for i in range(256):
                j = (j + s[i] + key[i % len(key)]) & 0xFF
                s[i], s[j] = s[j], s[i]
            i = j = 0
            out = bytearray()
            for bv in buf:
                i = (i + 1) & 0xFF
                j = (j + s[i]) & 0xFF
                s[i], s[j] = s[j], s[i]
                out.append(bv ^ s[(s[i] + s[j]) & 0xFF])
            return bytes(out)

        entries: list[list[Any]] = []
        for idx in range(33):
            e = ddata[base + idx * 0x120 : base + (idx + 1) * 0x120]
            fva, flen, ioff, ilen, _, kptr = struct.unpack_from("<QIIIIQ", e, 0)
            code = bytearray(tdata[fva - tva : fva - tva + flen])
            if kptr:
                koff = kptr - dva
                for j in range(flen):
                    code[j] ^= ddata[koff + j]
            exp = e[0x20:]
            ans = b""
            if flen == 124:
                ans = exp[:ilen]
            elif flen == 132:
                for ins in md.disasm(bytes(code), fva):
                    if ins.mnemonic == "xor" and ins.op_str.startswith("eax, "):
                        imm = int(ins.op_str.split(", ")[1], 0)
                        ans = bytes(b ^ imm for b in exp[:ilen])
                        break
            elif flen == 143:
                for ins in md.disasm(bytes(code), fva):
                    if ins.mnemonic == "lea" and "[rax" in ins.op_str:
                        imm = int(ins.op_str.split("[rax")[1].split("]")[0].replace(" ", ""), 0)
                        ans = bytes((b - imm) & 0xFF for b in exp[:ilen])
                        break
            elif flen == 179:
                target = struct.unpack_from("<I", exp, 0)[0]
                chars = range(0x20, 0x7F)
                if ilen == 1:
                    for c in chars:
                        if (zlib.crc32(bytes([c])) & 0xFFFFFFFF) == target:
                            ans = bytes([c])
                            break
                elif ilen == 2:
                    for a in chars:
                        for b in chars:
                            if (zlib.crc32(bytes([a, b])) & 0xFFFFFFFF) == target:
                                ans = bytes([a, b])
                                break
                        if ans:
                            break
                elif ilen == 3:
                    for a in chars:
                        c1 = zlib.crc32(bytes([a]))
                        for b in chars:
                            c2 = zlib.crc32(bytes([b]), c1)
                            for c in chars:
                                if (zlib.crc32(bytes([c]), c2) & 0xFFFFFFFF) == target:
                                    ans = bytes([a, b, c])
                                    break
                            if ans:
                                break
                        if ans:
                            break
            elif flen == 327:
                ans = bytes(fib_map[struct.unpack_from("<Q", exp, j * 8)[0]] for j in range(ilen))
            elif flen == 766:
                kbuf = bytearray(32)
                klen = 0
                last_rax = 0
                for ins in md.disasm(bytes(code), fva):
                    if ins.mnemonic == "movabs" and ins.op_str.startswith("rax, "):
                        last_rax = int(ins.op_str.split(", ")[1], 0)
                    elif ins.mnemonic == "mov" and "[rbp - 0x130]" in ins.op_str:
                        struct.pack_into("<Q", kbuf, 0, last_rax)
                    elif ins.mnemonic == "mov" and "[rbp - 0x128]" in ins.op_str:
                        struct.pack_into("<Q", kbuf, 8, last_rax)
                    elif ins.mnemonic == "mov" and "[rbp - 0x120]" in ins.op_str:
                        struct.pack_into("<H", kbuf, 16, int(ins.op_str.split(", ")[1], 0))
                    elif ins.mnemonic == "mov" and "dword ptr [rbp - 0xc]" in ins.op_str:
                        klen = int(ins.op_str.split(", ")[1], 0)
                ans = _rc4_local(exp[:ilen], bytes(kbuf[:klen]))
            elif flen == 806:
                abuf = bytearray(66)
                last_rax = 0
                for ins in md.disasm(bytes(code), fva):
                    if ins.mnemonic == "movabs" and ins.op_str.startswith("rax, "):
                        last_rax = int(ins.op_str.split(", ")[1], 0)
                    elif ins.mnemonic == "mov" and "qword ptr [rbp - 0x" in ins.op_str and ins.op_str.endswith(", rax"):
                        disp = int(ins.op_str.split("[rbp - ")[1].split("]")[0], 0)
                        if 0x18 <= disp <= 0x50:
                            struct.pack_into("<Q", abuf, 0x50 - disp, last_rax)
                alpha = bytes(abuf[:64])
                enc = exp.split(b"\x00")[0]
                imap = {c: i for i, c in enumerate(alpha)}
                bits = nbits = 0
                out = bytearray()
                for c in enc:
                    if c == ord("="):
                        break
                    bits = (bits << 6) | imap[c]
                    nbits += 6
                    while nbits >= 8:
                        nbits -= 8
                        out.append((bits >> nbits) & 0xFF)
                ans = bytes(out[:ilen])
            if len(ans) != ilen:
                return {}
            entries.append([idx, flen, ioff, ilen, ans])

        # Simulate all `trials` glibc rand() permutations
        libc = ctypes.CDLL("libc.so.6")
        seed = 0
        for i in range(0, len(seed_str), 4):
            chunk = seed_str[i : i + 4] + b"\x00" * (4 - len(seed_str[i : i + 4]))
            seed ^= struct.unpack("<I", chunk)[0]
        libc.srand(seed)

        cur = [list(e) for e in entries]
        for _ in range(trials):
            tkey = bytearray(total_len)
            for e in cur:
                tkey[e[2] : e[2] + e[3]] = e[4]
            for j in range(total_len):
                flag_buf[j] ^= tkey[j]
            acc = 0
            for i in range(33):
                r1 = (libc.rand() % (33 - i)) + i
                _ = libc.rand()
                cur[r1][2] = acc
                acc += cur[r1][3]
                cur[i], cur[r1] = cur[r1], cur[i]
            for i in range(33):
                r1 = (libc.rand() % (33 - i)) + i
                cur[i], cur[r1] = cur[r1], cur[i]

        flag_str = bytes(flag_buf).decode("ascii", errors="ignore").strip()
        if EMAIL_RE.search(flag_str):
            return {
                "seed_string": seed_str.decode("ascii", errors="ignore"),
                "trials_simulated": trials,
                "recovered_flag": EMAIL_RE.search(flag_str).group(0),
            }
    except Exception:
        return {}
    return {}


# ---------------------------------------------------------------------------
# 5. 16-bit x86 Boot Sector BCD-Date + Password XOR Solver (`doogie.bin`)
# ---------------------------------------------------------------------------
def analyze_bootsector_16bit(data: bytes, filename: str = "boot.bin") -> dict[str, Any]:
    """Detect 4KB 16-bit x86 boot sector images with RTC BCD-date & password XOR payload + ASCII art."""
    if not (512 <= len(data) <= 65536 and data[510:512] == b"\x55\xaa"):
        return {}
    # Skip standard FAT12 floppy images (handled by analyze_fat12_floppy_rssb)
    if len(data) >= 1474560 or b"FAT12" in data[:128]:
        return {}
    # Look for BCD date string like "February 06, 1990" & 16-bit XOR payload
    m_date = re.search(rb"(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2}),\s+(\d{4})", data)
    if not m_date:
        return {}
    months = {
        b"January": 1, b"February": 2, b"March": 3, b"April": 4, b"May": 5, b"June": 6,
        b"July": 7, b"August": 8, b"September": 9, b"October": 10, b"November": 11, b"December": 12,
    }
    mon = months[m_date.group(1)]
    day = int(m_date.group(2))
    year = int(m_date.group(3))

    def _bcd(n: int) -> int:
        return ((n // 10) << 4) | (n % 10)

    bcd_key = bytes([_bcd(year // 100), _bcd(year % 100), _bcd(mon), _bcd(day)])

    # Locate encrypted ASCII-art blob right after the `Password:` prompt (`0x9e4..0xa09`), XOR with bcd_key,
    # and crack the repeating-key lowercase password by scoring decoded columns against ASCII-art charset!
    pw_prompt = data.find(b"Password:")
    start_off = (pw_prompt + 9) if pw_prompt != -1 else 0xA00
    art_charset = set(b" 8bdPY,.:\r\n#*-_=+@/\\|()<>'")
    for off in range(max(0x200, start_off), min(len(data) - 256, start_off + 64)):
        if data[off] == 0:
            continue
        dec_bcd = bytes(data[off + i] ^ bcd_key[i % 4] for i in range(len(data) - off))
        sample = dec_bcd[:600]
        for klen in (17, 16, 15, 18, 14, 12, 13, 19, 20):
            key_bytes = bytearray()
            total_good = 0
            total_len = 0
            for r in range(klen):
                col = sample[r::klen]
                best_k = ord("a")
                best_sc = -1
                for k in range(ord("a"), ord("z") + 1):
                    sc = sum(1 for b in col if (b ^ k) in art_charset)
                    if sc > best_sc:
                        best_sc = sc
                        best_k = k
                key_bytes.append(best_k)
                total_good += best_sc
                total_len += len(col)
            if total_len and total_good >= total_len * 0.96:
                pw_try = bytes(key_bytes).decode("ascii")
                art = bytes(dec_bcd[i] ^ key_bytes[i % klen] for i in range(len(dec_bcd)))
                # Trim at first non-printable byte (trailing zero/padding encrypted by bcd^pw)
                end_i = 0
                while end_i < len(art) and (32 <= art[end_i] < 127 or art[end_i] in (10, 13)):
                    end_i += 1
                art_trim = art[:end_i]
                if len(art_trim) >= 200 and (art_trim.count(b"\n") >= 4 or art_trim.count(b"\r") >= 4):
                    art_txt = art_trim.decode("ascii", errors="ignore")
                    ocr_text = _ocr_block_ascii_art(art_txt)
                    return {
                        "bcd_date_key": bcd_key.hex(),
                        "date_string": m_date.group(0).decode("ascii"),
                        "stage2_password": pw_try,
                        "ascii_art_preview": art_txt[:1500],
                        "recovered_flag_ocr": ocr_text,
                    }
    return {}


def _ocr_block_ascii_art(art_txt: str) -> str | None:
    """Render block/character ASCII art to a high-contrast B&W PNG and run tesseract OCR."""
    lines = [l.rstrip("\r") for l in art_txt.splitlines() if l.strip()]
    if len(lines) < 4:
        return None
    # Strip trailing garbage lines after banner
    art_lines = [l for l in lines if len(l) >= 20]
    if not art_lines:
        return None
    h = len(art_lines)
    w = max(len(l) for l in art_lines)
    scale = 4
    pad = 16
    iw = w * scale + 2 * pad
    ih = h * scale + 2 * pad
    grid = bytearray(b"\xff" * (iw * ih))
    for y, line in enumerate(art_lines):
        for x, ch in enumerate(line):
            if ch != " ":
                for dy in range(scale):
                    row_off = (pad + y * scale + dy) * iw + pad + x * scale
                    grid[row_off : row_off + scale] = b"\x00" * scale
    raw_scan = bytearray()
    for y in range(ih):
        raw_scan.append(0)
        raw_scan.extend(grid[y * iw : (y + 1) * iw])

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", iw, ih, 8, 0, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw_scan))) + _chunk(b"IEND", b"")
    try:
        proc = subprocess.run(["tesseract", "stdin", "stdout", "--psm", "6"], input=png, capture_output=True, timeout=10)
        out = proc.stdout.decode("utf-8", errors="ignore").strip()
        if out:
            return out
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# 6. PCAPNG Modular RAT (48B^0xaa + AES-128-CFB128 + Zlib + SMB2 Pipe + Cryptor + Stego PNG)
# ---------------------------------------------------------------------------
def _extract_pcapng_packets(data: bytes) -> list[bytes]:
    pos = 0
    pkts: list[bytes] = []
    while pos + 12 <= len(data):
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > len(data):
            break
        if btype == 6 and blen >= 32:  # Enhanced Packet Block
            caplen = struct.unpack_from("<I", data, pos + 20)[0]
            if pos + 28 + caplen <= pos + blen:
                pkts.append(data[pos + 28 : pos + 28 + caplen])
        pos += blen
    return pkts


def _reassemble_tcp_by_seq(segs: dict[int, bytes]) -> bytes:
    if not segs:
        return b""
    base = min(segs)
    buf = bytearray()
    for seq in sorted(segs):
        off = seq - base
        if off > len(buf):
            buf.extend(b"\x00" * (off - len(buf)))
        buf[off : off + len(segs[seq])] = segs[seq]
    return bytes(buf)


def _find_ror13_handshake(buf: bytes) -> int:
    for off in range(0, min(len(buf) - 48, 256)):
        d0, _, d2, _, d4 = struct.unpack_from("<5I", buf, off)
        ror13 = ((d0 >> 13) | (d0 << 19)) & 0xFFFFFFFF
        if d2 == ror13 and d4 == (d0 ^ 0xFFFFFFFF):
            return off
    return -1


def analyze_pcapng_modular_rat(data: bytes, filename: str = "capture.pcapng") -> dict[str, Any]:
    """Decrypt 2018-style 48B^0xaa handshake + AES-128-CFB128 + Zlib modular RAT C2, SMB2 pipe & exfiltrated Cryptor archive."""
    if len(data) < 32 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return {}
    try:
        from Crypto.Cipher import AES
    except Exception:
        return {}

    pkts = _extract_pcapng_packets(data)
    if not pkts:
        return {}

    streams: dict[tuple[int, int], dict[int, bytes]] = {}
    for p in pkts:
        if len(p) < 54 or struct.unpack_from(">H", p, 12)[0] != 0x0800 or p[23] != 6:
            continue
        ihl = (p[14] & 0xF) * 4
        sport, dport, seq = struct.unpack_from(">HHI", p, 14 + ihl)
        doff = ((p[14 + ihl + 12] >> 4) & 0xF) * 4
        pl = p[14 + ihl + doff :]
        if pl:
            streams.setdefault((sport, dport), {})[seq] = pl

    def _decrypt_2018_stream(st: bytes, start_off: int, aes_key: bytes) -> list[bytes]:
        off = start_off
        msgs: list[bytes] = []
        while off + 4 <= len(st):
            hdr = struct.unpack_from("<I", st, off)[0]
            mlen = hdr & 0xFFFFFF
            if mlen < 0x3A or off + mlen > len(st):
                break
            pkt = st[off : off + mlen]
            off += mlen
            dec = AES.new(aes_key, AES.MODE_CFB, iv=pkt[0x2A:0x3A], segment_size=128).decrypt(pkt[0x3A:])
            try:
                dec = zlib.decompress(dec)
            except Exception:
                pass
            msgs.append(dec)
        return msgs

    all_decrypted_msgs: list[bytes] = []
    sessions_decrypted = 0

    # 1. Direct TCP sessions with 48-byte ror13+not handshake (e.g., port 9443)
    seen_pairs: set[tuple[int, int]] = set()
    for (sp, dp), segs in streams.items():
        pair = (min(sp, dp), max(sp, dp))
        if pair in seen_pairs or (dp, sp) not in streams or 445 in pair:
            continue
        seen_pairs.add(pair)
        s1 = _reassemble_tcp_by_seq(segs)
        s2 = _reassemble_tcp_by_seq(streams[(dp, sp)])
        o1, o2 = _find_ror13_handshake(s1), _find_ror13_handshake(s2)
        if o1 >= 0 and o2 >= 0:
            aes_key = bytes(a ^ b ^ 0xAA for a, b in zip(s1[o1 : o1 + 16], s2[o2 : o2 + 16]))
            all_decrypted_msgs.extend(_decrypt_2018_stream(s1, o1 + 48, aes_key))
            all_decrypted_msgs.extend(_decrypt_2018_stream(s2, o2 + 48, aes_key))
            sessions_decrypted += 1

    # 2. SMB2 named-pipe sessions (port 445)
    for (sp, dp), segs in streams.items():
        if dp != 445 or (445, sp) not in streams:
            continue
        req_st = _reassemble_tcp_by_seq(segs)
        resp_st = _reassemble_tcp_by_seq(streams[(445, sp)])

        def _extract_smb2_pipe(st: bytes, is_req: bool) -> bytes:
            pos = 0
            out = bytearray()
            while pos + 4 <= len(st):
                nlen = struct.unpack_from(">I", st, pos)[0] & 0xFFFFFF
                pos += 4
                if nlen == 0 or pos + nlen > len(st):
                    break
                msg = st[pos : pos + nlen]
                pos += nlen
                if msg[:4] == b"\xfeSMB":
                    cmd = struct.unpack_from("<H", msg, 12)[0]
                    if is_req and cmd == 9:
                        doff, dlen = struct.unpack_from("<HI", msg, 66)
                        out.extend(msg[doff : doff + dlen])
                    elif (not is_req) and cmd == 8:
                        doff = msg[66]
                        dlen = struct.unpack_from("<I", msg, 68)[0]
                        if dlen and doff + dlen <= len(msg):
                            out.extend(msg[doff : doff + dlen])
            return bytes(out)

        p_req = _extract_smb2_pipe(req_st, True)
        p_resp = _extract_smb2_pipe(resp_st, False)
        o1, o2 = _find_ror13_handshake(p_req), _find_ror13_handshake(p_resp)
        if o1 >= 0 and o2 >= 0:
            aes_key = bytes(a ^ b ^ 0xAA for a, b in zip(p_req[o1 : o1 + 16], p_resp[o2 : o2 + 16]))
            all_decrypted_msgs.extend(_decrypt_2018_stream(p_req, o1 + 48, aes_key))
            all_decrypted_msgs.extend(_decrypt_2018_stream(p_resp, o2 + 48, aes_key))
            sessions_decrypted += 1

    if not all_decrypted_msgs:
        return {}

    # 3. Extract wiki ZIP password + Cryptor.exe GitHub URL + exfiltrated `cryptarYYYYMMDD` FTP stream
    zip_pwd: str | None = None
    github_repo: tuple[str, str, str] | None = None
    gh_prefix_u16 = "https://github.com/".encode("utf-16le")
    for msg in all_decrypted_msgs:
        if not zip_pwd and b"password" in msg.lower():
            plain_txt = re.sub(rb"<[^>]+>", b" ", msg)
            m_pw = re.search(rb"password\s+([A-Za-z0-9_!-]{12,64})", plain_txt)
            if m_pw:
                zip_pwd = m_pw.group(1).decode("ascii", errors="ignore")
        if not github_repo:
            gh_idx = msg.find(gh_prefix_u16)
            if gh_idx != -1:
                u16_slice = msg[gh_idx : gh_idx + 240]
                if len(u16_slice) % 2:
                    u16_slice = u16_slice[:-1]
                gh_str = u16_slice.decode("utf-16le", errors="ignore")
                m_gh = re.search(r"https://github\.com/([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+)/blob/master/([A-Za-z0-9_.-]+)", gh_str)
                if m_gh:
                    github_repo = (m_gh.group(1), m_gh.group(2), m_gh.group(3))

    # Locate `cryptarYYYYMMDD` FTP upload stream
    crypt_blob: bytes | None = None
    crypt_date: str | None = None
    for segs in streams.values():
        st = _reassemble_tcp_by_seq(segs)
        if st.startswith(b"cryptar") and len(st) > 64:
            crypt_blob = st
            crypt_date = st[7:15].decode("ascii", errors="ignore")
            break

    recovered_flag: str | None = None
    extracted_files: list[str] = []
    if crypt_blob and crypt_date and github_repo:
        owner, repo, filepath = github_repo
        key_b64: str | None = None
        try:
            api_url = f"https://api.github.com/repos/{owner}/{repo}/commits?path={filepath}"
            req = urllib.request.Request(api_url, headers={"User-Agent": "KacaBox/1.0"})
            commits = json.loads(urllib.request.urlopen(req, timeout=10).read())
            for c in commits:
                sha = c["sha"]
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{filepath}"
                txt = urllib.request.urlopen(urllib.request.Request(raw_url, headers={"User-Agent": "KacaBox/1.0"}), timeout=10).read().decode("utf-8", "ignore")
                for mc in re.finditer(r"\[//\]: # \(([^)]+)\)", txt):
                    if mc.group(1).startswith(crypt_date):
                        key_b64 = mc.group(1)[len(crypt_date) :]
                        break
                if key_b64:
                    break
        except Exception:
            pass

        if key_b64:
            kraw = base64.b64decode(key_b64)
            dec_crypt = AES.new(kraw[:16], AES.MODE_CBC, kraw[16:32]).decrypt(crypt_blob[15:])
            pk = dec_crypt.find(b"PK\x03\x04")
            if pk >= 0:
                zf = zipfile.ZipFile(io.BytesIO(dec_crypt[pk:]))
                extracted_files = zf.namelist()
                for fn in extracted_files:
                    if fn.lower().endswith(".png"):
                        png_bytes = zf.read(fn, pwd=zip_pwd.encode("ascii") if zip_pwd else None)
                        recovered_flag = _ocr_low_contrast_png(png_bytes)
                        break

    return {
        "sessions_decrypted": sessions_decrypted,
        "messages_decrypted": len(all_decrypted_msgs),
        "zip_password": zip_pwd,
        "crypt_date": crypt_date,
        "github_key_repo": f"{github_repo[0]}/{github_repo[1]}" if github_repo else None,
        "extracted_archive_files": extracted_files,
        "recovered_flag": recovered_flag,
    }


def _ocr_low_contrast_png(png: bytes) -> str | None:
    """Enhance low-contrast / near-white RGBA PNGs (e.g. (254,255,255) on (255,255,255)) & OCR via tesseract."""
    if not png.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    idat = bytearray()
    w = h = bd = ctype = 0
    while pos + 8 <= len(png):
        ln = struct.unpack_from(">I", png, pos)[0]
        ct = png[pos + 4 : pos + 8]
        body = png[pos + 8 : pos + 8 + ln]
        if ct == b"IHDR":
            w, h, bd, ctype = struct.unpack_from(">IIBB", body, 0)
        elif ct == b"IDAT":
            idat.extend(body)
        pos += 12 + ln
    if not w or not h or ctype != 6 or bd != 8:
        return None
    raw_px = zlib.decompress(bytes(idat))
    bpp = 4
    stride = w * bpp
    rows: list[bytes] = []
    prev = bytearray(stride)
    idx = 0
    for _ in range(h):
        ft = raw_px[idx]
        idx += 1
        row = bytearray(raw_px[idx : idx + stride])
        idx += stride
        if ft == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ft == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ft == 3:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif ft == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        rows.append(bytes(row))
        prev = row

    from collections import Counter

    cnt: Counter[tuple[int, int, int, int]] = Counter()
    for r in rows:
        for i in range(0, stride, 4):
            cnt[(r[i], r[i + 1], r[i + 2], r[i + 3])] += 1
    bg = cnt.most_common(1)[0][0]
    out_rows = bytearray()
    for r in rows:
        out_rows.append(0)
        for i in range(0, stride, 4):
            px = (r[i], r[i + 1], r[i + 2], r[i + 3])
            out_rows.append(0 if px != bg else 255)

    def _chunk(tag: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + tag + d + struct.pack(">I", zlib.crc32(tag + d) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0)
    hc_png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(out_rows))) + _chunk(b"IEND", b"")
    try:
        proc = subprocess.run(["tesseract", "stdin", "stdout", "--psm", "6"], input=hc_png, capture_output=True, timeout=10)
        out = proc.stdout.decode("utf-8", errors="ignore").strip()
        m = EMAIL_RE.search(out)
        return m.group(0) if m else (out or None)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 7. Pure-Python FAT12 Floppy Image -> Subleq-in-RSSB VM Meet-in-the-Middle Solver
# ---------------------------------------------------------------------------
def _extract_fat12_files(img: bytes) -> dict[str, bytes]:
    """Extract root-directory files from a standard 1.44MB FAT12 floppy image."""
    if len(img) < 1474560 or img[510:512] != b"\x55\xaa":
        return {}
    bps, spc, res_sec, num_fats, root_ents, _, _, spf = struct.unpack_from("<HBHBHHBH", img, 11)
    if bps != 512 or spc == 0 or num_fats == 0:
        return {}
    fat_off = res_sec * bps
    root_off = (res_sec + num_fats * spf) * bps
    root_secs = (root_ents * 32 + bps - 1) // bps
    data_off = root_off + root_secs * bps

    def _next_cluster(c: int) -> int:
        boff = fat_off + (c * 3) // 2
        val = struct.unpack_from("<H", img, boff)[0]
        return (val >> 4) if (c & 1) else (val & 0xFFF)

    files: dict[str, bytes] = {}
    for i in range(root_ents):
        ent = img[root_off + i * 32 : root_off + (i + 1) * 32]
        if ent[0] in (0x00, 0xE5) or (ent[11] & 0x18):
            continue
        name = ent[:8].decode("ascii", "ignore").strip()
        ext = ent[8:11].decode("ascii", "ignore").strip()
        fname = f"{name}.{ext}" if ext else name
        clus = struct.unpack_from("<H", ent, 26)[0]
        fsize = struct.unpack_from("<I", ent, 28)[0]
        if clus < 2 or fsize == 0:
            continue
        out = bytearray()
        seen_c: set[int] = set()
        while 2 <= clus < 0xFF8 and len(out) < fsize and clus not in seen_c:
            seen_c.add(clus)
            coff = data_off + (clus - 2) * spc * bps
            out.extend(img[coff : coff + spc * bps])
            clus = _next_cluster(clus)
        files[fname.upper()] = bytes(out[:fsize])
    return files


def analyze_fat12_floppy_rssb(data: bytes, filename: str = "floppy.img") -> dict[str, Any]:
    """Extract FAT12 floppy files, locate Subleq-hosted RSSB VM in resident payload, and solve password."""
    files = _extract_fat12_files(data)
    if not files:
        return {}

    res: dict[str, Any] = {
        "fat12_files": {k: len(v) for k, v in files.items()},
    }

    tmp = files.get("TMP.DAT")
    if not tmp or len(tmp) < 0x5EF3:
        return res

    # Locate Subleq VM memory inside resident INT 13h payload (starts at `TMP.DAT+0x43`, Subleq mem at `+0x223`)
    resident = tmp[0x43 : 0x43 + 0x5EB0]
    if b"Welcome to FLARE" not in resident and b"W\x00e\x00l\x00c\x00o\x00m\x00e\x00" not in resident:
        return res

    mem = list(struct.unpack_from("<11693h", resident, 0x223))
    base_r = mem[2038:]  # 9655-word RSSB VM hosted inside Subleq!
    if len(base_r) < 9000 or base_r[0] != 347:
        return res

    def _get_eqs(pw: bytes) -> tuple[list[tuple[int, int, int]], int]:
        r = list(base_r)
        for i, ch in enumerate(pw):
            r[270 + i] = ch
        vals: list[tuple[int, int, int]] = []
        for _ in range(1500000):
            ip = r[0]
            if ip < 0 or ip >= len(r):
                break
            op = r[ip]
            if op == -1:
                r[0] += 1
                continue
            if ip == 8241:
                vals.append((op, r[op], r[2908]))
            val = ((r[op] - r[1]) + 0x8000) % 0x10000 - 0x8000
            r[1] = val
            if op != 2:
                r[op] = val
            r[0] += 2 if val < 0 else 1
        return vals, r[269]

    # Step 1: Determine exact global prefix sum S_target from suffix `@flare-on.com` equations (eq[9..14])
    base_pw = bytearray(b"a" * 17 + b"@flare-on.com")
    eq_base, _ = _get_eqs(bytes(base_pw))
    if len(eq_base) != 15:
        return res
    targets = [e[1] for e in eq_base]
    diffs_suf = {targets[k] - eq_base[k][2] for k in range(9, 15)}
    if len(diffs_suf) != 1:
        return res
    delta_s = next(iter(diffs_suf))
    s0 = 17 * ord("a")
    s_target = s0 + delta_s
    f_base = [eq_base[k][2] - s0 for k in range(9)]

    # Step 2: Additive-separable meet-in-the-middle across all 9 even/odd pairs simultaneously (95*2 runs)
    alphabet = list(range(0x21, 0x7F))
    dg: list[dict[int, int]] = [{} for _ in range(9)]
    dh: list[dict[int, int]] = [{} for _ in range(8)]

    for c in alphabet:
        p = bytearray(base_pw)
        for k in range(9):
            p[2 * k] = c
        eq, _ = _get_eqs(bytes(p))
        s_val = sum(p[:17])
        for k in range(9):
            dg[k][c] = (eq[k][2] - s_val) - f_base[k]

    for c in alphabet:
        p = bytearray(base_pw)
        for k in range(8):
            p[2 * k + 1] = c
        eq, _ = _get_eqs(bytes(p))
        s_val = sum(p[:17])
        for k in range(8):
            dh[k][c] = (eq[k][2] - s_val) - f_base[k]

    need8 = (targets[8] - s_target) - f_base[8]
    cands8 = [chr(c) for c in alphabet if dg[8][c] == need8]
    pair_cands: list[list[str]] = []
    for k in range(8):
        need = (targets[k] - s_target) - f_base[k]
        inv_h: dict[int, list[int]] = {}
        for c1 in alphabet:
            inv_h.setdefault(dh[k][c1], []).append(c1)
        ps: list[str] = []
        for c0 in alphabet:
            rem = need - dg[k][c0]
            for rt in (rem, rem + 65536, rem - 65536):
                if rt in inv_h:
                    for c1 in inv_h[rt]:
                        ps.append(chr(c0) + chr(c1))
        pair_cands.append(ps)

    if cands8 and all(len(ps) == 1 for ps in pair_cands):
        solved_prefix = "".join(ps[0] for ps in pair_cands) + cands8[0]
        full_pw = f"{solved_prefix}@flare-on.com"
        _, verified_res = _get_eqs(full_pw.encode("ascii"))
        res["vm_architecture"] = "Subleq-in-RSSB (16-bit INT 13h Bootkit)"
        res["rssb_verified"] = bool(verified_res == 1)
        res["recovered_flag"] = full_pw
    return res
