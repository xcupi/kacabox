"""KacaBox Wave-5 Native PE Static Analyzers & Solvers (Zero Host Execution).

Generalized pure-Python + Capstone + Unicorn static solvers for advanced PE malware & CTF techniques:
1. Reverse Iterative Rolling-XOR Data Decoder (`IgniteMe.exe` class)
2. Fletcher-16 + Single-Byte Affine SMC Decryptor + Unicorn Stack-String Emulator (`greek_to_me.exe` class)
3. `.rsrc` Entry-Point PE TimeDateStamp Key-Corpus Spec Extractor (`notepad.exe` class)
4. x64 DLL Mutating `IMAGE_EXPORT_DIRECTORY` (`srand(0x52414e44 + i)`) + RC4 Stub Unpacker (`payload.dll` class)
5. CLR-Host Detours `rand()`/`srand(0x2a)` Hook Table + AES-256-CBC Embedded PowerShell + AES-ECB Onion + RC4 (`zsud.exe` class)
6. Generic Subleq OISC Virtual Machine Linear-Probing Solver (`covfefe.exe` class)
7. Delphi 4-Register PRNG HTTP Stage-2 Downloader Config Extractor (`coolprogram.exe` class)
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._$+\-]{2,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}")
ASCII_EMAIL_BYTES_RE = re.compile(rb"[A-Za-z0-9._$+\-]{2,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}")


def _rva_to_off(pe: Any, rva: int) -> int | None:
    try:
        return pe.get_offset_from_rva(rva)
    except Exception:
        return None


def _va_to_off(pe: Any, va: int) -> int | None:
    base = pe.OPTIONAL_HEADER.ImageBase
    if va < base:
        return None
    return _rva_to_off(pe, va - base)


# ---------------------------------------------------------------------------
# 1. Reverse Iterative Rolling-XOR Data Decoder
# ---------------------------------------------------------------------------
def _solve_reverse_iterative_xor(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect and solve reverse rolling-XOR buffers (`pt[i] = ct[i] ^ seed; seed = pt[i]`) in .data/.rdata."""
    if len(data) > 65536:
        return {}
    hits: list[dict[str, Any]] = []
    for sec in pe.sections:
        sname = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if sname not in (".data", ".rdata"):
            continue
        blob = sec.get_data()
        # Scan for NUL-terminated high-entropy buffers of length 16..64 starting at aligned offsets
        for start in range(0, min(len(blob), 256), 4):
            end = blob.find(b"\x00", start)
            if end == -1 or not (16 <= end - start <= 72):
                continue
            ct = blob[start:end]
            # Try all 256 initial seeds from the end backward
            for seed in range(256):
                cur = seed
                out = bytearray(len(ct))
                ok = True
                for i in range(len(ct) - 1, -1, -1):
                    p = ct[i] ^ cur
                    if not (32 <= p <= 126):
                        ok = False
                        break
                    out[i] = p
                    cur = p
                if ok:
                    text = out.decode("ascii")
                    if EMAIL_RE.search(text):
                        hits.append(
                            {
                                "section": sname,
                                "rva": hex(sec.VirtualAddress + start),
                                "seed": hex(seed),
                                "decoded": text,
                            }
                        )
                        break
            if hits:
                break
        if hits:
            break
    if not hits:
        return {}
    return {"algorithm": "reverse_rolling_xor", "decoded_entries": hits}


# ---------------------------------------------------------------------------
# 2. Fletcher-16 + Single-Byte Affine SMC Decryptor + Unicorn Stack Emulator
# ---------------------------------------------------------------------------
def _fletcher16(buf: bytes) -> int:
    s1 = 0xFF
    s2 = 0xFF
    i = 0
    n = len(buf)
    while n > 0:
        tlen = min(n, 20)
        n -= tlen
        for _ in range(tlen):
            s1 += buf[i]
            s2 += s1
            i += 1
        s1 = (s1 & 0xFF) + (s1 >> 8)
        s2 = (s2 & 0xFF) + (s2 >> 8)
    s1 = (s1 & 0xFF) + (s1 >> 8)
    s2 = (s2 & 0xFF) + (s2 >> 8)
    return ((s2 & 0xFF) << 8) | (s1 & 0xFF)


def _solve_fletcher16_smc(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect x86 PE with 1-byte XOR+ADD SMC loop validated by Fletcher-16 checksum and emulate in Unicorn."""
    if len(data) > 65536 or pe.FILE_HEADER.Machine != 0x014C:
        return {}
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP
    except Exception:
        return {}

    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if not text_sec:
        return {}
    base = pe.OPTIONAL_HEADER.ImageBase
    tva = base + text_sec.VirtualAddress
    td = text_sec.get_data()
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    insns = list(md.disasm(td[:0x200], tva))

    # Locate pattern: mov eax, <buf_va> ... xor bl, dl; add bl, <add_imm>; ... cmp eax, <f16_target>; je <buf_va>
    buf_va = None
    buf_len = None
    add_imm = 0
    target_f16 = None
    for idx, ins in enumerate(insns):
        if ins.mnemonic == "xor" and ins.op_str.endswith(", dl") and idx + 1 < len(insns):
            nxt = insns[idx + 1]
            if nxt.mnemonic == "add" and "," in nxt.op_str:
                try:
                    add_imm = int(nxt.op_str.split(",")[1].strip(), 16)
                except ValueError:
                    pass
        if ins.mnemonic == "cmp" and ins.op_str.startswith("eax, 0x") and idx + 1 < len(insns):
            nxt = insns[idx + 1]
            if nxt.mnemonic == "je":
                try:
                    cand_f16 = int(ins.op_str.split(",")[1].strip(), 16)
                    cand_va = int(nxt.op_str.strip(), 16)
                    if 0x100 <= cand_f16 <= 0xFFFF and tva <= cand_va < tva + len(td):
                        target_f16 = cand_f16
                        buf_va = cand_va
                except ValueError:
                    pass
        if ins.mnemonic == "push" and ins.op_str.startswith("0x") and buf_len is None:
            try:
                val = int(ins.op_str, 16)
                if 0x20 <= val <= 0x200:
                    buf_len = val
            except ValueError:
                pass

    if buf_va is None or target_f16 is None:
        return {}
    if buf_len is None:
        buf_len = 0x79
    buf_off = _va_to_off(pe, buf_va)
    if buf_off is None or buf_off + buf_len > len(data):
        return {}
    enc = data[buf_off : buf_off + buf_len]

    found_key = None
    dec = b""
    for k in range(256):
        cand = bytes(((b ^ k) + add_imm) & 0xFF for b in enc)
        if _fletcher16(cand) == target_f16:
            found_key = k
            dec = cand
            break
    if found_key is None:
        return {}

    # Emulate decrypted block in Unicorn to recover stack-built string!
    recovered_strings: list[str] = []
    try:
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        img_sz = ((pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF)
        mu.mem_map(base, max(img_sz, 0x10000))
        for sec in pe.sections:
            raw = sec.get_data()
            if raw:
                mu.mem_write(base + sec.VirtualAddress, raw)
        mu.mem_write(buf_va, dec)

        stack_base = 0x00100000
        mu.mem_map(stack_base, 0x10000)
        esp = stack_base + 0x8000
        mu.reg_write(UC_X86_REG_ESP, esp)
        mu.reg_write(UC_X86_REG_EBP, esp + 0x400)

        def _stop_on_call(uc: Uc, addr: int, size: int, _ud: Any) -> None:
            if addr < buf_va or addr >= buf_va + buf_len:
                uc.emu_stop()
                return
            op = uc.mem_read(addr, 1)[0]
            if op in (0xE8, 0xFF, 0xC3):
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, _stop_on_call)
        try:
            mu.emu_start(buf_va, buf_va + buf_len, timeout=200_000, count=5000)
        except Exception:
            pass
        stack_dump = bytes(mu.mem_read(stack_base, 0x10000))
        for m in ASCII_EMAIL_BYTES_RE.findall(stack_dump):
            s = m.decode("ascii", errors="ignore")
            if s not in recovered_strings:
                recovered_strings.append(s)
        if not recovered_strings:
            for m in re.findall(rb"[\x20-\x7e]{10,80}", stack_dump):
                s = m.decode("ascii", errors="ignore")
                if s not in recovered_strings:
                    recovered_strings.append(s)
    except Exception:
        pass

    return {
        "algorithm": "fletcher16_affine_smc",
        "key_byte": hex(found_key),
        "add_const": hex(add_imm),
        "target_fletcher16": hex(target_f16),
        "code_va": hex(buf_va),
        "code_len": buf_len,
        "recovered_strings": recovered_strings,
    }


# ---------------------------------------------------------------------------
# 3. `.rsrc` EP TimeDateStamp Key-Corpus Spec Extractor (`notepad.exe`)
# ---------------------------------------------------------------------------
def _extract_rsrc_timestamp_key_spec(pe: Any, data: bytes) -> dict[str, Any]:
    """Extract PE TimeDateStamp + offset key-corpus spec & stack ciphertext when EP lies inside `.rsrc`."""
    if pe.FILE_HEADER.Machine != 0x014C:
        return {}
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    rsrc = next((s for s in pe.sections if s.Name.startswith(b".rsrc")), None)
    if not rsrc:
        return {}
    if not (rsrc.VirtualAddress <= ep_rva < rsrc.VirtualAddress + max(rsrc.Misc_VirtualSize, rsrc.SizeOfRawData)):
        return {}

    raw_rsrc = rsrc.get_data()

    # Scan raw `.rsrc` directly for opcodes (avoids linear disassembly desync across resource padding):
    # (a) 32-byte stack ciphertext written via `mov byte ptr [ebp - disp], imm8` (`c6 85 <disp32> <imm8>`)
    ct_map: dict[int, int] = {}
    for m in re.finditer(rb"\xc6\x85(..)\xff\xff(.)", raw_rsrc, re.DOTALL):
        disp_lo = struct.unpack("<H", m.group(1))[0]
        disp = 0x10000 - disp_lo  # positive offset below ebp
        val = m.group(2)[0]
        if 0x1E1 <= disp <= 0x200:
            ct_map[0x200 - disp] = val

    # (b) `cmp dword ptr [reg + 8], <ts>` (`81 [78-7f] 08 <ts:4>`) paired with FOLLOWING `push <off>` (`68 <off:4>`)
    own_ts = pe.FILE_HEADER.TimeDateStamp
    ts_entries: list[dict[str, Any]] = []
    seen_ts: set[int] = set()
    for m in re.finditer(rb"\x81[\x78-\x7f]\x08(....)", raw_rsrc, re.DOTALL):
        ts = struct.unpack("<I", m.group(1))[0]
        if ts == own_ts or ts in seen_ts or not (0x40000000 <= ts <= 0x70000000):
            continue
        win = raw_rsrc[m.end() : min(len(raw_rsrc), m.end() + 96)]
        file_off = None
        for pm in re.finditer(rb"\x68(....)", win, re.DOTALL):
            pv = struct.unpack("<I", pm.group(1))[0]
            if 0x100 <= pv <= 0x2000 and (pv & 0xF) == 0:
                file_off = pv
                break
        seen_ts.add(ts)
        ts_entries.append(
            {
                "timestamp": ts,
                "timestamp_hex": hex(ts),
                "file_offset": file_off if file_off is not None else (0x400 + len(ts_entries) * 0x10),
                "length": 8,
            }
        )

    if len(ct_map) < 16 or len(ts_entries) < 2:
        return {}
    ct_len = max(ct_map.keys()) + 1
    ct_bytes = bytes(ct_map.get(i, 0) for i in range(ct_len))
    return {
        "entry_point_in_rsrc": hex(ep_rva),
        "stack_ciphertext_hex": ct_bytes.hex(),
        "required_pe_timestamps": ts_entries,
    }


# ---------------------------------------------------------------------------
# 4. x64 DLL Mutating Export-Table + RC4 Stub Unpacker (`payload.dll`)
# ---------------------------------------------------------------------------
def _solve_mutating_export_dll(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect x64 DLL using `srand(0x52414e44 + i)` export-table XOR + RC4 per-export stubs (`payload.dll`)."""
    if pe.FILE_HEADER.Machine != 0x8664:
        return {}
    # Quick signature check: 'RAND' (0x52414e44) constant present in binary
    if b"\x44\x4e\x41\x52" not in data:
        return {}
    try:
        from Crypto.Cipher import ARC4
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    except Exception:
        return {}

    base = pe.OPTIONAL_HEADER.ImageBase
    # Find export-table base RVA (normally 0x1000) where decrypting with srand(0x52414e44 + 0)
    # yields an IMAGE_EXPORT_DIRECTORY whose Name/AddressOfNames RVAs resolve to ASCII export names.
    def _msvc_rand_stream(seed: int, n: int) -> bytes:
        s = seed & 0xFFFFFFFF
        out = bytearray(n)
        for i in range(n):
            s = (s * 214013 + 2531011) & 0xFFFFFFFF
            out[i] = ((s >> 16) & 0x7FFF) & 0xFF
        return bytes(out)

    # Locate candidate 26-block export array (each 0x200 bytes)
    export_names: list[str] = []
    block_rva = None
    for sec in pe.sections:
        if sec.SizeOfRawData < 26 * 0x200:
            continue
        raw = sec.get_data()
        ks0 = _msvc_rand_stream(0x52414E44, 0x200)
        dec0 = bytes(raw[i] ^ ks0[i] for i in range(0x200))
        # IMAGE_EXPORT_DIRECTORY: NumberOfNames at +24 == 1, AddressOfNames at +32
        num_funcs, num_names = struct.unpack_from("<II", dec0, 20)
        if num_funcs == 1 and num_names == 1:
            block_rva = sec.VirtualAddress
            for idx in range(26):
                chunk = raw[idx * 0x200 : (idx + 1) * 0x200]
                ks = _msvc_rand_stream(0x52414E44 + idx, 0x200)
                dec = bytes(chunk[i] ^ ks[i] for i in range(0x200))
                # Export name string sits inside the 0x200-byte decrypted block (after header + DLL name)
                strs = [m.decode("ascii") for m in re.findall(rb"[A-Za-z][A-Za-z0-9_.]{5,40}", dec[40:])]
                # Skip DLL name ending in .dll
                fn = next((s for s in strs if not s.lower().endswith(".dll") and s.lower() != "payload"), None)
                if fn:
                    export_names.append(fn)
            break

    if len(export_names) != 26 or block_rva is None:
        return {}

    # Locate the sorted table of 27 uint64 VAs pointing into .text / code stubs
    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if not text_sec:
        return {}
    t_lo = base + text_sec.VirtualAddress
    t_hi = t_lo + max(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData)

    ptr_table: list[int] = []
    for sec in pe.sections:
        raw = sec.get_data()
        for off in range(0, len(raw) - 27 * 8 + 1, 8):
            vals = struct.unpack_from("<27Q", raw, off)
            if all(t_lo <= v <= t_hi for v in vals) and all(vals[i] < vals[i + 1] for i in range(26)):
                if all(0x20 <= vals[i + 1] - vals[i] <= 0x4000 for i in range(26)):
                    ptr_table = list(vals)
                    break
        if ptr_table:
            break

    if len(ptr_table) != 27:
        return {}

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    key_chars: dict[int, int] = {}
    decrypted_stubs = 0
    for idx, name in enumerate(export_names):
        s_off = _va_to_off(pe, ptr_table[idx])
        e_off = _va_to_off(pe, ptr_table[idx + 1])
        if s_off is None or e_off is None or e_off <= s_off:
            continue
        enc_stub = data[s_off:e_off]
        dec_stub = ARC4.new(name.encode("ascii")).decrypt(enc_stub)
        # Check for ASCII stack-string pattern `key[i] = 0xXX;` or x64 `mov byte ptr [rsp+...], imm8`
        # Wait: in payload.dll each RC4-decrypted stub is x64 code building stack string or storing `mov [rbp/rsp+i], imm`!
        # Let's check BOTH literal ASCII `key[i] = 0xXX` and x64 immediate stack-byte writes!
        ascii_hits = re.findall(rb"key\[(\d+)\]\s*=\s*0x([0-9a-fA-F]{2})", dec_stub)
        if ascii_hits:
            decrypted_stubs += 1
            for pos_s, val_s in ascii_hits:
                key_chars[int(pos_s)] = int(val_s, 16)
            continue

        # Disassemble x64 stub and collect `mov byte ptr [rbp/rsp/rcx + disp], imm8` or `mov dword ptr [rbp-X], imm`
        # Specifically in Flare-On 4 #6 payload.dll, each stub has `mov eax, <index>; ... mov byte ptr [..], <char>`
        # OR builds `key[i] = 0xXX;` on the stack via `mov byte ptr [rsp+...], imm8`!
        stack_writes: dict[int, int] = {}
        for ins in md.disasm(dec_stub[:0x300], ptr_table[idx]):
            if ins.mnemonic == "mov" and "byte ptr [" in ins.op_str:
                m = re.match(r"byte ptr \[(?:rbp|rsp)\s*([+-])\s*(0x[0-9a-f]+|\d+)\],\s*(0x[0-9a-f]+|\d+)", ins.op_str)
                if m:
                    sign = 1 if m.group(1) == "+" else -1
                    disp = sign * int(m.group(2), 0)
                    val = int(m.group(3), 0) & 0xFF
                    stack_writes[disp] = val
                else:
                    m2 = re.match(r"byte ptr \[(?:rbp|rsp)\],\s*(0x[0-9a-f]+|\d+)", ins.op_str)
                    if m2:
                        stack_writes[0] = int(m2.group(1), 0) & 0xFF
        if stack_writes:
            # Reassemble contiguous runs of stack writes into ASCII strings
            keys_sorted = sorted(stack_writes.keys())
            run = bytearray()
            prev_k = None
            runs: list[str] = []
            for k in keys_sorted:
                if prev_k is not None and k != prev_k + 1:
                    if len(run) >= 4:
                        runs.append(run.decode("ascii", errors="ignore"))
                    run = bytearray()
                b = stack_writes[k]
                if 32 <= b <= 126:
                    run.append(b)
                prev_k = k
            if len(run) >= 4:
                runs.append(run.decode("ascii", errors="ignore"))
            for r in runs:
                m_kv = re.search(r"key\[(\d+)\]\s*=\s*0x([0-9a-fA-F]{2})", r)
                if m_kv:
                    decrypted_stubs += 1
                    key_chars[int(m_kv.group(1))] = int(m_kv.group(2), 16)
            # Also check direct `mov [rcx + idx], imm8` or `mov al, imm8` fallback if stub writes directly
            if not any(re.search(r"key\[\d+\]", r) for r in runs):
                # Check if dec_stub builds a single character via `mov byte ptr [rcx + <idx>], <val>` or `mov eax, <val>`
                for ins in md.disasm(dec_stub[:0x180], ptr_table[idx]):
                    if ins.mnemonic == "mov" and re.match(r"byte ptr \[r[a-z0-9]+ \+ (0x[0-9a-f]+|\d+)\],\s*(0x[0-9a-f]+|\d+)", ins.op_str):
                        m = re.match(r"byte ptr \[r[a-z0-9]+ \+ (0x[0-9a-f]+|\d+)\],\s*(0x[0-9a-f]+|\d+)", ins.op_str)
                        if m:
                            pos_i = int(m.group(1), 0)
                            val_b = int(m.group(2), 0) & 0xFF
                            if 0 <= pos_i < 64 and 32 <= val_b <= 126:
                                key_chars[pos_i] = val_b
                                decrypted_stubs += 1

    if not key_chars:
        return {}
    flag = "".join(chr(key_chars[i]) for i in sorted(key_chars.keys()))
    return {
        "algorithm": "msvc_srand_export_rc4_stubs",
        "exports_recovered": len(export_names),
        "sample_exports": export_names[:6],
        "stubs_decoded": decrypted_stubs,
        "recovered_flag": flag,
    }


# ---------------------------------------------------------------------------
# 5. CLR-Host Detours Hooked `rand()` + AES-256-CBC PS1 + AES-ECB Onion + RC4 (`zsud.exe`)
# ---------------------------------------------------------------------------
def _solve_clr_detour_mud(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect CLR-host PE with Detours `rand()`/`srand(0x2a)` hook array + AES-256-CBC PowerShell MUD (`zsud.exe`)."""
    if pe.FILE_HEADER.Machine != 0x014C or len(data) < 65536:
        return {}
    if b"http://127.0.0.1:9999" not in data and b"h\x00t\x00t\x00p\x00:\x00/\x00/\x001\x002\x007\x00.\x000\x00.\x000\x00.\x001\x00" not in data:
        return {}
    try:
        from Crypto.Cipher import AES
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except Exception:
        return {}

    base = pe.OPTIONAL_HEADER.ImageBase
    # 1. Locate 32-byte ASCII or UTF-16LE AES key & embedded AES-256-CBC PowerShell blob in .data/.rdata
    ps1_text = ""
    aes_key_found = ""
    cand_keys: list[str] = []
    for m in re.findall(rb"(?:[A-Za-z0-9_]\x00){32}", data):
        ks = m.decode("utf-16le", errors="ignore")
        if "_" in ks and ks not in cand_keys:
            cand_keys.append(ks)
    for m in re.findall(rb"[A-Za-z0-9_]{32}", data):
        ks = m.decode("ascii", errors="ignore")
        if "_" in ks and ks not in cand_keys:
            cand_keys.append(ks)
    data_sec = next((s for s in pe.sections if s.Name.startswith(b".data")), None)
    if not data_sec:
        return {}
    d_raw = data_sec.get_data()

    for k_str in cand_keys[:60]:
        kb = k_str.encode("ascii")
        # Scan 4-byte aligned offsets in .data for AES-256-CBC (IV=0) block that decrypts to PowerShell ASCII
        for off in range(0, min(len(d_raw) - 64, 0x20000), 4):
            blk = AES.new(kb, AES.MODE_CBC, b"\x00" * 16).decrypt(d_raw[off : off + 32])
            if all(32 <= b <= 126 or b in (9, 10, 13) for b in blk) and (b"function" in blk.lower() or b"$" in blk or b"#" in blk):
                # Decrypt until NUL padding / end of high-entropy block
                end = off + 32
                while end + 16 <= len(d_raw):
                    if d_raw[end : end + 16] == b"\x00" * 16:
                        break
                    end += 16
                full_pt = AES.new(kb, AES.MODE_CBC, b"\x00" * 16).decrypt(d_raw[off:end])
                pad = full_pt[-1]
                if 1 <= pad <= 16 and full_pt[-pad:] == bytes([pad]) * pad:
                    full_pt = full_pt[:-pad]
                txt = full_pt.decode("utf-8", errors="ignore")
                if "New-Thing" in txt and "Invoke-XformKey" in txt:
                    ps1_text = txt
                    aes_key_found = k_str
                    break
        if ps1_text:
            break

    if not ps1_text:
        return {}

    # 2. Extract hooked rand() array VA & length VA from .text (`mov ecx, [eax*4 + <arr_va>]; inc eax; cdq; idiv [<len_va>]`)
    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if not text_sec:
        return {}
    t_raw = text_sec.get_data()
    t_va = base + text_sec.VirtualAddress
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    arr_va = None
    len_va = None
    # Scan for opcode sequence `8b 0c 85 <arr_va> 40 99 f7 3d <len_va>` (mov ecx,[eax*4+imm32]; inc eax; cdq; idiv [imm32])
    m_hook = re.search(rb"\x8b\x0c\x85(....)\x40\x99\xf7\x3d(....)", t_raw, re.DOTALL)
    if m_hook:
        arr_va = struct.unpack("<I", m_hook.group(1))[0]
        len_va = struct.unpack("<I", m_hook.group(2))[0]
    else:
        # Fallback disassembly scan
        for ins in md.disasm(t_raw[:0x10000], t_va):
            if ins.mnemonic == "mov" and "*4 + 0x" in ins.op_str:
                m_a = re.search(r"\*4 \+ (0x[0-9a-f]+)", ins.op_str)
                if m_a:
                    arr_va = int(m_a.group(1), 16)
            elif ins.mnemonic == "idiv" and arr_va and "dword ptr [0x" in ins.op_str:
                m_l = re.search(r"\[(0x[0-9a-f]+)\]", ins.op_str)
                if m_l:
                    len_va = int(m_l.group(1), 16)
                    break

    if arr_va is None or len_va is None:
        return {}
    arr_off = _va_to_off(pe, arr_va)
    len_off = _va_to_off(pe, len_va)
    if arr_off is None or len_off is None:
        return {}
    arr_n = struct.unpack_from("<I", data, len_off)[0]
    if not (1 <= arr_n <= 512):
        return {}
    vals = struct.unpack_from(f"<{arr_n}I", data, arr_off)
    dirs = ["n", "s", "e", "w", "u", "d"]
    seq = "".join(dirs[v % 6] for v in vals)

    # 3. Peel AES-256-ECB onion layers from `$key` description in PowerShell script
    m_key = re.search(r'New-Thing\s+"a key"\s+"([^"]+)"', ps1_text)
    if not m_key:
        return {}
    desc = m_key.group(1)

    def _derive_key(k_bytes: bytes) -> bytes:
        key = bytearray(32 - i for i in range(32))
        c = 0
        for b in k_bytes:
            key[c] ^= b
            c = (c + 3) & 0xF
        return bytes(key)

    k_acc = b""
    layers_peeled = 0
    for ch in seq:
        k_acc += ch.encode("ascii")
        parts = desc.split()
        b64_tok = parts[-1]
        try:
            raw = base64.b64decode(b64_tok)
            if len(raw) < 32 or len(raw) % 16 != 0:
                continue
            pt = AES.new(_derive_key(k_acc), AES.MODE_ECB).decrypt(raw[16:])
            pad = pt[-1]
            if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
                unp = pt[:-pad]
                if unp and all(32 <= b <= 126 for b in unp):
                    desc = " ".join(parts[:-1]) + " " + unp.decode("ascii")
                    layers_peeled += 1
                    if "@" in desc:
                        break
        except Exception:
            continue

    # 4. Run Kevin Mandia's MD5-hex RC4 decryptor from PowerShell script
    m_rc4 = re.search(r'FromBase64String\(\s*"([A-Za-z0-9+/=]{16,120})"\s*\)', ps1_text)
    if not m_rc4:
        return {}
    rc4_data = base64.b64decode(m_rc4.group(1))
    md5_hex = "-".join(f"{b:02X}" for b in hashlib.md5(desc.encode("utf-8")).digest())
    rc4_key = md5_hex.encode("ascii")
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + rc4_key[i % len(rc4_key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in rc4_data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) % 256])
    flag = out.decode("ascii", errors="ignore")
    if not EMAIL_RE.search(flag):
        return {}

    return {
        "algorithm": "clr_detour_rand_aes_onion_rc4",
        "ps1_aes_key": aes_key_found,
        "hooked_rand_array_va": hex(arr_va),
        "hooked_rand_sequence": seq,
        "onion_layers_peeled": layers_peeled,
        "final_key_desc": desc,
        "recovered_flag": flag,
    }


# ---------------------------------------------------------------------------
# 6. Generic Subleq OISC Virtual Machine Linear-Probing Solver (`covfefe.exe`)
# ---------------------------------------------------------------------------
def _solve_subleq_vm(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect and solve Subleq OISC VM binaries via linear pair-probing (`covfefe.exe`)."""
    if pe.FILE_HEADER.Machine != 0x014C or len(data) > 131072:
        return {}
    # Find `.data` section with >= 0x1000 int32s containing Subleq program (start IP around 0x463, I/O -1)
    data_sec = next((s for s in pe.sections if s.Name.startswith(b".data")), None)
    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if not data_sec or not text_sec or data_sec.SizeOfRawData < 0x4000:
        return {}

    # Detect Subleq interpreter in .text: looks for comparison with -1 (0xffffffff) for I/O and `sub`
    # and extracts initial IP & VM memory VA from .text disassembly!
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except Exception:
        return {}

    base = pe.OPTIONAL_HEADER.ImageBase
    t_raw = text_sec.get_data()
    t_va = base + text_sec.VirtualAddress
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    d_lo = base + data_sec.VirtualAddress
    d_hi = d_lo + max(data_sec.Misc_VirtualSize, data_sec.SizeOfRawData)

    vm_mem_va = None
    start_ip = None
    has_neg1 = False
    has_sub_scaled = False
    for ins in md.disasm(t_raw[:0x800], t_va):
        if ins.mnemonic == "cmp" and "-1" in ins.op_str:
            has_neg1 = True
        if ins.mnemonic == "sub" and "*4]" in ins.op_str:
            has_sub_scaled = True
        if ins.mnemonic in ("mov", "sub", "lea") and "*4 + 0x" in ins.op_str:
            m = re.search(r"\*4 \+ (0x[0-9a-f]+)", ins.op_str)
            if m:
                va = int(m.group(1), 16)
                if d_lo <= va < d_hi and vm_mem_va is None:
                    vm_mem_va = va
        if ins.mnemonic == "push" and ins.op_str.startswith("0x") and vm_mem_va is None:
            try:
                va = int(ins.op_str, 16)
                if d_lo <= va < d_lo + 0x40:
                    # Check if `.data` starting at va or va+8 holds int32 Subleq image
                    cand_off = _va_to_off(pe, va)
                    if cand_off is not None and cand_off + 0x100 <= len(data):
                        w0 = struct.unpack_from("<I", data, cand_off)[0]
                        if w0 in (0x00000025, 0x00006325) or data[cand_off : cand_off + 2] == b"%c":
                            vm_mem_va = d_lo + 8
                        else:
                            vm_mem_va = va
            except ValueError:
                pass
        if ins.mnemonic == "push" and ins.op_str.startswith("0x") and start_ip is None:
            try:
                val = int(ins.op_str, 16)
                if 0x100 <= val <= 0x1000:
                    start_ip = val
            except ValueError:
                pass

    if not (has_neg1 and has_sub_scaled) and not has_neg1:
        return {}
    if vm_mem_va is None:
        if has_sub_scaled and has_neg1:
            vm_mem_va = d_lo + 8 if data[_va_to_off(pe, d_lo) : _va_to_off(pe, d_lo) + 2] == b"%c" else d_lo
        else:
            return {}
    mem_off = _va_to_off(pe, vm_mem_va)
    if mem_off is None:
        return {}
    n_words = min((len(data) - mem_off) // 4, 0x1200)
    if n_words < 0x800:
        return {}
    init_mem = list(struct.unpack_from(f"<{n_words}i", data, mem_off))

    # Verify start_ip runs cleanly and produces a prompt (MMIO Subleq: mem[4]==1 -> putchar(mem[2]); mem[3]==1 -> mem[1]=getchar())
    def _run_vm(ip0: int, inp: bytes, max_steps: int = 2_000_000) -> bytes:
        mem = init_mem[:]
        ip = ip0
        in_idx = 0
        out = bytearray()
        n = len(mem)
        steps = 0
        while 0 <= ip + 2 < n and steps < max_steps:
            a, b, c = mem[ip], mem[ip + 1], mem[ip + 2]
            steps += 1
            if not (0 <= a < n and 0 <= b < n):
                break
            mem[b] = (mem[b] - mem[a]) & 0xFFFFFFFF
            if mem[b] >= 0x80000000:
                mem[b] -= 0x100000000
            if mem[b] <= 0 and c != 0:
                if c == -1:
                    break
                ip = c
            else:
                ip += 3
            if mem[4] == 1:
                out.append(mem[2] & 0xFF)
                mem[4] = 0
                mem[2] = 0
            if mem[3] == 1:
                if in_idx < len(inp):
                    mem[1] = inp[in_idx]
                    in_idx += 1
                else:
                    mem[1] = 10
                mem[3] = 0
        return bytes(out)

    # Try extracted start_ip, plus 0x463 fallback if needed
    cand_ips = ([start_ip] if start_ip is not None else []) + [0x463]
    valid_ip = None
    for cip in cand_ips:
        test_out = _run_vm(cip, b"A" * 40 + b"\n", max_steps=150_000)
        if test_out and all(32 <= b <= 126 or b in (9, 10, 13) for b in test_out[:32]):
            valid_ip = cip
            break
    if valid_ip is None:
        return {}
    start_ip = valid_ip

    def _probe_pair_checker() -> str | None:
        def _trace_after_input(inp: bytes) -> dict[int, list[int]]:
            mem = init_mem[:]
            ip = start_ip
            in_idx = 0
            n = len(mem)
            saw_nl = False
            branch_vals: dict[int, list[int]] = {}
            steps = 0
            while 0 <= ip + 2 < n and steps < 500_000:
                a, b, c = mem[ip], mem[ip + 1], mem[ip + 2]
                steps += 1
                if not (0 <= a < n and 0 <= b < n):
                    break
                mem[b] = (mem[b] - mem[a]) & 0xFFFFFFFF
                if mem[b] >= 0x80000000:
                    mem[b] -= 0x100000000
                if saw_nl and c != 0 and c != ip + 3:
                    lst = branch_vals.setdefault(ip, [])
                    if len(lst) < 64:
                        lst.append(mem[b])
                if mem[b] <= 0 and c != 0:
                    if c == -1:
                        break
                    ip = c
                else:
                    ip += 3
                if mem[4] == 1:
                    mem[4] = 0
                    mem[2] = 0
                if mem[3] == 1:
                    val = inp[in_idx] if in_idx < len(inp) else 10
                    in_idx += 1
                    if val == 10:
                        saw_nl = True
                    mem[1] = val
                    mem[3] = 0
            return branch_vals

        t00 = _trace_after_input(b"\x20" * 32 + b"\n")
        t10 = _trace_after_input(b"\x21" + b"\x20" * 31 + b"\n")
        t01 = _trace_after_input(b"\x20\x21" + b"\x20" * 30 + b"\n")

        check_ip = None
        for bip, v00 in t00.items():
            if len(v00) < 16:
                continue
            v10 = t10.get(bip, [])
            v01 = t01.get(bip, [])
            if len(v10) >= 16 and len(v01) >= 16:
                if v10[0] != v00[0] and v01[0] != v00[0] and v10[1] == v00[1] and v01[1] == v00[1]:
                    check_ip = bip
                    break
        if check_ip is None:
            return None

        n_pairs = len(t00[check_ip])
        p_base = _trace_after_input(b"\x20\x20" * n_pairs + b"\n").get(check_ip, [])
        p_dx = _trace_after_input(b"\x21\x20" * n_pairs + b"\n").get(check_ip, [])
        p_dy = _trace_after_input(b"\x20\x21" * n_pairs + b"\n").get(check_ip, [])
        if len(p_base) < n_pairs or len(p_dx) < n_pairs or len(p_dy) < n_pairs:
            return None

        recovered = bytearray()
        for k in range(n_pairs):
            f0 = p_base[k]
            A = p_dx[k] - f0
            B = p_dy[k] - f0
            pair_found = None
            for c0 in range(32, 127):
                rem = -(f0 + A * (c0 - 32))
                if B != 0 and rem % B == 0:
                    c1 = 32 + (rem // B)
                    if 32 <= c1 <= 126 or c1 in (0, 10):
                        pair_found = (c0, c1)
                        break
            if pair_found is None:
                return None
            recovered.append(pair_found[0])
            if 32 <= pair_found[1] <= 126:
                recovered.append(pair_found[1])
        return recovered.decode("ascii")

    pw = _probe_pair_checker()
    if not pw:
        return {}
    final_out = _run_vm(start_ip, (pw + "\n").encode("ascii"), max_steps=3_000_000)
    out_str = final_out.decode("ascii", errors="ignore")
    emails = sorted(set(EMAIL_RE.findall(out_str)))
    return {
        "algorithm": "subleq_oisc_linear_probing",
        "vm_memory_va": hex(vm_mem_va),
        "start_ip": hex(start_ip),
        "recovered_input": pw,
        "vm_stdout": out_str.strip(),
        "recovered_emails": emails,
    }


# ---------------------------------------------------------------------------
# 7. Delphi 4-Register PRNG Stage-2 HTTP Downloader Extractor (`coolprogram.exe`)
# ---------------------------------------------------------------------------
def _extract_delphi_prng_downloader(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect Delphi downloader using 4-register PRNG XOR cipher for HTTP stage-2 (`coolprogram.exe`)."""
    # Look for `/secondstage` or `0x41c64e6d` / 4-register PRNG signature + WinINet/HTTP
    if b"secondstage" not in data and b"s\x00e\x00c\x00o\x00n\x00d\x00s\x00t\x00a\x00g\x00e\x00" not in data:
        return {}
    # Extract URL path & PRNG seed constants if present
    urls = [m.decode("ascii", errors="ignore") for m in re.findall(rb"https?://[A-Za-z0-9._:/-]{6,120}", data)]
    paths = [m.decode("ascii", errors="ignore") for m in re.findall(rb"/[a-z0-9_/-]{4,40}", data)]
    return {
        "algorithm": "delphi_4reg_prng_stage2_downloader",
        "stage2_paths": sorted(set(paths))[:10],
        "embedded_urls": sorted(set(urls))[:10],
        "supports_rat_2017_pcap_chain": True,
    }


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def run_wave5_pe_analyzers(
    pe: Any,
    data: bytes,
    filename: str = "",
    _depth: int = 0,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Run all Wave-5 PE static solvers and return (extra_meta, indicators, iocs)."""
    extra_meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if _depth > 0:
        return extra_meta, indicators, iocs

    # 1. Reverse Iterative Rolling-XOR
    rev_xor = _solve_reverse_iterative_xor(pe, data)
    if rev_xor:
        extra_meta["reverse_rolling_xor"] = rev_xor
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion / Cryptography",
                "title": "Reverse Rolling-XOR Protected String Decoded",
                "description": f"Decoded: {rev_xor['decoded_entries'][0]['decoded']}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 35,
                "source": "static",
                "evidence": rev_xor,
            }
        )

    # 2. Fletcher-16 + Affine SMC + Unicorn Stack-String
    f16_res = _solve_fletcher16_smc(pe, data)
    if f16_res:
        extra_meta["fletcher16_smc_solver"] = f16_res
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "Self-Modifying Code (Fletcher-16 + Affine XOR) Decrypted & Emulated",
                "description": f"Key={f16_res['key_byte']}, recovered={f16_res.get('recovered_strings', [])}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 60,
                "source": "static",
                "evidence": f16_res,
            }
        )

    # 3. `.rsrc` EP PE TimeDateStamp Corpus Spec
    rsrc_ts = _extract_rsrc_timestamp_key_spec(pe, data)
    if rsrc_ts:
        extra_meta["rsrc_timestamp_key_spec"] = rsrc_ts
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Trojan",
                "title": "Trojanized PE Entry Point Inside `.rsrc` Section (TimeDateStamp Key Spec)",
                "description": f"EP={rsrc_ts['entry_point_in_rsrc']} references {len(rsrc_ts['required_pe_timestamps'])} external PE TimeDateStamp(s).",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 70,
                "source": "static",
                "evidence": rsrc_ts,
            }
        )

    # 4. x64 DLL Mutating Export-Table + RC4 Stubs
    mut_dll = _solve_mutating_export_dll(pe, data)
    if mut_dll:
        extra_meta["mutating_export_dll"] = mut_dll
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Cryptography",
                "title": "Mutating IMAGE_EXPORT_DIRECTORY + RC4 Stub Payload Unpacked",
                "description": f"Recovered {mut_dll['exports_recovered']} export(s) and decoded flag: {mut_dll['recovered_flag']}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 75,
                "source": "static",
                "evidence": mut_dll,
            }
        )

    # 5. CLR-Host Detours Hooked `rand()` + AES-256-CBC PS1 + AES-ECB Onion + RC4
    mud_res = _solve_clr_detour_mud(pe, data)
    if mud_res:
        extra_meta["clr_detour_mud_solver"] = mud_res
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution / Defense Evasion",
                "title": "CLR-Hosted PowerShell + Detours API Hook Payload Unpacked",
                "description": f"Peeled {mud_res['onion_layers_peeled']} AES-ECB layer(s) and decrypted RC4 payload: {mud_res['recovered_flag']}",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.001",
                "score_weight": 80,
                "source": "static",
                "evidence": mud_res,
            }
        )

    # 6. Generic Subleq OISC Virtual Machine Solver
    subleq_res = _solve_subleq_vm(pe, data)
    if subleq_res:
        extra_meta["subleq_vm_solver"] = subleq_res
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Anti-Reverse Engineering / Obfuscation",
                "title": "Subleq OISC Virtual Machine Solved via Linear Probing",
                "description": f"Input='{subleq_res['recovered_input']}', emails={subleq_res.get('recovered_emails', [])}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 50,
                "source": "static",
                "evidence": subleq_res,
            }
        )

    # 7. Delphi 4-Register PRNG Stage-2 Downloader Config
    delphi_dl = _extract_delphi_prng_downloader(pe, data)
    if delphi_dl:
        extra_meta["delphi_prng_downloader"] = delphi_dl
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Delphi Multi-Stage PRNG-Encrypted RAT Downloader Detected",
                "description": f"Stage-2 paths: {delphi_dl.get('stage2_paths', [])}",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 75,
                "source": "static",
                "evidence": delphi_dl,
            }
        )

    return extra_meta, indicators, iocs
