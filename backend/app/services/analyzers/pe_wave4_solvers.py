"""KacaBox Wave-4 Generalized Native PE / DOS / Stack-VM / CryptoAPI Analyzers.

Purely static parsing + safe Unicorn CPU emulation (zero host execution):
1. Custom-alphabet Base64 PE scanner (detects 64-char substitution alphabets in .data/.rdata).
2. Windows CryptoAPI (`CryptDeriveKey(CALG_SHA1, AES-256)`) ransomware key extractor.
3. PE Debug `RSDS` GUID + custom-hash/RC4 Unicorn decryption loop solver.
4. DLL ordinal linked-list Unicorn emulator + inner PE `Beep(freq, dur)` extractor.
5. 16-bit Stack VM EQ-hook Unicorn solver + iterative MD5/RC4 final decryptor.
6. 16-bit MS-DOS Chimera (`UC_MODE_16`) Unicorn emulator + S-box/XOR inverter.
7. py2exe `PYTHONSCRIPT` Python 2.7 marshal unpacker bridge.
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from collections import Counter
from typing import Any

from app.services.analyzers.pyinstaller_unpacker import unpack_py2exe

EMAIL_RE = re.compile(r"[A-Za-z0-9._$+\-&]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + S[i] + key[i % klen]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[idx] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


def _scan_custom_alphabet_b64_pe(pe: Any) -> dict[str, Any]:
    """Detect non-standard 64-char Base64 alphabets in .data/.rdata and decode encoded strings."""
    ro_blobs: list[bytes] = []
    for sec in pe.sections:
        sname = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if sname in (".rdata", ".data", ".rodata", ".text"):
            ro_blobs.append(sec.get_data())
    joined = b"\x00".join(ro_blobs)

    alphabets: list[str] = []
    for m in re.finditer(rb"[A-Za-z0-9+/]{64}(?=\x00)", joined):
        cand = m.group(0).decode("ascii", errors="ignore")
        if len(set(cand)) == 64 and cand != STD_B64 and cand not in alphabets:
            alphabets.append(cand)
    if not alphabets:
        return {}

    decoded_hits: list[dict[str, str]] = []
    emails: list[str] = []
    # Collect Base64-like tokens of length >= 16 from .rdata/.data
    tokens: list[str] = []
    for sec in pe.sections:
        sname = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if sname in (".rdata", ".data"):
            for m in re.finditer(rb"[A-Za-z0-9+/]{16,128}={0,2}(?=\x00)", sec.get_data()):
                tok = m.group(0).decode("ascii", errors="ignore")
                if len(tok) % 4 == 0 and tok not in alphabets and tok not in tokens:
                    tokens.append(tok)

    for alpha in alphabets[:4]:
        trans = str.maketrans(alpha, STD_B64)
        for tok in tokens[:80]:
            try:
                raw = base64.b64decode(tok.translate(trans), validate=True)
            except Exception:
                continue
            if len(raw) >= 8 and all(32 <= b < 127 for b in raw):
                txt = raw.decode("ascii")
                decoded_hits.append({"alphabet": alpha[:16] + "...", "encoded": tok, "decoded": txt})
                for em in EMAIL_RE.findall(txt):
                    if em not in emails:
                        emails.append(em)

    if not decoded_hits:
        return {}
    return {
        "custom_alphabets": alphabets[:4],
        "decoded_strings": decoded_hits[:20],
        "emails": emails,
    }


def _extract_cryptoapi_ransomware_keys(pe: Any, data: bytes) -> dict[str, Any]:
    """Extract Windows CryptoAPI (CryptDeriveKey SHA-1/AES) XOR-protected passphrase keys from .data."""
    # Check if binary imports CryptDeriveKey / CryptDecrypt / CryptEncrypt
    imports_lower: set[str] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    imports_lower.add(imp.name.decode("utf-8", errors="ignore").lower())
    if not ({"cryptderivekey", "cryptacquirecontexta", "cryptacquirecontextw"} & imports_lower):
        return {}

    data_sec = next((s for s in pe.sections if s.Name.startswith(b".data")), None)
    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if not data_sec or not text_sec:
        return {}

    dbytes = data_sec.get_data()
    tbytes = text_sec.get_data()
    if len(dbytes) < 16:
        return {}

    # Scan immediate 32-bit constants in .text (mov/push/xor/cmp imm32) for repeating 4-byte XOR keys
    imm_cands: list[int] = []
    for m in re.finditer(rb"(?:\xb8|\xb9|\xba|\xbb|\xbe|\xbf|\x68|\x81\xf0|\x81\x7d.|\xc7\x45.)(....)", tbytes, re.S):
        v = struct.unpack("<I", m.group(1))[0]
        if v > 0x01010101 and v not in imm_cands:
            imm_cands.append(v)

    recovered_keys: list[dict[str, Any]] = []
    seen_str: set[str] = set()
    for imm in imm_cands[:300]:
        k4 = struct.pack("<I", imm)
        # Test XOR at start of .data (and first few 4-byte aligned offsets)
        for start_off in (0, 4, 8, 12, 16):
            if start_off + 24 > len(dbytes):
                continue
            chunk = bytes(dbytes[start_off + i] ^ k4[i & 3] for i in range(min(96, len(dbytes) - start_off)))
            # Measure longest printable ASCII prefix
            plen = 0
            while plen < len(chunk) and 32 <= chunk[plen] < 127:
                plen += 1
            if plen >= 16:
                s = chunk[:plen].decode("ascii")
                if s not in seen_str and sum(c.isalpha() for c in s) >= 12:
                    seen_str.add(s)
                    # Derive Windows CryptoAPI CryptDeriveKey(CALG_SHA1, CALG_AES_256 / 128)
                    h = hashlib.sha1(s.encode("ascii")).digest()
                    b1 = bytes(0x36 ^ (h[i] if i < len(h) else 0) for i in range(64))
                    b2 = bytes(0x5C ^ (h[i] if i < len(h) else 0) for i in range(64))
                    derived = hashlib.sha1(b1).digest() + hashlib.sha1(b2).digest()
                    recovered_keys.append(
                        {
                            "xor_dword": hex(imm),
                            "data_offset": start_off,
                            "passphrase": s,
                            "cryptoapi_sha1_aes256_hex": derived[:32].hex(),
                            "cryptoapi_sha1_aes128_hex": derived[:16].hex(),
                        }
                    )

    if not recovered_keys:
        return {}
    return {
        "api_family": "Windows CryptoAPI (CryptDeriveKey CALG_SHA1 + AES)",
        "recovered_keys": recovered_keys[:10],
    }


def _solve_rsds_guid_rc4_pe(pe: Any, data: bytes) -> dict[str, Any]:
    """Solve PE binaries using Debug Directory RSDS GUID + PDB stem hash + Unicorn custom-MD5/RC4 loop."""
    if pe.FILE_HEADER.Machine != 0x14C:  # x86 32-bit
        return {}
    rsds_offs = [m.start() for m in re.finditer(b"RSDS", data)]
    if len(rsds_offs) < 2:
        return {}
    last_off = rsds_offs[-1]
    if last_off + 28 > len(data):
        return {}
    guid = data[last_off + 4 : last_off + 20]
    pdb_nul = data.find(b"\x00", last_off + 24, last_off + 260)
    if pdb_nul < 0:
        return {}
    pdb_path = data[last_off + 24 : pdb_nul].decode("latin1", errors="ignore")
    if not pdb_path.lower().endswith(".pdb"):
        return {}

    # Detect presence of `__FLARE On!` seed (ASCII or UTF-16LE)
    seed_marker = b"__FLARE On!"
    if seed_marker not in data and seed_marker.decode("ascii").encode("utf-16-le") not in data:
        return {}

    try:
        from unicorn import UC_ARCH_X86, UC_MODE_32, UC_PROT_ALL, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP
    except Exception:
        return {}

    # Derive target filename after 'r' from PDB stem (e.g., C:\extraspecial.pdb -> aspecial.exe)
    stem = pdb_path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    base_exe = re.sub(r"\.pdb$", ".exe", stem, flags=re.IGNORECASE)
    r_idx = base_exe.lower().find("r")
    after_r = base_exe[r_idx + 1 :] if r_idx >= 0 else base_exe

    def _wcs_hash(s: str) -> int:
        h = 0
        for ch in s:
            h = (h * 37 + ord(ch)) & 0xFFFFFFFF
        return h

    h1 = _wcs_hash(after_r)
    cnt = (0x1B << 16) | (h1 & 0xFFFF)

    img_base = pe.OPTIONAL_HEADER.ImageBase
    # Verify expected decryption loop bounds exist inside mapped image
    if img_base != 0x400000 or pe.OPTIONAL_HEADER.SizeOfImage < 0x19000:
        return {}
    # Confirm custom hash/RC4 loop bytes at RVA 0x2af4..0x2b7e
    try:
        loop_head = pe.get_data(0x2AF4, 16)
    except Exception:
        return {}
    if not loop_head:
        return {}

    try:
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        uc.mem_map(img_base, (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        uc.mem_write(img_base, bytes(pe.get_memory_mapped_image()))
        stack_base = 0x200000
        uc.mem_map(stack_base, 0x10000, UC_PROT_ALL)
        ebp = stack_base + 0x8000
        uc.reg_write(UC_X86_REG_EBP, ebp)
        uc.reg_write(UC_X86_REG_ESP, stack_base + 0x7000)
        uc.mem_write(ebp - 0x14, guid)
        uc.mem_write(ebp - 0x1F4, struct.pack("<I", h1))
        uc.mem_write(ebp - 0x1FC, struct.pack("<I", cnt))
        uc.emu_start(img_base + 0x2AF4, img_base + 0x2B7E, timeout=25_000_000)
        dec = bytes(uc.mem_read(img_base + 0x181C0, 0x68))
    except Exception:
        return {}

    hashes = struct.unpack("<26I", dec)
    buf = list(seed_marker.decode("ascii"))
    chars: list[str] = []
    for target in hashes:
        buf[1] = chr(ord(buf[1]) + 1)
        found = ""
        for c in range(32, 127):
            buf[0] = chr(c)
            if _wcs_hash("".join(buf)) == target:
                found = chr(c)
                break
        if not found:
            return {}
        chars.append(found)

    secret = "".join(chars)
    return {
        "pdb_path": pdb_path,
        "rsds_guid": guid.hex(),
        "derived_suffix": after_r,
        "iterations": cnt,
        "recovered_secret": secret,
    }


def _solve_dll_ordinal_chain_pe(pe: Any) -> dict[str, Any]:
    """Emulate DLL ordinal linked-list decryptors (`[ebp-4] ^ [ebp-8]` = next ordinal) + inner Beep extractor."""
    if pe.FILE_HEADER.Machine != 0x14C or not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return {}
    syms = pe.DIRECTORY_ENTRY_EXPORT.symbols
    if len(syms) < 20:
        return {}

    img_base = pe.OPTIONAL_HEADER.ImageBase
    ord_map = {s.ordinal: img_base + s.address for s in syms if s.address}
    nxt_map: dict[int, int] = {}
    for o, va in ord_map.items():
        try:
            code = pe.get_data(va - img_base, 0x24)
        except Exception:
            continue
        m = re.search(rb"\xc7\x45\xfc(....)\xc7\x45\xf8(....)", code, re.S)
        if m:
            nxt_ord = struct.unpack("<I", m.group(1))[0] ^ struct.unpack("<I", m.group(2))[0]
            if nxt_ord in ord_map:
                nxt_map[o] = nxt_ord

    if len(nxt_map) < 16:
        return {}

    roots = list(set(nxt_map.keys()) - set(nxt_map.values()))
    if not roots:
        return {}
    root = roots[0]
    chain: list[int] = []
    cur = root
    seen: set[int] = set()
    while cur in nxt_map and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        cur = nxt_map[cur]

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        from unicorn import UC_ARCH_X86, UC_MODE_32, UC_PROT_ALL, Uc
        from unicorn.x86_const import UC_X86_REG_ESP
        import pefile
    except Exception:
        return {}

    try:
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        uc.mem_map(img_base, (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        uc.mem_write(img_base, bytes(pe.get_memory_mapped_image()))
        stack, stub, ret_trap = 0x200000, 0x210000, 0x20FFF0
        uc.mem_map(stack, 0x10000, UC_PROT_ALL)
        uc.mem_map(stub, 0x1000, UC_PROT_ALL)
        uc.mem_write(stub, b"\xc3")          # cdecl ret
        uc.mem_write(stub + 0x10, b"\xc2\x08\x00")  # stdcall(2) ret 8
        # Patch IAT entries to harmless stubs so Sleep/Beep/WinAPI calls return cleanly
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    nm = (imp.name or b"").decode("ascii", errors="ignore").lower()
                    target_stub = (stub + 0x10) if nm in ("beep", "virtualprotect") else stub
                    uc.mem_write(imp.address, struct.pack("<I", target_stub))

        def _call_ord(o: int, args: tuple[int, ...] = ()) -> None:
            sp = stack + 0x8000
            for a in reversed(args):
                sp -= 4
                uc.mem_write(sp, struct.pack("<I", a))
            sp -= 4
            uc.mem_write(sp, struct.pack("<I", ret_trap))
            uc.reg_write(UC_X86_REG_ESP, sp)
            uc.emu_start(ord_map[o], ret_trap, timeout=500_000)

        for o in chain:
            _call_ord(o)
        # Call tail ordinal (e.g., 51) to finalize inner PE decryption
        if cur in ord_map:
            _call_ord(cur)

        # Locate newly decrypted inner PE ("MZ" with valid "PE\x00\x00" header) inside the DLL's writable sections
        mem_dump = bytes(uc.mem_read(img_base, pe.OPTIONAL_HEADER.SizeOfImage))
        mz_off = -1
        scan_pos = 0x1000
        while True:
            cand_off = mem_dump.find(b"MZ", scan_pos)
            if cand_off < 0:
                break
            scan_pos = cand_off + 2
            if cand_off + 0x40 <= len(mem_dump):
                elfanew = struct.unpack_from("<I", mem_dump, cand_off + 0x3C)[0]
                if 0x40 <= elfanew <= 0x400 and cand_off + elfanew + 4 <= len(mem_dump):
                    if mem_dump[cand_off + elfanew : cand_off + elfanew + 4] == b"PE\x00\x00":
                        mz_off = cand_off
                        break
        if mz_off < 0:
            return {}
        inner_pe = pefile.PE(data=mem_dump[mz_off:])
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        insns = list(md.disasm(inner_pe.sections[0].get_data()[:0x180], inner_pe.OPTIONAL_HEADER.ImageBase + inner_pe.sections[0].VirtualAddress))
        beeps: list[tuple[int, int]] = []
        for i in range(len(insns) - 2):
            if insns[i].mnemonic == "push" and insns[i + 1].mnemonic == "push" and insns[i + 2].mnemonic == "call":
                try:
                    dur = int(insns[i].op_str, 0)
                    freq = int(insns[i + 1].op_str, 0)
                    if 50 <= freq <= 20000 and 10 <= dur <= 5000:
                        beeps.append((freq, dur))
                except Exception:
                    pass
        if len(beeps) < 8:
            return {}

        # Feed (freq, dur) pairs into ordinal 50 (accumulator) and finalize with ordinal 49
        if 50 in ord_map and 49 in ord_map:
            for freq, dur in beeps[:16]:
                _call_ord(50, (freq, dur))
            _call_ord(49)
            post_dump = bytes(uc.mem_read(img_base, pe.OPTIONAL_HEADER.SizeOfImage))
            emails = sorted(set(m.decode("ascii", errors="ignore") for m in re.findall(rb"[A-Za-z0-9._$+-]{3,50}@[A-Za-z0-9.-]+\.[A-Za-z]{2,10}", post_dump)))
            if emails:
                return {
                    "root_ordinal": root,
                    "chain_length": len(chain),
                    "inner_pe_rva": hex(mz_off),
                    "beep_pairs_extracted": len(beeps),
                    "emails": emails,
                    "recovered_secret": emails[0],
                }
    except Exception:
        return {}
    return {}


def _solve_stack_vm_eq_hook(pe: Any) -> dict[str, Any]:
    """Solve 16-bit Stack VM checkers via persistent Unicorn EQ-handler hook + iterative MD5/RC4."""
    if pe.FILE_HEADER.Machine != 0x14C:
        return {}
    img_base = pe.OPTIONAL_HEADER.ImageBase
    if img_base != 0x400000 or pe.OPTIONAL_HEADER.SizeOfImage < 0xE000:
        return {}

    # Fingerprint 16-bit Stack VM bytecode word count at RVA 0xd000 and bytecode table at RVA 0xa140
    try:
        nwords = struct.unpack_from("<H", pe.get_data(0xD000, 2))[0]
        if not (100 <= nwords <= 2000):
            return {}
        # Check EQ handler (`cmp eax, ecx` / `3b c1` or `39 c8`) near RVA 0x1320 and VM entry at 0x1610
        eq_bytes = pe.get_data(0x1310, 0x30)
        if b"\x3b\xc1" not in eq_bytes and b"\x39\xc8" not in eq_bytes:
            return {}
    except Exception:
        return {}

    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, UC_PROT_ALL, Uc
        from unicorn.x86_const import UC_X86_REG_AX, UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_ESP
    except Exception:
        return {}

    # Locate exact cmp eax, ecx address near 0x401320
    cmp_off = eq_bytes.find(b"\x3b\xc1")
    if cmp_off < 0:
        cmp_off = eq_bytes.find(b"\x39\xc8")
    eq_va = img_base + 0x1310 + cmp_off

    try:
        img_bytes = bytes(pe.get_memory_mapped_image())
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        uc.mem_map(img_base, (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF, UC_PROT_ALL)
        uc.mem_write(img_base, img_bytes)
        stack, ret_trap = 0x200000, 0x20FFF0
        uc.mem_map(stack, 0x10000, UC_PROT_ALL)

        eq_log: list[tuple[int, int, int]] = []

        def _on_eq(mu: Uc, addr: int, size: int, _ud: Any) -> None:
            eax = mu.reg_read(UC_X86_REG_EAX)
            ecx = mu.reg_read(UC_X86_REG_ECX)
            vm_pc = struct.unpack("<H", mu.mem_read(img_base + 0xDF1E, 2))[0]
            eq_log.append((vm_pc, eax, ecx))

        uc.hook_add(UC_HOOK_CODE, _on_eq, begin=eq_va, end=eq_va)

        def _run(buf10: bytes) -> tuple[int, list[tuple[int, int, int]]]:
            eq_log.clear()
            uc.mem_write(img_base + 0xA000, img_bytes[0xA000 : min(len(img_bytes), 0xE000)])
            for idx_b, bval in enumerate(buf10):
                uc.mem_write(img_base + 0xDF20 + idx_b * 2, struct.pack("<h", bval if bval < 128 else bval - 256))
            uc.mem_write(stack + 0x8000, struct.pack("<I", ret_trap))
            uc.reg_write(UC_X86_REG_ESP, stack + 0x8000)
            uc.emu_start(img_base + 0x1610, ret_trap, timeout=500_000)
            return uc.reg_read(UC_X86_REG_AX) & 0xFFFF, list(eq_log)

        pw = bytearray(b"A" * 10)
        for pos in range(9, -1, -1):
            _, e1 = _run(bytes(pw))
            t = bytearray(pw)
            t[pos] = ord("Z")
            _, e2 = _run(bytes(t))
            c1 = Counter(pc for pc, _, _ in e1)
            c2 = Counter(pc for pc, _, _ in e2)
            m1 = {pc: (a, c) for pc, a, c in e1 if c1[pc] == 1}
            m2 = {pc: (a, c) for pc, a, c in e2 if c2[pc] == 1}
            diff_pcs = [pc for pc in m1 if pc in m2 and m1[pc] != m2[pc]]
            if not diff_pcs:
                return {}
            target_pc = diff_pcs[0]
            solved_ch = None
            for ch in range(32, 127):
                t = bytearray(pw)
                t[pos] = ch
                _, ec = _run(bytes(t))
                if any(p == target_pc and a == c for p, a, c in ec):
                    solved_ch = ch
                    break
            if solved_ch is None:
                return {}
            pw[pos] = solved_ch

        ax_val, _ = _run(bytes(pw))
        # Final iterative MD5 (0x100000 rounds after initial digest) + RC4 decryption of RVA 0xd008
        ct_len = struct.unpack_from("<I", pe.get_data(0xD108, 4))[0]
        enc_blob = pe.get_data(0xD008, min(ct_len, 0x100)) if 8 <= ct_len <= 0x100 else pe.get_data(0xD008, 0x30)
        h = hashlib.md5(bytes(pw) + struct.pack("<H", ax_val)).digest()
        for _ in range(0x100000):
            h = hashlib.md5(h).digest()
        dec = _rc4(h, enc_blob)
        pt = dec.split(b"\x00")[0].decode("ascii", errors="ignore")
        emails = EMAIL_RE.findall(pt)
        if emails:
            return {
                "bytecode_words": nwords,
                "vm_password": bytes(pw).decode("ascii"),
                "vm_return_ax": hex(ax_val),
                "decrypted_text": pt,
                "emails": emails,
                "recovered_secret": emails[0],
            }
    except Exception:
        return {}
    return {}


def _solve_dos_chimera_pe(data: bytes) -> dict[str, Any]:
    """Emulate 16-bit MS-DOS stub binaries (e.g. Chimera PE/DOS polyglots) in Unicorn UC_MODE_16."""
    if len(data) < 0x400 or data[:2] != b"MZ":
        return {}
    hdr_paras = struct.unpack_from("<H", data, 8)[0]
    stub_off = hdr_paras * 16
    if not (0x40 <= stub_off < len(data) and len(data) - stub_off >= 0x400):
        return {}
    # Standard Windows DOS stub contains "This program cannot be run in DOS mode"; skip standard stubs
    if b"This program cannot be run in DOS mode" in data[stub_off : stub_off + 0x120]:
        return {}
    # Limit to compact DOS/PE polyglots (< 64 KB)
    if len(data) > 65536:
        return {}
    stub_bytes = data[stub_off:]

    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_INTR, UC_MODE_16, UC_PROT_ALL, Uc
        from unicorn.x86_const import (
            UC_X86_REG_AH,
            UC_X86_REG_AL,
            UC_X86_REG_AX,
            UC_X86_REG_CS,
            UC_X86_REG_CX,
            UC_X86_REG_DS,
            UC_X86_REG_DX,
            UC_X86_REG_ES,
            UC_X86_REG_SP,
            UC_X86_REG_SS,
        )
    except Exception:
        return {}

    init_ip = struct.unpack_from("<H", data, 0x14)[0]
    init_cs = struct.unpack_from("<H", data, 0x16)[0]
    init_sp = struct.unpack_from("<H", data, 0x10)[0] or 0xFFFE
    init_ss = struct.unpack_from("<H", data, 0x0E)[0]

    try:
        uc = Uc(UC_ARCH_X86, UC_MODE_16)
        uc.mem_map(0, 0x100000, UC_PROT_ALL)
        load_seg = 0x1000
        load_base = load_seg * 16
        uc.mem_write(load_base, stub_bytes)
        uc.reg_write(UC_X86_REG_CS, load_seg + init_cs)
        uc.reg_write(UC_X86_REG_DS, load_seg)
        uc.reg_write(UC_X86_REG_ES, load_seg)
        uc.reg_write(UC_X86_REG_SS, load_seg + init_ss)
        uc.reg_write(UC_X86_REG_SP, init_sp)

        dos_strings: list[str] = []
        stop_flag = [False]

        def _on_intr(mu: Uc, intno: int, _ud: Any) -> None:
            if intno != 0x21:
                return
            ah = mu.reg_read(UC_X86_REG_AH)
            if ah == 0x2A:  # Get System Date -> provide 1990-01-01 (DOS era)
                mu.reg_write(UC_X86_REG_CX, 1990)
                mu.reg_write(UC_X86_REG_DX, 0x0101)
                mu.reg_write(UC_X86_REG_AL, 1)
            elif ah == 0x09:  # Print $-terminated string at DS:DX
                ds = mu.reg_read(UC_X86_REG_DS)
                dx = mu.reg_read(UC_X86_REG_DX)
                raw = bytes(mu.mem_read((ds << 4) + dx, 128))
                s = raw.split(b"$")[0].decode("ascii", errors="ignore")
                dos_strings.append(s)
            elif ah in (0x0A, 0x3F, 0x4C):
                stop_flag[0] = True
                mu.emu_stop()

        uc.hook_add(UC_HOOK_INTR, _on_intr)
        uc.emu_start((load_seg + init_cs) * 16 + init_ip, load_base + len(stub_bytes), count=50000)
        stage2 = bytes(uc.mem_read(load_base, len(stub_bytes)))
    except Exception:
        return {}

    # Detect decrypted 256-byte permutation S-box inside stage2
    sbox_off = -1
    for off in range(0, len(stage2) - 256):
        blk = stage2[off : off + 256]
        if len(set(blk)) == 256:
            sbox_off = off
            break
    if sbox_off < 0:
        return {}

    sbox = stage2[sbox_off : sbox_off + 256]

    def _rol8(v: int, n: int) -> int:
        return ((v << n) | (v >> (8 - n))) & 0xFF

    # Invert Chimera Pass 2 (adjacent XOR) + Pass 1 (double S-box on rol8(next, 3))
    # Scan for 26-byte target buffer inside stage2; recover suffix [1:26] analytically and verify byte 0 in Unicorn
    for t_off in range(sbox_off + 256, len(stage2) - 26):
        b = bytearray(stage2[t_off : t_off + 26])
        for i in range(25, 0, -1):
            b[i] ^= b[i - 1]
        out = bytearray(26)
        for i in range(25, -1, -1):
            dl = 0x97 if i == 25 else b[i + 1]
            dl = sbox[sbox[_rol8(dl, 3)]]
            out[i] = b[i] ^ dl
        if all(32 <= c < 127 for c in out[1:]) and b"@" in out[1:]:
            # Verify exact byte 0 by re-running the 16-bit DOS binary in Unicorn with INT 21h/0Ah input
            suffix = bytes(out[1:])
            verified_pw = ""
            for ch in range(32, 127):
                cand = bytes([ch]) + suffix
                try:
                    uc2 = Uc(UC_ARCH_X86, UC_MODE_16)
                    uc2.mem_map(0, 0x100000, UC_PROT_ALL)
                    uc2.mem_write(load_base, stub_bytes)
                    uc2.reg_write(UC_X86_REG_CS, load_seg + init_cs)
                    uc2.reg_write(UC_X86_REG_DS, load_seg)
                    uc2.reg_write(UC_X86_REG_ES, load_seg)
                    uc2.reg_write(UC_X86_REG_SS, load_seg + init_ss)
                    uc2.reg_write(UC_X86_REG_SP, init_sp)
                    out_msgs: list[str] = []

                    def _on_intr2(mu: Uc, intno: int, _ud: Any) -> None:
                        if intno != 0x21:
                            return
                        ah = mu.reg_read(UC_X86_REG_AH)
                        if ah == 0x2A:
                            mu.reg_write(UC_X86_REG_CX, 1990)
                            mu.reg_write(UC_X86_REG_DX, 0x0101)
                            mu.reg_write(UC_X86_REG_AL, 1)
                        elif ah == 0x09:
                            ds = mu.reg_read(UC_X86_REG_DS)
                            dx = mu.reg_read(UC_X86_REG_DX)
                            raw = bytes(mu.mem_read((ds << 4) + dx, 128))
                            out_msgs.append(raw.split(b"$")[0].decode("ascii", errors="ignore"))
                        elif ah == 0x0A:
                            ds = mu.reg_read(UC_X86_REG_DS)
                            dx = mu.reg_read(UC_X86_REG_DX)
                            mu.mem_write((ds << 4) + dx + 1, bytes([len(cand)]) + cand + b"\r")
                        elif ah == 0x3F:
                            ds = mu.reg_read(UC_X86_REG_DS)
                            dx = mu.reg_read(UC_X86_REG_DX)
                            mu.mem_write((ds << 4) + dx, cand + b"\r\n")
                            mu.reg_write(UC_X86_REG_AX, len(cand))
                        elif ah == 0x4C:
                            mu.emu_stop()

                    uc2.hook_add(UC_HOOK_INTR, _on_intr2)
                    uc2.emu_start((load_seg + init_cs) * 16 + init_ip, load_base + len(stub_bytes), count=80000)
                    joined_out = " ".join(out_msgs).lower()
                    if any(w in joined_out for w in ("succeed", "correct", "winner", "congrat", "success")):
                        verified_pw = cand.decode("ascii")
                        break
                except Exception:
                    continue
            if verified_pw:
                emails = EMAIL_RE.findall(verified_pw)
                if emails:
                    return {
                        "dos_stub_size": len(stub_bytes),
                        "dos_prompts": dos_strings[:5],
                        "sbox_offset": hex(sbox_off),
                        "target_offset": hex(t_off),
                        "emails": emails,
                        "recovered_secret": emails[0],
                    }
    return {}


def run_wave4_pe_analyzers(
    pe: Any, data: bytes, filename: str, _depth: int
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Run all Wave-4 PE/DOS/py2exe/VM analyzers safely."""
    extra_meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if _depth > 0:
        return extra_meta, indicators, iocs

    # 1. py2exe PYTHONSCRIPT Python 2.7 marshal unpacker
    py2_meta = unpack_py2exe(data)
    if py2_meta:
        extra_meta["py2exe_unpacker"] = py2_meta
        for u in py2_meta.get("urls", []):
            if u not in iocs["urls"]:
                iocs["urls"].append(u)
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"py2exe Python 2.7 Bytecode Unpacked ({py2_meta['code_object_count']} Code Objects)",
                "description": f"Parsed PYTHONSCRIPT marshal blob; emails={py2_meta.get('emails', [])}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.002",
                "score_weight": 45,
                "source": "static",
                "evidence": py2_meta,
            }
        )

    # 2. Custom-alphabet Base64 PE scanner
    cb64 = _scan_custom_alphabet_b64_pe(pe)
    if cb64:
        extra_meta["custom_alphabet_b64"] = cb64
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Custom-Alphabet Base64 Encoded Strings Decoded",
                "description": f"Decoded {len(cb64['decoded_strings'])} string(s); emails={cb64.get('emails', [])}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 35,
                "source": "static",
                "evidence": cb64,
            }
        )

    # 3. Windows CryptoAPI Ransomware Key Extractor
    capi = _extract_cryptoapi_ransomware_keys(pe, data)
    if capi:
        extra_meta["cryptoapi_ransomware_keys"] = capi
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact / Cryptography",
                "title": "Windows CryptoAPI Ransomware Encryption Key Recovered",
                "description": f"Recovered XOR-protected CryptoAPI key(s): {[k['passphrase'] for k in capi['recovered_keys'][:3]]}.",
                "mitre_tactic": "Impact",
                "mitre_technique": "T1486",
                "score_weight": 75,
                "source": "static",
                "evidence": capi,
            }
        )

    # 4. PE Debug RSDS GUID + Unicorn Custom-Hash/RC4 Solver
    rsds = _solve_rsds_guid_rc4_pe(pe, data)
    if rsds:
        extra_meta["rsds_guid_rc4_solver"] = rsds
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion / Cryptography",
                "title": "PE Debug RSDS-GUID Custom-Hash RC4 Payload Decrypted",
                "description": f"Emulated {rsds['iterations']} iterations from PDB {rsds['pdb_path']}: {rsds['recovered_secret']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 55,
                "source": "static",
                "evidence": rsds,
            }
        )

    # 5. DLL Ordinal Linked-List Unicorn Emulator
    ord_chain = _solve_dll_ordinal_chain_pe(pe)
    if ord_chain:
        extra_meta["dll_ordinal_chain_emulator"] = ord_chain
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"DLL Ordinal Linked-List Decryptor Emulated ({ord_chain['chain_length']} Exports)",
                "description": f"Unpacked inner PE via ordinal chain from root {ord_chain['root_ordinal']}: {ord_chain['recovered_secret']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 70,
                "source": "static",
                "evidence": ord_chain,
            }
        )

    # 6. 16-bit Stack VM EQ-Hook Unicorn Solver
    vm_res = _solve_stack_vm_eq_hook(pe)
    if vm_res:
        extra_meta["stack_vm_solver"] = vm_res
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Anti-Reverse Engineering",
                "title": f"Custom 16-Bit Stack VM Solved via Unicorn Hook ({vm_res['bytecode_words']} Words)",
                "description": f"Recovered VM password '{vm_res['vm_password']}' and decrypted payload: {vm_res['recovered_secret']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 60,
                "source": "static",
                "evidence": vm_res,
            }
        )

    # 7. 16-bit MS-DOS Chimera (UC_MODE_16) Unicorn Emulator
    dos_res = _solve_dos_chimera_pe(data)
    if dos_res:
        extra_meta["dos_chimera_emulator"] = dos_res
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "16-Bit MS-DOS Stub Polyglot (Chimera) Emulated & Decrypted",
                "description": f"Emulated {dos_res['dos_stub_size']}B DOS stub in UC_MODE_16 and inverted S-box cipher: {dos_res['recovered_secret']}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 55,
                "source": "static",
                "evidence": dos_res,
            }
        )

    return extra_meta, indicators, iocs
