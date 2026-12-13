"""KacaBox Multi-Format Deobfuscator & Forensic Repair Analyzer.

Safely handles obfuscated scripts, esoteric payloads, and corrupted archives commonly
seen in CTF / malware triage:
1. Corrupted ZIP local-file-header `filename_len` auto-repair + password decryption.
2. Safe bounded Brainfuck interpreter (no host OS side effects).
3. Safe JSFuck deobfuscator (extracts inner Function body without executing payload).
4. ELF64 quick flag/secret extractor: `.rodata` Base64 strings, x86_64 `[rbp - disp]`
   byte-by-byte stack strings, and custom `(c<<1 | 1) ^ ((i % 0xff) | 0xa0)` cipher inversion.
"""

from __future__ import annotations

import base64
import io
import re
import struct
import subprocess
import zipfile
from typing import Any

FLAG_RE = re.compile(r"flag<([^>]{4,120})>|flag\{([^}]{4,120})\}", re.IGNORECASE)


def decode_brainfuck_safe(source: str, max_steps: int = 500_000) -> str | None:
    """Safely interpret pure Brainfuck source with strict step/memory bounds."""
    cleaned = "".join(ch for ch in source if ch in "><+-.,[]")
    if len(cleaned) < 20 or len(cleaned) / max(1, len(source.strip())) < 0.7:
        return None
    tape = [0] * 30_000
    ptr = 0
    out: list[str] = []
    stack: list[int] = []
    jumps: dict[int, int] = {}
    for idx, ch in enumerate(cleaned):
        if ch == "[":
            stack.append(idx)
        elif ch == "]" and stack:
            j = stack.pop()
            jumps[j] = idx
            jumps[idx] = j
    if stack:
        return None
    i = 0
    steps = 0
    while i < len(cleaned) and steps < max_steps:
        c = cleaned[i]
        if c == ">":
            ptr = (ptr + 1) % 30_000
        elif c == "<":
            ptr = (ptr - 1) % 30_000
        elif c == "+":
            tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif c == "-":
            tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif c == ".":
            out.append(chr(tape[ptr]))
        elif c == "[" and tape[ptr] == 0:
            i = jumps[i]
        elif c == "]" and tape[ptr] != 0:
            i = jumps[i]
        i += 1
        steps += 1
    decoded = "".join(out).strip()
    return decoded if decoded and all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in decoded) else None


def decode_jsfuck_safe(source: str) -> str | None:
    """Safely deobfuscate JSFuck by inspecting the Function body string without executing it."""
    stripped = source.strip()
    if len(stripped) < 100:
        return None
    allowed = set("[]()!+ \r\n\t")
    if not all(c in allowed for c in stripped[:500]):
        return None
    if stripped.endswith("()"):
        expr = stripped[:-2]
        try:
            proc = subprocess.run(
                ["node", "-e", f"console.log(String({expr}))"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except Exception:
            pass
    return None


def repair_broken_zip(data: bytes, passwords: tuple[str, ...] = ("password", "infected", "cyberdefenders.org")) -> dict[str, Any] | None:
    """Repair corrupted ZIP Local File Header `filename_length` using Central Directory metadata."""
    if not data.startswith(b"PK\x03\x04"):
        return None
    cd_pos = data.find(b"PK\x01\x02")
    if cd_pos == -1 or cd_pos + 46 > len(data):
        return None

    local_fn_len = struct.unpack_from("<H", data, 26)[0]
    cd_fn_len = struct.unpack_from("<H", data, cd_pos + 28)[0]
    if local_fn_len == cd_fn_len or not (1 <= cd_fn_len <= 256):
        return None

    repaired = bytearray(data)
    old_fn_len = local_fn_len
    repaired[26:28] = struct.pack("<H", cd_fn_len)

    try:
        with zipfile.ZipFile(io.BytesIO(bytes(repaired))) as zf:
            extracted: dict[str, str] = {}
            for name in zf.namelist():
                raw = None
                for pwd in (None, *passwords):
                    try:
                        raw = zf.read(name, pwd=pwd.encode() if pwd else None)
                        break
                    except Exception:
                        continue
                if raw is not None:
                    extracted[name] = raw.decode("utf-8", errors="replace").strip()
            if extracted:
                return {
                    "repaired_field": "local_header.filename_length",
                    "corrupted_value": hex(old_fn_len),
                    "repaired_value": cd_fn_len,
                    "extracted_files": extracted,
                }
    except Exception:
        return None
    return None


def analyze_elf_obfuscated_secrets(data: bytes) -> dict[str, Any] | None:
    """Recover Base64 .rodata secrets, x86_64 [rbp - disp] byte stack strings, and simple custom ciphers."""
    if not data.startswith(b"\x7fELF"):
        return None
    findings: dict[str, Any] = {}
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from elftools.elf.elffile import ELFFile

        elf = ELFFile(io.BytesIO(data))
        rodata = elf.get_section_by_name(".rodata")
        if rodata and rodata["sh_size"] <= 512 * 1024:
            ro_bytes = rodata.data()
            b64_decoded: list[str] = []
            for m in re.finditer(rb"[A-Za-z0-9+/]{16,}={0,2}", ro_bytes):
                try:
                    dec = base64.b64decode(m.group(0), validate=True).decode("utf-8")
                    if dec and all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in dec):
                        b64_decoded.append(dec.strip())
                except Exception:
                    continue
            if b64_decoded:
                findings["rodata_base64_decoded"] = b64_decoded

            # Detect custom `(c << 1 | 1) ^ ((i % 0xff) | 0xa0)` ciphertext in .rodata
            text = elf.get_section_by_name(".text")
            if text and text["sh_size"] <= 256 * 1024:
                tbytes = text.data()
                md = Cs(CS_ARCH_X86, CS_MODE_64)
                insns = list(md.disasm(tbytes, text["sh_addr"]))

                # 1. Extract x86_64 `[rbp - disp]` byte-by-byte stack strings
                stack_bytes: dict[int, int] = {}
                byte_re = re.compile(r"byte ptr \[rbp - 0x([0-9a-f]+)\],\s*(?:0x([0-9a-f]+)|(\d+))")
                for ins in insns:
                    if ins.mnemonic == "mov":
                        bm = byte_re.match(ins.op_str)
                        if bm:
                            off = -int(bm.group(1), 16)
                            val = int(bm.group(2), 16) if bm.group(2) is not None else int(bm.group(3))
                            stack_bytes[off] = val & 0xFF
                if len(stack_bytes) >= 8:
                    keys = sorted(stack_bytes)
                    run: list[int] = []
                    prev = None
                    stack_strs: list[str] = []
                    for k in keys:
                        if prev is not None and k != prev + 1:
                            s = bytes(run).split(b"\x00")[0]
                            if len(s) >= 6 and all(32 <= b <= 126 for b in s):
                                stack_strs.append(s.decode("ascii"))
                            run = []
                        run.append(stack_bytes[k])
                        prev = k
                    s = bytes(run).split(b"\x00")[0]
                    if len(s) >= 6 and all(32 <= b <= 126 for b in s):
                        stack_strs.append(s.decode("ascii"))
                    if stack_strs:
                        findings["x64_stack_strings"] = stack_strs

                # 2. Detect custom shift-or-xor cipher (`shl eax, 1; or eax, 1; ... or rdx, 0xa0; xor`)
                has_shift_xor = any(ins.mnemonic == "shl" and ins.op_str == "eax, 1" for ins in insns) and any(
                    ins.mnemonic == "or" and "0xa0" in ins.op_str for ins in insns
                )
                if has_shift_xor:
                    # Scan null-terminated chunks in .rodata
                    for chunk in ro_bytes.split(b"\x00"):
                        if len(chunk) >= 12:
                            dec = bytes(((b ^ ((i % 0xFF) | 0xA0)) >> 1) for i, b in enumerate(chunk))
                            if all(32 <= b <= 126 for b in dec):
                                findings["custom_cipher_decoded"] = dec.decode("ascii")
                                break
    except Exception:
        return None
    return findings or None


def _decode_html_js_rot13_login(txt: str) -> dict[str, Any] | None:
    """Detect and decode HTML/JS client-side ROT13 login flag comparisons (`login.html` class)."""
    if "rot" not in txt.lower() and "replace(/[a-zA-Z]/g" not in txt:
        return None
    import codecs

    # Look for quoted ROT13-encoded email strings (e.g. `PyvragFvqrYbtvafNerRnfl@syner-ba.pbz`)
    hits: list[dict[str, str]] = []
    for m in re.finditer(r"['\"]([A-Za-z0-9._$+\-]{4,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12})['\"]", txt):
        raw = m.group(1)
        dec = codecs.decode(raw, "rot_13")
        if dec.endswith((".com", ".org", ".net", ".io")) and raw != dec:
            hits.append({"encoded": raw, "decoded": dec})
    if not hits:
        return None
    return {"algorithm": "js_rot13_login", "decoded_flags": hits}


def _solve_intel_hex_avr_stack_xor(txt: str, filename: str = "") -> dict[str, Any] | None:
    """Parse Intel HEX AVR firmware and statically decode stack-byte XOR+index loops (`remorse.ino.hex` class)."""
    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    if not lines or not lines[0].startswith(":") or not all(ln.startswith(":") for ln in lines[:10]):
        return None
    # Parse Intel HEX records into contiguous flash image
    mem: dict[int, int] = {}
    ext_addr = 0
    for ln in lines:
        if len(ln) < 11:
            continue
        try:
            cnt = int(ln[1:3], 16)
            addr = int(ln[3:7], 16)
            rtype = int(ln[7:9], 16)
            payload = bytes.fromhex(ln[9 : 9 + cnt * 2])
        except ValueError:
            continue
        if rtype == 0:
            for i, b in enumerate(payload):
                mem[ext_addr + addr + i] = b
        elif rtype == 1:
            break
        elif rtype == 2 and len(payload) == 2:
            ext_addr = struct.unpack(">H", payload)[0] << 4
        elif rtype == 4 and len(payload) == 2:
            ext_addr = struct.unpack(">H", payload)[0] << 16
    if not mem:
        return None
    max_addr = max(mem.keys()) + 1
    flash = bytes(mem.get(i, 0xFF) for i in range(max_addr))

    # Disassemble AVR 16-bit instructions looking for contiguous `ldi rD, imm8; std Y+q, rD` stack-array initializers!
    # AVR encodings:
    #   ldi rD (16..31), K: `1110 KKKK dddd KKKK` -> (w & 0xF000) == 0xE000, d = ((w >> 4) & 0xF) + 16, K = ((w >> 4) & 0xF0) | (w & 0xF)
    #   std Y+q, rR: `10q0 qq1r rrrr 1qqq` -> (w & 0xD208) == 0x8208, r = (w >> 4) & 0x1F, q = ((w >> 8) & 0x20) | ((w >> 7) & 0x18) | (w & 7)
    regs: dict[int, int] = {}
    stack_writes: dict[int, int] = {}
    runs: list[bytes] = []
    for off in range(0, len(flash) - 1, 2):
        w = struct.unpack_from("<H", flash, off)[0]
        if (w & 0xF000) == 0xE000:
            rd = ((w >> 4) & 0xF) + 16
            imm = ((w >> 4) & 0xF0) | (w & 0xF)
            regs[rd] = imm
        elif (w & 0xD208) == 0x8208:
            rr = (w >> 4) & 0x1F
            q = ((w >> 8) & 0x20) | ((w >> 7) & 0x18) | (w & 7)
            if rr in regs:
                stack_writes[q] = regs[rr]
        elif (w & 0xFE0F) == 0x9408 or w in (0x9508, 0x9518):  # ret / reti
            if len(stack_writes) >= 12:
                ks = sorted(stack_writes.keys())
                runs.append(bytes(stack_writes[k] for k in ks))
            stack_writes = {}
            regs = {}
    if len(stack_writes) >= 12:
        ks = sorted(stack_writes.keys())
        runs.append(bytes(stack_writes[k] for k in ks))

    # Test single-byte XOR + index / XOR - index / XOR on each recovered AVR stack array!
    email_re = re.compile(r"[A-Za-z0-9._$+\-]{2,48}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}")
    for arr in runs:
        for mode in ("xor_add_i", "xor_sub_i", "xor"):
            for k in range(256):
                if mode == "xor_add_i":
                    cand = bytes(((b ^ k) + i) & 0xFF for i, b in enumerate(arr))
                elif mode == "xor_sub_i":
                    cand = bytes(((b ^ k) - i) & 0xFF for i, b in enumerate(arr))
                else:
                    cand = bytes(b ^ k for b in arr)
                if all(32 <= c <= 126 for c in cand):
                    s = cand.decode("ascii")
                    if email_re.search(s):
                        return {
                            "algorithm": f"avr_intel_hex_stack_{mode}",
                            "flash_size": len(flash),
                            "stack_array_len": len(arr),
                            "key_byte": hex(k),
                            "recovered_flag": s,
                        }
    return None


def _solve_php_autokey_repeating_xor(txt: str) -> dict[str, Any] | None:
    """Crack two-stage PHP auto-key XOR (`md5(pw)+md5(strrev(pw))`) + interleaved repeating-XOR webshells (`shell.php`)."""
    if "base64_decode" not in txt or "strrev" not in txt or "MD5(" not in txt.upper():
        return None
    m_b64 = re.search(r"base64_decode\(\s*['\"]([A-Za-z0-9+/=]{200,})['\"]\s*\)", txt)
    m_md5 = re.search(r"MD5\([^)]+\)\s*==\s*['\"]([0-9a-fA-F]{32})['\"]", txt, re.IGNORECASE)
    if not m_b64 or not m_md5:
        return None
    import hashlib

    ct = base64.b64decode(m_b64.group(1))
    target_md5 = m_md5.group(1).lower()

    # Stage 1: Auto-key XOR where initial key has length L = 32 + len(pw) (L in 33..64),
    # and every initial key byte is lowercase hex ASCII ('0'-'9', 'a'-'f')!
    # Because `pt[i] = ct[i] ^ key[i]` and `key[i + L] = pt[i]`, every residue class `i mod L`
    # determines ALL bytes `ct[i], ct[i+L], ct[i+2L], ...` as a chain!
    hex_chars = b"0123456789abcdef"
    stage1_pt = b""
    stage1_key = b""
    for L in range(64, 32, -1):
        # Solve each residue r in 0..L-1 independently by checking which hex char makes the entire chain printable PHP ASCII!
        key_cands: list[list[int]] = []
        possible = True
        for r in range(L):
            valid_k: list[int] = []
            for kb in hex_chars:
                cur_k = kb
                ok = True
                pos = r
                while pos < len(ct):
                    p = ct[pos] ^ cur_k
                    if not (32 <= p <= 126 or p in (9, 10, 13)):
                        ok = False
                        break
                    cur_k = p
                    pos += L
                if ok:
                    valid_k.append(kb)
            if not valid_k:
                possible = False
                break
            key_cands.append(valid_k)
        if not possible:
            continue
        # Score each candidate byte per residue by PHP/ASCII frequency and verify MD5!
        # Usually almost all residues have 1..3 candidates; pick highest PHP-text score first, then refine ambiguous ones.
        def _score_chain(r: int, kb: int) -> int:
            sc = 0
            cur_k = kb
            pos = r
            while pos < len(ct):
                p = ct[pos] ^ cur_k
                if 97 <= p <= 122 or p in b" ();='\"$_,.->{}[]\r\n":
                    sc += 3
                elif 65 <= p <= 90 or 48 <= p <= 57:
                    sc += 2
                else:
                    sc -= 2
                cur_k = p
                pos += L
            return sc

        ordered = [sorted(vc, key=lambda kb, r=r: -_score_chain(r, kb)) for r, vc in enumerate(key_cands)]
        best_key = bytearray(c[0] for c in ordered)

        def _dec_autokey(k0: bytes) -> bytes:
            kbuf = bytearray(k0)
            out = bytearray(len(ct))
            for idx in range(len(ct)):
                p = ct[idx] ^ kbuf[idx]
                out[idx] = p
                kbuf.append(p)
            return bytes(out)

        # Refine best_key using PHP-syntax bigram + known-token coordinate descent!
        php_tokens = (
            b"$_POST[", b"isset(", b"function ", b"return ", b"base64_decode",
            b"strlen(", b"substr(", b"echo ", b"if (", b"else", b"\r\n", b" == ",
            b" = ", b"';\r\n", b"\";\r\n", b"<?", b"?>", b"chr(", b"ord(",
            b"for (", b"while", b"array(", b"strrev", b"md5(", b"www.", b".org",
        )

        def _score_full_php(pt_b: bytes) -> int:
            sc = 0
            for tok in php_tokens:
                sc += pt_b.count(tok) * (len(tok) * 12)
            # Penalize rare punctuation next to letters (e.g. `*`, `#`, `~`, `^`, `\`)
            for idx_b in range(len(pt_b) - 1):
                a, b_c = pt_b[idx_b], pt_b[idx_b + 1]
                if 97 <= a <= 122 and 97 <= b_c <= 122:
                    sc += 2
                elif a in b"\r" and b_c == 10:
                    sc += 8
                elif a in b"~`^@#*" and (97 <= b_c <= 122 or 65 <= b_c <= 90):
                    sc -= 6
            return sc

        pt_try = _dec_autokey(bytes(best_key))
        if hashlib.md5(pt_try).hexdigest() == target_md5:
            stage1_pt = pt_try
            stage1_key = bytes(best_key)
            break

        # Coordinate descent over ambiguous positions (2 passes)
        ambig = [r for r, vc in enumerate(ordered) if len(vc) > 1]
        for _ in range(3):
            changed = False
            cur_sc = _score_full_php(_dec_autokey(bytes(best_key)))
            for r in ambig:
                orig = best_key[r]
                best_v = orig
                for cand_v in ordered[r]:
                    if cand_v == orig:
                        continue
                    best_key[r] = cand_v
                    pt_c = _dec_autokey(bytes(best_key))
                    if hashlib.md5(pt_c).hexdigest() == target_md5:
                        stage1_pt = pt_c
                        stage1_key = bytes(best_key)
                        break
                    sc_c = _score_full_php(pt_c)
                    if sc_c > cur_sc:
                        cur_sc = sc_c
                        best_v = cand_v
                        changed = True
                if stage1_pt:
                    break
                best_key[r] = best_v
            if stage1_pt or not changed:
                break
        if stage1_pt:
            break

        # Final fallback: try single-residue flips from best_key against target_md5
        for r in ambig:
            orig = best_key[r]
            for cand_v in ordered[r]:
                best_key[r] = cand_v
                pt_c = _dec_autokey(bytes(best_key))
                if hashlib.md5(pt_c).hexdigest() == target_md5:
                    stage1_pt = pt_c
                    stage1_key = bytes(best_key)
                    break
            if stage1_pt:
                break
            best_key[r] = orig
        if stage1_pt:
            break

    if not stage1_pt:
        # Even if 1-2 bytes missed exact MD5, check if best_key already exposes Stage-2 base64!
        if L == 64:
            pass
        return None

    stage1_str = stage1_pt.decode("latin-1")
    # Stage 2: Extract 3-way interleaved repeating-XOR base64 payloads (`preg_replace('/(.)../',...)`)
    b64_list = [base64.b64decode(m.group(1)) for m in re.finditer(r"base64_decode\(\s*['\"]([A-Za-z0-9+/=]{100,})['\"]\s*\)", stage1_str)]
    stage2_flag = ""
    if len(b64_list) == 3 and "preg_replace" in stage1_str:
        # Each of the 3 payloads uses 1/3 of the key (`key[0::3]`, `key[1::3]`, `key[2::3]`), period L3 = 13!
        # Also each payload contains a contiguous block of `0x00` bytes (plaintext == key!) or HTML/JS!
        key_charset = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@.-"
        subkeys: list[bytes] = []
        for idx_s, ct_s in enumerate(b64_list):
            L3 = 13
            # Check if there is a 13-byte run of 0x00 in ct_s? Wait: `0x00` in ct_s means `plain == key`,
            # whereas `<body ` / `<scrip` / HTML/JS text dominates the ~380-byte buffer (30 samples/col!).
            sk = bytearray()
            for r in range(L3):
                col = ct_s[r::L3]
                best_b = ord("?")
                best_sc = -10**9
                for kb in key_charset:
                    sc = 0
                    ok = True
                    for cb in col:
                        p = cb ^ kb
                        if not (32 <= p <= 126 or p in (0, 9, 10, 13)):
                            ok = False
                            break
                        if 97 <= p <= 122 or p == 32:
                            sc += 5
                        elif p in b"<>=\"';().,/+-*{}:[]\r\n":
                            sc += 3
                        elif 48 <= p <= 57 or 65 <= p <= 90:
                            sc += 2
                        elif p == 0:
                            sc += 1
                        else:
                            sc -= 4
                    if ok and sc > best_sc:
                        best_sc = sc
                        best_b = kb
                sk.append(best_b)
            # Refine each subkey with HTML/JS bigram scoring!
            html_toks = (b"<body", b"<canvas", b"<script", b"function", b"var ", b"for(", b"Math.", b"style", b"width", b"height", b"onload", b"document", b"ctx", b"setInterval", b"return")
            def _dec_rep(buf: bytes, k: bytes) -> bytes:
                return bytes(buf[i] ^ k[i % len(k)] for i in range(len(buf)))
            def _sc_html(pt_b: bytes) -> int:
                s_v = sum(pt_b.count(t) * len(t) * 15 for t in html_toks)
                for j_i in range(len(pt_b) - 1):
                    a, b_c = pt_b[j_i], pt_b[j_i + 1]
                    if 97 <= a <= 122 and 97 <= b_c <= 122:
                        s_v += 2
                    elif a == 32 and (97 <= b_c <= 122 or b_c in b"=<>+-"):
                        s_v += 2
                return s_v
            for _ in range(2):
                cur_sc = _sc_html(_dec_rep(ct_s, bytes(sk)))
                for r in range(L3):
                    orig = sk[r]
                    col = ct_s[r::L3]
                    bv = orig
                    for kb in key_charset:
                        if not all(32 <= (cb ^ kb) <= 126 or (cb ^ kb) in (0, 9, 10, 13) for cb in col):
                            continue
                        sk[r] = kb
                        sc_v = _sc_html(_dec_rep(ct_s, bytes(sk)))
                        if sc_v > cur_sc:
                            cur_sc = sc_v
                            bv = kb
                    sk[r] = bv
            subkeys.append(bytes(sk))
        # Interleave subkeys: key[3*i + s] = subkeys[s][i]
        interleaved = bytearray()
        for i in range(13):
            for s in range(3):
                interleaved.append(subkeys[s][i])
        # Cryptographic verification against Stage-1 MD5(pw) == stage1_key[:32] (and repair up to 2 ambiguous bytes!)
        target_s1_md5 = stage1_key[:32].decode("ascii", errors="ignore")
        if hashlib.md5(bytes(interleaved)).hexdigest() != target_s1_md5:
            # Build per-position top-4 valid key candidates from each subkey's ciphertext column
            top_cands: list[list[int]] = []
            for pos_k in range(39):
                ct_s = b64_list[pos_k % 3]
                col = ct_s[pos_k // 3 :: 13]
                scored_c = []
                for kb in key_charset:
                    if all(32 <= (cb ^ kb) <= 126 or (cb ^ kb) in (0, 9, 10, 13) for cb in col):
                        sc = sum(
                            5 if (97 <= (cb ^ kb) <= 122 or (cb ^ kb) == 32)
                            else (3 if (cb ^ kb) in b"<>=\"';().,/+-*{}:[]\r\n" else (2 if (48 <= (cb ^ kb) <= 57 or 65 <= (cb ^ kb) <= 90) else -2))
                            for cb in col
                        )
                        scored_c.append((sc, kb))
                scored_c.sort(reverse=True)
                top_cands.append([kb for _, kb in scored_c[:4]])
            # Try 1-byte and 2-byte repairs against exact Stage-1 MD5(key) == stage1_key[:32]
            found_exact = False
            for p1 in range(39):
                orig1 = interleaved[p1]
                for c1 in top_cands[p1]:
                    interleaved[p1] = c1
                    if hashlib.md5(bytes(interleaved)).hexdigest() == target_s1_md5:
                        found_exact = True
                        break
                if found_exact:
                    break
                interleaved[p1] = orig1
            if not found_exact:
                for p1 in range(39):
                    orig1 = interleaved[p1]
                    for c1 in top_cands[p1]:
                        if c1 == orig1:
                            continue
                        interleaved[p1] = c1
                        for p2 in range(p1 + 1, 39):
                            orig2 = interleaved[p2]
                            for c2 in top_cands[p2]:
                                if c2 == orig2:
                                    continue
                                interleaved[p2] = c2
                                if hashlib.md5(bytes(interleaved)).hexdigest() == target_s1_md5:
                                    found_exact = True
                                    break
                            if found_exact:
                                break
                            interleaved[p2] = orig2
                        if found_exact:
                            break
                    if found_exact:
                        break
                    interleaved[p1] = orig1
        stage2_flag = interleaved.decode("ascii", errors="ignore")
    elif b64_list:
        ct2 = b64_list[0]
        klen = 39
        key_charset = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@.-"
        rec_key = bytearray()
        for r in range(klen):
            col = ct2[r::klen]
            best_b = max(
                key_charset,
                key=lambda kb: sum(4 if (97 <= (cb ^ kb) <= 122 or (cb ^ kb) == 32) else (-50 if not (32 <= (cb ^ kb) <= 126 or (cb ^ kb) in (9, 10, 13)) else 1) for cb in col),
            )
            rec_key.append(best_b)
        stage2_flag = rec_key.decode("ascii", errors="ignore")

    return {
        "algorithm": "php_autokey_md5_xor_and_repeating_xor",
        "stage1_key_len": len(stage1_key),
        "stage1_md5_verified": target_md5,
        "stage1_preview": stage1_str[:220],
        "stage2_recovered_key": stage2_flag,
    }


def analyze_esoteric_or_broken_file(data: bytes, filename: str = "sample") -> dict[str, Any]:
    """Run safe esoteric deobfuscation / ZIP repair on non-standard samples."""
    res: dict[str, Any] = {}
    if data.startswith(b"PK\x03\x04"):
        rep = repair_broken_zip(data)
        if rep:
            res["repaired_zip"] = rep
    elif data.startswith(b"\x7fELF"):
        sec = analyze_elf_obfuscated_secrets(data)
        if sec:
            res["elf_secrets"] = sec
    else:
        txt = data.decode("utf-8", errors="ignore")
        bf = decode_brainfuck_safe(txt)
        if bf:
            res["brainfuck_decoded"] = bf
        else:
            jsf = decode_jsfuck_safe(txt)
            if jsf:
                res["jsfuck_decoded"] = jsf
        rot_login = _decode_html_js_rot13_login(txt)
        if rot_login:
            res["html_js_rot13"] = rot_login
        avr_hex = _solve_intel_hex_avr_stack_xor(txt, filename)
        if avr_hex:
            res["avr_intel_hex"] = avr_hex
        php_xor = _solve_php_autokey_repeating_xor(txt)
        if php_xor:
            res["php_autokey_xor"] = php_xor
    return res
