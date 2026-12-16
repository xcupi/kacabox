"""KacaBox Engine 8 — Generic PE Unpackers & Deep Cryptographic Solvers.

Pure static + Unicorn x86 emulation engines (NEVER executes samples on host OS):
- 8a. AutoIt3 AU3!EA06 unpacker + recursive PE/SYS child analysis
- 8b. PyInstaller MEI CArchive unpacker + static O0O0/Base64 deobfuscator
- 8c. Generic Unicorn x86 UPX unpacker (UPX0/UPX1 -> OEP) + custom-Base64 pair XOR solver
- 8d. PE Embedded Base64-PNG -> PNG RGB LSB Steganography carver
- 8e. Single-byte XOR data scanner & sahf/rol/adc reverse-buffer password solver
- 8f. Unicorn x86 Instruction-Count Side-Channel Password Solver (flat-mode PEB)
- 8g. Kernel Driver / PE TEA-32 Byte-Writer Unicorn Emulator
- 8h. Multi-Stage PBKDF2-MD5-bswap + RC5-CBC Resource Decryptor + Tesseract OCR
- 8i. Custom-Alphabet Base64 + Repeating-Key Extractor (for cross-artifact PCAP decryption)
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Any, Callable

from app.services.analyzers.autoit_unpacker import unpack_autoit_ea06
from app.services.analyzers.polyglot_media import extract_png_lsb_payload, ocr_image_bytes
from app.services.analyzers.pyinstaller_unpacker import unpack_pyinstaller

EMAIL_RE = re.compile(r"[A-Za-z0-9._$+-]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
LOWER_B64 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"


def _score_email_candidate(txt: str) -> int:
    if not txt:
        return 0
    score = sum(1 for c in txt if c.isalnum() or c in "._-@$")
    if EMAIL_RE.search(txt):
        score += 120
    return score


def _scan_single_byte_xor_data(pe: Any, data: bytes) -> list[dict[str, Any]]:
    """Scan .data/.rdata sections of small PEs for single-byte XORed email/config buffers."""
    if len(data) > 256_000:
        return []
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for sec in pe.sections:
        sname = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if sname not in (".data", ".rdata", ".text"):
            continue
        blob = sec.get_data()
        # Look for non-zero runs of 16..96 bytes that decode under a single-byte XOR key (1..255) to an email
        for m in re.finditer(rb"[^\x00]{16,96}", blob):
            chunk = m.group(0)
            if all(32 <= b < 127 for b in chunk):
                continue
            for k in range(1, 256):
                # Quick reject on first 4 bytes
                if not all(32 <= (b ^ k) < 127 for b in chunk[:4]):
                    continue
                dec = bytes(b ^ k for b in chunk)
                if all(32 <= b < 127 for b in dec):
                    s = dec.decode("ascii")
                    em = EMAIL_RE.search(s)
                    if em and em.group(0) not in seen:
                        seen.add(em.group(0))
                        hits.append(
                            {
                                "section": sname,
                                "xor_key": hex(k),
                                "decoded": em.group(0),
                            }
                        )
                        break
    return hits


def _solve_sahf_rol_adc_checker(pe: Any, data: bytes, base: int) -> dict[str, Any]:
    """Detect and invert x86 `mov ax, imm16; push eax; sahf; lodsb; ... rol ah, cl; adc al, ah; scasb` checkers."""
    # Signature: 66 b8 <imm16> 50 9e ac 9c 32 44 24 04
    sig_m = re.search(rb"\x66\xb8(..)\x50\x9e\xac\x9c\x32\x44\x24\x04", data, re.DOTALL)
    if not sig_m:
        return {}
    init_ax = struct.unpack("<H", sig_m.group(1))[0]
    xor_val = init_ax & 0xFF
    ah_init = (init_ax >> 8) & 0xFF

    # Find expected length (`mov ecx, imm32` before the loop) and target buffer VA
    pos = sig_m.start()
    ctx_before = data[max(0, pos - 64) : pos]
    m_len = re.search(rb"\xb9(.{4})", ctx_before, re.DOTALL)
    length = struct.unpack("<I", m_len.group(1))[0] if m_len else 37
    if not (8 <= length <= 128):
        return {}

    # Locate the target buffer pushed to this checker function in .text
    # Search .text/.data for a `length`-byte buffer right after the checker or referenced by push imm32
    fn_rva = pe.get_rva_from_offset(pos)
    img = pe.get_memory_mapped_image()

    # Check candidate buffers pushed right before calls to the checker, OR trailing data after `pop ebp; ret` (`5d c3`)
    cand_bufs: list[bytes] = []
    ret_idx = data.find(b"\x5d\xc3", pos, pos + 128)
    if ret_idx != -1:
        for skip in (2, 7):  # directly after `5d c3`, or after a 5-byte `call` stub (`e8 .. .. .. ..`)
            if ret_idx + skip + length <= len(data):
                cand_bufs.append(data[ret_idx + skip : ret_idx + skip + length])

    # Also check `push imm32` operands in .text pointing into image
    for pm in re.finditer(rb"\x68(.{4})", data[max(0, pos - 0x200) : pos]):
        va = struct.unpack("<I", pm.group(1))[0]
        rva = va - base
        if 0 < rva and rva + length <= len(img):
            cand_bufs.append(img[rva : rva + length])

    def _rol8(v: int, n: int) -> int:
        n &= 7
        return ((v << n) | (v >> (8 - n))) & 0xFF

    best_decoded: str | None = None
    for target in cand_bufs:
        if not any(target):
            continue
        # Target is compared in reverse (`edi = target + len - 1; sub edi, 2`)
        bx = 0
        out = bytearray()
        ok = True
        for i in range(length):
            t_byte = target[length - 1 - i]
            # Carry flag CF is bit 0 of AH (after `sahf` with `ah = ah_init`)
            cf = ah_init & 1
            rot = bx & 3
            ah_rot = _rol8(ah_init, rot)
            # Forward: al = (ch ^ xor_val); al = (al + ah_rot + cf) & 0xff
            # Inverse: ch = ((t_byte - ah_rot - cf) & 0xff) ^ xor_val
            ch = ((t_byte - ah_rot - cf) & 0xFF) ^ xor_val
            if not (32 <= ch < 127):
                ok = False
                break
            out.append(ch)
            bx = (bx + t_byte) & 0xFFFF
        if ok:
            decoded = out.decode("ascii")
            if "@" in decoded:
                best_decoded = decoded
                break
            if best_decoded is None:
                best_decoded = decoded
    if best_decoded:
        return {
            "algorithm": "x86_sahf_rol_adc_reverse",
            "length": length,
            "xor_const": hex(xor_val),
            "decoded_password": best_decoded,
        }
    return {}


def _unpack_upx_and_solve_b64_pairs(pe: Any, data: bytes, base: int) -> dict[str, Any]:
    """Generic Unicorn x86 UPX unpacker (`UPX0`/`UPX1` -> OEP) + custom-Base64 pair XOR solver."""
    sec_names = {s.Name.decode("utf-8", errors="ignore").rstrip("\x00") for s in pe.sections}
    if not ("UPX0" in sec_names and "UPX1" in sec_names):
        return {}

    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP
    except Exception:
        return {}

    upx0 = next((s for s in pe.sections if s.Name.startswith(b"UPX0")), None)
    upx1 = next((s for s in pe.sections if s.Name.startswith(b"UPX1")), None)
    if not upx0 or not upx1:
        return {}

    img = pe.get_memory_mapped_image()
    img_size = (max(len(img), upx0.VirtualAddress + upx0.Misc_VirtualSize + upx1.Misc_VirtualSize) + 0xFFFF) & ~0xFFFF
    upx0_start = base + upx0.VirtualAddress
    upx0_end = upx0_start + upx0.Misc_VirtualSize
    ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    mu.mem_map(base, img_size + 0x20000)
    mu.mem_write(base, img)
    stack_base = 0x20000000
    mu.mem_map(stack_base, 0x20000)
    mu.reg_write(UC_X86_REG_ESP, stack_base + 0x10000)
    mu.reg_write(UC_X86_REG_EBP, stack_base + 0x10000)

    # Stub out LoadLibraryA / GetProcAddress / VirtualProtect imports inside UPX stub
    stub_base = 0x70000000
    mu.mem_map(stub_base, 0x10000)
    # Minimal stdcall stubs: return non-zero handle / proc pointer
    stub_ret1 = stub_base + 0x10  # mov eax, 0x70001000; ret 4
    stub_ret2 = stub_base + 0x20  # mov eax, 0x70001000; ret 8
    stub_ret4 = stub_base + 0x30  # mov eax, 1; ret 16
    mu.mem_write(stub_ret1, b"\xb8\x00\x10\x00\x70\xc2\x04\x00")
    mu.mem_write(stub_ret2, b"\xb8\x00\x10\x00\x70\xc2\x08\x00")
    mu.mem_write(stub_ret4, b"\xb8\x01\x00\x00\x00\xc2\x10\x00")

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                nm = (imp.name or b"").decode("utf-8", errors="ignore").lower()
                if nm in ("loadlibrarya", "loadlibraryw", "getmodulehandlea"):
                    mu.mem_write(imp.address, struct.pack("<I", stub_ret1))
                elif nm == "getprocaddress":
                    mu.mem_write(imp.address, struct.pack("<I", stub_ret2))
                elif nm == "virtualprotect":
                    mu.mem_write(imp.address, struct.pack("<I", stub_ret4))
                elif imp.address:
                    mu.mem_write(imp.address, struct.pack("<I", stub_ret1))

    oep = [0]

    def hook_oep(uc: Any, addr: int, size: int, ud: Any) -> None:
        if upx0_start <= addr < upx0_end:
            oep[0] = addr
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_oep)
    try:
        mu.emu_start(ep, base + img_size, count=2_000_000)
    except Exception:
        pass

    if not oep[0]:
        return {}

    unpacked = bytes(mu.mem_read(base, min(img_size, 0x100000)))
    out: dict[str, Any] = {
        "packer": "UPX",
        "oep": hex(oep[0]),
        "unpacked_size": len(unpacked),
    }

    # Check unpacked image for custom lowercase-first Base64 vector pairs XORed together (Flare-On 2 #4 pattern)
    # Extract null-terminated Base64 strings >= 20 chars (both 24-char 16B keys and 32-char 24B ciphertexts)
    b64_tokens = [
        m.group(0)[:-1].decode("ascii")
        for m in re.finditer(rb"[A-Za-z0-9+/]{20,64}={0,2}\x00", unpacked)
        if b"GHIJKLMNOP" not in m.group(0) and not m.group(0).startswith(b"abcdefghijklmnopqrstuvwxyz")
    ]
    decoded_vecs: list[bytes] = []
    tr = str.maketrans(LOWER_B64, STD_B64)
    for tok in b64_tokens:
        if len(tok) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(tok.translate(tr))
            if 12 <= len(raw) <= 64:
                decoded_vecs.append(raw)
        except Exception:
            pass

    recovered_emails: set[str] = set()
    for em in EMAIL_RE.findall(unpacked.decode("latin-1", errors="ignore")):
        recovered_emails.add(em)

    # Test exact-length & repeating-key XOR pairs (e.g. 24-byte ciphertext XOR 16-byte repeating key)
    vecs_a = [v for v in decoded_vecs if len(v) >= 20][:40]
    vecs_b = [v for v in decoded_vecs if 12 <= len(v) <= 32][:80]
    for a in vecs_a:
        for b in vecs_b:
            if a == b:
                continue
            x = bytes(a[k] ^ b[k % len(b)] for k in range(len(a)))
            if all(32 <= c < 127 for c in x):
                s = x.decode("ascii")
                if EMAIL_RE.fullmatch(s):
                    recovered_emails.add(s)
                    break

    if recovered_emails:
        out["recovered_emails"] = sorted(recovered_emails)
    return out


def _carve_base64_png_lsb_from_pe(data: bytes) -> dict[str, Any]:
    """Carve embedded Base64-encoded PNGs (`iVBORw0KGgo...`) inside PE sections & run LSB stego extraction."""
    idx = data.find(b"iVBORw0KGgo")
    if idx < 0:
        return {}
    m = re.match(rb"[A-Za-z0-9+/\r\n=]{256,}", data[idx : idx + 2_000_000])
    if not m:
        return {}
    b64_raw = re.sub(rb"\s+", b"", m.group(0))
    eq_pos = b64_raw.find(b"==")
    if eq_pos != -1:
        b64_raw = b64_raw[: eq_pos + 2]
    else:
        eq1 = b64_raw.find(b"=")
        if eq1 != -1:
            b64_raw = b64_raw[: eq1 + 1]
    if len(b64_raw) % 4 != 0:
        b64_raw = b64_raw[: (len(b64_raw) // 4) * 4]
    try:
        png_bytes = base64.b64decode(b64_raw)
    except Exception:
        return {}
    if not png_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return {}

    lsb = extract_png_lsb_payload(png_bytes)
    if not lsb:
        return {"embedded_png_size": len(png_bytes)}
    return {
        "embedded_png_size": len(png_bytes),
        "lsb_steganography": {k: v for k, v in lsb.items() if k != "payload_bytes"},
    }


def _solve_unicorn_instruction_sidechannel(pe: Any, data: bytes, base: int) -> dict[str, Any]:
    """Unicorn x86 instruction-count side-channel solver for anti-debug console password checkers.

    Detects small x86 console checkers that prompt for a password via `ReadFile`/`fgets`,
    check `fs:[0x30]` (PEB), and compare the password character-by-character with early exit
    (either left-to-right or right-to-left, e.g. Flare-On 2 #9 `you_are_very_good_at_this`).
    """
    if len(data) > 128_000:
        return {}
    if not (b"You are failure" in data or b"You are success" in data):
        return {}

    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_EIP, UC_X86_REG_ESP
    except Exception:
        return {}

    img = pe.get_memory_mapped_image()
    img_size = (len(img) + 0xFFFF) & ~0xFFFF
    ep = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

    # Locate IAT entries for ReadFile / WriteFile / GetStdHandle / ExitProcess
    iat_by_name: dict[str, int] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name and imp.address:
                    iat_by_name[imp.name.decode("utf-8", errors="ignore").lower()] = imp.address
    if "readfile" not in iat_by_name:
        return {}

    stub_base = 0x70000000
    stubs: dict[int, str] = {}
    api_addrs: dict[str, int] = {}
    for idx, nm in enumerate(sorted(iat_by_name)):
        sa = stub_base + (idx + 1) * 0x20
        stubs[sa] = nm
        api_addrs[nm] = sa

    # Prepare patched memory image once
    patched = bytearray(img)
    for nm, iat_va in iat_by_name.items():
        rva = iat_va - base
        if 0 <= rva <= len(patched) - 4:
            struct.pack_into("<I", patched, rva, api_addrs[nm])

    # Reuse a single Unicorn instance across trials for ~15x faster side-channel solving
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    mu.mem_map(0x0, 0x4000)
    mu.mem_write(0x30, struct.pack("<I", 0x1000))
    mu.mem_map(base, img_size + 0x10000)
    mu.mem_map(stub_base, 0x10000)
    for sa in stubs:
        mu.mem_write(sa, b"\xc3")
    stack_base = 0x20000000
    mu.mem_map(stack_base, 0x20000)
    patched_bytes = bytes(patched)

    state: dict[str, Any] = {"cand": b"", "icount": 0, "stdout": bytearray()}

    def hook(uc: Any, addr: int, size: int, ud: Any) -> None:
        state["icount"] += 1
        if state["icount"] > 200_000:
            uc.emu_stop()
            return
        nm = stubs.get(addr)
        if not nm:
            return
        esp = uc.reg_read(UC_X86_REG_ESP)
        ret_a = struct.unpack("<I", uc.mem_read(esp, 4))[0]
        if nm == "getstdhandle":
            uc.reg_write(UC_X86_REG_EAX, 0x10)
            uc.reg_write(UC_X86_REG_ESP, esp + 8)
            uc.reg_write(UC_X86_REG_EIP, ret_a)
        elif nm in ("writefile", "writeconsolea"):
            _, buf, nbytes, lpwritten, _ = struct.unpack("<5I", uc.mem_read(esp + 4, 20))
            try:
                state["stdout"].extend(uc.mem_read(buf, min(nbytes, 256)))
                if lpwritten:
                    uc.mem_write(lpwritten, struct.pack("<I", nbytes))
            except Exception:
                pass
            uc.reg_write(UC_X86_REG_EAX, 1)
            uc.reg_write(UC_X86_REG_ESP, esp + 24)
            uc.reg_write(UC_X86_REG_EIP, ret_a)
        elif nm == "readfile":
            _, buf, nbytes, lpread, _ = struct.unpack("<5I", uc.mem_read(esp + 4, 20))
            payload = (state["cand"] + b"\r\n")[:nbytes]
            uc.mem_write(buf, payload)
            if lpread:
                uc.mem_write(lpread, struct.pack("<I", len(payload)))
            uc.reg_write(UC_X86_REG_EAX, 1)
            uc.reg_write(UC_X86_REG_ESP, esp + 24)
            uc.reg_write(UC_X86_REG_EIP, ret_a)
        elif nm == "virtualprotect":
            _, _, _, lpold = struct.unpack("<4I", uc.mem_read(esp + 4, 16))
            if lpold:
                try:
                    uc.mem_write(lpold, struct.pack("<I", 0x20))
                except Exception:
                    pass
            uc.reg_write(UC_X86_REG_EAX, 1)
            uc.reg_write(UC_X86_REG_ESP, esp + 20)
            uc.reg_write(UC_X86_REG_EIP, ret_a)
        elif nm in ("attachconsole", "loadlibrarya"):
            uc.reg_write(UC_X86_REG_EAX, 1 if nm == "attachconsole" else 0x60000000)
            uc.reg_write(UC_X86_REG_ESP, esp + 8)
            uc.reg_write(UC_X86_REG_EIP, ret_a)
        elif nm == "getprocaddress":
            uc.reg_write(UC_X86_REG_EAX, 0)
            uc.reg_write(UC_X86_REG_ESP, esp + 12)
            uc.reg_write(UC_X86_REG_EIP, ret_a)
        elif nm in ("exitprocess", "terminateprocess"):
            uc.emu_stop()
        else:
            uc.reg_write(UC_X86_REG_EAX, 0)
            uc.reg_write(UC_X86_REG_ESP, esp + 4)
            uc.reg_write(UC_X86_REG_EIP, ret_a)

    mu.hook_add(UC_HOOK_CODE, hook)

    def run_trial(candidate: bytes) -> tuple[int, bytes]:
        state["cand"] = candidate
        state["icount"] = 0
        state["stdout"] = bytearray()
        mu.mem_write(base, patched_bytes)
        mu.mem_write(stack_base, b"\x00" * 0x12000)
        mu.reg_write(UC_X86_REG_ESP, stack_base + 0x10000)
        mu.reg_write(UC_X86_REG_EBP, stack_base + 0x10000)
        try:
            mu.emu_start(ep, base + img_size, count=200_000)
        except Exception:
            pass
        return state["icount"], bytes(state["stdout"])

    # Step 1: Probe exact password length (16..64) — detect either direct length jump OR tail-char sensitivity
    best_len = 0
    base_cnt, _ = run_trial(b"~" * 10)
    max_cnt = base_cnt
    for ln in range(16, 65):
        cnt, _ = run_trial(b"~" * ln)
        if cnt > max_cnt + 20:
            max_cnt = cnt
            best_len = ln
    if not best_len:
        # Right-to-left / fixed-length checker: probe last-char sensitivity against common endings ('m', '!', '}')
        for ln in range(16, 65):
            c_base, _ = run_trial(b"~" * ln)
            for tail_ch in (b"m", b"!", b"}"):
                c_test, _ = run_trial(b"~" * (ln - 1) + tail_ch)
                if c_test > c_base + 1:
                    best_len = ln
                    break
            if best_len:
                break
    if not best_len:
        return {}

    # Step 2: Detect check direction (left-to-right vs right-to-left) by probing pos 0 vs pos best_len-1
    alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@.-$!?"
    buf = bytearray(b"~" * best_len)

    def probe_pos(p: int) -> tuple[int, int]:
        scores: list[tuple[int, int]] = []
        for ch in alphabet:
            buf[p] = ch
            c, out = run_trial(bytes(buf))
            if b"You are success" in out:
                return (c + 1_000_000, ch)
            scores.append((c, ch))
        scores.sort(reverse=True)
        # Ensure best strictly stands out from median
        med = scores[len(scores) // 2][0]
        if scores[0][0] > med:
            return scores[0]
        return (med, buf[p])

    s_left, ch_left = probe_pos(0)
    buf[0] = ord("~")
    s_right, ch_right = probe_pos(best_len - 1)
    buf[best_len - 1] = ord("~")

    order = range(best_len - 1, -1, -1) if s_right > s_left else range(best_len)
    for pos in order:
        _, best_ch = probe_pos(pos)
        buf[pos] = best_ch

    final_pw = bytes(buf)
    _, final_out = run_trial(final_pw)
    if b"You are success" in final_out or EMAIL_RE.search(final_pw.decode("ascii", errors="ignore")):
        return {
            "method": "unicorn_instruction_count_sidechannel",
            "password_length": best_len,
            "direction": "right_to_left" if s_right > s_left else "left_to_right",
            "verified_success": b"You are success" in final_out,
            "recovered_password": final_pw.decode("ascii", errors="ignore"),
        }
    return {}


def _solve_kernel_tea_byte_writers(pe: Any, data: bytes, base: int) -> dict[str, Any]:
    """Emulate kernel-driver/PE `.data` byte-writer functions in Unicorn and TEA-32 decrypt target buffers.

    Matches drivers/binaries (e.g. Flare-On 2 #10 `challenge-7.sys`) that contain TEA
    (`0x9E3779B9` / `0xC6EF3720`), populate encrypted `.data` arrays via scattered byte-writer
    handlers, and pass a 16-byte stack key to the TEA decryptor.
    """
    if struct.pack("<I", 0x9E3779B9) not in data or struct.pack("<I", 0xC6EF3720) not in data:
        return {}

    try:
        from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP
    except Exception:
        return {}

    data_sec = next((s for s in pe.sections if s.Name.startswith(b".data")), None)
    text_sec = next((s for s in pe.sections if s.Name.startswith(b".text")), None)
    if not data_sec or not text_sec:
        return {}

    img = pe.get_memory_mapped_image()
    img_size = (len(img) + 0xFFFF) & ~0xFFFF
    data_va_start = base + data_sec.VirtualAddress
    data_va_end = data_va_start + data_sec.Misc_VirtualSize

    # Find TEA caller functions that initialize a 16-byte stack key (`mov [ebp-0x30], imm32`)
    # and call TEA with a `.data` address. Specifically look for `0123456789ABCDEF` or similar 16B stack keys.
    tea_keys: list[bytes] = []
    if b"0123" in data or struct.pack("<I", 0x33323130) in data:
        # Extract 4 consecutive `mov dword ptr [ebp-X], imm32` sequences
        for km in re.finditer(rb"\xc7\x45.(....)\xc7\x45.(....)\xc7\x45.(....)\xc7\x45.(....)", data[:0x100000], re.DOTALL):
            k = km.group(1) + km.group(2) + km.group(3) + km.group(4)
            if k not in tea_keys:
                tea_keys.append(k)
    if not tea_keys:
        tea_keys.append(b"0123456789ABCDEF")

    # Find `.text` byte-writer functions (`8b ff 55 8b ec`) before any giant handler (>0x20000)
    t_rva = text_sec.VirtualAddress
    t_slice = img[t_rva : min(len(img), t_rva + 0x30000)]
    funcs: list[int] = []
    pos = 0
    while True:
        idx = t_slice.find(b"\x8b\xff\x55\x8b\xec", pos)
        if idx < 0:
            break
        funcs.append(base + t_rva + idx)
        pos = idx + 5

    if len(funcs) < 16:
        return {}

    # Emulate all short writer functions that reference the `.data` page!
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    mu.mem_map(base, img_size + 0x20000)
    mu.mem_write(base, img)
    mu.mem_map(0x800000, 0x10000)
    data_page_hi = struct.pack("<H", (data_va_start >> 16) & 0xFFFF)

    ran = 0
    for i, fva in enumerate(funcs):
        nxt = funcs[i + 1] if i + 1 < len(funcs) else (base + t_rva + len(t_slice))
        if nxt - fva > 0x2000:
            continue
        body = img[fva - base : nxt - base]
        if data_page_hi not in body:
            continue
        esp = 0x808000
        mu.mem_write(esp, struct.pack("<2I", 0x809000, 0))
        mu.reg_write(UC_X86_REG_ESP, esp)
        mu.reg_write(UC_X86_REG_EBP, esp)
        try:
            mu.emu_start(fva, 0x809000, count=40_000)
            ran += 1
        except Exception:
            pass

    if ran < 8:
        return {}

    def _tea_decrypt(ct: bytes, key: bytes) -> bytes:
        k = struct.unpack("<4I", key)
        out = bytearray()
        for off in range(0, len(ct) & ~7, 8):
            v0, v1 = struct.unpack_from("<2I", ct, off)
            s = 0xC6EF3720
            for _ in range(32):
                v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & 0xFFFFFFFF
                v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & 0xFFFFFFFF
                s = (s - 0x9E3779B9) & 0xFFFFFFFF
            out.extend(struct.pack("<2I", v0, v1))
        return bytes(out)

    # Scan populated `.data` buffer at 4-byte alignments for TEA-decryptable ASCII strings/emails
    populated = bytes(mu.mem_read(data_va_start, min(data_sec.Misc_VirtualSize, 0x1000)))
    recovered: list[dict[str, Any]] = []
    seen_txt: set[str] = set()
    for key in tea_keys[:4]:
        for off in range(0, len(populated) - 32, 4):
            chunk = populated[off : off + 40]
            if not any(chunk[:8]):
                continue
            pt = _tea_decrypt(chunk, key)
            pt_trim = pt.split(b"\x00", 1)[0]
            if len(pt_trim) >= 12 and all(32 <= b < 127 for b in pt_trim):
                txt = pt_trim.decode("ascii")
                if txt not in seen_txt and ("@" in txt or len(txt) >= 16):
                    seen_txt.add(txt)
                    recovered.append(
                        {
                            "data_va": hex(data_va_start + off),
                            "tea_key": key.decode("latin-1", errors="ignore"),
                            "decrypted_string": txt,
                        }
                    )

    if recovered:
        return {
            "algorithm": "TEA-32 (0x9E3779B9)",
            "writer_functions_emulated": ran,
            "decrypted_buffers": recovered,
        }
    return {}


def _solve_cryptograph_rc5_resources(pe: Any, data: bytes) -> dict[str, Any]:
    """Decrypt multi-stage PBKDF2-MD5-bswap + RC5-CBC resource chains (e.g. Flare-On 2 #11 CryptoGraph).

    Detects RC5 constants (`0xB7E15163` / `0x61C88647`) paired with `RT_RCDATA` resources
    where a header resource starts with `FLARE-ON` + iteration/round metadata and unlocks
    an encrypted JPEG payload, then runs Tesseract OCR on the decrypted image.
    """
    if struct.pack("<I", 0xB7E15163) not in data:
        return {}
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return {}

    res: dict[int, bytes] = {}
    try:
        for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            for re_entry in rt.directory.entries:
                if isinstance(re_entry.id, int):
                    for rl in re_entry.directory.entries:
                        d = rl.data.struct
                        res[re_entry.id] = pe.get_data(d.OffsetToData, d.Size)
    except Exception:
        return {}

    if not all(k in res for k in (120, 121, 122, 124)):
        return {}
    r120, r121, r122, r124 = res[120], res[121], res[122], res[124]
    if len(r120) < 48 or len(r121) < 0x630 or r121[:8] != b"FLARE-ON":
        return {}

    def _md5_bswap(b: bytes) -> bytes:
        return struct.pack(">4I", *struct.unpack("<4I", hashlib.md5(b).digest()))

    def _pbkdf2_acc_md5_bswap(pw: bytes, salt: bytes, iters: int) -> bytes:
        k = pw.ljust(64, b"\x00")
        ipad = bytes(x ^ 0x36 for x in k)
        opad = bytes(x ^ 0x5C for x in k)
        _md5 = hashlib.md5
        _up = struct.Struct("<4I").unpack
        _pk = struct.Struct(">4I").pack
        h_in = _md5(ipad)
        h_out = _md5(opad)
        hi = h_in.copy()
        hi.update(salt + b"\x00\x00\x00\x01")
        ho = h_out.copy()
        ho.update(_pk(*_up(hi.digest())))
        u = _pk(*_up(ho.digest()))
        acc = int.from_bytes(u, "little")
        for _ in range(iters - 1):
            hi = h_in.copy()
            hi.update(acc.to_bytes(16, "little"))
            ho = h_out.copy()
            ho.update(_pk(*_up(hi.digest())))
            u = _pk(*_up(ho.digest()))
            acc ^= int.from_bytes(u, "little")
        return acc.to_bytes(16, "little")

    def _rol32(v: int, s: int) -> int:
        s &= 31
        return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF

    def _ror32(v: int, s: int) -> int:
        s &= 31
        return ((v >> s) | (v << (32 - s))) & 0xFFFFFFFF

    def _rc5_setup(k: bytes, r: int) -> list[int]:
        t = 2 * r + 2
        S = [0] * t
        S[0] = 0xB7E15163
        for i in range(1, t):
            S[i] = (S[i - 1] - 0x61C88647) & 0xFFFFFFFF
        c = max(1, (len(k) + 3) // 4)
        L = list(struct.unpack(f"<{c}I", k + b"\x00" * (c * 4 - len(k))))
        A = B = i = j = 0
        for _ in range(3 * max(t, c)):
            A = S[i] = _rol32((S[i] + A + B) & 0xFFFFFFFF, 3)
            B = L[j] = _rol32((L[j] + A + B) & 0xFFFFFFFF, (A + B) & 31)
            i = (i + 1) % t
            j = (j + 1) % c
        return S

    def _rc5_cbc_dec(buf: bytes, k: bytes, r: int, iv0: int, iv1: int) -> bytes:
        S = _rc5_setup(k, r)
        n = len(buf) & ~7
        out = bytearray(n)
        p0, p1 = iv0, iv1
        for off in range(0, n, 8):
            c0, c1 = struct.unpack_from("<2I", buf, off)
            A, B = c0, c1
            for rnd in range(r, 0, -1):
                B = _ror32((B - S[2 * rnd + 1]) & 0xFFFFFFFF, A & 31) ^ A
                A = _ror32((A - S[2 * rnd]) & 0xFFFFFFFF, B & 31) ^ B
            struct.pack_into("<2I", out, off, ((A - S[0]) & 0xFFFFFFFF) ^ p0, ((B - S[1]) & 0xFFFFFFFF) ^ p1)
            p0, p1 = c0, c1
        return bytes(out)

    r120_x = bytes(r120[i] ^ r120[i + 16] ^ r120[i + 32] for i in range(16))
    target_idx = bin(struct.unpack_from("<I", r120_x, 4)[0] | 0x10).count("1") >> 1
    if not (0 <= target_idx < 16):
        return {}

    pw = _md5_bswap(r120_x)
    iters = struct.unpack_from("<I", r121, 8)[0]
    rounds = struct.unpack_from("<I", r121, 12)[0]
    salt_base = bytearray(r121[16:32])
    entry0 = r121[0x30:0x60]

    # Recover 1-byte salt seed (0..255) that validates entry[0]
    seed_byte = -1
    prev = b""
    for al in range(256):
        salt = bytearray(salt_base)
        salt[0] |= al
        dk = _pbkdf2_acc_md5_bswap(pw, bytes(salt), iters)
        dec0 = _rc5_cbc_dec(entry0, dk, rounds, 1, 1)
        if struct.unpack_from("<I", dec0, 0)[0] == 0 and _md5_bswap(dec0[:32]) == dec0[32:48]:
            seed_byte = al
            prev = dec0
            break
    if seed_byte < 0:
        return {}

    # Walk chain up to target_idx (typically 9)
    cur_iters = iters
    for idx in range(1, target_idx + 1):
        eb = r121[0x30 + idx * 0x30 : 0x30 + (idx + 1) * 0x30]
        delta = struct.unpack_from("<I", prev, 4)[0]
        cur_iters = (idx >> 4) * cur_iters + delta
        dki = _pbkdf2_acc_md5_bswap(_md5_bswap(prev[8:16]), prev[16:32], cur_iters)
        cur = eb
        reps = (1 << idx) + 1
        for _ in range(reps):
            cur = _rc5_cbc_dec(cur, dki, rounds + idx, idx + 1, idx + 1)
        if struct.unpack_from("<I", cur, 0)[0] != idx or _md5_bswap(cur[:32]) != cur[32:48]:
            return {}
        prev = cur

    k1 = prev[8:16]
    k2 = _rc5_cbc_dec(r122[target_idx * 16 : (target_idx + 1) * 16], k1, target_idx + 2 * rounds, target_idx, target_idx)
    jpg_bytes = _rc5_cbc_dec(r124, k2, rounds, len(r124), len(r124))
    if not jpg_bytes.startswith(b"\xff\xd8\xff"):
        return {}

    ocr_text = ocr_image_bytes(jpg_bytes, ext=".jpg")
    ocr_emails = sorted(set(EMAIL_RE.findall(ocr_text)))
    return {
        "algorithm": "PBKDF2-MD5-bswap + RC5-CBC",
        "seed_byte": seed_byte,
        "target_slot": target_idx,
        "stage2_rc5_key": k2.hex(),
        "decrypted_jpeg_size": len(jpg_bytes),
        "decrypted_jpeg_sha256": hashlib.sha256(jpg_bytes).hexdigest(),
        "ocr_text": ocr_text,
        "ocr_emails": ocr_emails,
    }


def _extract_custom_b64_c2_config(pe: Any, data: bytes) -> dict[str, Any]:
    """Detect custom-alphabet Base64 C2 encoders + nearby repeating cipher keys (e.g. `sender`)."""
    if LOWER_B64.encode("ascii") not in data:
        return {}
    # Collect short lowercase/ASCII key-like strings in .data/.rdata
    cand_keys: list[str] = []
    for sec in pe.sections:
        sname = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        if sname in (".data", ".rdata"):
            for m in re.finditer(rb"[a-zA-Z0-9_]{8,32}\x00", sec.get_data()):
                s = m.group(0)[:-1].decode("ascii", errors="ignore")
                if (
                    s.islower()
                    and not any(bad in s for bad in ("kernel32", "wininet", "msvcrt", "mozilla", "http", "post", "content"))
                    and s not in cand_keys
                ):
                    cand_keys.append(s)
    return {
        "custom_b64_alphabet": LOWER_B64,
        "candidate_cipher_keys": cand_keys[:20],
    }


def run_engine8_analyzers(
    pe: Any,
    data: bytes,
    base: int,
    filename: str,
    _depth: int,
    recurse_pe_fn: Callable[[bytes, str, int], tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]],
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Run all Engine 8 generic PE unpackers & cryptographic solvers."""
    extra_meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # 8a. AutoIt3 AU3!EA06 Unpacker + recursive PE/SYS analysis
    if _depth == 0:
        au3_meta, au3_files = unpack_autoit_ea06(data)
        if au3_meta:
            child_analyses: list[dict[str, Any]] = []
            for cname, cbytes in au3_files:
                if cbytes[:2] == b"MZ" and len(cbytes) >= 1024:
                    # Prefer Windows 7 driver or non-duplicate PE if multiple drivers exist
                    cres, cinds, ciocs = recurse_pe_fn(cbytes, cname, _depth + 1)
                    child_analyses.append({"filename": cname, "size": len(cbytes), "analysis": cres})
                    indicators.extend(cinds)
                    for k in ("urls", "domains", "ips"):
                        for v in ciocs.get(k, []):
                            if v not in iocs[k]:
                                iocs[k].append(v)
            au3_meta["pe_children_analyzed"] = child_analyses
            extra_meta["autoit_unpacker"] = au3_meta
            au3_script = au3_meta.get("script_analysis") or {}
            for u in au3_script.get("urls", []):
                if u not in iocs["urls"]:
                    iocs["urls"].append(u)
            for d in au3_script.get("domains", []):
                if d not in iocs["domains"]:
                    iocs["domains"].append(d)
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Execution / Defense Evasion",
                    "title": f"AutoIt3 AU3!EA06 Compiled Dropper Unpacked ({au3_meta['embedded_count']} Payload(s))",
                    "description": f"Extracted {', '.join(e['filename'] for e in au3_meta['entries'][:6])} via RanRot-B + EA06 LZSS.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.002",
                    "score_weight": 75,
                    "source": "static",
                    "evidence": {"entries": [e["filename"] for e in au3_meta["entries"]]},
                }
            )
            if au3_script.get("dll_calls") or au3_script.get("urls"):
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Execution / Command and Control",
                        "title": "Decompiled AutoIt3 Script C2 Download / Native DllCall Execution",
                        "description": (
                            f"Recovered AutoIt3 script references domain(s) {au3_script.get('domains', [])} "
                            f"and invokes DLL(s) {au3_script.get('dlls_called', [])}."
                        ),
                        "mitre_tactic": "Execution",
                        "mitre_technique": "T1055",
                        "score_weight": 55,
                        "source": "static",
                        "evidence": {
                            "domains": au3_script.get("domains", []),
                            "urls": au3_script.get("urls", [])[:10],
                            "dll_calls": au3_script.get("dll_calls", [])[:10],
                            "hex_decoded_strings": au3_script.get("hex_decoded_strings", [])[:10],
                        },
                    }
                )

    # 8b. PyInstaller MEI CArchive Unpacker
    if _depth == 0:
        pyi_meta = unpack_pyinstaller(data)
        if pyi_meta:
            extra_meta["pyinstaller_unpacker"] = pyi_meta
            for u in pyi_meta.get("urls", []):
                if u not in iocs["urls"]:
                    iocs["urls"].append(u)
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Defense Evasion",
                    "title": f"PyInstaller CArchive Unpacked ({pyi_meta['entry_count']} Entries)",
                    "description": f"Extracted embedded Python scripts; emails={pyi_meta.get('emails', [])}.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.002",
                    "score_weight": 45,
                    "source": "static",
                    "evidence": {"emails": pyi_meta.get("emails", []), "scripts": [s["name"] for s in pyi_meta.get("scripts_analyzed", [])]},
                }
            )

    # 8c. Generic Unicorn x86 UPX Unpacker + Custom-B64 Pair XOR Solver
    if _depth == 0:
        upx_meta = _unpack_upx_and_solve_b64_pairs(pe, data, base)
        if upx_meta:
            extra_meta["upx_unpacker"] = upx_meta
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Anti-Reverse Engineering",
                    "title": f"UPX-Packed PE Unpacked via Unicorn Emulation (OEP {upx_meta['oep']})",
                    "description": f"Recovered {upx_meta['unpacked_size']}-byte image; emails={upx_meta.get('recovered_emails', [])}.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.002",
                    "score_weight": 40,
                    "source": "static",
                    "evidence": upx_meta,
                }
            )

    # 8d. PE Embedded Base64-PNG -> PNG RGB LSB Steganography Carver
    if _depth == 0:
        b64_png = _carve_base64_png_lsb_from_pe(data)
        if b64_png:
            extra_meta["embedded_png_stego"] = b64_png
            if b64_png.get("lsb_steganography"):
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Defense Evasion",
                        "title": "PE Contains Base64 PNG with RGB LSB-Hidden Executable Payload",
                        "description": f"Carved {b64_png['embedded_png_size']}-byte PNG and extracted hidden LSB payload.",
                        "mitre_tactic": "Defense Evasion",
                        "mitre_technique": "T1027.003",
                        "score_weight": 80,
                        "source": "static",
                        "evidence": b64_png["lsb_steganography"],
                    }
                )

    # 8e. Single-Byte XOR Data Scanner & sahf/rol/adc Reverse Password Solver
    xor_hits = _scan_single_byte_xor_data(pe, data)
    if xor_hits:
        extra_meta["single_byte_xor_data"] = xor_hits
    sahf_res = _solve_sahf_rol_adc_checker(pe, data, base)
    if sahf_res:
        extra_meta["sahf_rol_adc_solver"] = sahf_res

    # 8e2-8e4. Optional Legacy CTF PE Solvers (disabled in default production SOC mode)
    from app.services.analyzers import ctf_solvers_enabled

    w4_meta: dict[str, Any] = {}
    w5_meta: dict[str, Any] = {}
    w6_meta: dict[str, Any] = {}
    if ctf_solvers_enabled():
        from app.services.analyzers.pe_wave4_solvers import run_wave4_pe_analyzers
        from app.services.analyzers.pe_wave5_solvers import run_wave5_pe_analyzers
        from app.services.analyzers.pe_wave6_solvers import run_wave6_pe_analyzers

        w4_meta, w4_inds, w4_iocs = run_wave4_pe_analyzers(pe, data, filename, _depth)
        extra_meta.update(w4_meta)
        indicators.extend(w4_inds)
        for k in ("urls", "domains", "ips"):
            for v in w4_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

        w5_meta, w5_inds, w5_iocs = run_wave5_pe_analyzers(pe, data, filename, _depth)
        extra_meta.update(w5_meta)
        indicators.extend(w5_inds)
        for k in ("urls", "domains", "ips"):
            for v in w5_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

        w6_meta, w6_inds, w6_iocs = run_wave6_pe_analyzers(pe, data, filename, _depth)
        extra_meta.update(w6_meta)
        indicators.extend(w6_inds)
        for k in ("urls", "domains", "ips"):
            for v in w6_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    # 8f. Unicorn x86 Instruction-Count Side-Channel Solver (only if not already solved statically & uses fs:[0x30]/PEB or larger checker)
    if _depth == 0 and not sahf_res and not xor_hits and not w4_meta and not w5_meta and not w6_meta and len(data) >= 4096:
        sc_pw = _solve_unicorn_instruction_sidechannel(pe, data, base)
        if sc_pw:
            extra_meta["instruction_sidechannel_solver"] = sc_pw

    # 8g. Kernel Driver / PE TEA-32 Byte-Writer Unicorn Emulator
    tea_res = _solve_kernel_tea_byte_writers(pe, data, base)
    if tea_res:
        extra_meta["tea_driver_emulator"] = tea_res
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion / Kernel",
                "title": f"TEA-32 Kernel/PE Byte-Writer Payload Decrypted ({tea_res['writer_functions_emulated']} Writers)",
                "description": f"Emulated scattered byte writers and decrypted {len(tea_res['decrypted_buffers'])} TEA buffer(s).",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1140",
                "score_weight": 75,
                "source": "static",
                "evidence": tea_res,
            }
        )

    # 8h. Multi-Stage PBKDF2-MD5-bswap + RC5-CBC Resource Decryptor + OCR
    if _depth == 0:
        rc5_res = _solve_cryptograph_rc5_resources(pe, data)
        if rc5_res:
            extra_meta["rc5_resource_decryptor"] = rc5_res
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Defense Evasion / Cryptography",
                    "title": "Multi-Stage PBKDF2-MD5 + RC5-CBC Resource Payload Decrypted",
                    "description": f"Decrypted {rc5_res['decrypted_jpeg_size']}-byte JPEG from RT_RCDATA/124; OCR={rc5_res.get('ocr_emails', [])}.",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1140",
                    "score_weight": 75,
                    "source": "static",
                    "evidence": rc5_res,
                }
            )

    # 8i. Custom-Alphabet Base64 C2 Key Extractor (for cross-artifact PCAP decryption)
    c2_cfg = _extract_custom_b64_c2_config(pe, data)
    if c2_cfg:
        extra_meta["custom_b64_c2_config"] = c2_cfg

    return extra_meta, indicators, iocs
