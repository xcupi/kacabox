"""KacaBox Static Linux / ESXi ELF Ransomware Analyzer.

Purely static ELF32/ELF64 analysis using pyelftools + Capstone (NEVER executes samples).
Designed for real-world SOC triage of statically or dynamically linked Linux/ESXi
ransomware (Royal/BlackSuit, LockBit Linux, Cl0p Linux, BlackCat/ALPHV, Akira,
Helldown, Interlock, ESXiArgs, etc.):

1. Embedded PEM public keys (RSA/EC): extracts full PEM blocks, normalized Base64
   body, first-10/16 char prefixes, DER SHA-256 fingerprint, and key bit length.
2. Ransom note & Tor `.onion` portal extraction: normalizes base `.onion` portal
   URLs (stripping printf format specifiers like `/%s` or victim IDs) and detects
   hypervisor/VM file extensions targeted for encryption.
3. ESXi / hypervisor VM termination detection (`esxcli vm process list/kill`,
   `vim-cmd vmsvc/power.off`, `virsh destroy`, `vmware-cmd`) -> MITRE `T1489`.
4. Call-graph grounded cryptographic analysis: distinguishes actually-invoked
   cipher routines (`AES_cbc_encrypt`, `AES_ctr128_encrypt`, `EVP_aes_256_gcm`,
   `RSA_public_encrypt`, ChaCha20/Salsa20) from unused statically-linked OpenSSL
   library symbols, recovering the real AES mode (`CBC`, `CTR`, `GCM`, etc.).
5. Backward register/stack-slot tracing on `RSA_public_encrypt` call sites to
   recover self-test plaintext strings (e.g., `threadpool::test_encrypt()`).
6. Argument parser inspection in `main` to list CLI switches (e.g., `-stopvm`,
   `-vmonly`, `-id`, `-ep`, `-fork`, `-logs`).
"""

from __future__ import annotations

import base64
import hashlib
import io
import math
import re
from typing import Any
from urllib.parse import urlparse

PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+?)-----([\s\S]{24,4096}?)-----END \1-----"
)
ONION_URL_RE = re.compile(
    r"(https?://[a-z2-7]{16,56}\.onion)(?:/[^\s\"'<>%\x00]*)?",
    re.IGNORECASE,
)
CLI_FLAG_RE = re.compile(r"^--?[a-zA-Z][a-zA-Z0-9_-]{0,23}$")
VM_KILL_PATTERNS = (
    re.compile(r"esxcli\s+vm\s+process\s+list[^\x00\r\n]{0,80}", re.IGNORECASE),
    re.compile(r"esxcli\s+vm\s+process\s+kill[^\x00\r\n]{0,120}", re.IGNORECASE),
    re.compile(r"vim-cmd\s+vmsvc/[a-zA-Z0-9._ -]{2,80}", re.IGNORECASE),
    re.compile(r"virsh\s+(?:destroy|shutdown|list)[^\x00\r\n]{0,80}", re.IGNORECASE),
    re.compile(r"vmware-cmd[^\x00\r\n]{0,80}", re.IGNORECASE),
    re.compile(r"pkill\s+[^\x00\r\n]{0,40}vmx[^\x00\r\n]{0,40}", re.IGNORECASE),
)
VM_EXTS = (".vmdk", ".vmem", ".vswp", ".vmx", ".nvram", ".vmsn", ".vmsd", ".vhdx", ".qcow2")

AES_MODE_SYM_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:AES_cbc_encrypt|EVP_aes_\d+_cbc|^cbc_(?:start|encrypt)$|mbedtls_aes_crypt_cbc)\b", re.IGNORECASE), "CBC"),
    (re.compile(r"(?:AES_ctr\d*_encrypt|CRYPTO_ctr128_encrypt|EVP_aes_\d+_ctr|^ctr_(?:start|encrypt)$|mbedtls_aes_crypt_ctr)\b", re.IGNORECASE), "CTR"),
    (re.compile(r"(?:EVP_aes_\d+_gcm|CRYPTO_gcm128_encrypt|^gcm_memory$|mbedtls_gcm_)\b", re.IGNORECASE), "GCM"),
    (re.compile(r"(?:AES_ecb_encrypt|EVP_aes_\d+_ecb|mbedtls_aes_crypt_ecb)\b", re.IGNORECASE), "ECB"),
    (re.compile(r"(?:AES_cfb\d*_encrypt|EVP_aes_\d+_cfb|^cfb_(?:start|encrypt)$)\b", re.IGNORECASE), "CFB"),
    (re.compile(r"(?:AES_ofb\d*_encrypt|EVP_aes_\d+_ofb|^ofb_(?:start|encrypt)$)\b", re.IGNORECASE), "OFB"),
    (re.compile(r"(?:EVP_aes_\d+_xts|CRYPTO_xts128_encrypt|^xts_(?:start|encrypt)$)\b", re.IGNORECASE), "XTS"),
]

CRYPTO_CALLEE_INTERESTING = (
    "AES_set_encrypt_key",
    "AES_set_decrypt_key",
    "AES_cbc_encrypt",
    "AES_ecb_encrypt",
    "AES_ctr128_encrypt",
    "AES_cfb128_encrypt",
    "AES_ofb128_encrypt",
    "AES_encrypt",
    "EVP_aes_",
    "EVP_EncryptInit",
    "EVP_EncryptUpdate",
    "EVP_EncryptFinal",
    "EVP_PKEY_encrypt",
    "RSA_public_encrypt",
    "rsa_encrypt_key_ex",
    "rsa_encrypt_key",
    "rsa_import",
    "cbc_start",
    "cbc_encrypt",
    "ctr_start",
    "ctr_encrypt",
    "rijndael_setup",
    "mbedtls_aes_",
    "mbedtls_rsa_",
    "RAND_status",
    "RAND_add",
    "RAND_bytes",
    "ChaCha20",
    "chacha20",
    "salsa20",
    "RC4",
    "rc4",
    "_rc4",
    "mbedtls_arc4_",
    "crypto_box_",
    "crypto_secretbox_",
    "crypto_stream_",
)


def _demangle_simple(sym: str) -> str:
    """Lightweight Itanium C++ demangler fallback for common `Class::method` symbols."""
    if not sym.startswith("_Z"):
        return sym
    if sym.startswith("_ZL"):
        m = re.match(r"^_ZL(\d+)([A-Za-z0-9_]+)", sym)
        if m:
            n = int(m.group(1))
            return m.group(2)[:n]
    if sym.startswith("_ZN"):
        parts: list[str] = []
        pos = 3
        while pos < len(sym):
            m = re.match(r"(\d+)", sym[pos:])
            if not m:
                break
            n = int(m.group(1))
            pos += len(m.group(1))
            parts.append(sym[pos : pos + n])
            pos += n
        if parts:
            return "::".join(parts)
    m = re.match(r"^_Z(\d+)([A-Za-z0-9_]+)", sym)
    if m:
        n = int(m.group(1))
        return m.group(2)[:n]
    return sym


def _parse_pem_keys(data: bytes) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    seen_fp: set[str] = set()
    for m in PEM_BLOCK_RE.finditer(data):
        key_type = m.group(1).decode("ascii", errors="ignore").strip()
        raw_body = m.group(2).decode("ascii", errors="ignore")
        b64_body = "".join(line.strip() for line in raw_body.splitlines() if line.strip())
        if len(b64_body) < 24:
            continue
        try:
            der = base64.b64decode(b64_body, validate=False)
        except Exception:
            der = b""
        fp = hashlib.sha256(der if der else m.group(0)).hexdigest()
        if fp in seen_fp:
            continue
        seen_fp.add(fp)
        bit_length: int | None = None
        try:
            from cryptography.hazmat.primitives import serialization

            pub = serialization.load_pem_public_key(m.group(0))
            bit_length = getattr(pub, "key_size", None)
        except Exception:
            pass
        keys.append(
            {
                "key_type": key_type,
                "base64_prefix_10": b64_body[:10],
                "base64_prefix_16": b64_body[:16],
                "base64_length": len(b64_body),
                "bit_length": bit_length,
                "sha256_fingerprint": fp,
            }
        )
    return keys


def _extract_cstr(ro_addr: int, ro_bytes: bytes, va: int, max_len: int = 2048) -> str | None:
    if not (ro_addr <= va < ro_addr + len(ro_bytes)):
        return None
    off = va - ro_addr
    end = ro_bytes.find(b"\x00", off, min(len(ro_bytes), off + max_len))
    if end <= off:
        return None
    raw = ro_bytes[off:end]
    if not raw or not all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return None
    return raw.decode("ascii", errors="ignore")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_high_entropy_key_literal(s: str) -> bool:
    """Identify hardcoded symmetric key literals copied into buffers (length 16..128, mixed classes, high entropy)."""
    if not (16 <= len(s) <= 128):
        return False
    if any(ch.isspace() for ch in s):
        return False
    sl = s.lower()
    if sl.startswith(("http://", "https://", "/", "-----begin", "%")) or ".onion" in sl:
        return False
    if re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}", s):
        return False
    if "::" in s or ".so" in sl or ".txt" in sl or ".dll" in sl:
        return False
    classes = sum(
        [
            any("a" <= c <= "z" for c in s),
            any("A" <= c <= "Z" for c in s),
            any("0" <= c <= "9" for c in s),
            any(not c.isalnum() for c in s),
        ]
    )
    if classes < 3:
        return False
    return _shannon_entropy(s) >= 3.8


def _extract_insn_rodata_str(ins: Any, ro_addr: int, ro_bytes: bytes) -> str | None:
    mrip = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
    if mrip:
        disp = int(mrip.group(2), 16)
        va = ins.address + ins.size + (disp if mrip.group(1) == "+" else -disp)
        s = _extract_cstr(ro_addr, ro_bytes, va)
        if s is not None:
            return s
    for m in re.finditer(r"0x([0-9a-f]+)", ins.op_str):
        va = int(m.group(1), 16)
        s = _extract_cstr(ro_addr, ro_bytes, va)
        if s is not None:
            return s
    return None


def _is_library_crypto_symbol(name: str) -> bool:
    """Filter out OpenSSL/LibTomCrypt/mbedTLS internal library functions when finding user-code callers."""
    lower = name.lower()
    prefixes = (
        "ossl_",
        "openssl_",
        "evp_",
        "rsa_",
        "dsa_",
        "ec_",
        "ecdsa_",
        "dh_",
        "bn_",
        "bio_",
        "asn1_",
        "x509_",
        "pkcs",
        "cms_",
        "pem_",
        "crypto_",
        "aes_",
        "des_",
        "sha",
        "md5_",
        "hmac_",
        "rand_",
        "err_",
        "engine_",
        "ui_",
        "ocsp_",
        "ts_",
        "ssl_",
        "tls_",
        "dtls",
        "sk_",
        "lh_",
        "conf_",
        "txt_db_",
        "v3_",
        "i2d_",
        "d2i_",
        "a2i_",
        "i2a_",
        "def_",
        "int_",
        "do_",
        "drbg_",
        "ctr_drbg",
        "rijndael_",
        "cbc_",
        "ctr_",
        "chacha20_",
        "ltc_",
        "der_",
        "mp_",
        "s_mp_",
        "fortuna_",
        "mbedtls_",
    )
    return lower.startswith(prefixes)


def _trace_int_arg_before_call(insns: list[Any], call_idx: int, start_reg: str = "esi") -> int | None:
    """Backward-trace an integer register argument through register moves and `[rbp - off]` stack slots."""
    tracked_reg = start_reg
    tracked_mem: str | None = None
    window = insns[max(0, call_idx - 40) : call_idx]

    def _aliases(r: str) -> set[str]:
        s = {r}
        if len(r) == 3 and r[0] in ("r", "e"):
            s.add("r" + r[1:])
            s.add("e" + r[1:])
        return s

    for ins in reversed(window):
        op = ins.op_str.strip()
        parts = [p.strip() for p in op.split(",", 1)]
        if len(parts) != 2:
            continue
        dst, src = parts

        if tracked_mem is not None:
            # Match e.g. `word ptr [rbp - 0x22], 0x30` or `dword ptr [rbp - 0x22], 0x30`
            if tracked_mem in dst:
                try:
                    val = int(src, 0)
                    if 0 < val <= 65536:
                        return val
                except ValueError:
                    if src in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "eax", "ebx", "ecx", "edx", "esi", "edi"):
                        tracked_reg = src
                        tracked_mem = None
            continue

        if dst in _aliases(tracked_reg) and ins.mnemonic in ("mov", "movzx", "movsx", "movsxd"):
            try:
                val = int(src, 0)
                if 0 < val <= 65536:
                    return val
            except ValueError:
                pass
            m_mem = re.search(r"(\[[^\]]+\])", src)
            if m_mem:
                tracked_mem = m_mem.group(1)
            elif src in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "eax", "ebx", "ecx", "edx", "esi", "edi"):
                tracked_reg = src
    return None


def _trace_rsa_plaintext_before_call(
    insns: list[Any], call_idx: int, ro_addr: int, ro_bytes: bytes
) -> str | None:
    """Backward-trace the `from` (rsi) argument of `RSA_public_encrypt` to a .rodata literal."""
    tracked_reg = "rsi"
    tracked_mem: str | None = None
    window = insns[max(0, call_idx - 25) : call_idx]

    for ins in reversed(window):
        op = ins.op_str.strip()
        parts = [p.strip() for p in op.split(",", 1)]
        if len(parts) != 2:
            continue
        dst, src = parts

        if tracked_mem is not None:
            if dst == tracked_mem:
                s = _extract_insn_rodata_str(ins, ro_addr, ro_bytes)
                if s:
                    return s
                if src in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "eax", "esi", "edi"):
                    tracked_reg = src
                    tracked_mem = None
            continue

        reg_aliases = {tracked_reg}
        if tracked_reg.startswith("r") and len(tracked_reg) == 3:
            reg_aliases.add("e" + tracked_reg[1:])
        elif tracked_reg.startswith("e") and len(tracked_reg) == 3:
            reg_aliases.add("r" + tracked_reg[1:])

        if dst in reg_aliases:
            if ins.mnemonic in ("lea", "mov"):
                s = _extract_insn_rodata_str(ins, ro_addr, ro_bytes)
                if s:
                    return s
                if "[" in src and "]" in src:
                    tracked_mem = src
                elif src in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "eax", "ebx", "ecx", "edx", "esi", "edi"):
                    tracked_reg = src
    return None


def analyze_elf_ransomware(
    data: bytes,
    filename: str = "sample",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Static Linux/ESXi ELF ransomware analysis (PEM keys, Tor portals, ESXi VM kill, CLI flags, crypto mode)."""
    if not data or len(data) < 64 or not data.startswith(b"\x7fELF"):
        return None, [], {"urls": [], "domains": [], "ips": []}

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # 1. Embedded PEM public keys
    pem_keys = _parse_pem_keys(data)

    # 2. Tor .onion portals & VM targeting strings
    txt = data.decode("latin1", errors="ignore")
    onion_portals: list[str] = []
    seen_onion: set[str] = set()
    for m in ONION_URL_RE.finditer(txt):
        base_url = m.group(1).rstrip("/")
        if base_url.lower() not in seen_onion:
            seen_onion.add(base_url.lower())
            onion_portals.append(base_url)
            if base_url not in iocs["urls"]:
                iocs["urls"].append(base_url)
            host = (urlparse(base_url).hostname or "").lower()
            if host and host not in iocs["domains"]:
                iocs["domains"].append(host)

    vm_termination_commands: list[str] = []
    seen_vm_cmd: set[str] = set()
    for pat in VM_KILL_PATTERNS:
        for m in pat.finditer(txt):
            cmd = m.group(0).strip()
            if cmd and cmd not in seen_vm_cmd:
                seen_vm_cmd.add(cmd)
                vm_termination_commands.append(cmd)

    targeted_vm_extensions = [ext for ext in VM_EXTS if ext.encode("ascii") in data]

    # Embedded XML ransomware blacklist/target extension config (e.g. Mini-XML `<black>.vmdk</black>`)
    xml_targeted_extensions: list[str] = []
    for m_xml in re.finditer(r"<black>\s*(\.[A-Za-z0-9_-]{1,20})\s*</black>", txt, re.IGNORECASE):
        ext = m_xml.group(1).lower()
        if ext not in xml_targeted_extensions:
            xml_targeted_extensions.append(ext)
    has_mxml_lib = bool(re.search(rb"mxml:\s*%s|mxmlFindElement", data))
    xml_parser_function: str | None = None

    # 3. ELF symbol & Capstone call-graph analysis (x86 + x86_64 — supports both unstripped & stripped ELFs via .eh_frame)
    cli_args: list[str] = []
    stop_vm_args: list[str] = []
    vm_only_args: list[str] = []
    called_crypto_apis: list[str] = []
    aes_modes: list[str] = []
    asymmetric_algorithms: list[str] = []
    symmetric_algorithms: list[str] = []
    rsa_paddings: list[str] = []
    rsa_test_encrypt: dict[str, Any] | None = None
    ransom_functions: list[str] = []
    key_functions: dict[str, dict[str, str]] = {}
    encrypted_extensions: list[str] = []
    ransom_note_filenames: list[str] = []
    padding_analysis: dict[str, Any] | None = None
    rsa_encryption_key_length: int | None = None
    hardcoded_symmetric_keys: list[dict[str, Any]] = []
    file_deletion_apis: list[str] = []
    contact_emails: list[str] = []
    encrypt_file_call_sites: list[dict[str, str]] = []
    pthread_spawn_counts: dict[int, int] = {}
    directory_walker: dict[str, Any] | None = None
    targeted_directories: list[str] = []
    daemon_names: list[str] = []
    elf_arch: str | None = None
    plt_map: dict[int, str] = {}

    if b"expand 32-byte k" in data or b"expand 16-byte k" in data:
        if "Salsa20" not in symmetric_algorithms:
            symmetric_algorithms.append("Salsa20")
    if b"rsa_encrypt" in data or b"PKCS#1 encryption" in data:
        if "RSA" not in asymmetric_algorithms:
            asymmetric_algorithms.append("RSA")

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
        from elftools.elf.elffile import ELFFile

        elf = ELFFile(io.BytesIO(data))
        is_x64 = elf.elfclass == 64 and elf["e_machine"] == "EM_X86_64"
        is_x86 = elf.elfclass == 32 and elf["e_machine"] == "EM_386"
        elf_arch = "x86_64" if is_x64 else ("x86" if is_x86 else str(elf["e_machine"]))
        text = elf.get_section_by_name(".text")
        ro = elf.get_section_by_name(".rodata")
        symtab = elf.get_section_by_name(".symtab")

        if (is_x64 or is_x86) and text and ro:
            t_addr, t_bytes = text["sh_addr"], text.data()
            r_addr, r_bytes = ro["sh_addr"], ro.data()
            data_sec = elf.get_section_by_name(".data")
            d_addr = data_sec["sh_addr"] if data_sec else 0
            d_bytes = data_sec.data() if data_sec else b""

            def _fmt_va(va_v: int) -> str:
                return f"0x{va_v:08X}" if is_x86 else hex(va_v)

            def _read_static_va(va_q: int, max_len: int = 96) -> tuple[str | None, bytes]:
                for s_addr, s_buf in ((r_addr, r_bytes), (d_addr, d_bytes)):
                    if s_addr and s_addr <= va_q < s_addr + len(s_buf):
                        s_off = va_q - s_addr
                        chunk = s_buf[s_off : s_off + max_len]
                        cstr = _extract_cstr(s_addr, s_buf, va_q, max_len=max_len)
                        return cstr, chunk
                return None, b""

            # Build PLT map for dynamic imports (.rela.plt on ELF64, .rel.plt on ELF32)
            plt = elf.get_section_by_name(".plt")
            rela_plt = elf.get_section_by_name(".rela.plt") or elf.get_section_by_name(".rel.plt")
            dynsym = elf.get_section_by_name(".dynsym")
            if plt and rela_plt and dynsym:
                plt_base = plt["sh_addr"]
                for idx, rel in enumerate(rela_plt.iter_relocations()):
                    sym = dynsym.get_symbol(rel["r_info_sym"])
                    if sym and sym.name:
                        plt_map[plt_base + 16 * (idx + 1)] = sym.name

            sym_by_addr: dict[int, str] = dict(plt_map)
            func_list: list[tuple[int, int, str]] = []
            if symtab:
                for sym in symtab.iter_symbols():
                    va = sym["st_value"]
                    sz = sym["st_size"]
                    name = sym.name
                    if not va or not name:
                        continue
                    if va not in sym_by_addr or not name.startswith("$"):
                        sym_by_addr[va] = name
                    if sz > 0 and t_addr <= va < t_addr + len(t_bytes):
                        func_list.append((va, sz, name))

            # Fallback for stripped ELF binaries: recover function boundaries from `.eh_frame` FDEs
            if not func_list and elf.has_dwarf_info() or (not func_list and elf.get_section_by_name(".eh_frame")):
                try:
                    di = elf.get_dwarf_info()
                    for entry in di.EH_CFI_entries():
                        if hasattr(entry, "header") and "initial_location" in entry.header:
                            fva = entry.header["initial_location"]
                            fsz = entry.header["address_range"]
                            if fsz > 0 and t_addr <= fva < t_addr + len(t_bytes):
                                func_list.append((fva, fsz, f"sub_{fva:x}"))
                except Exception:
                    pass

            # Identify candidate user functions (non-OpenSSL/LibTomCrypt library code, capped for speed)
            user_funcs: list[tuple[int, int, str]] = []
            for va, sz, name in sorted(func_list):
                if sz > 65536:
                    continue
                if not name.startswith("_Z") and _is_library_crypto_symbol(name):
                    continue
                if name.startswith(("_ZSt", "_ZNSt", "_ZNKSt", "_ZN9__gnu_cxx", "_ZNK9__gnu_cxx", "_ZNSa")):
                    continue
                dem = _demangle_simple(name)
                dl = dem.lower()
                if any(
                    k in dl
                    for k in (
                        "ransom",
                        "stop_vm",
                        "encrypt",
                        "encrfile",
                        "crypt",
                        "threadpool",
                        "importkey",
                        "generatekey",
                        "createkey",
                        "search_files",
                        "wipe",
                        "esx",
                        "tonote",
                        "readme",
                        "radme",
                        "heartbeat",
                        "padding",
                        "rc4",
                    )
                ):
                    if dem not in ransom_functions:
                        ransom_functions.append(dem)
                # Keep early application code (< 128KB into .text) or functions with ransomware/main keywords
                if (va - t_addr) < 128 * 1024 or name == "main" or any(
                    k in dl
                    for k in (
                        "main",
                        "encrypt",
                        "encr",
                        "ransom",
                        "stop_vm",
                        "vm",
                        "crypt",
                        "thread",
                        "key",
                        "param",
                        "note",
                        "readme",
                        "radme",
                        "heartbeat",
                        "pad",
                        "rc4",
                    )
                ):
                    user_funcs.append((va, sz, name))

            md = Cs(CS_ARCH_X86, CS_MODE_64 if is_x64 else CS_MODE_32)
            seen_crypto: set[str] = set()
            seen_modes: set[str] = set()

            for va, sz, name in user_funcs[:250]:
                off = va - t_addr
                if off < 0 or off + sz > len(t_bytes):
                    continue
                insns = list(md.disasm(t_bytes[off : off + sz], va))
                func_strs: list[str] = []
                func_callees: list[str] = []
                dem = _demangle_simple(name)
                dl = dem.lower()

                for idx, ins in enumerate(insns):
                    s = _extract_insn_rodata_str(ins, r_addr, r_bytes)
                    if s:
                        func_strs.append(s)

                    if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                        try:
                            tgt = int(ins.op_str, 16)
                        except ValueError:
                            continue
                        callee = sym_by_addr.get(tgt, "")
                        if not callee:
                            continue
                        func_callees.append(callee)
                        callee_dem = _demangle_simple(callee)
                        callee_l = callee.lower()

                        if any(k in callee for k in CRYPTO_CALLEE_INTERESTING) or "rc4" in callee_l:
                            if callee not in seen_crypto:
                                seen_crypto.add(callee)
                                called_crypto_apis.append(callee)
                            for pat, mode in AES_MODE_SYM_PATTERNS:
                                if pat.search(callee) and mode not in seen_modes:
                                    seen_modes.add(mode)
                                    aes_modes.append(mode)
                            if (
                                "AES_" in callee
                                or "EVP_aes_" in callee
                                or callee in ("cbc_start", "cbc_encrypt", "ctr_start", "ctr_encrypt", "rijndael_setup")
                                or "mbedtls_aes_" in callee
                            ):
                                if "AES" not in symmetric_algorithms:
                                    symmetric_algorithms.append("AES")
                            if "chacha" in callee_l:
                                if "ChaCha20" not in symmetric_algorithms:
                                    symmetric_algorithms.append("ChaCha20")
                            if "salsa" in callee_l:
                                if "Salsa20" not in symmetric_algorithms:
                                    symmetric_algorithms.append("Salsa20")
                            if "rc4" in callee_l or "arc4" in callee_l:
                                if "RC4" not in symmetric_algorithms:
                                    symmetric_algorithms.append("RC4")
                            if (
                                "RSA_" in callee
                                or "rsa_encrypt" in callee_l
                                or "rsa_import" in callee_l
                                or "EVP_PKEY_encrypt" in callee
                                or "mbedtls_rsa_" in callee
                            ):
                                if "RSA" not in asymmetric_algorithms:
                                    asymmetric_algorithms.append("RSA")

                        # Capture syslog daemon identity (`openlog("daemon-named", ...)`)
                        if callee_l in ("openlog", "__openlog"):
                            for back in range(idx - 1, max(-1, idx - 7), -1):
                                if insns[back].mnemonic == "call":
                                    break
                                ds = _extract_insn_rodata_str(insns[back], r_addr, r_bytes)
                                if ds and 2 <= len(ds) <= 48 and ds not in daemon_names:
                                    daemon_names.append(ds)
                                    break

                        # Trace hardcoded high-entropy symmetric key copied via memcpy/strcpy in main/key init
                        if callee_l in ("memcpy", "__memcpy", "strcpy", "strncpy") and (
                            dl == "main" or any(k in dl for k in ("key", "init", "crypt", "encr", "rc4"))
                        ):
                            for back in range(idx - 1, max(-1, idx - 9), -1):
                                bi = insns[back]
                                if bi.mnemonic == "call":
                                    break
                                ks = _extract_insn_rodata_str(bi, r_addr, r_bytes)
                                if ks and _is_high_entropy_key_literal(ks):
                                    m_kva = re.search(r"0x([0-9a-f]+)", bi.op_str)
                                    kva_str = _fmt_va(int(m_kva.group(1), 16)) if m_kva else None
                                    k_bytes = ks.encode("ascii", errors="ignore")
                                    entry = {
                                        "function": dem,
                                        "api": callee,
                                        "key_va": kva_str,
                                        "iv_va": None,
                                        "key_cstr": ks,
                                        "key_bytes_ascii": ks,
                                        "key_bytes_hex": k_bytes.hex(),
                                        "iv_bytes_ascii": None,
                                    }
                                    if entry not in hardcoded_symmetric_keys:
                                        hardcoded_symmetric_keys.append(entry)
                                    break

                        # Trace RSA_public_encrypt self-test literal plaintext
                        if callee in ("RSA_public_encrypt", "EVP_PKEY_encrypt") and rsa_test_encrypt is None:
                            pt = _trace_rsa_plaintext_before_call(insns, idx, r_addr, r_bytes)
                            if pt and 1 <= len(pt) <= 64:
                                rsa_test_encrypt = {
                                    "function": dem,
                                    "mangled_function": name,
                                    "call_va": hex(ins.address),
                                    "callee": callee,
                                    "test_plaintext": pt,
                                }

                        # Trace RSA encryption input key length argument (e.g. startCrypt -> rsaCrypt / rsa_encrypt_key_ex)
                        if (
                            callee.lower() in ("rsacrypt", "rsa_encrypt_key_ex", "rsa_encrypt_key", "rsa_public_encrypt")
                            and rsa_encryption_key_length is None
                        ):
                            reg_for_len = "edi" if callee == "RSA_public_encrypt" else "esi"
                            klen = _trace_int_arg_before_call(insns, idx, start_reg=reg_for_len)
                            if klen is not None:
                                rsa_encryption_key_length = klen

                        # Trace hardcoded symmetric key & IV passed to `EVP_EncryptInit_ex(ctx, type, impl, key=rcx, iv=r8)`
                        if callee in ("EVP_EncryptInit_ex", "EVP_EncryptInit", "EVP_CipherInit_ex"):
                            key_va: int | None = None
                            iv_va: int | None = None
                            for back in range(max(0, idx - 12), idx):
                                bi = insns[back]
                                if bi.mnemonic in ("mov", "lea") and "," in bi.op_str:
                                    b_dst, b_src = [p.strip() for p in bi.op_str.split(",", 1)]
                                    m_va = re.search(r"0x([0-9a-f]+)", b_src)
                                    if m_va:
                                        v_addr = int(m_va.group(1), 16)
                                        if "[rip" in b_src:
                                            v_addr = bi.address + bi.size + (v_addr if "+" in b_src else -v_addr)
                                        if b_dst in ("rcx", "ecx") and key_va is None:
                                            key_va = v_addr
                                        elif b_dst in ("r8", "r8d") and iv_va is None:
                                            iv_va = v_addr
                            if key_va is not None:
                                k_cstr, k_raw = _read_static_va(key_va, max_len=96)
                                iv_cstr, iv_raw = _read_static_va(iv_va, max_len=32) if iv_va is not None else (None, b"")
                                if k_cstr or k_raw:
                                    k_len_raw = (iv_va - key_va) if (iv_va and 16 <= (iv_va - key_va) <= 64) else 32
                                    key_exact = k_raw[:k_len_raw]
                                    iv_exact = iv_raw[:16] if iv_raw else b""
                                    entry = {
                                        "function": dem,
                                        "api": callee,
                                        "key_va": hex(key_va),
                                        "iv_va": hex(iv_va) if iv_va else None,
                                        "key_cstr": k_cstr,
                                        "key_bytes_ascii": key_exact.decode("ascii", errors="ignore") if all(32 <= b < 127 for b in key_exact) else None,
                                        "key_bytes_hex": key_exact.hex(),
                                        "iv_bytes_ascii": iv_exact.decode("ascii", errors="ignore") if iv_exact and all(32 <= b < 127 for b in iv_exact) else None,
                                    }
                                    if entry not in hardcoded_symmetric_keys:
                                        hardcoded_symmetric_keys.append(entry)

                        # Record call sites invoking file encryption routines (e.g. `encrypt_directory -> call encrypt_file`)
                        if callee_dem.lower() in ("encrypt_file", "encryptfile", "encrfile", "startcrypt", "crypt_file", "cryptfile"):
                            cs_entry = {"caller": dem, "call_va": _fmt_va(ins.address), "callee": callee_dem}
                            if cs_entry not in encrypt_file_call_sites:
                                encrypt_file_call_sites.append(cs_entry)

                # Semantic function role classification & behavioral extraction
                func_flags = [s for s in func_strs if CLI_FLAG_RE.match(s)]
                callee_set = {c.lower() for c in func_callees}
                callee_dem_set = {_demangle_simple(c).lower() for c in func_callees}

                # 1) CLI argument handler (explicit params/parse_args or function comparing 2+ CLI flags)
                if (
                    dl in ("params", "parse_args", "parseargs", "handle_args", "parse_params")
                    or (len(func_flags) >= 2 and "strcmp" in callee_set and "arg_handler" not in key_functions)
                ):
                    key_functions["arg_handler"] = {"name": dem, "va": _fmt_va(va)}
                    for s in func_flags:
                        if s not in cli_args:
                            cli_args.append(s)
                elif name == "main":
                    key_functions.setdefault("arg_handler", {"name": dem, "va": _fmt_va(va)})
                    for s in func_flags:
                        if s not in cli_args:
                            cli_args.append(s)

                # 2) Key generator / per-file key writer function
                if dl in ("generatekey", "generate_key", "gen_key", "genkey", "create_key", "createkey", "make_key"):
                    key_functions["key_generator"] = {"name": dem, "va": _fmt_va(va)}
                    for s in func_strs:
                        m_ext_fmt = re.fullmatch(r"%s(\.[A-Za-z0-9_-]{2,20})", s.strip())
                        cand_ext = m_ext_fmt.group(1) if m_ext_fmt else (
                            s.strip() if re.fullmatch(r"\.[A-Za-z0-9_-]{2,20}", s.strip()) else None
                        )
                        if cand_ext and cand_ext.lower() not in (".", "..", ".txt", ".log", ".tmp"):
                            if cand_ext not in encrypted_extensions:
                                encrypted_extensions.append(cand_ext)

                # 3) File encryption routine + encrypted file extension & post-encryption delete API extraction
                if (
                    dl in ("startcrypt", "encrypt_file", "encryptfile", "encrfile", "crypt_file", "cryptfile")
                    or ({"rename", "_rename"} & callee_set and ({"strcat", "strncat", "snprintf", "_io_sprintf", "sprintf"} & callee_set))
                ):
                    key_functions.setdefault("file_encryptor", {"name": dem, "va": _fmt_va(va)})
                    for del_api in ("remove", "unlink", "unlinkat"):
                        if del_api in callee_set and del_api not in file_deletion_apis:
                            file_deletion_apis.append(del_api)
                    for s in func_strs:
                        m_ext_fmt = re.fullmatch(r"%s(\.[A-Za-z0-9_-]{2,20})", s.strip())
                        cand_ext = m_ext_fmt.group(1) if m_ext_fmt else (
                            s.strip() if re.fullmatch(r"\.[A-Za-z0-9_-]{2,20}", s.strip()) else None
                        )
                        if cand_ext and cand_ext.lower() not in (".", "..", ".txt", ".log", ".tmp"):
                            if cand_ext not in encrypted_extensions:
                                encrypted_extensions.append(cand_ext)

                # 4) File padding routine (`addPaddingFile` / SEEK_END + alignment bitmask)
                seek_apis = [c for c in func_callees if c in ("fseeko", "fseeko64", "fseek", "lseek", "lseek64")]
                if "padding" in dl and seek_apis and not any(k in dl for k in ("del", "rem", "strip", "unpad")):
                    bitmask: int | None = None
                    for ins in insns:
                        if ins.mnemonic == "and" and "," in ins.op_str:
                            rhs = ins.op_str.split(",", 1)[1].strip()
                            try:
                                mv = int(rhs, 0)
                                if mv in (0x7, 0xF, 0x1F, 0x3F):
                                    bitmask = mv
                                    break
                            except ValueError:
                                pass
                    if padding_analysis is None or (bitmask is not None and padding_analysis.get("alignment_bitmask") is None):
                        key_functions["file_padding"] = {"name": dem, "va": _fmt_va(va)}
                        padding_analysis = {
                            "function": dem,
                            "function_va": _fmt_va(va),
                            "seek_api": seek_apis[0],
                            "alignment_bitmask": bitmask,
                            "alignment_bitmask_hex": (f"0x{bitmask:X}" if bitmask is not None else None),
                        }

                # 5) Ransom note writer (`toNote` / `write_note` / `CreateRadMe` / `write_notice_to_file`)
                if (
                    dl in ("tonote", "write_note", "writenote", "drop_note", "dropnote", "create_note", "createnote", "readme", "createradme", "createreadme")
                    or "notice" in dl
                    or "readme" in dl
                    or "radme" in dl
                    or (
                        ({"fopen", "fopen64", "open", "open64", "__open64", "__libc_open"} & callee_set)
                        and ({"fwrite", "write", "__libc_write", "sprintf", "_io_sprintf", "snprintf"} & callee_set)
                        and any(re.search(r"(?:readme|restore|decrypt|recover|ransom|note|encrypted)", s, re.I) for s in func_strs)
                    )
                ):
                    key_functions.setdefault("ransom_note_writer", {"name": dem, "va": _fmt_va(va)})
                    for s in func_strs:
                        st = s.strip()
                        m_note_fmt = re.fullmatch(r"%s[/\\]([A-Za-z0-9_!%.-]{2,48}\.(?:txt|html|hta))", st, re.I)
                        cand_note = m_note_fmt.group(1) if m_note_fmt else (
                            st if re.fullmatch(r"[/\\]?[A-Za-z0-9_!%.-]{2,48}\.(?:txt|html|hta)", st, re.I) else None
                        )
                        if cand_note and cand_note not in ransom_note_filenames:
                            ransom_note_filenames.append(cand_note)
                        for em in re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b", s):
                            if em not in contact_emails:
                                contact_emails.append(em)

                # 5b) Target directory dispatcher (function enumerating hardcoded Linux mountpoints/dirs for encryption)
                dir_cands: list[str] = []
                for s in func_strs:
                    st = s.strip()
                    if (
                        re.fullmatch(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", st)
                        and not st.startswith(("/proc", "/sys", "/dev", "/lib", "/usr/lib", "/etc/ld.so", "/tmp/"))
                    ):
                        if st not in dir_cands:
                            dir_cands.append(st)
                if len(dir_cands) >= 2 and (
                    any(w in func_strs for w in ("*.*", "*"))
                    or bool({"find", "opendir", "nftw", "ftw", "walk", "scan", "search_files", "encrypt_directory"} & callee_dem_set)
                    or any(k in dl for k in ("heartbeat", "search", "walk", "scan", "target", "dir"))
                ):
                    key_functions["target_dispatcher"] = {"name": dem, "va": _fmt_va(va)}
                    for dpath in dir_cands:
                        if dpath not in targeted_directories:
                            targeted_directories.append(dpath)

                # 6) Track `pthread_create(thread, attr, start_routine=rdx, arg=rcx)` thread pool spawns
                if "pthread_create" in callee_set:
                    for p_idx, p_ins in enumerate(insns):
                        if p_ins.mnemonic == "call" and p_ins.op_str.startswith("0x"):
                            try:
                                p_tgt = int(p_ins.op_str, 16)
                            except ValueError:
                                continue
                            if sym_by_addr.get(p_tgt) == "pthread_create":
                                for back in range(max(0, p_idx - 8), p_idx):
                                    bi = insns[back]
                                    if bi.mnemonic in ("mov", "lea") and bi.op_str.startswith(("edx,", "rdx,")):
                                        m_fn = re.search(r"0x([0-9a-f]+)", bi.op_str)
                                        if m_fn:
                                            fn_start = int(m_fn.group(1), 16)
                                            if t_addr <= fn_start < t_addr + len(t_bytes):
                                                pthread_spawn_counts[fn_start] = pthread_spawn_counts.get(fn_start, 0) + 1
                                                break

                # 7) Extension blacklist / XML filter function (`strrchr` + `__ctype_tolower_loc` + XML "black" lookup)
                if (
                    "strrchr" in callee_set
                    and "__ctype_tolower_loc" in callee_set
                    and (any(s.lower() == "black" for s in func_strs) or "strstr" in callee_set)
                ):
                    key_functions["extension_filter"] = {"name": dem, "va": f"0x{va:X}"}
                    if has_mxml_lib and any(s.lower() == "black" for s in func_strs):
                        xml_parser_function = "mxmlFindElement"

                # 8) Stripped file encryption worker (`sem_wait` + `open/open64` + `lseek/lseek64` + `read` + `write` + Encrypted)
                if (
                    ({"open", "open64"} & callee_set)
                    and ({"lseek", "lseek64"} & callee_set)
                    and "read" in callee_set
                    and "write" in callee_set
                    and (
                        "sem_wait" in callee_set
                        or any("encrypt" in s.lower() for s in func_strs)
                    )
                ):
                    if "file_encryptor" not in key_functions or "sem_wait" in callee_set:
                        key_functions["file_encryptor"] = {"name": dem, "va": f"0x{va:X}"}

                # 9) Directory walker (`opendir` + `readdir`/`readdir64` + `d_type` `DT_DIR`/`DT_REG` checks)
                if "opendir" in callee_set and ({"readdir", "readdir64"} & callee_set):
                    dt_dir_val: int | None = None
                    dt_reg_val: int | None = None
                    for r_idx, r_ins in enumerate(insns):
                        if r_ins.mnemonic == "call" and r_ins.op_str.startswith("0x"):
                            try:
                                r_tgt = int(r_ins.op_str, 16)
                            except ValueError:
                                continue
                            if sym_by_addr.get(r_tgt) in ("readdir", "readdir64"):
                                for fwd in range(r_idx + 1, min(len(insns), r_idx + 14)):
                                    fi = insns[fwd]
                                    if fi.mnemonic == "cmp" and "," in fi.op_str:
                                        rhs = fi.op_str.split(",", 1)[1].strip()
                                        try:
                                            cv = int(rhs, 0)
                                            if cv == 4 and dt_dir_val is None:
                                                dt_dir_val = cv
                                            elif cv == 8 and dt_reg_val is None:
                                                dt_reg_val = cv
                                        except ValueError:
                                            pass
                                break
                    key_functions["directory_walker"] = {"name": dem, "va": f"0x{va:X}"}
                    directory_walker = {
                        "function": dem,
                        "function_va": f"0x{va:X}",
                        "raw_va": va,
                        "dir_entry_type_value": dt_dir_val,
                        "reg_file_entry_type_value": dt_reg_val,
                    }

                # Collect RSA padding constants mentioned in logging/error strings
                for s in func_strs:
                    for mpad in re.finditer(r"RSA_[A-Z0-9_]+_PADDING", s):
                        p = mpad.group(0)
                        if p not in rsa_paddings:
                            rsa_paddings.append(p)

            # Attach pthread_create spawn count to directory_walker if discovered
            if directory_walker is not None:
                raw_w_va = directory_walker.pop("raw_va", None)
                if isinstance(raw_w_va, int) and raw_w_va in pthread_spawn_counts:
                    directory_walker["thread_count"] = pthread_spawn_counts[raw_w_va]
    except Exception:
        pass

    # Fallback CLI flag extraction if binary is stripped (no `main` symbol)
    if not cli_args and (vm_termination_commands or onion_portals or pem_keys):
        for flag in ("-stopvm", "--stop-vm", "-killvm", "-vmonly", "--vm-only", "-path", "-id", "-ep", "-fork", "-logs"):
            if (b"\x00" + flag.encode("ascii") + b"\x00") in data:
                cli_args.append(flag)

    for arg in cli_args:
        al = arg.lower()
        if any(k in al for k in ("stopvm", "stop-vm", "killvm", "kill-vm", "shutdownvm")):
            if arg not in stop_vm_args:
                stop_vm_args.append(arg)
        if any(k in al for k in ("vmonly", "vm-only", "onlyvm", "only-vm")):
            if arg not in vm_only_args:
                vm_only_args.append(arg)

    # Decide if this ELF actually exhibits ransomware characteristics
    strong_signals = sum(
        [
            bool(pem_keys),
            bool(onion_portals),
            bool(vm_termination_commands),
            bool(called_crypto_apis and (aes_modes or asymmetric_algorithms)),
            bool(ransom_functions),
            bool(xml_targeted_extensions),
            bool(ransom_note_filenames),
            bool(asymmetric_algorithms and symmetric_algorithms),
        ]
    )
    if strong_signals < 2 and not (vm_termination_commands and (pem_keys or onion_portals)):
        return None, indicators, iocs

    # Real-world ransomware family attribution (general public markers)
    family: str | None = None
    lower_txt = txt.lower()
    lower_bytes = data.lower()
    if any("royal" in u.lower() for u in onion_portals) or b".royal_u" in data or b"royal_w" in data:
        family = "Royal Ransomware"
    elif b"blacksuit" in lower_bytes:
        family = "BlackSuit Ransomware"
    elif b".c_i_0p" in lower_bytes or b"readme_c_i_0p" in lower_bytes or b"cl0p" in lower_bytes:
        family = "Cl0p Linux Ransomware"
    elif b"akira" in lower_bytes and (onion_portals or vm_termination_commands):
        family = "Akira Ransomware"
    elif b"lockbit" in lower_txt.encode("latin1", errors="ignore"):
        family = "LockBit Linux Ransomware"
    elif b"esxiargs" in lower_txt.encode("latin1", errors="ignore"):
        family = "ESXiArgs Ransomware"
    elif b"helldown" in lower_txt.encode("latin1", errors="ignore"):
        family = "Helldown Ransomware"
    elif b"interlock" in lower_txt.encode("latin1", errors="ignore"):
        family = "Interlock Ransomware"

    if (
        pem_keys
        or (asymmetric_algorithms and symmetric_algorithms)
        or encrypted_extensions
        or xml_targeted_extensions
        or hardcoded_symmetric_keys
        or (symmetric_algorithms and (ransom_note_filenames or file_deletion_apis))
    ) and (
        called_crypto_apis or onion_portals or vm_termination_commands or encrypted_extensions or ransom_note_filenames
    ):
        alg_label = "/".join(asymmetric_algorithms + symmetric_algorithms) or "PEM Public Key"
        if pem_keys:
            key_desc = (
                f"Embedded {pem_keys[0]['key_type']} (prefix={pem_keys[0]['base64_prefix_10']}..., "
                f"bits={pem_keys[0].get('bit_length')})"
            )
        elif hardcoded_symmetric_keys:
            key_desc = f"Hardcoded symmetric key ({hardcoded_symmetric_keys[0].get('key_va')})"
        else:
            key_desc = (
                f"Hybrid encryption ({alg_label}, "
                f"rsa_key_len={hex(rsa_encryption_key_length) if rsa_encryption_key_length else 'unknown'})"
            )
        indicators.append(
            {
                "severity": "malicious",
                "category": "Ransomware",
                "title": f"Linux/ESXi Ransomware File Encryption ({alg_label}{f'-{aes_modes[0]}' if aes_modes else ''})",
                "description": (
                    f"{key_desc} with active crypto APIs {called_crypto_apis[:6]} "
                    f"(AES mode: {aes_modes[0] if aes_modes else 'unknown'}, "
                    f"extensions: {(encrypted_extensions or xml_targeted_extensions)[:6]}, "
                    f"notes: {ransom_note_filenames[:2]}, emails: {contact_emails[:2]}, "
                    f"targets: {targeted_directories[:8]}, delete_apis: {file_deletion_apis})."
                ),
                "mitre_tactic": "Impact",
                "mitre_technique": "T1486",
                "score_weight": 85 if (hardcoded_symmetric_keys or ransom_note_filenames) else 60,
                "source": "static",
                "evidence": {
                    "family": family,
                    "pem_prefix_10": pem_keys[0]["base64_prefix_10"] if pem_keys else None,
                    "aes_modes": aes_modes,
                    "called_crypto_apis": called_crypto_apis[:10],
                    "encrypted_extensions": encrypted_extensions,
                    "xml_targeted_extensions": xml_targeted_extensions,
                    "targeted_directories": targeted_directories,
                    "targeted_directory_count": len(targeted_directories),
                    "ransom_note_filenames": ransom_note_filenames,
                    "contact_emails": contact_emails,
                    "contact_email_count": len(contact_emails),
                    "file_deletion_apis": file_deletion_apis,
                    "hardcoded_symmetric_keys": hardcoded_symmetric_keys[:4],
                    "rsa_encryption_key_length_hex": hex(rsa_encryption_key_length) if rsa_encryption_key_length else None,
                },
            }
        )

    if vm_termination_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": "ESXi / Hypervisor Virtual Machine Termination Routine",
                "description": f"Binary contains hypervisor VM-kill commands: {', '.join(vm_termination_commands[:3])}",
                "mitre_tactic": "Impact",
                "mitre_technique": "T1489",
                "score_weight": 45,
                "source": "static",
                "evidence": {
                    "family": family,
                    "commands": vm_termination_commands[:5],
                    "stop_vm_args": stop_vm_args,
                    "vm_only_args": vm_only_args,
                },
            }
        )

    if onion_portals:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Ransomware",
                "title": "Embedded Tor (.onion) Ransomware Extortion Portal",
                "description": f"Ransom note template references Tor portal: {', '.join(onion_portals[:3])}",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1090.003",
                "score_weight": 35,
                "source": "static",
                "evidence": {"family": family, "onion_portals": onion_portals[:5]},
            }
        )

    meta: dict[str, Any] = {
        "family": family,
        "arch": elf_arch,
        "pem_public_keys": pem_keys,
        "primary_public_key_prefix_10": pem_keys[0]["base64_prefix_10"] if pem_keys else None,
        "onion_portals": onion_portals,
        "primary_onion_portal": onion_portals[0] if onion_portals else None,
        "vm_termination_commands": vm_termination_commands,
        "targeted_vm_extensions": targeted_vm_extensions,
        "targeted_directories": targeted_directories,
        "targeted_directory_count": len(targeted_directories),
        "daemon_names": daemon_names,
        "xml_targeted_extensions": xml_targeted_extensions,
        "xml_targeted_extension_count": len(xml_targeted_extensions),
        "xml_parser_function": xml_parser_function,
        "directory_walker": directory_walker,
        "pthread_spawn_counts": {f"0x{k:X}": v for k, v in pthread_spawn_counts.items()},
        "cli_args": cli_args,
        "stop_vm_args": stop_vm_args,
        "vm_only_args": vm_only_args,
        "called_crypto_apis": called_crypto_apis,
        "symmetric_algorithms": symmetric_algorithms,
        "asymmetric_algorithms": asymmetric_algorithms,
        "aes_modes": aes_modes,
        "primary_aes_mode": aes_modes[0] if aes_modes else None,
        "rsa_paddings": rsa_paddings,
        "rsa_test_encrypt": rsa_test_encrypt,
        "rsa_encryption_key_length": rsa_encryption_key_length,
        "rsa_encryption_key_length_hex": hex(rsa_encryption_key_length) if rsa_encryption_key_length is not None else None,
        "hardcoded_symmetric_keys": hardcoded_symmetric_keys,
        "file_deletion_apis": file_deletion_apis,
        "contact_emails": contact_emails,
        "contact_email_count": len(contact_emails),
        "encrypt_file_call_sites": encrypt_file_call_sites,
        "encrypted_extensions": encrypted_extensions,
        "ransom_note_filenames": ransom_note_filenames,
        "padding_analysis": padding_analysis,
        "key_functions": key_functions,
        "ransom_functions": ransom_functions[:20],
    }
    return meta, indicators, iocs
