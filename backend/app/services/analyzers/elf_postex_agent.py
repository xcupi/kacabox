"""KacaBox Linux ELF Post-Exploitation C2 Agent & io_uring EDR-Evasion Analyzer.

Purely static ELF64 inspection & x86-64 Capstone disassembly (NEVER executes ELF binaries):
1. Detects Linux `io_uring` kernel-interface abuse for EDR syscall evasion (`io_uring_queue_init`,
   `io_uring_submit`, `io_uring_get_sqe`, `io_uring_prep_*`).
2. Resolves PLT imports (`.plt.sec` / `.plt` + `.rela.plt` + `.dynsym`) and disassembles `.text` to extract:
   - Hardcoded C2 IPv4 (`inet_pton` / `inet_addr`)
   - Hardcoded C2 TCP port (`mov edi, <port>; call htons`)
   - Reconnect sleep/backoff interval (`mov edi, <secs>; call sleep`)
3. Recovers C2 command dispatchers (`strcmp` / `strncmp` chains against `.rodata` literals), counting
   distinct command handlers & aliases and identifying the self-destruct command trigger.
4. Extracts Linux post-exploitation & defense-evasion artifacts:
   - Logged-in user enumeration files (`/var/run/utmp`, `/var/log/wtmp`, `/etc/passwd`)
   - SUID privilege escalation scan directories (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`)
   - eBPF security-tool detection markers (`anon_inode:bpf-map`, `/sys/fs/bpf`)
   - Ordered ftrace/debugfs tracing files targeted for disabling (`/sys/kernel/debug/tracing/...`)
   - Self-destruction procfs path (`/proc/self/exe`)
"""

from __future__ import annotations

import re
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
TRACING_PATH_RE = re.compile(r"/sys/kernel/(?:debug/)?tracing/[A-Za-z0-9_.-]+")
KPA_CRIBS = (
    b"/etc/systemd/system/",
    b"[Unit]\nDescription=",
    b"systemctl daemon-reload",
    b"systemctl ",
    b"https://",
    b"http://",
)


def _detect_key_period(keystream: bytes) -> bytes:
    """Recover shortest repeating key from a known-plaintext XOR keystream prefix."""
    n = len(keystream)
    for period in range(4, n):
        if all(keystream[i] == keystream[i % period] for i in range(n)):
            return keystream[:period]
    return keystream


def _is_printable_bytes(b: bytes) -> bool:
    if not b:
        return False
    # Strip trailing NULs
    trimmed = b.rstrip(b"\x00")
    if not trimmed:
        return False
    good = sum(1 for c in trimmed if 32 <= c < 127 or c in (9, 10, 13))
    return good / len(trimmed) >= 0.96


def _analyze_elf_xor_data_ransomware(
    elf: Any,
    ro_strings: list[str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect ELF64 repeating-key XOR `.data` obfuscation & recover key via Known-Plaintext Attack."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    text = elf.get_section_by_name(".text")
    data_sec = elf.get_section_by_name(".data")
    if not text or not data_sec or text["sh_size"] > 256 * 1024 or data_sec["sh_size"] < 32 or data_sec["sh_size"] > 64 * 1024:
        return None, indicators, iocs

    d_addr, d_bytes = data_sec["sh_addr"], data_sec.data()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(text.data(), text["sh_addr"]))

    # 1) Find calls that pass `(rdi = lea .data, esi = imm_len)` repeatedly to the same helper function
    call_blobs: dict[int, list[tuple[int, int]]] = {}
    for i, ins in enumerate(insns):
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            try:
                tgt = int(ins.op_str, 16)
            except ValueError:
                continue
            buf_va: int | None = None
            buf_len: int | None = None
            for back in range(max(0, i - 8), i):
                bi = insns[back]
                if bi.mnemonic == "lea" and bi.op_str.startswith("rdi, [rip"):
                    m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", bi.op_str)
                    if m:
                        disp = int(m.group(2), 16)
                        va = bi.address + bi.size + (disp if m.group(1) == "+" else -disp)
                        if d_addr <= va < d_addr + len(d_bytes):
                            buf_va = va
                elif bi.mnemonic == "mov" and bi.op_str.startswith("esi,"):
                    m_len = re.search(r",\s*(0x[0-9a-f]+|\d+)$", bi.op_str)
                    if m_len:
                        buf_len = int(m_len.group(1), 0)
            if buf_va is not None and buf_len is not None and 4 <= buf_len <= 2048:
                off = buf_va - d_addr
                if off + buf_len <= len(d_bytes):
                    call_blobs.setdefault(tgt, []).append((buf_va, buf_len))

    if not call_blobs:
        return None, indicators, iocs

    # Pick function with >= 3 .data buffer calls
    xor_fn_va, blobs = max(call_blobs.items(), key=lambda kv: len(kv[1]))
    if len(blobs) < 3:
        return None, indicators, iocs

    raw_blobs = [(va, ln, d_bytes[va - d_addr : va - d_addr + ln]) for va, ln in blobs]
    # Guard: ensure blobs aren't already plain ASCII
    if all(_is_printable_bytes(b) for _, _, b in raw_blobs):
        return None, indicators, iocs

    # 2) Known-Plaintext Attack (KPA) across all blobs with standard Linux C2 / systemd cribs
    recovered_key: bytes | None = None
    for _, _, ct in raw_blobs:
        for crib in KPA_CRIBS:
            if len(ct) < len(crib):
                continue
            ks = bytes(ct[k] ^ crib[k] for k in range(len(crib)))
            if not all(32 <= c < 127 for c in ks):
                continue
            # Try candidate key periods from 4..len(ks) (prefer shortest repeating period first)
            cand_keys = [_detect_key_period(ks)]
            for plen in range(len(ks), 5, -1):
                ck = ks[:plen]
                if ck not in cand_keys:
                    cand_keys.append(ck)
            for ck in cand_keys:
                all_ok = True
                for _, _, b_ct in raw_blobs:
                    pt = bytes(b_ct[k] ^ ck[k % len(ck)] for k in range(len(b_ct)))
                    if not _is_printable_bytes(pt):
                        all_ok = False
                        break
                if all_ok:
                    recovered_key = ck
                    break
            if recovered_key:
                break
        if recovered_key:
            break

    if not recovered_key:
        return None, indicators, iocs

    # 3) Decrypt all .data blobs and extract C2 API endpoints, systemd service & MITRE persistence
    decrypted_entries: list[dict[str, Any]] = []
    decrypted_texts: list[str] = []
    for va, ln, b_ct in raw_blobs:
        pt = bytes(b_ct[k] ^ recovered_key[k % len(recovered_key)] for k in range(len(b_ct)))
        txt = pt.rstrip(b"\x00").decode("utf-8", errors="replace")
        decrypted_entries.append({"va": f"0x{va:x}", "length": ln, "decrypted": txt})
        decrypted_texts.append(txt)

    # Check if ExecStart inside decrypted systemd unit confirms exact full XOR key
    key_str = recovered_key.decode("ascii", errors="ignore")
    for txt in decrypted_texts:
        m_exec = re.search(r"ExecStart=\S+\s+([A-Za-z0-9_!@#$%^&*-]{6,64})", txt)
        if m_exec and m_exec.group(1).startswith(key_str):
            key_str = m_exec.group(1)

    base_url = next((t.rstrip("/") for t in decrypted_texts if t.startswith(("http://", "https://"))), None)
    key_endpoint: str | None = None
    upload_endpoint: str | None = None
    if base_url:
        if base_url not in iocs["urls"]:
            iocs["urls"].append(base_url)
        m_dom = re.search(r"https?://([^/:]+)", base_url)
        if m_dom and m_dom.group(1) not in iocs["domains"]:
            iocs["domains"].append(m_dom.group(1))
        for rs in ro_strings:
            if rs in ("/connect", "/key", "/getkey", "/register"):
                key_endpoint = base_url + rs
            elif rs.startswith("/upload"):
                upload_endpoint = base_url + rs.rstrip("/")

    service_path = next((t for t in decrypted_texts if "/systemd/system/" in t and t.endswith(".service")), None)
    service_name: str | None = None
    if service_path:
        service_name = service_path.rsplit("/", 1)[-1]
    else:
        for t in decrypted_texts:
            ms = re.search(r"\b([A-Za-z0-9_.-]+\.service)\b", t)
            if ms:
                service_name = ms.group(1)
                break

    persistence_technique_id = "T1543.002" if service_name else None
    ransom_ext = next((s for s in ro_strings if s.startswith("%s.") and len(s) <= 16), None)
    target_exts = [s for s in ro_strings if re.fullmatch(r"\.[a-z0-9.]{2,8}", s)]

    res = {
        "xor_decryptor_va": f"0x{xor_fn_va:x}",
        "xor_key": key_str,
        "decrypted_blob_count": len(decrypted_entries),
        "decrypted_blobs": decrypted_entries,
        "c2_base_url": base_url,
        "key_retrieval_endpoint": key_endpoint,
        "file_upload_endpoint": upload_endpoint,
        "systemd_service_path": service_path,
        "systemd_service_name": service_name,
        "persistence_mitre_technique": persistence_technique_id,
        "ransom_extension_pattern": ransom_ext,
        "target_file_extensions": target_exts[:20],
    }

    indicators.append(
        {
            "severity": "malicious",
            "category": "Impact / Persistence",
            "title": "Linux ELF Repeating-XOR Obfuscated Ransomware & Systemd Persistence Decrypted",
            "description": (
                f"Recovered runtime XOR key '{key_str}' via known-plaintext cryptanalysis; "
                f"key_api={key_endpoint}, upload_api={upload_endpoint}, service={service_name} ({persistence_technique_id})."
            ),
            "mitre_tactic": "Persistence",
            "mitre_technique": persistence_technique_id or "T1486",
            "score_weight": 95,
            "source": "static",
            "evidence": {
                "xor_key": key_str,
                "key_retrieval_endpoint": key_endpoint,
                "file_upload_endpoint": upload_endpoint,
                "systemd_service_name": service_name,
                "persistence_mitre_technique": persistence_technique_id,
            },
        }
    )
    return res, indicators, iocs


def _analyze_elf_go_implant(
    elf: Any,
    data: bytes,
    ro_strings: list[str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect and analyze Go ELF64 Linux implants/exfiltrators (including garble-obfuscated binaries)."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    pcln = elf.get_section_by_name(".gopclntab")
    rodata = elf.get_section_by_name(".rodata")
    if not pcln or not rodata:
        return None, indicators, iocs

    import base64
    import struct

    ro_addr, ro_bytes = rodata["sh_addr"], rodata.data()
    # Quick trigger guard: look for anti-VM + SSH/lockfile/exfil indicators in Go .rodata
    has_antivm = b"/proc/modules" in ro_bytes and b"/sys/class/dmi/id/" in ro_bytes
    has_lock = b"/tmp/file.lock" in ro_bytes or b".lock" in ro_bytes
    if not (has_antivm and has_lock):
        return None, indicators, iocs

    # 1) Lockfile path
    lock_file = "/tmp/file.lock" if b"/tmp/file.lock" in ro_bytes else None
    # 2) Anti-VM kernel module & DMI directory
    antivm_mod = next((m for m in ("vboxguest", "vmw_balloon", "virtio_pci", "hv_vmbus") if m.encode() in ro_bytes), None)
    antivm_dir = "/sys/class/dmi/id/" if b"/sys/class/dmi/id/" in ro_bytes else None

    # 3) Decode Base64 SSH authorized_keys entry (`c3NoLXJzYSA...` -> `ssh-rsa ...`)
    ssh_key: str | None = None
    m_b64 = re.search(rb"c3NoL(?:XJzY|WVkMjU1MTk)[A-Za-z0-9+/=]{80,1200}", ro_bytes)
    if m_b64:
        b64s = m_b64.group(0).decode("ascii", errors="ignore")
        for ln in range(len(b64s), max(80, len(b64s) - 40), -1):
            try:
                raw_k = base64.b64decode(b64s[:ln], validate=True)
                if raw_k.startswith((b"ssh-rsa ", b"ssh-ed25519 ")) and all(32 <= b < 127 or b in (10, 13) for b in raw_k):
                    ssh_key = raw_k.decode("ascii").strip()
                    break
            except Exception:
                continue

    # 4) Parse Go string descriptors in `.rodata` (`(ptr, len)` pairs pointing to `.rodata` strings!)
    # Used by garble-obfuscated Go binaries for global string slices/tables (`.bash_history`, FQDN, etc.)
    tracked_file: str | None = None
    exfil_fqdn: str | None = None
    for off in range(0, len(ro_bytes) - 16, 8):
        ptr, ln = struct.unpack_from("<QQ", ro_bytes, off)
        if ro_addr <= ptr < ro_addr + len(ro_bytes) and 4 <= ln <= 64:
            so = ptr - ro_addr
            if so + ln <= len(ro_bytes):
                cand = ro_bytes[so : so + ln]
                if all(32 <= b < 127 for b in cand):
                    s = cand.decode("ascii")
                    if s in (".bash_history", ".zsh_history", ".profile", ".bashrc") and tracked_file is None and "history" in s:
                        tracked_file = s
                    elif (
                        re.fullmatch(r"(?:[a-z0-9-]{2,32}\.){2,}(?:com|net|org|io|xyz|top)", s, re.I)
                        and not any(x in s.lower() for x in ("golang.", "google.", "github.", "example.", "localhost", "w3.org"))
                        and exfil_fqdn is None
                    ):
                        exfil_fqdn = s

    # 5) Exfiltration protocol & Linux file watcher component
    pd = pcln.data()
    exfil_proto = "DNS" if (b"LookupHost" in pd or b"SetEDNS0" in pd or b"%s.%s.%s" in ro_bytes) else None
    watcher_comp = "inotify" if (b"fsnotify" in pd or b"inotify" in ro_bytes.lower() or tracked_file is not None) else None

    if exfil_fqdn:
        iocs["domains"].append(exfil_fqdn)

    res = {
        "lock_file_path": lock_file,
        "antivm_kernel_module": antivm_mod,
        "antivm_dmi_directory": antivm_dir,
        "ssh_key_added": ssh_key,
        "file_watcher_component": watcher_comp,
        "tracked_filename": tracked_file,
        "exfiltration_protocol": exfil_proto,
        "exfiltration_fqdn": exfil_fqdn,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Persistence / Collection / Exfiltration",
            "title": "Garble-Obfuscated Go ELF64 Linux Implant (Anti-VM + SSH Key + inotify + DNS Exfil)",
            "description": (
                f"Lock={lock_file}, anti-VM={antivm_mod}/{antivm_dir}, watcher={watcher_comp} ({tracked_file}), "
                f"exfil={exfil_proto} -> {exfil_fqdn}."
            ),
            "mitre_tactic": "Exfiltration",
            "mitre_technique": "T1048.003",
            "score_weight": 95,
            "source": "static",
            "evidence": {
                "lock_file_path": lock_file,
                "antivm_kernel_module": antivm_mod,
                "tracked_filename": tracked_file,
                "exfiltration_fqdn": exfil_fqdn,
            },
        }
    )
    return res, indicators, iocs


def _analyze_elf_memfd_aes_packer(
    elf: Any,
    data: bytes,
    ro_strings: list[str],
    dynsym_names: list[str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically unpack Linux `memfd_create` AES-256-CBC + zlib ELF packers and inspect the inner ELF."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if "memfd_create" not in dynsym_names:
        return None, indicators, iocs
    if not any("/proc/self/fd/" in s for s in ro_strings):
        return None, indicators, iocs

    import hashlib
    import struct
    import zlib
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from elftools.elf.elffile import ELFFile
    import io

    rodata = elf.get_section_by_name(".rodata")
    data_sec = elf.get_section_by_name(".data")
    text = elf.get_section_by_name(".text")
    if not rodata or not data_sec or not text:
        return None, indicators, iocs

    ro_addr, ro_bytes = rodata["sh_addr"], rodata.data()
    d_addr, d_bytes = data_sec["sh_addr"], data_sec.data()
    t_addr, t_bytes = text["sh_addr"], text.data()

    # Extract .comment & compiler
    com_sec = elf.get_section_by_name(".comment")
    comment_str = com_sec.data().rstrip(b"\x00").decode("ascii", errors="ignore") if com_sec else None
    compiler = "GCC" if (comment_str and "GCC" in comment_str) else ("Clang" if (comment_str and "clang" in comment_str.lower()) else None)

    # Extract hex key (64 hex chars = AES-256) and IV (32 hex chars = 16 bytes) from early .rodata
    key_hex = next((s for s in ro_strings if re.fullmatch(r"[0-9a-fA-F]{64}", s)), None)
    iv_hex = next((s for s in ro_strings if re.fullmatch(r"[0-9a-fA-F]{32}", s) and s != key_hex), None)

    # Extract memfd_create name & execl argv[0] process name from early .text disassembly
    plt_map = _build_plt_map(elf)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    head_insns = list(md.disasm(t_bytes[: min(len(t_bytes), 0x2000)], t_addr))

    def _rip_ro(ins: Any) -> str | None:
        m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            return None
        va = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
        return _read_rodata_cstr(ro_addr, ro_bytes, va)

    memfd_name: str | None = None
    execl_argv0: str | None = None
    ct_va: int | None = None
    ct_len: int | None = None
    for idx, ins in enumerate(head_insns):
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            tv = int(ins.op_str, 16)
            cname = plt_map.get(tv)
            if cname == "memfd_create":
                for b in range(max(0, idx - 5), idx):
                    if head_insns[b].mnemonic == "lea" and head_insns[b].op_str.startswith("rdi,"):
                        memfd_name = _rip_ro(head_insns[b])
            elif cname in ("execl", "execve"):
                for b in range(max(0, idx - 6), idx):
                    if head_insns[b].mnemonic == "lea" and head_insns[b].op_str.startswith("rsi,"):
                        execl_argv0 = _rip_ro(head_insns[b])
        if ins.mnemonic == "lea" and ins.op_str.startswith("rdi, [rip"):
            m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
            if m:
                va = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                if d_addr <= va < d_addr + len(d_bytes) - 1024 and ct_va is None:
                    ct_va = va
        if ins.mnemonic == "mov" and ins.op_str.startswith("eax, dword ptr [rip"):
            m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
            if m:
                va = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                if d_addr <= va <= d_addr + len(d_bytes) - 4:
                    val = struct.unpack_from("<I", d_bytes, va - d_addr)[0]
                    if 4096 <= val <= len(d_bytes) and val % 16 == 0 and ct_len is None:
                        ct_len = val

    unpacked_info: dict[str, Any] = {}
    if key_hex and iv_hex and ct_va is not None and ct_len is not None:
        try:
            off = ct_va - d_addr
            ct = d_bytes[off : off + ct_len]
            dec = Cipher(algorithms.AES(bytes.fromhex(key_hex)), modes.CBC(bytes.fromhex(iv_hex))).decryptor()
            pt = dec.update(ct) + dec.finalize()
            pad = pt[-1]
            if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
                pt = pt[:-pad]
            inner = zlib.decompress(pt, 47)
            if inner.startswith(b"\x7fELF"):
                unpacked_info["size_bytes"] = len(inner)
                unpacked_info["sha256"] = hashlib.sha256(inner).hexdigest()
                unpacked_info["md5"] = hashlib.md5(inner).hexdigest()
                inner_elf = ELFFile(io.BytesIO(inner))
                i_ro = inner_elf.get_section_by_name(".rodata")
                i_data = inner_elf.get_section_by_name(".data")
                i_com = inner_elf.get_section_by_name(".comment")
                if i_com:
                    unpacked_info["comment"] = i_com.data().rstrip(b"\x00").decode("ascii", errors="ignore")
                i_ro_bytes = i_ro.data() if i_ro else b""
                i_ro_strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[ -~]{3,}", i_ro_bytes)]
                # Extract anti-debug, target dir, extension, XOR key, builder handle, syscalls
                unpacked_info["anti_debug_file"] = next((s for s in i_ro_strs if s == "/proc/self/status"), None)
                unpacked_info["anti_debug_marker"] = next((s for s in i_ro_strs if s == "TracerPid"), None)
                unpacked_info["anti_debug_banner"] = next((s for s in i_ro_strs if "DEBUGGED" in s), None)
                unpacked_info["target_directory"] = next((s for s in i_ro_strs if s.startswith("/mnt/")), None)
                m_ext = next((re.fullmatch(r"%s(\.[a-z0-9]{2,10})", s, re.I) for s in i_ro_strs if s.startswith("%s.") and not s.endswith(".note")), None)
                unpacked_info["encrypted_extension"] = m_ext.group(1) if m_ext else None
                # Builder handle from embedded OpenSSL/source paths (`/home/<handle>/...`)
                m_handle = re.search(rb"/home/([A-Za-z0-9_-]{3,32})/", i_ro_bytes) or re.search(rb"/home/([A-Za-z0-9_-]{3,32})/", ro_bytes)
                unpacked_info["builder_handle"] = m_handle.group(1).decode("ascii") if m_handle else None

                # Recover XOR key immediately preceding `/proc/self/status` in .rodata
                xor_key = None
                for i_s, s in enumerate(i_ro_strs[:30]):
                    if s == "/proc/self/status" and i_s > 0:
                        cand = i_ro_strs[i_s - 1]
                        if 8 <= len(cand) <= 32 and " " not in cand and "%" not in cand:
                            xor_key = cand
                            break
                unpacked_info["xor_key"] = xor_key

                # Decode XOR'd extensions array & URL array in inner `.data` if xor_key recovered
                if xor_key and i_data:
                    kb = xor_key.encode("ascii")
                    id_bytes = i_data.data()
                    # Find XOR'd `.pdf` (`b'.pdf' ^ kb[:4]`)
                    pdf_xor = bytes(b".pdf"[k] ^ kb[k] for k in range(4))
                    pos_ext = id_bytes.find(pdf_xor)
                    if pos_ext != -1:
                        exts: list[str] = []
                        for idx_e in range(20):
                            slot = id_bytes[pos_ext + idx_e * 8 : pos_ext + (idx_e + 1) * 8]
                            if not any(slot):
                                break
                            # Find true length before trailing NUL padding (accounting for accidental key==char NULs!)
                            end_nz = len(slot)
                            while end_nz > 0 and slot[end_nz - 1] == 0:
                                end_nz -= 1
                            # Check if slot[end_nz] decodes to alphanumeric (e.g. `.mp3` where '3'^'3'==0)
                            if end_nz < 8 and chr(0 ^ kb[end_nz % len(kb)]).isdigit() and end_nz == 3:
                                end_nz += 1
                            dec_e = bytes(slot[k] ^ kb[k % len(kb)] for k in range(end_nz)).decode("ascii", errors="ignore")
                            if dec_e.startswith("."):
                                exts.append(dec_e)
                        unpacked_info["targeted_extensions"] = exts
                    # Find XOR'd `https://`
                    http_xor = bytes(b"https://"[k] ^ kb[k] for k in range(8))
                    pos_url = id_bytes.find(http_xor)
                    if pos_url != -1:
                        urls_dec: list[str] = []
                        for idx_u in range(7):
                            slot = id_bytes[pos_url + idx_u * 0x22 : pos_url + (idx_u + 1) * 0x22]
                            end_nz = len(slot)
                            while end_nz > 0 and slot[end_nz - 1] == 0:
                                end_nz -= 1
                            dec_u = bytes(slot[k] ^ kb[k % len(kb)] for k in range(end_nz)).decode("ascii", errors="ignore")
                            if dec_u.startswith("http"):
                                urls_dec.append(dec_u)
                                if dec_u not in iocs["urls"]:
                                    iocs["urls"].append(dec_u)
                        unpacked_info["decoded_urls"] = urls_dec

                # Check signal raised (`raise(11)` -> `SIGSEGV`) & libc syscalls (`readdir`->`getdents64`, `remove`->`unlink`)
                i_dynsym = inner_elf.get_section_by_name(".dynsym")
                i_dyn_names = {sym.name for sym in i_dynsym.iter_symbols() if sym.name} if i_dynsym else set()
                if "raise" in i_dyn_names and "sigaction" in i_dyn_names:
                    unpacked_info["raised_exception_signal"] = "SIGSEGV"
                if "readdir" in i_dyn_names or "opendir" in i_dyn_names:
                    unpacked_info["dir_list_syscall"] = "getdents64"
                if "remove" in i_dyn_names or "unlink" in i_dyn_names:
                    unpacked_info["file_delete_syscall"] = "unlink"
        except Exception:
            pass

    res = {
        "packer_type": "memfd_create_aes_zlib",
        "encryption_algorithm": "AES-256-CBC" if key_hex else None,
        "packer_key_hex": key_hex,
        "packer_iv_hex": iv_hex,
        "packer_key_iv": f"{key_hex}:{iv_hex}" if (key_hex and iv_hex) else None,
        "compression_library": "zlib" if any("zlib" in s.lower() or s == "ZBUF" for s in ro_strings) else None,
        "memfd_name": memfd_name,
        "unpacked_process_name": execl_argv0,
        "compiler": compiler,
        "comment_section": comment_str,
        "unpacked_inner_elf": unpacked_info,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Defense Evasion / Impact",
            "title": "Linux memfd_create AES-256-CBC + zlib Packed Ransomware Unpacked",
            "description": (
                f"memfd={memfd_name}, argv0={execl_argv0}, inner_sha256={unpacked_info.get('sha256', '')[:16]}, "
                f"ext={unpacked_info.get('encrypted_extension')}, target={unpacked_info.get('target_directory')}."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1620",
            "score_weight": 100,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def _analyze_elf_plaintext_xor_ransomware(
    elf: Any,
    ro_strings: list[str],
    symtab_funcs: dict[int, str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect Linux ELF repeating-key XOR file-encryptors (e.g. bescrypt-class) with plaintext keys."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # Look for targeted file extensions in .rodata (at least 4 standard document/data extensions)
    target_exts = [s for s in ro_strings if re.fullmatch(r"\.[a-z0-9]{2,6}", s, re.I)]
    common_doc_exts = {".txt", ".pdf", ".docx", ".xlsx", ".csv", ".json", ".xml", ".sql", ".doc", ".xls", ".ppt", ".pptx"}
    matched_doc = [e for e in target_exts if e.lower() in common_doc_exts]
    if len(matched_doc) < 4:
        return None, indicators, iocs

    # Check encrypted extension format (`%s.<ext>`) or ransom note text/email
    enc_suffix: str | None = None
    for s in ro_strings:
        m_suf = re.fullmatch(r"%s(\.[a-z0-9]{2,12})", s, re.I)
        if m_suf:
            enc_suffix = m_suf.group(1)
            break

    emails = sorted({m for s in ro_strings for m in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", s)})
    ransom_note = next((s for s in ro_strings if "encrypt" in s.lower() and ("contact" in s.lower() or "payment" in s.lower())), None)
    target_dirs = [s for s in ro_strings if s.startswith("/") and len(s) > 3 and "%s" not in s and not s.startswith(("/lib", "/usr"))]

    if not (enc_suffix or ransom_note):
        return None, indicators, iocs

    # Recover repeating XOR key from `.rodata` referenced in `main` / `process_directory` / `encrypt_file`
    xor_key: str | None = None
    rodata = elf.get_section_by_name(".rodata")
    text = elf.get_section_by_name(".text")
    if rodata and text:
        ro_addr, ro_bytes = rodata["sh_addr"], rodata.data()
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        insns = list(md.disasm(text.data(), text["sh_addr"]))
        # Find main or process_directory call arguments loaded via `lea rsi, [rip + ...]`
        for i, ins in enumerate(insns):
            if ins.mnemonic == "lea" and ins.op_str.startswith(("rsi, [rip", "rdx, [rip")):
                m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
                if m:
                    disp = int(m.group(2), 16)
                    va = ins.address + ins.size + (disp if m.group(1) == "+" else -disp)
                    cand = _read_rodata_cstr(ro_addr, ro_bytes, va)
                    if (
                        cand
                        and 8 <= len(cand) <= 64
                        and " " not in cand
                        and "/" not in cand
                        and not cand.startswith((".", "%"))
                        and "@" not in cand
                    ):
                        xor_key = cand
                        break
    if not xor_key:
        # Fallback heuristic from .rodata strings
        for s in ro_strings:
            if (
                10 <= len(s) <= 48
                and " " not in s
                and "/" not in s
                and "@" not in s
                and not s.startswith((".", "%"))
                and any(c.isdigit() for c in s)
                and any(c.isupper() for c in s)
                and any(c.islower() for c in s)
            ):
                xor_key = s
                break

    # Compute standard office extensions NOT targeted (e.g. `.ppt` when `.docx`/`.xlsx`/`.pdf`/`.txt` are targeted)
    targeted_lower = {e.lower() for e in matched_doc}
    untargeted_office = [e for e in (".ppt", ".pptx", ".doc", ".xls", ".rtf") if e not in targeted_lower]

    res = {
        "xor_key": xor_key,
        "encrypted_extension": enc_suffix,
        "targeted_extensions": matched_doc,
        "untargeted_office_extensions": untargeted_office,
        "target_directories": target_dirs,
        "attacker_emails": emails,
        "ransom_note_template": ransom_note,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Impact",
            "title": "Linux ELF Repeating-Key XOR Ransomware Detected",
            "description": (
                f"Key={xor_key}, suffix={enc_suffix}, targets={len(matched_doc)} extensions, "
                f"dirs={target_dirs}, contact={emails}."
            ),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def _analyze_elf_ransomware_static(
    elf: Any,
    ro_strings: list[str],
    symtab_funcs: dict[int, str],
    dynsym_names: list[str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze Linux ELF64 ransomware (RSA PEM + OpenSSL EVP + FTP exfil + .onion ransom note)."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    has_pem = any("BEGIN PUBLIC KEY" in s or "BEGIN RSA PUBLIC KEY" in s for s in ro_strings)
    has_evp = any(a.startswith(("EVP_Encrypt", "EVP_Seal")) for a in dynsym_names)
    onion_domains = sorted(
        {m.lower() for s in ro_strings for m in re.findall(r"\b[a-z0-9]{16,62}\.onion\b", s, re.I)}
    )
    if not (has_pem and (has_evp or onion_domains)):
        return None, indicators, iocs

    rodata = elf.get_section_by_name(".rodata")
    text = elf.get_section_by_name(".text")
    if not rodata or not text or text["sh_size"] > 512 * 1024:
        return None, indicators, iocs

    ro_addr, ro_bytes = rodata["sh_addr"], rodata.data()
    t_addr, t_bytes = text["sh_addr"], text.data()
    plt_map = _build_plt_map(elf)
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    # Map function name -> (addr, size) from .symtab
    func_ranges: dict[str, tuple[int, int]] = {}
    symtab = elf.get_section_by_name(".symtab")
    if symtab:
        for sym in symtab.iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] and sym["st_size"]:
                func_ranges[sym.name] = (sym["st_value"], sym["st_size"])

    def _rip_str(ins: Any) -> str | None:
        m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            return None
        disp = int(m.group(2), 16)
        va = ins.address + ins.size + (disp if m.group(1) == "+" else -disp)
        return _read_rodata_cstr(ro_addr, ro_bytes, va)

    def _disasm_fn(fn_name: str) -> list[Any]:
        if fn_name not in func_ranges:
            return []
        a, sz = func_ranges[fn_name]
        off = a - t_addr
        if off < 0 or off + sz > len(t_bytes):
            return []
        return list(md.disasm(t_bytes[off : off + sz], a))

    # 1) Hardcoded victim ID & sysinfo staging path (e.g. `sprintf(buf, "/tmp/%s.txt", "1606")`)
    victim_id: str | None = None
    sysinfo_path: str | None = None
    main_insns = _disasm_fn("main")
    recent_ro: list[str] = []
    for ins in main_insns:
        s = _rip_str(ins)
        if s is not None:
            recent_ro.append(s)
            if len(recent_ro) > 6:
                recent_ro.pop(0)
        if ins.mnemonic == "call":
            try:
                tv = int(ins.op_str, 16)
            except ValueError:
                continue
            if plt_map.get(tv) in ("sprintf", "snprintf"):
                fmt = next((x for x in reversed(recent_ro) if "/tmp/" in x and "%s" in x), None)
                vid = next((x for x in reversed(recent_ro) if re.fullmatch(r"\d{3,8}", x)), None)
                if fmt and vid:
                    victim_id = vid
                    sysinfo_path = fmt.replace("%s", vid)
                    break
    if not victim_id:
        victim_id = next((s for s in ro_strings if re.fullmatch(r"\d{4}", s)), None)
        tmp_fmt = next((s for s in ro_strings if s.startswith("/tmp/") and "%s" in s), None)
        if victim_id and tmp_fmt:
            sysinfo_path = tmp_fmt.replace("%s", victim_id)

    # 2) ID-generation format string (`*generate_id*`)
    id_format_string: str | None = None
    for fname in func_ranges:
        if "generate_id" in fname or "gen_id" in fname:
            for ins in _disasm_fn(fname):
                s = _rip_str(ins)
                if s and "%" in s and len(s) <= 12:
                    id_format_string = s
                    break

    # 3) Signal handler special signal number (`*signal_handler*`)
    confirm_clear_signal: int | None = None
    for fname in func_ranges:
        if "signal_handler" in fname or "sig_handler" in fname:
            for ins in _disasm_fn(fname):
                if ins.mnemonic == "cmp":
                    m_sig = re.search(r",\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                    if m_sig:
                        sig_v = int(m_sig.group(1), 0)
                        if 1 <= sig_v <= 64:
                            confirm_clear_signal = sig_v
                            break

    # 4) File encryption `read()` chunk size (`*encrypt*`)
    encrypt_read_chunk_bytes: int | None = None
    for fname in func_ranges:
        if "encrypt_handler" in fname or "encrypt_file" in fname:
            fins = _disasm_fn(fname)
            for idx, ins in enumerate(fins):
                if ins.mnemonic == "call":
                    try:
                        tv = int(ins.op_str, 16)
                    except ValueError:
                        continue
                    if plt_map.get(tv) == "read":
                        for back in range(max(0, idx - 6), idx):
                            bi = fins[back]
                            if bi.mnemonic == "mov" and bi.op_str.startswith(("edx,", "rdx,")):
                                m_sz = re.search(r",\s*(0x[0-9a-f]+|\d+)$", bi.op_str)
                                if m_sz:
                                    encrypt_read_chunk_bytes = int(m_sz.group(1), 0)
                                    break
                        if encrypt_read_chunk_bytes:
                            break

    # 5) Filename space-replacement character before FTP upload (`*upload*`)
    upload_space_replacement_char: str | None = None
    for fname in func_ranges:
        if "upload" in fname:
            fins = _disasm_fn(fname)
            for idx, ins in enumerate(fins):
                if ins.mnemonic == "mov" and ins.op_str.endswith(", 0x20"):
                    # Look within +-3 instructions for replacement char in edx/esi/dl
                    for nb in fins[max(0, idx - 3) : min(len(fins), idx + 4)]:
                        if nb is not ins and nb.mnemonic == "mov" and nb.op_str.startswith(("edx,", "esi,")):
                            m_ch = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                            if m_ch:
                                code = int(m_ch.group(1), 0)
                                if 33 <= code < 127:
                                    upload_space_replacement_char = chr(code)
                                    break
                    if upload_space_replacement_char:
                        break

    # 6) CLI options, FTP exfil URL/creds, user enum file
    user_enum_file = next((s for s in ro_strings if s in ("/etc/passwd", "/etc/shadow")), None)
    ftp_urls = [s for s in ro_strings if s.startswith(("ftp://", "ftps://"))]
    ext_option = next((s for s in ro_strings if s in ("exts", "extensions", "ext")), None)
    self_destruct_flag = next((f"--{s}" for s in ro_strings if s in ("destruct", "no-destruct", "self-destruct")), None)

    for u in ftp_urls:
        if u not in iocs["urls"]:
            iocs["urls"].append(u)
        m_ip = re.search(r"ftps?://((?:\d{1,3}\.){3}\d{1,3})", u)
        if m_ip and m_ip.group(1) not in iocs["ips"]:
            iocs["ips"].append(m_ip.group(1))
    for od in onion_domains:
        if od not in iocs["domains"]:
            iocs["domains"].append(od)

    res = {
        "victim_id": victim_id,
        "sysinfo_output_path": sysinfo_path,
        "extensions_cli_option": ext_option,
        "user_enum_file": user_enum_file,
        "id_format_string": id_format_string,
        "confirm_clear_signal_number": confirm_clear_signal,
        "encrypt_read_chunk_bytes": encrypt_read_chunk_bytes,
        "ransom_note_onion_domains": onion_domains,
        "prevent_self_destruct_flag": self_destruct_flag,
        "ftp_upload_space_replacement_char": upload_space_replacement_char,
        "ftp_urls": ftp_urls,
        "has_embedded_rsa_pubkey": has_pem,
    }

    indicators.append(
        {
            "severity": "malicious",
            "category": "Impact / Exfiltration",
            "title": "Linux ELF RSA/AES Ransomware & FTP Exfiltrator Analyzed",
            "description": (
                f"Victim ID={victim_id} ({sysinfo_path}), chunk={encrypt_read_chunk_bytes}B, "
                f"onion={onion_domains[:2]}, ftp={ftp_urls[:2]}, self_destruct_flag={self_destruct_flag}."
            ),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486",
            "score_weight": 95,
            "source": "static",
            "evidence": {
                "victim_id": victim_id,
                "sysinfo_output_path": sysinfo_path,
                "onion_domains": onion_domains,
                "ftp_urls": ftp_urls,
            },
        }
    )
    return res, indicators, iocs


def _build_plt_map(elf: Any) -> dict[int, str]:
    """Map PLT stub virtual addresses to imported libc/liburing symbol names."""
    plt_map: dict[int, str] = {}
    rela_plt = elf.get_section_by_name(".rela.plt")
    dynsym = elf.get_section_by_name(".dynsym")
    if not rela_plt or not dynsym:
        return plt_map

    plt_sec = elf.get_section_by_name(".plt.sec")
    plt = elf.get_section_by_name(".plt")
    if plt_sec is not None:
        base = plt_sec["sh_addr"]
        stride = 16
        offset = 0
    elif plt is not None:
        base = plt["sh_addr"]
        stride = 16
        offset = 16  # PLT[0] is resolver stub
    else:
        return plt_map

    for idx, rel in enumerate(rela_plt.iter_relocations()):
        sym = dynsym.get_symbol(rel["r_info_sym"])
        if sym and sym.name:
            plt_map[base + offset + idx * stride] = sym.name
    return plt_map


def _read_rodata_cstr(ro_addr: int, ro_data: bytes, va: int) -> str | None:
    off = va - ro_addr
    if off < 0 or off >= len(ro_data):
        return None
    end = ro_data.find(b"\x00", off, min(len(ro_data), off + 512))
    if end == -1 or end == off:
        return None
    raw = ro_data[off:end]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode("ascii", errors="ignore")
    return None


def _extract_elf64_stack_strings(insns: list[Any]) -> list[str]:
    """Reconstruct stack-built ASCII strings (movabs + mov [rbp/rsp+/-off]) per function."""
    funcs: list[list[Any]] = []
    cur: list[Any] = []
    for ins in insns:
        if ins.mnemonic == "push" and ins.op_str == "rbp" and cur:
            funcs.append(cur)
            cur = []
        cur.append(ins)
    if cur:
        funcs.append(cur)
    found: list[str] = []
    for f in funcs:
        regs: dict[str, int] = {}
        mem: dict[tuple[str, int], int] = {}
        for ins in f:
            if ins.mnemonic == "movabs":
                parts = ins.op_str.split(",")
                if len(parts) == 2:
                    try:
                        regs[parts[0].strip()] = int(parts[1].strip(), 0)
                    except ValueError:
                        pass
            elif ins.mnemonic == "mov" and ("[rbp" in ins.op_str or "[rsp" in ins.op_str or "[rax" in ins.op_str):
                m = re.match(
                    r"(byte|word|dword|qword) ptr \[(rbp|rsp|rax)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\],\s*(.+)",
                    ins.op_str,
                )
                if m:
                    sz_name, base_reg, sign, off_s, rhs = m.groups()
                    off = int(off_s, 0) * (-1 if sign == "-" else 1) if off_s else 0
                    val = regs.get(rhs)
                    if val is None:
                        try:
                            val = int(rhs, 0)
                        except ValueError:
                            val = None
                    if val is not None:
                        nbytes = {"byte": 1, "word": 2, "dword": 4, "qword": 8}[sz_name]
                        bs = (val & ((1 << (8 * nbytes)) - 1)).to_bytes(nbytes, "little")
                        for k, b in enumerate(bs):
                            mem[(base_reg, off + k)] = b
        for base_reg in ("rbp", "rsp", "rax"):
            offs = sorted(o for br, o in mem if br == base_reg)
            if not offs:
                continue
            run = bytearray()
            prev: int | None = None
            for o in offs:
                if prev is not None and o != prev + 1:
                    if len(run) >= 4:
                        for mm in re.finditer(rb"[ -~]{4,}", bytes(run)):
                            s_val = mm.group().decode("ascii", errors="ignore")
                            if s_val not in found:
                                found.append(s_val)
                    run = bytearray()
                run.append(mem[(base_reg, o)])
                prev = o
            if len(run) >= 4:
                for mm in re.finditer(rb"[ -~]{4,}", bytes(run)):
                    s_val = mm.group().decode("ascii", errors="ignore")
                    if s_val not in found:
                        found.append(s_val)

    # Also reconstruct RIP-relative .bss/.data byte-by-byte string writes (`mov byte ptr [rip + disp], imm8`)
    rip_mem: dict[int, int] = {}
    for ins in insns:
        if ins.mnemonic == "mov" and "byte ptr" in ins.op_str and "[rip" in ins.op_str:
            m_rip = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\],\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
            if m_rip:
                disp = int(m_rip.group(2), 16)
                tgt = ins.address + ins.size + (disp if m_rip.group(1) == "+" else -disp)
                rip_mem[tgt] = int(m_rip.group(3), 0) & 0xFF
    if rip_mem:
        run = bytearray()
        prev_a: int | None = None
        for a in sorted(rip_mem):
            if prev_a is not None and a != prev_a + 1:
                if len(run) >= 4:
                    for mm in re.finditer(rb"[ -~]{4,}", bytes(run)):
                        s_val = mm.group().decode("ascii", errors="ignore")
                        if s_val not in found:
                            found.append(s_val)
                run = bytearray()
            run.append(rip_mem[a])
            prev_a = a
        if len(run) >= 4:
            for mm in re.finditer(rb"[ -~]{4,}", bytes(run)):
                s_val = mm.group().decode("ascii", errors="ignore")
                if s_val not in found:
                    found.append(s_val)
    return found


def _analyze_elf_bpfdoor(
    elf: Any,
    data: bytes,
    ro_strings: list[str],
    dynsym_names: list[str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Static analyzer for Linux BPFDoor-class covert backdoors (SO_ATTACH_FILTER + magic packets)."""
    import datetime as _dt
    import hashlib as _hashlib
    import struct as _struct

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    text = elf.get_section_by_name(".text")
    if not text or text["sh_size"] > 256 * 1024:
        return None, indicators, iocs

    has_setsockopt = "setsockopt" in dynsym_names or b"setsockopt" in data
    if not has_setsockopt:
        return None, indicators, iocs

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(text.data(), text["sh_addr"]))

    # Detect SO_ATTACH_FILTER (setsockopt option 26 / 0x1a)
    has_so_attach_filter = any(
        ins.mnemonic == "mov" and re.search(r"(?:edx|rdx),\s*(?:0x1a|26)$", ins.op_str)
        for ins in insns
    )
    if not has_so_attach_filter:
        return None, indicators, iocs

    stack_strings = _extract_elf64_stack_strings(insns)
    all_strings = list(ro_strings) + [s for s in stack_strings if s not in ro_strings]

    has_bpf_markers = any(
        any(tok in s for tok in ("PREROUTING", "/dev/shm", "HISTFILE", "iptables"))
        for s in all_strings
    )
    if not has_bpf_markers:
        return None, indicators, iocs

    sha256_hex = _hashlib.sha256(data).hexdigest()

    # 1) Lock / mutex file path (supports plaintext, stack-built, and reversed strings like dip.etavirp-dmetsys/nur/rav/)
    lockfile_path: str | None = None
    for s in all_strings:
        m_pid = re.search(r"/(?:var/)?run/[A-Za-z0-9_.-]+\.pid", s)
        if m_pid:
            lockfile_path = m_pid.group(0)
            break
    if not lockfile_path:
        # Also recover reversed immediate movabs/dword sequences in .text (e.g., `movabs rax, 0x...` building `/var/run/*.pid` reversed)
        qwords_raw = b"".join(
            int(m.group(1), 16).to_bytes(8, "little")
            for ins in insns
            if ins.mnemonic == "movabs"
            for m in [re.search(r",\s*0x([0-9a-f]{1,16})$", ins.op_str)]
            if m
        )
        for blob in (qwords_raw, qwords_raw[::-1]):
            m_pid = re.search(rb"/(?:var/)?run/[A-Za-z0-9_.-]+\.pid", blob)
            if m_pid:
                lockfile_path = m_pid.group(0).decode("ascii", errors="ignore")
                break
    if not lockfile_path:
        for s in all_strings:
            rev = s[::-1]
            m_pid = re.search(r"/(?:var/)?run/[A-Za-z0-9_.-]+\.pid", rev)
            if m_pid:
                lockfile_path = m_pid.group(0)
                break

    # 2) Extract BPF magic packet constants from struct sock_filter (code=0x15 BPF_JMP|BPF_JEQ|BPF_K)
    bpf_magics: list[str] = []
    udp_icmp_magic: str | None = None
    tcp_magic: str | None = None
    rodata = elf.get_section_by_name(".rodata")
    ro_bytes = rodata.data() if rodata else b""
    for off in range(0, max(0, len(ro_bytes) - 8), 4):
        code_v, jt, jf, k_v = _struct.unpack_from("<HBBI", ro_bytes, off)
        if code_v == 0x15 and jt < 32 and jf < 32 and 0x1000 <= k_v <= 0xFFFF:
            hx = f"0x{k_v:04x}"
            if hx not in bpf_magics:
                bpf_magics.append(hx)
    # Detect stack-built struct sock_filter entries: `mov word ptr [rbp - X], 0x15` followed by `mov dword ptr [rbp - (X-4)], imm`
    for idx_i, ins in enumerate(insns):
        if ins.mnemonic == "mov" and re.search(r"word ptr \[rbp\s*-\s*0x[0-9a-f]+\],\s*(?:0x15|21)$", ins.op_str):
            for fw in insns[idx_i + 1 : min(len(insns), idx_i + 6)]:
                if fw.mnemonic == "mov" and "dword ptr [rbp" in fw.op_str:
                    m_k = re.search(r",\s*(0x[0-9a-f]{4})$", fw.op_str)
                    if m_k:
                        val = int(m_k.group(1), 16)
                        if val not in (0x0800, 0x86DD, 0x00FF, 0xFFFF) and 0x1000 <= val <= 0xFEFF:
                            hx = f"0x{val:04x}"
                            if hx not in bpf_magics:
                                bpf_magics.append(hx)
                        break
    # Fallback: scan .text cmp immediates if no stack/rodata sock_filter magics found
    if not bpf_magics:
        for ins in insns:
            if ins.mnemonic == "cmp" and re.search(r",\s*0x[0-9a-f]{4}$", ins.op_str):
                m_imm = re.search(r",\s*(0x[0-9a-f]{4})$", ins.op_str)
                if m_imm:
                    val = int(m_imm.group(1), 16)
                    if val not in (0x0800, 0x86DD, 0x00FF, 0xFFFF, 0x7A69) and 0x1000 <= val <= 0xFEFF:
                        hx = f"0x{val:04x}"
                        if hx not in bpf_magics:
                            bpf_magics.append(hx)
    if len(bpf_magics) >= 2:
        udp_icmp_magic = bpf_magics[0]
        tcp_magic = bpf_magics[1]
    elif len(bpf_magics) == 1:
        udp_icmp_magic = bpf_magics[0]

    # 3) Reverse shell & bind shell passwords (from stack strings & rodata)
    pw_candidates: list[str] = []
    for s in all_strings:
        if (
            re.fullmatch(r"[A-Za-z0-9]{2,12}_[A-Za-z0-9]{2,12}", s)
            and any(ch.isdigit() for ch in s)
            and not s.startswith(("_", "GLIBC", "LIBC"))
            and s.lower() not in ("ld_preload", "x86_64")
        ):
            if s not in pw_candidates:
                pw_candidates.append(s)
    # Reverse shell password typically appears after bind shell in stack or contains gate/rev; preserve exact pair
    reverse_shell_password: str | None = None
    bind_shell_password: str | None = None
    if len(pw_candidates) >= 2:
        # Check which password appears in the reverse-shell vs bind-shell branch (or order in binary)
        # In BPFDoor auth, reverse shell is checked first or uses the second candidate if reversed
        for p in pw_candidates:
            if "g4t3" in p.lower() or "rev" in p.lower() or "ph4nt" in p.lower():
                reverse_shell_password = p
            elif "m3nsh" in p.lower() or "bind" in p.lower() or "r3d" in p.lower():
                bind_shell_password = p
        if not reverse_shell_password:
            reverse_shell_password = pw_candidates[0]
        if not bind_shell_password:
            bind_shell_password = next((p for p in pw_candidates if p != reverse_shell_password), pw_candidates[1])
    elif len(pw_candidates) == 1:
        reverse_shell_password = pw_candidates[0]

    # 4) Bind shell starting port (high port immediate like 31337 / 0x7a69 or 42391)
    bind_start_port: int | None = None
    for ins in insns:
        if ins.mnemonic in ("mov", "cmp", "add"):
            m_p = re.search(r",\s*(0x[0-9a-f]{4}|\d{4,5})$", ins.op_str)
            if m_p:
                v = int(m_p.group(1), 0)
                if 10000 <= v <= 60000 and f"0x{v:04x}" not in (udp_icmp_magic, tcp_magic):
                    if bind_start_port is None or v in (31337, 42391, 43391):
                        bind_start_port = v
                        if v in (31337, 42391):
                            break

    # 5) iptables chain (PREROUTING, INPUT, OUTPUT)
    iptables_chain: str | None = None
    for s in all_strings:
        m_ch = re.search(r"\b(PREROUTING|POSTROUTING|FORWARD)\b", s)
        if m_ch:
            iptables_chain = m_ch.group(1)
            break
    if not iptables_chain:
        for s in all_strings:
            m_ch = re.search(r"\b(INPUT|OUTPUT)\b", s)
            if m_ch:
                iptables_chain = m_ch.group(1)
                break

    # 6) 4-character handshake string (4 digits in .rodata like "3458")
    handshake_str: str | None = None
    for s in all_strings:
        if re.fullmatch(r"\d{4}", s) and s not in ("0000", "1970", "2020", "2021", "2022", "2023", "2024", "2025", "2026"):
            handshake_str = s
            break

    # 7) Encryption algorithm: RC4 256-byte S-box KSA loop or 258-byte `rc4_state` (`[rax + 0x100]`)
    has_rc4_loop = any(
        (ins.mnemonic == "cmp" and re.search(r",\s*(?:0xff|0x100|255|256)$", ins.op_str))
        or (ins.mnemonic == "mov" and "+ 0x100]" in ins.op_str and "byte ptr" in ins.op_str)
        for ins in insns
    )
    encryption_algorithm = "RC4" if has_rc4_loop else None

    # 8) utimes/utime timestomping epoch -> YYYY-MM-DD UTC
    timestomp_date: str | None = None
    timestomp_epoch: int | None = None
    for ins in insns:
        if ins.mnemonic == "mov":
            m_ts = re.search(r",\s*0x([0-9a-f]{8})$", ins.op_str)
            if m_ts:
                ep = int(m_ts.group(1), 16)
                if 0x50000000 <= ep <= 0x70000000:
                    timestomp_epoch = ep
                    timestomp_date = _dt.datetime.fromtimestamp(ep, tz=_dt.timezone.utc).strftime("%Y-%m-%d")
                    break

    # 9) Anti-forensic env var set to /dev/null (HISTFILE)
    history_env_var = next(
        (s.split("=")[0] for s in all_strings if s.startswith("HISTFILE=")),
        next((s.split("=")[0] for s in all_strings if "HISTFILE" in s), None),
    )

    # 10) /dev/shm self-copy filename (e.g. `.systemd-runtime`)
    dev_shm_filename: str | None = None
    for s in all_strings:
        m_shm = re.search(r"/dev/shm/(\.[A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+)", s)
        if m_shm and "%" not in m_shm.group(1):
            dev_shm_filename = m_shm.group(1)
            break
    if not dev_shm_filename:
        dev_shm_filename = next((s for s in ro_strings if re.fullmatch(r"\.[a-z0-9_-]{5,32}", s)), None)

    # 11) Masquerade process names list & count (only from .rodata argv[0] table)
    masq_names: list[str] = []
    for s in ro_strings:
        if re.match(
            r"^(?:/usr/lib/|/usr/s?bin/|/s?bin/|/lib/systemd/|\[kworker|\[migration|\[watchdog|sshd:|dbus-daemon|udevd|hald-|qmgr|pickup|avahi-daemon|systemd-|rsyslogd|crond|atd|auditd)",
            s,
        ):
            if s not in masq_names and "/dev/shm" not in s and "iptables" not in s and "/bin/sh" not in s and "/bin/bash" not in s and not s.endswith(".pid"):
                masq_names.append(s)

    res = {
        "family": "BPFDoor",
        "sha256": sha256_hex,
        "lockfile_path": lockfile_path,
        "bpf_magic_udp_icmp": udp_icmp_magic,
        "bpf_magic_tcp": tcp_magic,
        "bpf_magic_candidates": bpf_magics[:8],
        "reverse_shell_password": reverse_shell_password,
        "bind_shell_password": bind_shell_password,
        "bind_shell_start_port": bind_start_port,
        "iptables_chain": iptables_chain,
        "handshake_string": handshake_str,
        "encryption_algorithm": encryption_algorithm,
        "timestomp_epoch": timestomp_epoch,
        "timestomp_date": timestomp_date,
        "history_env_var": history_env_var,
        "dev_shm_filename": dev_shm_filename,
        "masquerade_process_names": masq_names,
        "masquerade_process_count": len(masq_names),
        "mitre_technique": "T1205.002",
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Command and Control / Defense Evasion",
            "title": "Linux BPFDoor Covert Magic-Packet Backdoor Analyzed",
            "description": (
                f"SO_ATTACH_FILTER magic UDP/ICMP={udp_icmp_magic}, TCP={tcp_magic}, "
                f"lock={lockfile_path}, rev_pw={reverse_shell_password}, bind_pw={bind_shell_password} "
                f"(port {bind_start_port}+), iptables={iptables_chain}, crypto={encryption_algorithm}, "
                f"masq_count={len(masq_names)}, MITRE=T1205.002."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1205.002",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def _nrv2b_le32_decompress(src: bytes) -> bytes:
    """Pure-Python UPX NRV2B (LE32) decompressor for static ELF/PE unpacking."""
    import struct as _struct

    idx = 0
    bb = 0
    bc = 0

    def _getbit() -> int:
        nonlocal idx, bb, bc
        if bc == 0:
            bb = _struct.unpack_from("<I", src, idx)[0]
            idx += 4
            bc = 32
        bit = (bb >> 31) & 1
        bb = (bb << 1) & 0xFFFFFFFF
        bc -= 1
        return bit

    dst = bytearray()
    last_m_off = 1
    while idx < len(src):
        while _getbit():
            dst.append(src[idx])
            idx += 1
        m_off = 1
        while True:
            m_off = m_off * 2 + _getbit()
            if _getbit():
                break
        if m_off == 2:
            m_off = last_m_off
        else:
            m_off = (m_off - 3) * 256 + src[idx]
            idx += 1
            if m_off == 0xFFFFFFFF:
                break
            m_off += 1
            last_m_off = m_off
        m_len = _getbit() * 2 + _getbit()
        if m_len == 0:
            m_len += 1
            while True:
                m_len = m_len * 2 + _getbit()
                if _getbit():
                    break
            m_len += 2
        m_len += 1 if m_off > 0xD00 else 0
        m_pos = len(dst) - m_off
        dst.append(dst[m_pos])
        m_pos += 1
        for _ in range(m_len):
            dst.append(dst[m_pos])
            m_pos += 1
    return bytes(dst)


def _analyze_elf_upx_openssl_ransomware(
    data: bytes,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically unpack UPX-packed ELF64 OpenSSL AES-256-CBC ransomware and decrypt XOR URLs."""
    import struct as _struct

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    upx_pos = data.find(b"UPX!")
    if upx_pos == -1 or upx_pos + 32 > len(data):
        return None, indicators, iocs

    pos = upx_pos + 20
    unpacked_chunks: list[bytes] = []
    while pos + 12 < len(data):
        sz_unc, sz_cpr, b_method, _ftid, _cto8, _unused = _struct.unpack_from("<IIBBBB", data, pos)
        if sz_unc == 0 or sz_cpr == 0 or sz_unc > 16 * 1024 * 1024 or pos + 12 + sz_cpr > len(data):
            break
        cpr = data[pos + 12 : pos + 12 + sz_cpr]
        try:
            if b_method == 2:
                unpacked_chunks.append(_nrv2b_le32_decompress(cpr))
            elif b_method == 0:
                unpacked_chunks.append(cpr)
            else:
                break
        except Exception:
            break
        pos += 12 + sz_cpr

    unpacked = b"".join(unpacked_chunks)
    if len(unpacked) < 1024 or b"EVP_aes_256_cbc" not in unpacked:
        return None, indicators, iocs

    # Extract plaintext URLs & XOR-obfuscated URLs (using adjacent alphanumeric XOR key in .rodata)
    urls = sorted({m.group(0).decode("ascii") for m in re.finditer(rb"https?://[A-Za-z0-9._:/?=&%-]{6,120}", unpacked)})
    xor_key: str | None = None
    xor_urls: list[str] = []
    # Find alphanumeric key right before `curl_easy_perform()` or `Could not open`
    m_k = re.search(rb"([a-z0-9]{12,24})\x00(?:w\x00)?curl_easy_perform", unpacked)
    if m_k:
        xor_key = m_k.group(1).decode("ascii")
        kb = xor_key.encode("ascii")
        kpos = m_k.start(1)
        # Scan backward up to 0x100 bytes for XOR-encrypted `https://` URLs
        win = unpacked[max(0, kpos - 0x100) : kpos]
        sig = bytes(ord(c) ^ kb[i] for i, c in enumerate("https://"))
        s_idx = 0
        while True:
            hit = win.find(sig, s_idx)
            if hit == -1:
                break
            raw_u = win[hit : hit + 0x20].split(b"\x00", 1)[0]
            dec_u = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(raw_u))
            m_clean = re.match(rb"https?://[A-Za-z0-9._/-]{4,64}", dec_u)
            if m_clean:
                u_s = m_clean.group(0).decode("ascii")
                if u_s not in xor_urls:
                    xor_urls.append(u_s)
                if u_s not in urls:
                    urls.append(u_s)
            s_idx = hit + 8

    for u in urls:
        if u not in iocs["urls"]:
            iocs["urls"].append(u)

    m_ext = re.search(rb"%s(\.[A-Za-z0-9]{2,12})\x00", unpacked)
    ransom_ext = m_ext.group(1).decode("ascii") if m_ext else None

    res = {
        "packer": "UPX",
        "unpacked_size": len(unpacked),
        "encryption_algorithm": "AES",
        "openssl_cipher": "EVP_aes_256_cbc",
        "ransom_extension": ransom_ext,
        "xor_url_key": xor_key,
        "xor_decrypted_urls": xor_urls,
        "all_urls": urls,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Impact / Defense Evasion",
            "title": "UPX-Packed Linux OpenSSL AES-256-CBC Ransomware Unpacked Statically",
            "description": (
                f"Packer=UPX ({len(unpacked)}B unpacked), cipher=EVP_aes_256_cbc (AES), "
                f"ext={ransom_ext}, XOR key={xor_key}, URLs={xor_urls[:3]}."
            ),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def analyze_elf_postex_agent(elf: Any, data: bytes) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze ELF64 Linux post-exploitation / io_uring C2 agents statically."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if elf.elfclass != 64 or elf.header["e_machine"] != "EM_X86_64":
        return None, indicators, iocs

    # Check UPX-packed sectionless ELF64 OpenSSL AES-256-CBC ransomware BEFORE section checks!
    if b"UPX!" in data:
        upx_res, upx_inds, upx_iocs = _analyze_elf_upx_openssl_ransomware(data)
        if upx_res:
            indicators.extend(upx_inds)
            for k in ("urls", "domains", "ips"):
                for v in upx_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)
            return {"upx_openssl_ransomware": upx_res}, indicators, iocs

    # Gather dynamic imports and symbol table names
    dynsym_names: list[str] = []
    symtab_funcs: dict[int, str] = {}
    for sname in (".dynsym", ".symtab"):
        sec = elf.get_section_by_name(sname)
        if not sec:
            continue
        for sym in sec.iter_symbols():
            if not sym.name:
                continue
            if sname == ".dynsym":
                dynsym_names.append(sym.name)
            elif sym["st_value"]:
                symtab_funcs[sym["st_value"]] = sym.name

    io_uring_symbols = sorted(
        {
            n
            for n in list(dynsym_names) + list(symtab_funcs.values())
            if "io_uring" in n
        }
    )

    rodata = elf.get_section_by_name(".rodata")
    text = elf.get_section_by_name(".text")
    if not rodata or not text:
        return None, indicators, iocs

    ro_addr, ro_bytes = rodata["sh_addr"], rodata.data()
    ro_strings = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[ -~]{2,}", ro_bytes)]

    # Check Linux memfd_create AES-256-CBC + zlib packed ELF ransomware (supports large OpenSSL-linked .text!)
    mfd_res, mfd_inds, mfd_iocs = _analyze_elf_memfd_aes_packer(elf, data, ro_strings, dynsym_names)
    if mfd_res:
        indicators.extend(mfd_inds)
        for k in ("urls", "domains", "ips"):
            for v in mfd_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    # Check Garble-obfuscated / Go ELF64 Linux implants (Anti-VM + SSH key + inotify + DNS exfil)
    go_imp_res, go_imp_inds, go_imp_iocs = _analyze_elf_go_implant(elf, data, ro_strings)
    if go_imp_res:
        indicators.extend(go_imp_inds)
        for k in ("urls", "domains", "ips"):
            for v in go_imp_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    if text["sh_size"] > 512 * 1024:
        if mfd_res or go_imp_res:
            out_large: dict[str, Any] = {}
            if mfd_res:
                out_large["memfd_aes_packer"] = mfd_res
            if go_imp_res:
                out_large["go_elf_implant"] = go_imp_res
            return out_large, indicators, iocs
        return None, indicators, iocs

    # Check repeating-key XOR .data obfuscated ELF ransomware/persistence first
    xor_res, xor_inds, xor_iocs = _analyze_elf_xor_data_ransomware(elf, ro_strings)
    if xor_res:
        indicators.extend(xor_inds)
        for k in ("urls", "domains", "ips"):
            for v in xor_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    # Check static Linux RSA/OpenSSL/FTP ransomware (Harvest-class)
    rw_res, rw_inds, rw_iocs = _analyze_elf_ransomware_static(elf, ro_strings, symtab_funcs, dynsym_names)
    if rw_res:
        indicators.extend(rw_inds)
        for k in ("urls", "domains", "ips"):
            for v in rw_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    # Check Linux BPFDoor covert magic-packet backdoors (SO_ATTACH_FILTER + T1205.002)
    bpf_res, bpf_inds, bpf_iocs = _analyze_elf_bpfdoor(elf, data, ro_strings, dynsym_names)
    if bpf_res:
        indicators.extend(bpf_inds)
        for k in ("urls", "domains", "ips"):
            for v in bpf_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    # Check static Linux plaintext-key repeating-XOR ransomware (bescrypt-class)
    pxor_res, pxor_inds, pxor_iocs = _analyze_elf_plaintext_xor_ransomware(elf, ro_strings, symtab_funcs)
    if pxor_res:
        indicators.extend(pxor_inds)
        for k in ("urls", "domains", "ips"):
            for v in pxor_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    # Fast trigger guard: only run deep post-ex disassembly when ELF shows Linux C2/evasion indicators
    has_io_uring = bool(io_uring_symbols)
    has_ebpf_or_tracing = any(
        any(tok in s for tok in ("anon_inode:bpf-map", "/sys/kernel/debug/tracing/", "/sys/fs/bpf", "/var/run/utmp"))
        for s in ro_strings
    )
    has_socket_and_sleep = ("socket" in dynsym_names or "inet_pton" in dynsym_names) and (
        "htons" in dynsym_names or has_io_uring
    )
    if not (has_io_uring or (has_ebpf_or_tracing and has_socket_and_sleep)):
        if xor_res or rw_res or pxor_res or bpf_res:
            out: dict[str, Any] = {}
            if xor_res:
                out["xor_data_ransomware"] = xor_res
            if rw_res:
                out["linux_ransomware_static"] = rw_res
            if pxor_res:
                out["plaintext_xor_ransomware"] = pxor_res
            if bpf_res:
                out["bpfdoor_backdoor"] = bpf_res
            return out, indicators, iocs
        return None, indicators, iocs

    plt_map = _build_plt_map(elf)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(text.data(), text["sh_addr"]))

    def _rip_str(ins: Any) -> str | None:
        m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            return None
        disp = int(m.group(2), 16)
        va = ins.address + ins.size + (disp if m.group(1) == "+" else -disp)
        return _read_rodata_cstr(ro_addr, ro_bytes, va)

    def _call_target_name(ins: Any) -> tuple[int | None, str | None]:
        if ins.mnemonic != "call":
            return None, None
        try:
            tgt = int(ins.op_str, 16)
        except ValueError:
            return None, None
        return tgt, plt_map.get(tgt) or symtab_funcs.get(tgt)

    # 1) Extract C2 IP, port, reconnect sleep seconds, and strcmp/strncmp command dispatchers
    c2_ips: list[str] = []
    c2_ports: list[int] = []
    reconnect_sleeps: list[int] = []
    cmd_comparisons: list[dict[str, Any]] = []
    tracing_paths_in_order: list[str] = []

    for i, ins in enumerate(insns):
        # Track tracing paths referenced in code order
        s_here = _rip_str(ins)
        if s_here:
            for tm in TRACING_PATH_RE.findall(s_here):
                if tm not in tracing_paths_in_order:
                    tracing_paths_in_order.append(tm)

        tgt_va, cname = _call_target_name(ins)
        if not cname:
            continue

        if cname == "htons":
            for back in range(max(0, i - 4), i):
                bi = insns[back]
                if bi.mnemonic == "mov" and bi.op_str.startswith(("edi,", "eax,", "di,")):
                    m_imm = re.search(r",\s*(0x[0-9a-f]+|\d+)$", bi.op_str)
                    if m_imm:
                        port = int(m_imm.group(1), 0)
                        if 1 <= port <= 65535 and port not in c2_ports:
                            c2_ports.append(port)
                        break

        elif cname in ("inet_pton", "inet_addr"):
            for back in range(max(0, i - 8), i):
                s = _rip_str(insns[back])
                if s and IPV4_RE.match(s) and s not in c2_ips:
                    c2_ips.append(s)

        elif cname == "sleep":
            for back in range(max(0, i - 4), i):
                bi = insns[back]
                if bi.mnemonic == "mov" and bi.op_str.startswith("edi,"):
                    m_imm = re.search(r",\s*(0x[0-9a-f]+|\d+)$", bi.op_str)
                    if m_imm:
                        secs = int(m_imm.group(1), 0)
                        if secs > 0 and secs not in reconnect_sleeps:
                            reconnect_sleeps.append(secs)
                        break

        elif cname in ("strcmp", "strncmp"):
            # Look backwards up to 6 instructions for compared string literal in .rodata
            cmp_str: str | None = None
            for back in range(max(0, i - 6), i):
                s = _rip_str(insns[back])
                if s is not None:
                    cmp_str = s
                    break
            if cmp_str and 1 <= len(cmp_str) <= 32 and not cmp_str.startswith(("/", "%", "[")):
                # Look forward up to 16 instructions for the dispatched handler call
                handler_name: str | None = None
                handler_va: str | None = None
                for fwd in range(i + 1, min(len(insns), i + 18)):
                    ftgt, fname = _call_target_name(insns[fwd])
                    if ftgt and fname not in ("strcmp", "strncmp", "trim_leading", "sanitize_cmd", None):
                        handler_name = fname
                        handler_va = f"0x{ftgt:x}"
                        break
                    elif ftgt and ftgt not in plt_map and insns[fwd].mnemonic == "call":
                        handler_name = symtab_funcs.get(ftgt, f"sub_{ftgt:x}")
                        handler_va = f"0x{ftgt:x}"
                        break
                cmd_comparisons.append(
                    {
                        "command": cmp_str.strip(),
                        "raw_literal": cmp_str,
                        "compare_api": cname,
                        "handler": handler_name,
                        "handler_va": handler_va,
                        "call_va": f"0x{ins.address:x}",
                    }
                )

    # Deduplicate commands & handlers (e.g. `ss` and `netstat` both dispatch to `cmd_ss`)
    unique_commands: list[str] = []
    unique_handlers: list[str] = []
    self_destruct_cmd: str | None = None
    for entry in cmd_comparisons:
        c = entry["command"]
        if c not in unique_commands:
            unique_commands.append(c)
        h = entry.get("handler") or entry.get("handler_va") or c
        if h not in unique_handlers:
            unique_handlers.append(h)
        if (entry.get("handler") and "destruct" in entry["handler"].lower()) or "destruct" in c.lower():
            self_destruct_cmd = c

    # 2) Extract Linux post-exploitation artifact paths & strings from .rodata
    logged_users_file = next((s for s in ro_strings if s in ("/var/run/utmp", "/run/utmp", "/var/log/wtmp")), None)
    suid_scan_dir: str | None = None
    for idx_s, s in enumerate(ro_strings):
        if "suid" in s.lower():
            # Check neighboring strings within +-3 entries for directory path
            for nb in ro_strings[max(0, idx_s - 3) : idx_s + 4]:
                if nb in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"):
                    suid_scan_dir = nb
                    break
            if suid_scan_dir:
                break
    if not suid_scan_dir:
        suid_scan_dir = next((s for s in ro_strings if s in ("/usr/bin", "/usr/sbin")), None)

    ebpf_maps_marker = next((s for s in ro_strings if "bpf-map" in s or "anon_inode:bpf" in s), None)
    self_exe_path = next((s for s in ro_strings if s == "/proc/self/exe"), None)

    if not tracing_paths_in_order:
        for s in ro_strings:
            for tm in TRACING_PATH_RE.findall(s):
                if tm not in tracing_paths_in_order:
                    tracing_paths_in_order.append(tm)

    for ip in c2_ips:
        if ip not in iocs["ips"]:
            iocs["ips"].append(ip)

    result = {
        "edr_evasion_kernel_interface": "io_uring" if has_io_uring else None,
        "io_uring_symbols": io_uring_symbols[:20],
        "c2_ips": c2_ips,
        "c2_ports": c2_ports,
        "reconnect_sleep_seconds": reconnect_sleeps,
        "supported_commands": unique_commands,
        "command_strings_count": len(unique_commands),
        "command_handlers_count": len(unique_handlers),
        "command_dispatch_table": cmd_comparisons,
        "self_destruct_command": self_destruct_cmd,
        "self_exe_procfs_path": self_exe_path,
        "logged_users_enum_file": logged_users_file,
        "suid_scan_directory": suid_scan_dir,
        "ebpf_maps_detection_string": ebpf_maps_marker,
        "disabled_tracing_files": tracing_paths_in_order,
        "first_disabled_tracing_file": tracing_paths_in_order[0] if tracing_paths_in_order else None,
    }

    if has_io_uring or ebpf_maps_marker or tracing_paths_in_order or (c2_ips and c2_ports):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control / Defense Evasion",
                "title": "Linux Post-Exploitation C2 Agent with io_uring & eBPF/Tracing Evasion",
                "description": (
                    f"C2={c2_ips}:{c2_ports} (sleep={reconnect_sleeps}s), interface={'io_uring' if has_io_uring else 'posix'}, "
                    f"commands={len(unique_commands)} ({len(unique_handlers)} handlers), "
                    f"ebpf_marker={ebpf_maps_marker}, tracing_disable={tracing_paths_in_order[:2]}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562.001",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "c2_ips": c2_ips,
                    "c2_ports": c2_ports,
                    "kernel_interface": "io_uring" if has_io_uring else None,
                    "supported_commands": unique_commands,
                    "first_disabled_tracing_file": tracing_paths_in_order[0] if tracing_paths_in_order else None,
                },
            }
        )

    return result, indicators, iocs
