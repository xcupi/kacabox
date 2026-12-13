r"""KacaBox Go PE64 Static Reverse-Engineering Analyzer (`.gopclntab` + Capstone).

Purely static parsing & disassembly for Go Windows PE64 binaries (NEVER executes binaries):
1. Locates & parses Go 1.18–1.24 `.gopclntab` (`\xf1\xff\xff\xff\x00\x00` / `\xf0\xff\xff\xff\x00\x00`)
   in `.rdata` to recover all `main.*` user functions and stdlib/x-sys call targets.
2. Disassembles `main.*` functions via Capstone x86-64, resolving Go `(ptr, len)` string structs
   in `.rdata`/`.data`, Go stdlib calls (`time.NewTicker`, `encoding/base64.(*Encoding).DecodeString`,
   `net/http.(*Client).Get/Post`), and Windows API wrappers (`GetDriveType`, `registry.OpenKey`).
3. Extracts persistence directories (`C:\Systemlogs\` -> `Systemlogs`), full Registry Run keys +
   value names (`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RUN\HealthCheck`),
   C2 URLs & FQDNs, response encodings, and HTTP POST form/JSON field names!
"""

from __future__ import annotations

import re
import struct
from typing import Any
from urllib.parse import urlparse

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

GOPCLNTAB_MAGICS = (b"\xf1\xff\xff\xff\x00\x00", b"\xf0\xff\xff\xff\x00\x00")
REG_HIVE_MAP = {
    0x80000000: "HKEY_CLASSES_ROOT",
    0x80000001: "HKEY_CURRENT_USER",
    0x80000002: "HKEY_LOCAL_MACHINE",
    0x80000003: "HKEY_USERS",
}


def analyze_go_pe(pe: Any, data: bytes) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Parse Go `.gopclntab` and statically reverse-engineer `main.*` functions in PE64 Go binaries."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        return None, indicators, iocs

    rdata = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata"), None)
    text = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    if not rdata or not text:
        return None, indicators, iocs

    rd = rdata.get_data()
    pcln_idx = -1
    for magic in GOPCLNTAB_MAGICS:
        pcln_idx = rd.find(magic)
        if pcln_idx != -1:
            break
    if pcln_idx == -1 or pcln_idx + 72 > len(rd):
        return None, indicators, iocs

    base = pe.OPTIONAL_HEADER.ImageBase
    rva_rd = base + rdata.VirtualAddress
    end_rd = rva_rd + len(rd)
    rva_td = base + text.VirtualAddress
    td = text.get_data()
    rva_dd = base + data_sec.VirtualAddress if data_sec else 0
    end_dd = rva_dd + len(data_sec.get_data()) if data_sec else 0

    try:
        nfunc, _nfiles, text_start, funcname_off, _cu_off, _filetab_off, _pctab_off, pcln_off = struct.unpack_from(
            "<8Q", rd, pcln_idx + 8
        )
    except struct.error:
        return None, indicators, iocs

    if nfunc == 0 or nfunc > 200000:
        return None, indicators, iocs

    ftab = pcln_idx + pcln_off
    if ftab + (nfunc + 1) * 8 > len(rd):
        return None, indicators, iocs

    addr2name: dict[int, str] = {}
    main_funcs: list[tuple[str, int, int]] = []
    for i in range(nfunc):
        entry_off, funcinfo_off = struct.unpack_from("<II", rd, ftab + i * 8)
        va = text_start + entry_off
        if ftab + funcinfo_off + 8 > len(rd):
            continue
        name_off = struct.unpack_from("<i", rd, ftab + funcinfo_off + 4)[0]
        ns = pcln_idx + funcname_off + name_off
        if ns < 0 or ns >= len(rd):
            continue
        ne = rd.find(b"\x00", ns, min(len(rd), ns + 256))
        if ne == -1:
            continue
        fname = rd[ns:ne].decode("utf-8", errors="ignore")
        addr2name[va] = fname
        if fname.startswith("main."):
            next_entry_off = struct.unpack_from("<I", rd, ftab + (i + 1) * 8)[0]
            sz = max(0, min(4096, next_entry_off - entry_off))
            main_funcs.append((fname, va, sz))

    if not main_funcs:
        return None, indicators, iocs

    try:
        img = pe.get_memory_mapped_image()
    except Exception:
        return None, indicators, iocs

    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def _rip_target(ins: Any) -> int | None:
        m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            return None
        disp = int(m.group(2), 16)
        return ins.address + ins.size + (disp if m.group(1) == "+" else -disp)

    def _read_go_string_struct(va: int) -> str | None:
        off = va - base
        if off < 0 or off + 16 > len(img):
            return None
        ptr, slen = struct.unpack_from("<QQ", img, off)
        if rva_rd <= ptr < end_rd and 1 <= slen <= 256 and ptr - base + slen <= len(img):
            raw_s = img[ptr - base : ptr - base + slen]
            if all(32 <= b < 127 for b in raw_s):
                return raw_s.decode("ascii", errors="ignore")
        return None

    def _read_rodata_sized(va: int, slen: int) -> str | None:
        if not (rva_rd <= va < end_rd) or slen <= 0 or slen > 256:
            return None
        off = va - base
        if off + slen > len(img):
            return None
        raw_s = img[off : off + slen]
        if all(32 <= b < 127 for b in raw_s):
            return raw_s.decode("ascii", errors="ignore")
        return None

    c2_urls: list[str] = []
    c2_fqdns: list[str] = []
    copy_dirs: list[str] = []
    copy_folder_names: list[str] = []
    registry_keys: list[str] = []
    drive_apis: list[str] = []
    scheduler_funcs: list[str] = []
    encodings_used: list[str] = []
    post_fields: list[str] = []
    ftp_hosts: list[str] = []
    ftp_credentials: list[str] = []
    output_files: list[str] = []
    webhook_urls: list[str] = []
    exfil_mechanisms: list[str] = []
    powershell_commands: list[str] = []
    geolocation_api_keys: list[str] = []
    content_types: list[str] = []
    enumerated_filetypes: list[str] = []
    access_denied_strings: list[str] = []
    crypto_cipher_calls: list[str] = []
    aes_keys_ascii: list[str] = []
    aes_keys_hex: list[str] = []

    # Static string scan in .rdata for Go dropper & ransomware indicators (webhooks, geo API, C2, AES-GCM, skip dir)
    for m_u in re.finditer(rb"https?://[A-Za-z0-9._:/?=&,%-]{8,180}", rd):
        u_str = m_u.group(0).decode("ascii", errors="ignore")
        # Trim trailing Go concatenated string blobs (starting AFTER index 4 so `https://` is preserved!)
        u_clean = u_str[:4] + re.split(
            r"(?=(?:http2?:|tls:|application/|Skipping|powershell|Windows|Mozilla|crypto/))",
            u_str[4:],
        )[0]
        u_clean = u_clean.rstrip(",;\"'\\")
        if "webhooks/" in u_clean:
            if u_clean not in webhook_urls:
                webhook_urls.append(u_clean)
            if "webhook" not in exfil_mechanisms:
                exfil_mechanisms.append("webhook")
            if u_clean not in c2_urls:
                c2_urls.append(u_clean)
        elif "apikey=" in u_clean.lower():
            m_ak = re.search(r"apiKey=([A-Za-z0-9_-]{6,32})", u_clean, re.I)
            if m_ak:
                ak = m_ak.group(1)
                if ak not in geolocation_api_keys:
                    geolocation_api_keys.append(ak)
            if u_clean not in c2_urls:
                c2_urls.append(u_clean)
        elif any(ext in u_clean.lower() for ext in (".exe", ".dll", ".ps1", ".htb", ":8080")):
            m_dom = re.match(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(/[A-Za-z0-9._/-]*)?", u_clean)
            if m_dom:
                dom = m_dom.group(1)
                if not any(dom.endswith(ign) for ign in ("golang.org", "google.com", "github.com", "w3.org", "xml.org", "mozilla.org", "microsoft.com")):
                    full_u = m_dom.group(0)
                    if full_u not in c2_urls:
                        c2_urls.append(full_u)
                    if dom not in c2_fqdns:
                        c2_fqdns.append(dom)

    # Detect hex-encoded 16-byte ASCII AES keys passed to `encoding/hex.DecodeString` in Go ransomware
    # Note: Go packs string literals without NULs so the next literal (e.g. `crypto/aes`) may start with a hex char!
    for m_hk in re.finditer(rb"(?<![0-9a-fA-F])([0-9a-f]{32})", rd):
        hx = m_hk.group(1).decode("ascii")
        try:
            kb = bytes.fromhex(hx)
            if all(32 <= b < 127 for b in kb) and sum(65 <= b <= 122 for b in kb) >= 10:
                if hx not in aes_keys_hex:
                    aes_keys_hex.append(hx)
                    aes_keys_ascii.append(kb.decode("ascii"))
        except ValueError:
            pass

    if b"application/json" in rd and "application/json" not in content_types:
        content_types.append("application/json")
    for m_skip in re.finditer(rb"Skipping directory: %s \([A-Za-z0-9 _-]{3,40}\)", rd):
        sk = m_skip.group(0).decode("ascii", errors="ignore")
        if sk not in access_denied_strings:
            access_denied_strings.append(sk)
    if b"powershell" in rd.lower():
        if b"-ep" in rd and b"bypass" in rd:
            powershell_commands.append("powershell -ep bypass")
        elif b"-executionpolicy" in rd.lower() and b"bypass" in rd.lower():
            powershell_commands.append("powershell -ExecutionPolicy Bypass")

    # Extract Go compiler version (`go1.22.3` -> `Golang 1.22.3`) and GitHub module dependencies
    go_ver_m = re.search(rb"go(1\.\d+(?:\.\d+)?)", data)
    go_version = f"Golang {go_ver_m.group(1).decode('ascii')}" if go_ver_m else "Golang"

    github_repos = sorted(
        {
            m.group(0).decode("ascii", errors="ignore").split(".")[0]
            if m.group(0).decode("ascii", errors="ignore").count(".") > 1
            else m.group(0).decode("ascii", errors="ignore")
            for m in re.finditer(rb"github\.com/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", data)
        }
    )
    ftp_repos = [r for r in github_repos if "/ftp" in r.lower()]
    screenshot_repos = [r for r in github_repos if "screenshot" in r.lower()]

    # Check static PE imports for file-writing APIs (e.g. WriteFile)
    file_write_apis: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    an = imp.name.decode("utf-8", errors="ignore")
                    if an in ("WriteFile", "CreateFileW", "CreateFileA") and an not in file_write_apis:
                        file_write_apis.append(an)

    for fname, va, sz in main_funcs[:60]:
        off = va - rva_td
        if off < 0 or off + sz > len(td):
            continue
        insns = list(md.disasm(td[off : off + sz], va))
        func_calls: list[str] = []
        func_strings: list[str] = []
        hive_seen: str | None = None
        reg_subkey: str | None = None
        reg_valname: str | None = None

        for idx, ins in enumerate(insns):
            if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                ctgt = int(ins.op_str, 16)
                callee = addr2name.get(ctgt)
                if callee:
                    func_calls.append(callee)
                    if "GetDriveType" in callee:
                        short = callee.rsplit(".", 1)[-1]
                        if short not in drive_apis:
                            drive_apis.append(short)
                    if "NewTicker" in callee:
                        if "NewTicker" not in scheduler_funcs:
                            scheduler_funcs.append("NewTicker")
                    if "encoding/base64" in callee and "Base64" not in encodings_used:
                        encodings_used.append("Base64")
                    # Detect ftp.Dial(addr) and ftp.Login(user, pass)
                    if callee.endswith("ftp.Dial"):
                        # Look back up to 6 instructions for (lea reg, [rip+...]; mov lenreg, N)
                        for bk in range(max(0, idx - 8), idx):
                            btgt = _rip_target(insns[bk])
                            if insns[bk].mnemonic == "lea" and btgt and rva_rd <= btgt < end_rd:
                                for nb in insns[bk + 1 : min(idx, bk + 4)]:
                                    ml = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                                    if nb.mnemonic == "mov" and ml:
                                        sval = _read_rodata_sized(btgt, int(ml.group(1), 0))
                                        if sval and ":" in sval:
                                            dom = sval.split(":")[0]
                                            if dom not in ftp_hosts:
                                                ftp_hosts.append(dom)
                                            if dom not in iocs["domains"]:
                                                iocs["domains"].append(dom)
                                            break
                    elif callee.endswith(").Login"):
                        # Go ABI: (rbx, rcx) = username, (rdi, rsi) = password
                        u_str = p_str = None
                        for bk in range(max(0, idx - 12), idx):
                            btgt = _rip_target(insns[bk])
                            if insns[bk].mnemonic == "lea" and btgt and rva_rd <= btgt < end_rd:
                                dst_reg = insns[bk].op_str.split(",")[0].strip()
                                for nb in insns[bk + 1 : min(idx, bk + 4)]:
                                    ml = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                                    if nb.mnemonic == "mov" and ml:
                                        sval = _read_rodata_sized(btgt, int(ml.group(1), 0))
                                        if sval:
                                            if dst_reg == "rbx" and not u_str:
                                                u_str = sval
                                            elif dst_reg == "rdi" and not p_str:
                                                p_str = sval
                                            break
                        if u_str and p_str:
                            cred = f"{u_str}:{p_str}"
                            if cred not in ftp_credentials:
                                ftp_credentials.append(cred)
                    elif callee == "encoding/hex.DecodeString":
                        for bk in range(max(0, idx - 10), idx):
                            btgt = _rip_target(insns[bk])
                            if insns[bk].mnemonic == "lea" and btgt and rva_rd <= btgt < end_rd:
                                for nb in insns[max(0, bk - 2) : min(idx, bk + 5)]:
                                    ml = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                                    if nb.mnemonic == "mov" and ml:
                                        hlen = int(ml.group(1), 0)
                                        if hlen in (32, 48, 64):
                                            hstr = _read_rodata_sized(btgt, hlen)
                                            if hstr and re.fullmatch(r"[0-9a-fA-F]+", hstr):
                                                hl = hstr.lower()
                                                if hl not in aes_keys_hex:
                                                    aes_keys_hex.append(hl)
                                                    kb = bytes.fromhex(hl)
                                                    if all(32 <= b < 127 for b in kb):
                                                        aes_keys_ascii.append(kb.decode("ascii"))
                                                break
                    elif callee == "crypto/aes.NewCipher":
                        if "crypto_aes_NewCipher" not in crypto_cipher_calls:
                            crypto_cipher_calls.append("crypto_aes_NewCipher")
                        # Look back for hardcoded 16/24/32-byte key in .rdata / .data
                        for bk in range(max(0, idx - 14), idx):
                            btgt = _rip_target(insns[bk])
                            if btgt and (rva_rd <= btgt < end_rd or rva_dd <= btgt < end_dd):
                                for nb in insns[max(0, bk - 2) : min(idx, bk + 5)]:
                                    ml = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                                    if nb.mnemonic == "mov" and ml:
                                        klen = int(ml.group(1), 0)
                                        if klen in (16, 24, 32):
                                            k_off = btgt - base
                                            if 0 <= k_off and k_off + klen <= len(img):
                                                kb = img[k_off : k_off + klen]
                                                kh = kb.hex()
                                                if kh not in aes_keys_hex:
                                                    aes_keys_hex.append(kh)
                                                if all(32 <= b < 127 for b in kb):
                                                    ka = kb.decode("ascii")
                                                    if ka not in aes_keys_ascii:
                                                        aes_keys_ascii.append(ka)
                                                break
                    elif callee == "os.OpenFile":
                        for bk in range(max(0, idx - 8), idx):
                            btgt = _rip_target(insns[bk])
                            if insns[bk].mnemonic == "lea" and btgt and rva_rd <= btgt < end_rd:
                                for nb in insns[bk + 1 : min(idx, bk + 4)]:
                                    ml = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                                    if nb.mnemonic == "mov" and ml:
                                        sval = _read_rodata_sized(btgt, int(ml.group(1), 0))
                                        if sval and re.fullmatch(r"[A-Za-z0-9_.-]+\.(?:txt|log|dat|db|csv)", sval, re.I):
                                            if sval not in output_files:
                                                output_files.append(sval)
                                            break

            if ins.mnemonic == "mov":
                m_hive = re.search(r",\s*0x(8000000[0-3])$", ins.op_str)
                if m_hive:
                    hive_seen = REG_HIVE_MAP.get(int(m_hive.group(1), 16))

            tgt = _rip_target(ins)
            if tgt is None:
                continue

            # 1) Go string struct pointer in .data or .rdata (`mov reg, [rip+...]` or `lea reg, [rip+...]`)
            gs = _read_go_string_struct(tgt)
            if gs:
                func_strings.append(gs)
                if gs.startswith(("http://", "https://")):
                    if gs not in c2_urls:
                        c2_urls.append(gs)
                    host = urlparse(gs).hostname
                    if host and host not in c2_fqdns:
                        c2_fqdns.append(host)
                if re.match(r"^[A-Za-z]:\\[^\\]+\\?$", gs):
                    if gs not in copy_dirs:
                        copy_dirs.append(gs)
                    folder = gs.strip("\\").split("\\")[-1]
                    if folder and folder not in copy_folder_names:
                        copy_folder_names.append(folder)

            # 2) Direct .rdata string with nearby length immediate (`lea reg, [rip+...]; mov lenreg, N`)
            if ins.mnemonic == "lea" and rva_rd <= tgt < end_rd:
                slen = None
                for nb in insns[max(0, idx - 6) : min(len(insns), idx + 4)]:
                    if nb.mnemonic == "mov" and re.match(r"(?:eax|ebx|ecx|edx|edi|esi|r8d|r9d|rcx|rbx|rdx|rdi|rsi),\s*(0x[0-9a-f]+|\d+)$", nb.op_str):
                        m_v = re.search(r",\s*(0x[0-9a-f]+|\d+)$", nb.op_str)
                        if m_v:
                            v = int(m_v.group(1), 0)
                            if 2 <= v <= 120:
                                slen = v
                                break
                if slen:
                    ds = _read_rodata_sized(tgt, slen)
                    if ds:
                        func_strings.append(ds)
                        if "CurrentVersion\\RUN" in ds or "CurrentVersion\\Run" in ds:
                            reg_subkey = ds
                        elif reg_subkey and not reg_valname and re.fullmatch(r"[A-Za-z0-9_-]{4,32}", ds):
                            reg_valname = ds

        # Assemble full registry key if found in this function
        if reg_subkey:
            full_rk = f"{hive_seen or 'HKEY_CURRENT_USER'}\\{reg_subkey}"
            if reg_valname:
                full_rk = f"{full_rk}\\{reg_valname}"
            if full_rk not in registry_keys:
                registry_keys.append(full_rk)

        # Extract enumerated target file extensions in walk/encrypt/find functions (e.g. `.txt`)
        if any(k in fname.lower() for k in ("walk", "encrypt", "find", "search", "main.main")):
            for s in func_strings:
                if re.fullmatch(r"\.(?:txt|docx?|xlsx?|pdf|csv|sql|db|json|xml|png|jpg)", s, re.I):
                    ext = s.lstrip(".").lower()
                    if ext not in enumerated_filetypes:
                        enumerated_filetypes.append(ext)
            # Also detect inline `cmp dword ptr [rax], 0x7478742e` (".txt") in Go `strings.HasSuffix`
            for ins in insns:
                if ins.mnemonic == "cmp" and "0x7478742e" in ins.op_str:
                    if "txt" not in enumerated_filetypes:
                        enumerated_filetypes.append("txt")
            # Also capture `main.encryptFile` AES key loaded from `.data`/`.rdata` or inline stack movabs
            if "encrypt" in fname.lower() and not aes_keys_hex:
                for ins in insns:
                    if ins.mnemonic == "movabs":
                        m_q = re.search(r",\s*0x([0-9a-f]{16})$", ins.op_str)
                        if m_q:
                            qb = struct.pack("<Q", int(m_q.group(1), 16))
                            if all(32 <= b < 127 for b in qb):
                                func_strings.append(qb.decode("ascii"))
                # Reconstruct contiguous 16-byte ASCII stack key from consecutive movabs immediates
                qwords: list[bytes] = []
                for ins in insns:
                    if ins.mnemonic == "movabs":
                        m_q = re.search(r",\s*0x([0-9a-f]{16})$", ins.op_str)
                        if m_q:
                            qb = struct.pack("<Q", int(m_q.group(1), 16))
                            if all(32 <= b < 127 for b in qb):
                                qwords.append(qb)
                                if len(qwords) == 2:
                                    kb = qwords[0] + qwords[1]
                                    if kb.hex() not in aes_keys_hex:
                                        aes_keys_hex.append(kb.hex())
                                        aes_keys_ascii.append(kb.decode("ascii"))
                                    qwords = []
                    elif ins.mnemonic == "call":
                        qwords = []

        # Extract POST form/body fields from formatData / collectData functions
        if any(k in fname.lower() for k in ("formatdata", "post", "collect")):
            for s in func_strings:
                if re.fullmatch(r"[a-z][a-z0-9_]{2,20}", s) and s not in ("http", "true", "false", "POST"):
                    if s not in post_fields:
                        post_fields.append(s)

    for u in c2_urls:
        if u not in iocs["urls"]:
            iocs["urls"].append(u)
    for d in c2_fqdns:
        if d not in iocs["domains"]:
            iocs["domains"].append(d)

    post_fields_sorted = sorted(post_fields)
    is_ransomware = bool(
        crypto_cipher_calls
        or any("encrypt" in fn.lower() or "ransom" in fn.lower() for fn, _, _ in main_funcs)
    )
    result = {
        "programming_language": "Golang",
        "language_and_version": go_version,
        "malware_type": "ransomware" if is_ransomware else None,
        "pclntab_func_count": nfunc,
        "main_functions": [fn for fn, _, _ in main_funcs[:40]],
        "github_repos": github_repos[:30],
        "ftp_exfil_repos": ftp_repos,
        "screenshot_repos": screenshot_repos,
        "file_write_apis": file_write_apis,
        "ftp_hosts": ftp_hosts,
        "ftp_credentials": ftp_credentials,
        "output_files": output_files,
        "copy_directories": copy_dirs,
        "copy_folder_name": copy_folder_names[0] if copy_folder_names else None,
        "registry_persistence_keys": registry_keys,
        "c2_urls": c2_urls,
        "c2_fqdns": c2_fqdns,
        "webhook_urls": webhook_urls,
        "exfil_mechanisms": exfil_mechanisms,
        "powershell_commands": powershell_commands,
        "geolocation_api_keys": geolocation_api_keys,
        "content_types": content_types,
        "enumerated_filetypes": enumerated_filetypes,
        "access_denied_strings": access_denied_strings,
        "crypto_cipher_calls": crypto_cipher_calls,
        "aes_keys_ascii": aes_keys_ascii,
        "aes_keys_hex": aes_keys_hex,
        "drive_type_apis": drive_apis,
        "periodic_scheduler_funcs": scheduler_funcs,
        "response_encodings": encodings_used,
        "post_body_fields_alphabetical": post_fields_sorted,
        "post_body_fields_csv": ",".join(post_fields_sorted) if post_fields_sorted else None,
    }

    if registry_keys or c2_fqdns or ftp_hosts or ftp_credentials or webhook_urls or crypto_cipher_calls or (drive_apis and copy_dirs):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact / Persistence / Command and Control" if is_ransomware else "Persistence / Command and Control",
                "title": (
                    "Golang PE64 AES-GCM Ransomware / Dropper Analyzed"
                    if (is_ransomware or webhook_urls)
                    else "Golang PE64 USB-Spreading Implant & Registry Run Persistence Analyzed"
                ),
                "description": (
                    f"Go binary ({len(main_funcs)} main.* funcs): folder={result['copy_folder_name']}, "
                    f"reg={registry_keys[:1]}, C2={c2_fqdns[:2]}, webhooks={len(webhook_urls)}, "
                    f"aes_keys={aes_keys_hex[:1]}, filetypes={enumerated_filetypes}."
                ),
                "mitre_tactic": "Impact" if is_ransomware else "Persistence",
                "mitre_technique": "T1486" if is_ransomware else "T1547.001",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "copy_folder_name": result["copy_folder_name"],
                    "registry_persistence_keys": registry_keys,
                    "c2_fqdns": c2_fqdns,
                    "webhook_urls": webhook_urls,
                    "aes_keys_hex": aes_keys_hex,
                    "enumerated_filetypes": enumerated_filetypes,
                    "post_body_fields_csv": result["post_body_fields_csv"],
                },
            }
        )

    return result, indicators, iocs


def decrypt_go_aes_gcm_file(ciphertext: bytes, key: bytes, nonce_len: int = 12) -> bytes | None:
    """Decrypt a Go `cipher.NewGCM` encrypted file (`nonce || ciphertext || 16B tag`)."""
    if len(ciphertext) <= nonce_len + 16 or len(key) not in (16, 24, 32):
        return None
    try:
        from Crypto.Cipher import AES

        nonce = ciphertext[:nonce_len]
        ct = ciphertext[nonce_len:-16]
        tag = ciphertext[-16:]
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag)
    except Exception:
        return None
