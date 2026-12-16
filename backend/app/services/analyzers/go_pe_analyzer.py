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

import base64
import re
import struct
from typing import Any
from urllib.parse import urlparse

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

GOPCLNTAB_MAGICS = (b"\xf1\xff\xff\xff\x00\x00", b"\xf0\xff\xff\xff\x00\x00")
REG_HIVE_MAP = {
    0x80000000: "HKEY_CLASSES_ROOT",
    0x80000001: "HKEY_CURRENT_USER",
    0x80000002: "HKEY_LOCAL_MACHINE",
    0x80000003: "HKEY_USERS",
}

_PS_B64_RE = re.compile(r"(?:-(?:e|ec|enc|encodedcommand)\s+|\s)([A-Za-z0-9+/]{36,}={0,2})", re.IGNORECASE)
_RECOVERY_CMD_RE = re.compile(
    r"\b(?:wbadmin|vssadmin|bcdedit|wevtutil|cipher\s+/w|wmic\s+shadowcopy|powershell[^\n]*delete\s+shadows)\b",
    re.IGNORECASE,
)
_RANSOM_NOTE_RE = re.compile(
    r"^[A-Za-z0-9._!@#-]{4,64}\.(?:txt|html?|hta|rtf)$",
    re.IGNORECASE,
)


def _decode_powershell_b64(cmd: str) -> str | None:
    """Decode UTF-16LE (or UTF-8) Base64 PowerShell payload embedded in a command line."""
    if "powershell" not in cmd.lower() and "-e " not in cmd.lower() and "-enc" not in cmd.lower():
        return None
    for m in _PS_B64_RE.finditer(cmd):
        b64 = m.group(1)
        pad = (-len(b64)) % 4
        try:
            raw = base64.b64decode(b64 + "=" * pad)
        except Exception:
            continue
        if len(raw) < 12:
            continue
        # Prefer UTF-16LE (standard PowerShell -EncodedCommand)
        if raw[1::2].count(0) >= len(raw) // 3:
            text = raw.decode("utf-16le", errors="ignore").strip("\x00 \r\n")
            if len(text) >= 8 and sum(32 <= ord(c) < 127 for c in text) >= len(text) * 0.85:
                return text
        else:
            text = raw.decode("utf-8", errors="ignore").strip("\x00 \r\n")
            if len(text) >= 8 and sum(32 <= ord(c) < 127 for c in text) >= len(text) * 0.9:
                return text
    return None


def _analyze_go_pe32_main_funcs(
    main_funcs: list[tuple[str, int, int]],
    addr2name: dict[int, str],
    td: bytes,
    rva_td: int,
    img: bytes,
    base: int,
    rva_rd: int,
    end_rd: int,
    rva_dd: int,
    end_dd: int,
) -> dict[str, Any]:
    """Trace x86-32 Go stack-ABI `(ptr, len)` string args and `.data` global strings across `main.*`."""
    md32 = Cs(CS_ARCH_X86, CS_MODE_32)

    def _rstr(va: int, slen: int) -> str | None:
        if not (rva_rd <= va < end_rd) or slen <= 0 or slen > 2048:
            return None
        off = va - base
        if off < 0 or off + slen > len(img):
            return None
        raw = img[off : off + slen]
        if all(b in (9, 10, 13) or 32 <= b < 127 for b in raw):
            return raw.decode("ascii", errors="ignore")
        return None

    def _rdata_global_str(gva: int) -> str | None:
        if not (rva_dd <= gva < end_dd):
            return None
        off = gva - base
        if off < 0 or off + 8 > len(img):
            return None
        ptr, slen = struct.unpack_from("<II", img, off)
        return _rstr(ptr, slen)

    executed_commands: list[dict[str, Any]] = []
    recovery_inhibition_commands: list[dict[str, Any]] = []
    admin_privilege_checks: list[dict[str, Any]] = []
    loaded_dlls: list[dict[str, Any]] = []
    cli_flags: list[dict[str, Any]] = []
    ransom_note_filenames: list[dict[str, Any]] = []
    decoded_ps_list: list[str] = []

    for fname, va, sz in main_funcs[:200]:
        off = va - rva_td
        if off < 0 or off + sz > len(td):
            continue
        insns = list(md32.disasm(td[off : off + sz], va))
        regs: dict[str, int] = {}
        reg_strs: dict[str, str] = {}
        stack: dict[int, int] = {}
        fn_concat_parts: list[str] = []
        fn_global_strs: list[str] = []
        fn_dll_procs: list[str] = []
        fn_calls: list[str] = []

        for ins in insns:
            m, o = ins.mnemonic, ins.op_str.strip()

            # `lea reg, [0xADDR]`
            if m == "lea" and "[0x" in o:
                parts = [p.strip() for p in o.split(",", 1)]
                m_a = re.search(r"\[(0x[0-9a-fA-F]+)\]", parts[1]) if len(parts) == 2 else None
                if m_a:
                    regs[parts[0]] = int(m_a.group(1), 16)
                    reg_strs.pop(parts[0], None)
                continue

            # `mov reg, dword ptr [0xDATA_GLOBAL]` -> resolve Go 32-bit `(ptr, len)` global string
            if m == "mov" and "dword ptr [0x" in o and not o.startswith("dword ptr"):
                parts = [p.strip() for p in o.split(",", 1)]
                m_a = re.search(r"\[(0x[0-9a-fA-F]+)\]", parts[1]) if len(parts) == 2 else None
                if m_a:
                    gva = int(m_a.group(1), 16)
                    gs = _rdata_global_str(gva)
                    if gs:
                        reg_strs[parts[0]] = gs
                        if gs not in fn_global_strs:
                            fn_global_strs.append(gs)
                    regs.pop(parts[0], None)
                continue

            # `mov dword ptr [esp + OFF], reg/imm`
            if m == "mov" and o.startswith("dword ptr [esp"):
                parts = [p.strip() for p in o.split(",", 1)]
                if len(parts) == 2:
                    mo = re.search(r"esp\s*\+\s*(0x[0-9a-fA-F]+|\d+)", parts[0])
                    soff = int(mo.group(1), 0) if mo else 0
                    rhs = parts[1]
                    if rhs in regs:
                        stack[soff] = regs[rhs]
                    elif rhs.startswith("0x") or rhs.isdigit():
                        stack[soff] = int(rhs, 0)
                    else:
                        stack.pop(soff, None)
                continue

            if m == "call" and o.startswith("0x"):
                tgt = int(o, 16)
                cname = addr2name.get(tgt, "")
                if cname:
                    fn_calls.append(cname)
                # Extract all `(ptr, len)` string arguments placed on stack `[esp+k], [esp+k+4]`
                sargs: list[tuple[int, str]] = []
                for k in sorted(stack):
                    pva = stack.get(k)
                    ln = stack.get(k + 4)
                    if pva is not None and ln is not None:
                        s = _rstr(pva, ln)
                        if s:
                            sargs.append((k, s))

                cl = cname.lower()
                # 1) String concatenation parts (e.g. ProgramFiles + \Windows Defender\ + MpClient.dll)
                if "concatstring" in cl:
                    for _, s in sargs:
                        if s not in fn_concat_parts:
                            fn_concat_parts.append(s)

                # 2) os.Getenv -> capture env var name as part of path construction
                if cl == "os.getenv" and sargs:
                    if sargs[0][1] not in fn_concat_parts:
                        fn_concat_parts.append(sargs[0][1])

                # 3) Command execution (`main.*ExecuteCommand*`, `os/exec.Command`)
                if ("executecommand" in cl or "os/exec.command" in cl or "exec.command" in cl) and sargs:
                    cmd_str = " ".join(s for _, s in sargs).strip()
                    dec_ps = _decode_powershell_b64(cmd_str)
                    if dec_ps and dec_ps not in decoded_ps_list:
                        decoded_ps_list.append(dec_ps)
                    entry = {
                        "function": fname,
                        "callee": cname,
                        "raw_command": cmd_str,
                        "decoded_powershell": dec_ps,
                    }
                    if entry not in executed_commands:
                        executed_commands.append(entry)
                    if _RECOVERY_CMD_RE.search(cmd_str):
                        rec_e = {"function": fname, "command": cmd_str}
                        if rec_e not in recovery_inhibition_commands:
                            recovery_inhibition_commands.append(rec_e)

                # 4) os.OpenFile -> raw device admin check (`\\.\PHYSICALDRIVE0`)
                if cl == "os.openfile" and sargs:
                    first_arg = sargs[0][1]
                    if "physicaldrive" in first_arg.lower() or first_arg.startswith("\\\\"):
                        admin_privilege_checks.append(
                            {
                                "function": fname,
                                "callee": cname,
                                "target": first_arg,
                            }
                        )

                # 5) syscall.LoadDLL / NewLazyDLL & FindProc
                if "findproc" in cl and sargs:
                    for _, s in sargs:
                        if s not in fn_dll_procs:
                            fn_dll_procs.append(s)
                if ("loaddll" in cl or "newlazydll" in cl):
                    dll_candidates = [s for _, s in sargs if s.lower().endswith(".dll")]
                    if not dll_candidates:
                        dll_candidates = [p for p in fn_concat_parts if p.lower().endswith(".dll")]
                    for dn in dll_candidates:
                        loaded_dlls.append(
                            {
                                "function": fname,
                                "dll_name": dn,
                                "path_parts": list(fn_concat_parts),
                                "procs": [],
                            }
                        )

                # 6) CLI Flag definitions (`flag.(*FlagSet).String/Bool/Int` / `flag.String/Bool`)
                if cl.startswith("flag.") and any(
                    cl.endswith(suf) for suf in (".string", ".stringvar", ".bool", ".boolvar", ".int", ".intvar")
                ) and sargs:
                    flag_name = sargs[0][1]
                    if len(sargs) >= 3:
                        default_val, usage_txt = sargs[1][1], sargs[2][1]
                    elif len(sargs) == 2:
                        default_val, usage_txt = None, sargs[1][1]
                    else:
                        default_val, usage_txt = None, None
                    cli_flags.append(
                        {
                            "function": fname,
                            "name": flag_name,
                            "default": default_val,
                            "usage": usage_txt,
                        }
                    )

                # 7) Ransom note file write (`os.WriteFile` / `ioutil.WriteFile` / `os.Create`)
                if cl in ("os.writefile", "io/ioutil.writefile", "os.create"):
                    cand_files = [s for _, s in sargs if _RANSOM_NOTE_RE.match(s)] + [
                        gs for gs in fn_global_strs if _RANSOM_NOTE_RE.match(gs)
                    ]
                    for cf in cand_files:
                        if any(k in cf.lower() for k in ("readme", "decrypt", "recover", "restore", "ransom", "how_to")):
                            rn_e = {"function": fname, "filename": cf}
                            if rn_e not in ransom_note_filenames:
                                ransom_note_filenames.append(rn_e)

                stack.clear()

        # Attach resolved FindProc names to DLLs loaded in the same function
        if fn_dll_procs:
            for dl in loaded_dlls:
                if dl["function"] == fname:
                    for pr in fn_dll_procs:
                        if pr not in dl["procs"]:
                            dl["procs"].append(pr)

    return {
        "executed_commands": executed_commands,
        "decoded_powershell_commands": decoded_ps_list,
        "recovery_inhibition_commands": recovery_inhibition_commands,
        "admin_privilege_checks": admin_privilege_checks,
        "loaded_dlls": loaded_dlls,
        "cli_flags": cli_flags,
        "ransom_note_filenames": ransom_note_filenames,
    }


def analyze_go_pe(pe: Any, data: bytes) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Parse Go `.gopclntab` and statically reverse-engineer `main.*` functions in PE32/PE64 Go binaries."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    pe_magic = pe.OPTIONAL_HEADER.Magic
    if pe_magic not in (0x10B, 0x20B):
        return None, indicators, iocs
    is_64 = pe_magic == 0x20B
    ptr_size = 8 if is_64 else 4

    rdata = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rdata"), None)
    text = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"), None)
    if not rdata or not text:
        return None, indicators, iocs

    rd = rdata.get_data()
    pcln_idx = -1
    for magic in GOPCLNTAB_MAGICS:
        pos = 0
        while True:
            idx = rd.find(magic, pos)
            if idx == -1 or idx + 72 > len(rd):
                break
            # Validate Go pclntab header byte 7 (`ptrSize` must match PE architecture: 4 or 8)
            if rd[idx + 7] == ptr_size:
                pcln_idx = idx
                break
            pos = idx + 4
        if pcln_idx != -1:
            break
    if pcln_idx == -1 or pcln_idx + (72 if is_64 else 40) > len(rd):
        return None, indicators, iocs

    base = pe.OPTIONAL_HEADER.ImageBase
    rva_rd = base + rdata.VirtualAddress
    end_rd = rva_rd + len(rd)
    rva_td = base + text.VirtualAddress
    td = text.get_data()
    rva_dd = base + data_sec.VirtualAddress if data_sec else 0
    end_dd = rva_dd + len(data_sec.get_data()) if data_sec else 0

    try:
        hdr_fmt = "<8Q" if is_64 else "<8I"
        nfunc, _nfiles, text_start, funcname_off, _cu_off, _filetab_off, _pctab_off, pcln_off = struct.unpack_from(
            hdr_fmt, rd, pcln_idx + 8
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

    # Extract Go compiler version (`go1.22.3` -> `Golang 1.22.3` and raw `go1.22.3`) and GitHub module dependencies
    go_ver_m = re.search(rb"\xff Go buildinf:[\s\S]{0,64}?(go1\.\d+(?:\.\d+)?)", data)
    if not go_ver_m:
        go_ver_m = re.search(rb"(go1\.\d+(?:\.\d+)?)", data)
    go_build_version = go_ver_m.group(1).decode("ascii") if go_ver_m else None
    go_version = f"Golang {go_build_version[2:]}" if go_build_version else "Golang"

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

    pe32_analysis: dict[str, Any] = {
        "executed_commands": [],
        "decoded_powershell_commands": [],
        "recovery_inhibition_commands": [],
        "admin_privilege_checks": [],
        "loaded_dlls": [],
        "cli_flags": [],
        "ransom_note_filenames": [],
    }
    if not is_64:
        pe32_analysis = _analyze_go_pe32_main_funcs(
            main_funcs, addr2name, td, rva_td, img, base, rva_rd, end_rd, rva_dd, end_dd
        )
        for dps in pe32_analysis["decoded_powershell_commands"]:
            if dps not in powershell_commands:
                powershell_commands.append(dps)

    for fname, va, sz in (main_funcs[:60] if is_64 else []):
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

    # Detect AI / LLM-powered polymorphic Go malware (Ollama/OpenAI API, embedded system prompts, script VM)
    ai_llm_meta = _analyze_ai_llm_go_malware(rd, data, github_repos, iocs)
    is_ai_ransomware = bool(ai_llm_meta and ai_llm_meta.get("is_ai_ransomware"))

    is_ransomware = bool(
        crypto_cipher_calls
        or is_ai_ransomware
        or pe32_analysis["ransom_note_filenames"]
        or pe32_analysis["recovery_inhibition_commands"]
        or any("encrypt" in fn.lower() or "ransom" in fn.lower() for fn, _, _ in main_funcs)
    )
    result = {
        "architecture": "PE64" if is_64 else "PE32",
        "programming_language": "Golang",
        "language_and_version": go_version,
        "go_build_version": go_build_version,
        "malware_type": "ai_ransomware" if is_ai_ransomware else ("ransomware" if is_ransomware else None),
        "pclntab_func_count": nfunc,
        "main_functions": [fn for fn, _, _ in main_funcs[:60]],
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
        "executed_commands": pe32_analysis["executed_commands"],
        "decoded_powershell_commands": pe32_analysis["decoded_powershell_commands"],
        "recovery_inhibition_commands": pe32_analysis["recovery_inhibition_commands"],
        "admin_privilege_checks": pe32_analysis["admin_privilege_checks"],
        "loaded_dlls": pe32_analysis["loaded_dlls"],
        "cli_flags": pe32_analysis["cli_flags"],
        "ransom_note_filenames": pe32_analysis["ransom_note_filenames"],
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
        "ai_llm_malware": ai_llm_meta,
    }

    if pe32_analysis["decoded_powershell_commands"]:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": f"Go Binary Executes Obfuscated Base64 PowerShell ({len(pe32_analysis['decoded_powershell_commands'])} payload)",
                "description": (
                    f"Decoded UTF-16LE PowerShell command from Go main.* routine: "
                    f"{pe32_analysis['decoded_powershell_commands'][0][:160]}."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.001",
                "score_weight": 70,
                "source": "static",
                "evidence": {"decoded_powershell_commands": pe32_analysis["decoded_powershell_commands"][:4]},
            }
        )

    if pe32_analysis["recovery_inhibition_commands"]:
        rcmds = [r["command"] for r in pe32_analysis["recovery_inhibition_commands"]]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Go Ransomware Recovery Inhibition Commands ({len(rcmds)})",
                "description": f"Executes backup/shadow-copy deletion commands: {', '.join(rcmds[:4])}.",
                "mitre_tactic": "Impact",
                "mitre_technique": "T1490",
                "score_weight": 75,
                "source": "static",
                "evidence": {"recovery_inhibition_commands": pe32_analysis["recovery_inhibition_commands"][:8]},
            }
        )

    defender_dlls = [
        d for d in pe32_analysis["loaded_dlls"]
        if any(k in d["dll_name"].lower() or k in " ".join(d.get("path_parts", [])).lower() for k in ("mpclient", "defender", "amsi"))
    ]
    if defender_dlls:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Windows Defender Tampering via Dynamic DLL Load ({defender_dlls[0]['dll_name']})",
                "description": (
                    f"Function {defender_dlls[0]['function']} dynamically loads {defender_dlls[0]['dll_name']} "
                    f"and resolves {defender_dlls[0].get('procs', [])} to impair security controls."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562.001",
                "score_weight": 65,
                "source": "static",
                "evidence": {"loaded_dlls": defender_dlls},
            }
        )

    if pe32_analysis["ransom_note_filenames"]:
        rn0 = pe32_analysis["ransom_note_filenames"][0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": f"Go Ransomware Drops Ransom Note ({rn0['filename']})",
                "description": (
                    f"Writes ransom note '{rn0['filename']}' in {rn0['function']}; "
                    f"CLI flags={[f['name'] for f in pe32_analysis['cli_flags']]}."
                ),
                "mitre_tactic": "Impact",
                "mitre_technique": "T1486",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "ransom_note_filenames": pe32_analysis["ransom_note_filenames"],
                    "cli_flags": pe32_analysis["cli_flags"],
                    "admin_privilege_checks": pe32_analysis["admin_privilege_checks"],
                },
            }
        )

    if ai_llm_meta:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Ransomware" if is_ai_ransomware else "Execution",
                "title": (
                    f"AI/LLM-Powered Polymorphic Malware Detected "
                    f"(Models: {', '.join(ai_llm_meta['ai_models'][:2]) or 'LLM API'}, "
                    f"Scripts: {', '.join(ai_llm_meta['generated_script_languages'][:2]) or 'Dynamic'})"
                ),
                "description": (
                    f"Go binary embeds LLM prompt templates (roles={ai_llm_meta['llm_assigned_roles'][:3]}, "
                    f"models={ai_llm_meta['ai_models'][:2]}, server_ips={ai_llm_meta['llm_server_ips'][:2]}, "
                    f"ciphers={ai_llm_meta['prompt_encryption_algorithms'][:2]}, "
                    f"btc={ai_llm_meta['btc_addresses'][:1]}, target_lists={ai_llm_meta['target_file_lists'][:2]})."
                ),
                "mitre_tactic": "Impact" if is_ai_ransomware else "Execution",
                "mitre_technique": "T1486" if is_ai_ransomware else "T1059",
                "score_weight": 95,
                "source": "static",
                "evidence": ai_llm_meta,
            }
        )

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


def _analyze_ai_llm_go_malware(
    rd: bytes,
    data: bytes,
    github_repos: list[str],
    iocs: dict[str, list[str]],
) -> dict[str, Any] | None:
    """Statically detect AI/LLM-driven Go malware (Ollama/OpenAI API, embedded prompts, script VMs)."""
    from app.services.analyzers.ransom_note_and_forensics import is_valid_btc_base58

    rd_txt = rd.decode("latin1", errors="ignore")
    rd_low = rd_txt.lower()

    has_llm_api = any(
        tok in rd_low
        for tok in ("/api/generate", "/api/chat", "/v1/chat/completions", "ollama", "api.openai.com", "api.anthropic.com")
    )
    has_prompt_markers = any(
        tok in rd_low
        for tok in ("code generator", "you are a ", "act as a ", "cyberphysical", "ransom note", "target_file_list")
    )
    if not (has_llm_api or has_prompt_markers):
        return None

    # 1. Embedded scripting VM / code-generation language
    generated_script_languages: list[str] = []
    repo_low = " ".join(github_repos).lower()
    if "gopher-lua" in repo_low or "lua code generator" in rd_low:
        generated_script_languages.append("Lua")
    if any(k in repo_low for k in ("/goja", "/otto")) or "javascript code generator" in rd_low:
        generated_script_languages.append("JavaScript")
    if "python code generator" in rd_low:
        generated_script_languages.append("Python")
    if "powershell code generator" in rd_low:
        generated_script_languages.append("PowerShell")
    for m_gen in re.finditer(r"\b([A-Za-z][A-Za-z0-9+#]{1,15})\s+code\s+generator\b", rd_txt, re.IGNORECASE):
        lang = m_gen.group(1)
        if lang.lower() not in {x.lower() for x in generated_script_languages}:
            generated_script_languages.append(lang)

    # 2. Assigned LLM roles in embedded system prompts (Go packs .rdata strings without NULs, so avoid leading \b before `You`/`Act`)
    llm_assigned_roles: list[str] = []
    for m_role in re.finditer(
        r"(?:You\s+are|Act\s+as|(?<![A-Za-z])(?:you\s+are|act\s+as))\s+(?:an?|the)\s+([A-Za-z][A-Za-z0-9 -]{2,40}?)(?=[.,;\r\n]|\s+(?:who|that|whose|tasked|responsible|specializing|to\s+))",
        rd_txt,
    ):
        role = m_role.group(1).strip()
        if 3 <= len(role) <= 40 and role not in llm_assigned_roles:
            llm_assigned_roles.append(role)

    # 3. Ollama / local LLM model identifiers (e.g., `gpt-oss:20b`, `llama3:8b`, `qwen2.5:14b`, `deepseek-r1:7b`)
    ai_models: list[str] = []
    for m_mod in re.finditer(
        r"\b((?:gpt-oss|llama[0-9.]*|qwen[0-9.]*|mistral|mixtral|deepseek[a-z0-9.-]*|codellama|gemma[0-9.]*|phi[0-9.]*|dolphin[a-z0-9.-]*|starcoder[0-9.]*)[a-z0-9._-]*:[0-9]+(?:\.[0-9]+)?[bBmM])\b",
        rd_txt,
    ):
        mod = m_mod.group(1)
        if mod not in ai_models:
            ai_models.append(mod)

    # 4. Hardcoded LLM / C2 server IPs in .rdata (prefer non-loopback IPv4 literals near Ollama / port / model)
    llm_server_ips: list[str] = []
    for m_ip in re.finditer(r"(?<![0-9.])((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?![0-9.])", rd_txt):
        ip = m_ip.group(1)
        if ip.startswith(("0.", "127.", "255.", "224.", "169.254.")):
            continue
        # Exclude Go version-like or OID-like quadruples (e.g. `1.2.3.4`, `2.5.4.3`, `1.3.6.1`)
        first_oct = int(ip.split(".", 1)[0])
        if first_oct < 10:
            continue
        ctx = rd_txt[max(0, m_ip.start() - 80) : min(len(rd_txt), m_ip.end() + 80)].lower()
        if any(k in ctx for k in ("11434", "ollama", "http://", "https://", "gpt-", "llama", "api/", "model", "server")) or first_oct in (10, 172, 192):
            if ip not in llm_server_ips:
                llm_server_ips.append(ip)
            if ip not in iocs["ips"]:
                iocs["ips"].append(ip)

    # 5. Prompt-specified encryption algorithms (e.g., `SPECK 128-bit`, `AES-256-CBC`, `ChaCha20`)
    prompt_encryption_algorithms: list[str] = []
    for pat in (
        re.compile(r"\b(SPECK\s*\d+-bit(?:\s+ECB)?)\b", re.IGNORECASE),
        re.compile(r"\b(AES-\d+(?:-(?:CBC|GCM|CTR|ECB))?)\b", re.IGNORECASE),
        re.compile(r"\b(ChaCha20(?:-Poly1305)?|Salsa20)\b", re.IGNORECASE),
    ):
        for m_alg in pat.finditer(rd_txt):
            alg = re.sub(r"\s+", " ", m_alg.group(1).strip())
            # Only keep ciphers referenced in prompt/encryption context
            ctx = rd_txt[max(0, m_alg.start() - 100) : min(len(rd_txt), m_alg.end() + 100)].lower()
            if any(k in ctx for k in ("encrypt", "cipher", "lua", "ecb", "cbc", "block", "prompt", "script", "key")):
                if alg not in prompt_encryption_algorithms:
                    prompt_encryption_algorithms.append(alg)

    # 6. Base58Check-validated Bitcoin addresses embedded in prompts/strings
    btc_addresses: list[str] = []
    for m_btc in re.finditer(r"\b([13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", rd_txt):
        cand = m_btc.group(1)
        if is_valid_btc_base58(cand) and cand not in btc_addresses:
            btc_addresses.append(cand)

    # 7. Target file-list logs referenced in prompts (strip Go adjacent-literal prefix noise before `target_`)
    target_file_lists: list[str] = []
    for m_fl in re.finditer(r"(?<![a-z0-9_])((?:target|files_to_encrypt|encrypt_list|victim_files)[a-zA-Z0-9_-]*\.(?:log|txt|json|csv))\b", rd_txt, re.IGNORECASE):
        fl = m_fl.group(1)
        if fl not in target_file_lists:
            target_file_lists.append(fl)

    is_ai_ransomware = bool(
        (ai_models or has_llm_api)
        and (prompt_encryption_algorithms or btc_addresses or target_file_lists or "ransom" in rd_low)
    )
    if not (ai_models or llm_assigned_roles or is_ai_ransomware):
        return None

    return {
        "is_ai_ransomware": is_ai_ransomware,
        "has_llm_api": has_llm_api,
        "generated_script_languages": generated_script_languages,
        "llm_assigned_roles": llm_assigned_roles,
        "ai_models": ai_models,
        "llm_server_ips": llm_server_ips,
        "prompt_encryption_algorithms": prompt_encryption_algorithms,
        "btc_addresses": btc_addresses,
        "target_file_lists": target_file_lists,
    }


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
