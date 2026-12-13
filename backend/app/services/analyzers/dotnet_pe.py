"""KacaBox .NET / CIL Managed Binary Analyzer (XWorm / AsyncRAT / QuasarRAT / AgentTesla-class).

Uses pefile, dnfile, and PyCryptodome to inspect .NET CLR metadata, PE VersionInfo,
#US UserString heaps, P/Invoke ImplMap tables, anti-analysis techniques, keylogger hooks,
critical-process persistence, and automatically decrypt MD5-derived AES-ECB RAT configs.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import re
import struct
from typing import Any

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
B64_CAND_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")


def _extract_version_info(pe: Any) -> dict[str, str]:
    info: dict[str, str] = {}
    if not hasattr(pe, "FileInfo"):
        return info
    for fi in pe.FileInfo:
        for entry in fi:
            if hasattr(entry, "StringTable"):
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        ks = k.decode("utf-8", errors="ignore") if isinstance(k, bytes) else str(k)
                        vs = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else str(v)
                        info[ks] = vs
    return info


def _try_xworm_aes_decrypt(user_strings: list[str]) -> dict[str, Any] | None:
    """Detect and decrypt XWorm-style AES-ECB config encrypted with MD5(mutex)-derived 32-byte key."""
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
    except Exception:
        return None

    b64_entries: list[tuple[int, bytes]] = []
    key_candidates: list[str] = []
    for idx, s in enumerate(user_strings):
        if B64_CAND_RE.match(s) and len(s) % 4 == 0:
            try:
                raw = base64.b64decode(s, validate=True)
                if len(raw) >= 16 and len(raw) % 16 == 0:
                    b64_entries.append((idx, raw))
            except Exception:
                pass
        if 8 <= len(s) <= 32 and re.fullmatch(r"[A-Za-z0-9_.-]+", s) and not s.endswith((".exe", ".dll", ".tmp", ".lnk")):
            if idx < 60:
                key_candidates.append(s)

    if not b64_entries or not key_candidates:
        return None

    for cand in key_candidates:
        md5 = hashlib.md5(cand.encode("utf-8")).digest()
        # XWorm key derivation: Array.Copy(hash, 0, key, 0, 16); Array.Copy(hash, 0, key, 15, 16)
        key = bytearray(32)
        key[0:16] = md5
        key[15:31] = md5
        cipher = AES.new(bytes(key), AES.MODE_ECB)

        decrypted: list[dict[str, Any]] = []
        for idx, raw in b64_entries[:40]:
            try:
                pt = unpad(cipher.decrypt(raw), 16).decode("utf-8")
                if pt and all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in pt):
                    decrypted.append({"us_index": idx, "value": pt})
            except Exception:
                continue

        if len(decrypted) >= 3:
            vals = [d["value"] for d in decrypted]
            c2_ips: list[str] = []
            c2_port: str | None = None
            usb_filename: str | None = None
            dropped_filename: str | None = None
            install_dir: str | None = None
            wallets: list[str] = []

            for v in vals:
                ips = IPV4_RE.findall(v)
                if ips:
                    for ip in ips:
                        if ip not in c2_ips:
                            c2_ips.append(ip)
                elif re.fullmatch(r"\d{2,5}", v) and 1 <= int(v) <= 65535 and not c2_port:
                    c2_port = v
                elif v.lower().startswith("usb") and v.lower().endswith(".exe"):
                    usb_filename = v
                elif v.lower().endswith(".exe") and not dropped_filename:
                    dropped_filename = v
                elif v.startswith("%") and v.endswith("%"):
                    install_dir = v
                elif v.startswith("bc1") or (v.startswith("0x") and len(v) == 42):
                    wallets.append(v)

            scheduled_task_name = dropped_filename.rsplit(".", 1)[0] if dropped_filename else None
            return {
                "family": "XWorm",
                "cipher": "AES",
                "mode": "ECB",
                "key_derivation": "MD5(hardcoded_string) -> key[0:16]=md5, key[15:31]=md5",
                "hardcoded_key_string": cand,
                "c2_ips": c2_ips,
                "c2_ips_formatted": ", ".join(c2_ips),
                "c2_port": c2_port,
                "install_directory": install_dir,
                "dropped_filename": dropped_filename,
                "scheduled_task_name": scheduled_task_name,
                "usb_copy_filename": usb_filename,
                "crypto_wallets": wallets,
                "decrypted_entries": decrypted,
            }

    return None


def analyze_dotnet_pe(
    data: bytes, filename: str = "sample.exe"
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Perform deep static analysis on a .NET CLR PE binary."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    if not data.startswith(b"MZ"):
        return {}, indicators, iocs

    try:
        import dnfile
        import pefile

        pe = pefile.PE(data=data, fast_load=False)
        dn = dnfile.dnPE(data=data)
        if not dn.net:
            return {}, indicators, iocs
    except Exception:
        return {}, indicators, iocs

    ts = pe.FILE_HEADER.TimeDateStamp
    compile_dt = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    compile_utc = compile_dt.strftime("%Y-%m-%d %H:%M")
    compile_utc_full = compile_dt.strftime("%Y-%m-%d %H:%M:%S")

    version_info = _extract_version_info(pe)
    company_raw = version_info.get("CompanyName") or version_info.get("ProductName") or ""
    impersonated_company = company_raw.split()[0].strip(",.") if company_raw and company_raw.strip() else None

    user_strings: list[str] = []
    if dn.net.user_strings:
        off = 1
        total_sz = dn.net.user_strings.sizeof()
        while off < total_sz:
            try:
                s = dn.net.user_strings.get(off)
                if s is None:
                    off += 1
                    continue
                if s.value:
                    user_strings.append(s.value)
                off += max(1, getattr(s, "raw_size", 1) or 1)
            except Exception:
                off += 1

    pinvokes: list[dict[str, str]] = []
    if dn.net.mdtables and dn.net.mdtables.ImplMap:
        for row in dn.net.mdtables.ImplMap:
            dll = str(row.ImportScope.row.Name) if row.ImportScope and row.ImportScope.row else ""
            fn = str(row.ImportName) if row.ImportName else ""
            if fn:
                pinvokes.append({"dll": dll, "api": fn})

    pinvoke_names = {p["api"] for p in pinvokes}
    joined_us = "\n".join(user_strings)

    # Anti-analysis checks detection
    anti_checks: list[dict[str, str]] = []
    sandbox_dll: str | None = None
    if "Win32_ComputerSystem" in joined_us and any(k in joined_us.lower() for k in ("vmware", "virtualbox", "virtual")):
        anti_checks.append({"type": "VM_WMI", "detail": "Win32_ComputerSystem (vmware/VirtualBox/VIRTUAL)"})
    if "SbieDll.dll" in joined_us:
        sandbox_dll = "SbieDll.dll"
        anti_checks.append({"type": "Sandboxie_DLL", "detail": "SbieDll.dll"})
    if "CheckRemoteDebuggerPresent" in pinvoke_names or "IsDebuggerPresent" in pinvoke_names:
        anti_checks.append({"type": "RemoteDebugger", "detail": "CheckRemoteDebuggerPresent"})
    if "ip-api.com" in joined_us and "hosting" in joined_us:
        anti_checks.append({"type": "Hosting_IP_Check", "detail": "http://ip-api.com/line/?fields=hosting"})
    if "\nxp\n" in f"\n{joined_us.lower()}\n" and "Win32_ComputerSystem" in joined_us:
        anti_checks.append({"type": "OS_XP_Check", "detail": "Windows XP environment check"})

    # Persistence, USB spreading, Explorer hidden-item registry key, Critical process, Keylogger
    hidden_reg_value = "ShowSuperHidden" if "ShowSuperHidden" in joined_us else None
    critical_api = "RtlSetProcessIsCritical" if "RtlSetProcessIsCritical" in pinvoke_names else None
    keyboard_hook_api = (
        "SetWindowsHookEx"
        if any(a.startswith("SetWindowsHookEx") for a in pinvoke_names)
        else None
    )
    primary_hook_objective = "Keylogger" if keyboard_hook_api else None
    usb_shortcut_ext = "lnk" if (".lnk" in joined_us or "*.lnk" in joined_us) else None

    # Attempt RAT config decryption (XWorm)
    rat_config = _try_xworm_aes_decrypt(user_strings)
    if rat_config:
        iocs["ips"].extend(rat_config["c2_ips"])
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f".NET RAT Configuration Decrypted ({rat_config['family']} / {rat_config['cipher']})",
                "description": (
                    f"Decrypted {rat_config['family']} config using hardcoded key '{rat_config['hardcoded_key_string']}': "
                    f"C2={rat_config['c2_ips_formatted']}:{rat_config['c2_port']}, dropped={rat_config['dropped_filename']}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071",
                "score_weight": 80,
                "source": "static",
                "evidence": {
                    "family": rat_config["family"],
                    "c2_ips": rat_config["c2_ips"],
                    "c2_port": rat_config["c2_port"],
                    "key": rat_config["hardcoded_key_string"],
                },
            }
        )

    if keyboard_hook_api:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Collection",
                "title": ".NET Keylogger Hook Detected (SetWindowsHookEx)",
                "description": f"Imports {keyboard_hook_api} via P/Invoke to capture user keystrokes.",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1056.001",
                "score_weight": 45,
                "source": "static",
                "evidence": {"api": keyboard_hook_api, "objective": primary_hook_objective},
            }
        )

    if critical_api:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Critical Process Protection (RtlSetProcessIsCritical)",
                "description": "Marks process as critical to trigger BSOD if terminated.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562",
                "score_weight": 30,
                "source": "static",
                "evidence": {"api": critical_api},
            }
        )

    # 6. Decode obfuscated .NET ManifestResource byte blobs (nibble-swap+XOR) & repeating-XOR #US strings
    decoded_resources: list[dict[str, Any]] = []
    xor_decoded_us: list[str] = []
    try:
        for res in getattr(dn.net, "resources", []) or []:
            rname = str(getattr(res, "name", ""))
            rdata = getattr(res, "data", None)
            if isinstance(rdata, (bytes, bytearray)) and 8 <= len(rdata) <= 512:
                # Try single-byte XOR & nibble-swap + single-byte XOR (prioritize email/URL/flag hits)
                best_hit: tuple[int, str, str, str] | None = None
                for mode in ("xor", "nibswap_xor"):
                    for k in range(256):
                        if mode == "xor":
                            cand = bytes((b ^ k) for b in rdata)
                        else:
                            cand = bytes((((b >> 4) | ((b << 4) & 0xFF)) ^ k) for b in rdata)
                        if all(32 <= c <= 126 for c in cand):
                            txt = cand.decode("ascii")
                            score = sum(c.isalnum() or c in "._-@" for c in txt)
                            if "@" in txt and "." in txt:
                                score += 100
                            elif "http" in txt or "flag" in txt.lower():
                                score += 60
                            if score >= len(txt) and (best_hit is None or score > best_hit[0]):
                                best_hit = (score, mode, hex(k), txt)
                if best_hit and best_hit[0] >= len(rdata) + 50:
                    decoded_resources.append(
                        {
                            "resource_name": rname,
                            "transform": best_hit[1],
                            "key": best_hit[2],
                            "decoded": best_hit[3],
                        }
                    )
    except Exception:
        pass

    # Repeating-XOR #US decryption using short ASCII #US strings as candidate keys (2 rounds for chained keys!)
    ascii_keys = [s for s in user_strings if 3 <= len(s) <= 32 and all(32 <= ord(c) <= 126 for c in s)]
    non_ascii_us = [s for s in user_strings if 4 <= len(s) <= 128 and any(ord(c) < 32 for c in s)]
    if ascii_keys and non_ascii_us:
        cand_keys = list(dict.fromkeys(ascii_keys))[:40]
        for _round in range(2):
            new_keys: list[str] = []
            for enc_s in non_ascii_us:
                try:
                    eb = enc_s.encode("latin-1")
                except Exception:
                    continue
                for ks in cand_keys:
                    kb = ks.encode("latin-1")
                    pt = bytes(eb[i] ^ kb[i % len(kb)] for i in range(len(eb)))
                    if all(32 <= c <= 126 for c in pt):
                        ps = pt.decode("ascii")
                        if any(tok in ps for tok in ("@", "http", ".com", ".net", ".dat", "?", ":")):
                            if ps not in xor_decoded_us:
                                xor_decoded_us.append(ps)
                            if 4 <= len(ps) <= 40 and ps not in cand_keys and ps not in new_keys:
                                new_keys.append(ps)
            cand_keys.extend(new_keys[:20])

    # 7. SmartAssembly / .NET Tamper-Hash Metadata + Method[0] IL XOR + Rfc2898DeriveBytes AES-256-CBC
    metadata_aes_decrypted: dict[str, Any] = _solve_dotnet_metadata_aes_fieldrva(dn, data)

    # 8. ConfuserEx v1.0.0 Anti-Tamper + Constant/Resource Unpacker + Shamir's Secret Sharing (ssss-0.5)
    from app.services.analyzers.confuserex_ssss import analyze_confuserex_and_shamir

    confuserex_res = analyze_confuserex_and_shamir(data)
    if confuserex_res:
        indicators.append(
            {
                "severity": "malicious" if confuserex_res.get("recovered_secret") else "suspicious",
                "category": "Defense Evasion / Cryptography",
                "title": f"ConfuserEx v1.0.0 Obfuscated .NET Assembly Unpacked ({confuserex_res.get('unpacked_blob_count', 0)} Blobs)",
                "description": (
                    f"Unpacked {len(confuserex_res.get('unpacked_layers', []))} layer(s), "
                    f"{confuserex_res.get('shamir_share_count', 0)} Shamir share(s); "
                    f"secret={confuserex_res.get('recovered_secret', '')}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.002",
                "score_weight": 75 if confuserex_res.get("recovered_secret") else 45,
                "source": "static",
                "evidence": confuserex_res,
            }
        )

    # 7. Detect .NET TCP Reverse-Shell / AsyncShell backdoors (TcpClient + Process/ProcessStartInfo)
    revshell_info: dict[str, Any] = {}
    try:
        mref_names: set[str] = set()
        tref_names: set[str] = set()
        if getattr(dn.net, "mdtables", None):
            if getattr(dn.net.mdtables, "MemberRef", None):
                for mr in dn.net.mdtables.MemberRef:
                    cls = str(mr.Class.row.TypeName) if mr.Class and mr.Class.row and hasattr(mr.Class.row, "TypeName") else ""
                    nm = str(mr.Name)
                    mref_names.add(nm)
                    if cls:
                        mref_names.add(f"{cls}.{nm}")
            if getattr(dn.net.mdtables, "TypeRef", None):
                for tr in dn.net.mdtables.TypeRef:
                    tref_names.add(str(tr.TypeName))
        has_tcp = "TcpClient" in tref_names or any("TcpClient" in m for m in mref_names)
        proc_imports = sorted(
            nm for nm in ("Process", "ProcessStartInfo", "UseShellExecute", "CreateNoWindow")
            if nm in tref_names or any(nm in m for m in mref_names)
        )
        if has_tcp and proc_imports:
            ip_re = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
            c2_ips_rs = [s for s in user_strings if ip_re.match(s) and s not in ("127.0.0.1", "0.0.0.0", "1.0.0.0")]
            c2_ports_rs: list[int] = []
            if getattr(dn.net.mdtables, "MethodDef", None):
                for mrow in dn.net.mdtables.MethodDef:
                    if not mrow.Rva:
                        continue
                    try:
                        raw_m = dn.get_data(mrow.Rva, 64)
                        if (raw_m[0] & 3) == 2:
                            il = dn.get_data(mrow.Rva + 1, raw_m[0] >> 2)
                        elif (raw_m[0] & 3) == 3:
                            sz_il = struct.unpack_from("<I", raw_m, 4)[0]
                            il = dn.get_data(mrow.Rva + 12, min(sz_il, 4096))
                        else:
                            continue
                        for j in range(len(il) - 4):
                            if il[j] == 0x20:
                                val = struct.unpack_from("<i", il, j + 1)[0]
                                if val in (80, 443, 8080, 8443, 4444, 1337, 9001, 53) or (1025 <= val <= 65535 and val not in (2000, 4096, 8000, 1000, 5000, 10000)):
                                    c2_ports_rs.append(val)
                    except Exception:
                        continue
            exit_kw = next((s for s in user_strings if s.lower() in ("exit", "quit", "bye")), None)
            interpreters = [s for s in user_strings if s.lower() in ("cmd", "cmd.exe", "powershell", "powershell.exe")]
            revshell_info = {
                "framework": ".NET",
                "c2_ips": c2_ips_rs,
                "c2_ports": list(dict.fromkeys(c2_ports_rs)),
                "process_execution_imports": proc_imports,
                "exit_keyword": exit_kw,
                "interpreters": list(dict.fromkeys(interpreters)),
            }
            if c2_ips_rs:
                iocs["ips"].extend(c2_ips_rs)
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Command and Control",
                        "title": ".NET Async TCP Reverse-Shell Backdoor Detected",
                        "description": (
                            f"Connects via TcpClient to {c2_ips_rs[0]}:{c2_ports_rs[0] if c2_ports_rs else '?'} "
                            f"and executes commands via {', '.join(interpreters or ['Process'])}."
                        ),
                        "mitre_tactic": "Command and Control",
                        "mitre_technique": "T1059",
                        "score_weight": 85,
                        "source": "static",
                        "evidence": revshell_info,
                    }
                )
    except Exception:
        pass

    result = {
        "filename": filename,
        "is_dotnet": True,
        "compile_timestamp_utc": compile_utc,
        "compile_timestamp_utc_full": compile_utc_full,
        "version_info": version_info,
        "impersonated_company": impersonated_company,
        "user_strings_count": len(user_strings),
        "pinvokes": pinvokes[:40],
        "anti_analysis_checks": anti_checks,
        "anti_analysis_count": len(anti_checks),
        "sandbox_detection_dll": sandbox_dll,
        "hidden_items_registry_value": hidden_reg_value,
        "critical_process_api": critical_api,
        "keyboard_hook_api": keyboard_hook_api,
        "keyboard_hook_objective": primary_hook_objective,
        "usb_shortcut_extension": usb_shortcut_ext,
        "rat_config": rat_config,
        "reverse_shell_analysis": revshell_info or None,
        "decoded_resources": decoded_resources,
        "xor_decoded_user_strings": xor_decoded_us,
        "metadata_aes_decrypted": metadata_aes_decrypted,
        "confuserex_analysis": confuserex_res,
    }
    return result, indicators, iocs


def _solve_dotnet_metadata_aes_fieldrva(dn: Any, raw_pe: bytes) -> dict[str, Any]:
    """Recover AES-256-CBC secrets derived from .NET Assembly CustomAttributeData + Method IL XOR.

    Handles obfuscated .NET samples (e.g. SmartAssembly `YUSoMeta`) that:
    1. Store a 16-byte PBKDF2 salt, an IL-XORed password prefix, and a 32-byte AES-CBC
       ciphertext in `FieldRva` static data arrays.
    2. Compute a tamper-check hash by MD5-hashing UTF-16LE `Assembly.GetCustomAttributesData()`.
    3. Derive an AES-256 key via `Rfc2898DeriveBytes(f"{prefix}_{md5}", salt, 1000)` with a zero IV.
    """
    try:
        from Crypto.Cipher import AES
    except Exception:
        return {}

    mdtables = getattr(dn.net, "mdtables", None)
    if not mdtables or not getattr(mdtables, "FieldRva", None) or not getattr(mdtables, "CustomAttribute", None):
        return {}

    # Collect sorted FieldRva blobs
    rvas = sorted(r.Rva for r in mdtables.FieldRva.rows if r.Rva)
    if len(rvas) < 3:
        return {}
    blobs: list[bytes] = []
    for i, rva in enumerate(rvas):
        try:
            off = dn.get_offset_from_rva(rva)
        except Exception:
            continue
        end = dn.get_offset_from_rva(rvas[i + 1]) if i + 1 < len(rvas) else off + 128
        if 8 <= end - off <= 256:
            blobs.append(raw_pe[off:end])

    salts = [b for b in blobs if len(b) == 16]
    ciphers = [b for b in blobs if len(b) in (16, 32, 48, 64) and not all(32 <= c < 127 for c in b)]
    xor_cands = [b for b in blobs if 8 <= len(b) <= 64 and not all(32 <= c < 127 for c in b)]
    if not salts or not ciphers or not xor_cands:
        return {}

    # Reconstruct Assembly.GetCustomAttributesData() ToString() list
    m_to_t: dict[int, str] = {}
    if getattr(mdtables, "TypeDef", None):
        for tr in mdtables.TypeDef.rows:
            tname = f"{tr.TypeNamespace}.{tr.TypeName}" if tr.TypeNamespace else str(tr.TypeName)
            for mref in getattr(tr, "MethodList", []) or []:
                m_to_t[mref.row_index] = tname

    ca_lines: list[str] = []
    for r in mdtables.CustomAttribute.rows:
        if not (r.Parent and r.Parent.table and r.Parent.table.name == "Assembly"):
            continue
        try:
            trow = r.Type.row
            if r.Type.table.name == "MemberRef":
                tr = trow.Class.row
                tname = f"{tr.TypeNamespace}.{tr.TypeName}"
            else:
                tname = m_to_t.get(r.Type.row_index, "Unknown")
            sig = trow.Signature.value
            raw = r.Value.value
            nparams = sig[1]
            ptypes = list(sig[3 : 3 + nparams])
            pos = 2
            args: list[str] = []
            for pt in ptypes:
                if pt == 0x0E:
                    ln = raw[pos]
                    pos += 1
                    args.append(f'"{raw[pos : pos + ln].decode("utf-8", errors="ignore")}"')
                    pos += ln
                elif pt == 0x02:
                    args.append(f'(Boolean){"True" if raw[pos] != 0 else "False"}')
                    pos += 1
                elif pt == 0x08:
                    args.append(f"(Int32){struct.unpack_from('<i', raw, pos)[0]}")
                    pos += 4
            nnamed = struct.unpack_from("<H", raw, pos)[0]
            pos += 2
            for _ in range(nnamed):
                pos += 1  # field/prop kind
                ftype = raw[pos]
                pos += 1
                nlen = raw[pos]
                pos += 1
                nname = raw[pos : pos + nlen].decode("utf-8", errors="ignore")
                pos += nlen
                if ftype == 0x02:
                    args.append(f'{nname} = {"True" if raw[pos] != 0 else "False"}')
                    pos += 1
            ca_lines.append(f"[{tname}({', '.join(args)})]")
        except Exception:
            continue

    if not ca_lines:
        return {}

    ca_md5 = hashlib.md5("".join(ca_lines).encode("utf-16le")).hexdigest().upper()

    # Recover IL-XORed prefix from early tiny methods (e.g. MethodDef[0])
    prefixes: list[str] = []
    if getattr(mdtables, "MethodDef", None):
        for m in mdtables.MethodDef.rows[:5]:
            if not m.Rva:
                continue
            try:
                moff = dn.get_offset_from_rva(m.Rva)
                hdr = raw_pe[moff]
                if (hdr & 3) != 2:
                    continue
                il = raw_pe[moff + 1 : moff + 1 + (hdr >> 2)]
                if len(il) < 4:
                    continue
                for xc in xor_cands:
                    dec = bytes(xc[i] ^ il[i % len(il)] for i in range(len(xc)))
                    if all(32 <= c < 127 for c in dec):
                        prefixes.append(dec.decode("ascii"))
            except Exception:
                continue

    for prefix in prefixes:
        pw = f"{prefix}_{ca_md5}".encode("utf-8")
        for salt in salts:
            key = hashlib.pbkdf2_hmac("sha1", pw, salt, 1000, dklen=32)
            for ct in ciphers:
                if ct == salt:
                    continue
                pt = AES.new(key, AES.MODE_CBC, b"\x00" * 16).decrypt(ct)
                # Strip ANSIX923 / PKCS7 padding
                pad = pt[-1]
                if 1 <= pad <= 16:
                    unpadded = pt[:-pad]
                else:
                    unpadded = pt.rstrip(b"\x00")
                if len(unpadded) >= 8 and all(32 <= c < 127 for c in unpadded):
                    return {
                        "password_prefix": prefix,
                        "assembly_metadata_md5": ca_md5,
                        "derived_password": pw.decode("ascii"),
                        "decrypted_plaintext": unpadded.decode("ascii"),
                    }
    return {}
