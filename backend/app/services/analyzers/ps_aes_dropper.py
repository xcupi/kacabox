"""KacaBox PowerShell AES-256-CBC Service Dropper & Embedded DLL Static Analyzer.

Purely static analysis (NEVER executes PowerShell or embedded DLLs):
1. Detects .NET `AesManaged` / `RijndaelManaged` encrypted PowerShell loaders (including
   Salt Typhoon / Earth Estries / GhostEmperor **Demodex** `onedrived.ps1` droppers).
2. Decodes Base64-encoded .NET class names, identifies CLI key variable (`$k`), and decrypts
   Stage-2 PowerShell using published APT threat-intelligence CLI keys (e.g. `password@123`
   with right-padding to 32 bytes and zero IV).
3. Parses decrypted Stage-2 installer variables (`$svcname`, `$svcdllpath`, `$svcgroup`,
   `$cregvalue`, `$cregdata` SHA-256, `SvcHost` registry path, `Start-Service` command line).
4. Statically inspects Base64-embedded PE Service DLLs (`$svchostdata`) via `pefile` + Capstone:
   - Extracts computer-name API imports (`GetComputerNameA` / `GetComputerNameW`)
   - Identifies SCM entry export (`ServiceMain`)
   - Disassembles `ServiceMain` to recover hardcoded `Sleep(<ms>)` delays!
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

# Known published APT CLI dropper decryption keys (threat-intelligence dictionary)
KNOWN_PS_AES_KEYS = (
    "password@123",
    "Password@123",
    "123456789012",
    "admin@123456",
)


def _inspect_embedded_service_dll(dll_bytes: bytes) -> dict[str, Any]:
    """Statically parse an embedded Windows Service DLL for imports, ServiceMain, and hardcoded Sleep()."""
    info: dict[str, Any] = {
        "size": len(dll_bytes),
        "sha256": hashlib.sha256(dll_bytes).hexdigest(),
    }
    try:
        import pefile

        pe = pefile.PE(data=dll_bytes, fast_load=False)
    except Exception:
        return info

    is_64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    base = pe.OPTIONAL_HEADER.ImageBase
    info["arch"] = "PE64" if is_64 else "PE32"

    iat: dict[int, str] = {}
    computer_name_apis: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    aname = imp.name.decode("utf-8", errors="ignore")
                    iat[imp.address] = aname
                    if "computername" in aname.lower() and aname not in computer_name_apis:
                        computer_name_apis.append(aname)
    info["computer_name_apis"] = computer_name_apis

    exports: list[str] = []
    service_main_va: int | None = None
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                ename = exp.name.decode("utf-8", errors="ignore")
                exports.append(ename)
                if ename == "ServiceMain":
                    service_main_va = base + exp.address
    info["exports"] = exports[:20]
    info["scm_entry_function"] = "ServiceMain" if service_main_va else None

    hardcoded_sleeps_ms: list[int] = []
    if service_main_va and is_64:
        try:
            img = pe.get_memory_mapped_image()
            start_off = service_main_va - base
            chunk = img[start_off : min(len(img), start_off + 0x5000)]
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            insns = list(md.disasm(chunk, service_main_va))
            for i, ins in enumerate(insns):
                if ins.mnemonic == "call":
                    m = re.search(r"\[rip\s*\+\s*0x([0-9a-f]+)\]", ins.op_str)
                    if m:
                        tgt = ins.address + ins.size + int(m.group(1), 16)
                        if iat.get(tgt) == "Sleep":
                            for back in range(max(0, i - 5), i):
                                bi = insns[back]
                                if bi.mnemonic == "mov" and bi.op_str.startswith(("ecx,", "rcx,")):
                                    m_imm = re.search(r",\s*(0x[0-9a-f]+|\d+)$", bi.op_str)
                                    if m_imm:
                                        ms = int(m_imm.group(1), 0)
                                        if ms > 0 and ms not in hardcoded_sleeps_ms:
                                            hardcoded_sleeps_ms.append(ms)
                                        break
        except Exception:
            pass
    info["servicemain_hardcoded_sleep_ms"] = hardcoded_sleeps_ms
    return info


def analyze_ps_aes_dropper(data: bytes, filename: str = "script.ps1") -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Detect and statically decrypt .NET AesManaged/RijndaelManaged PowerShell service droppers."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    try:
        src = data.decode("utf-8", errors="ignore")
    except Exception:
        return None, indicators, iocs

    if "FromBase64String" not in src or "CreateDecryptor" not in src:
        return None, indicators, iocs

    # 1) Decode .NET crypto class name (plain or Base64-wrapped)
    crypto_class: str | None = None
    for b64m in re.findall(r'FromBase64String\(\s*["\']([A-Za-z0-9+/=]{20,120})["\']\s*\)', src):
        try:
            dec = base64.b64decode(b64m).decode("utf-8", errors="ignore").strip()
            if "Cryptography." in dec:
                crypto_class = dec
                break
        except Exception:
            pass
    if not crypto_class:
        m_cls = re.search(r"(System\.Security\.Cryptography\.[A-Za-z0-9_]+)", src)
        if m_cls:
            crypto_class = m_cls.group(1)

    # 2) Extract key variable name (`[string] $k=$args[0]...`) & pad length/char
    m_kv = re.search(r"(\$[A-Za-z0-9_]+)\s*=\s*\$args\[0\]", src)
    key_var = m_kv.group(1) if m_kv else None
    m_pad = re.search(r"\.padright\(\s*(\d+)\s*,\s*['\"](.)['\"]\s*\)", src, re.IGNORECASE)
    pad_len = int(m_pad.group(1)) if m_pad else 32
    pad_char = m_pad.group(2) if m_pad else "0"

    # 3) Extract large encrypted Base64 payload (`$s='...'`)
    m_ct = re.search(r"\$[A-Za-z0-9_]+\s*=\s*'([A-Za-z0-9+/=]{1024,})'", src)
    if not m_ct:
        return None, indicators, iocs

    try:
        ct_bytes = base64.b64decode(m_ct.group(1))
    except Exception:
        return None, indicators, iocs

    # 4) Decrypt Stage-2 PowerShell using threat-intel key dictionary
    from Crypto.Cipher import AES

    decrypted_stage2: str | None = None
    recovered_key: str | None = None
    for cand in KNOWN_PS_AES_KEYS:
        key_bytes = cand.ljust(pad_len, pad_char).encode("utf-8")[:32]
        if len(key_bytes) not in (16, 24, 32):
            continue
        try:
            head_pt = AES.new(key_bytes, AES.MODE_CBC, b"\x00" * 16).decrypt(ct_bytes[:64])
            if all(32 <= b < 127 or b in (9, 10, 13) for b in head_pt):
                full_pt = AES.new(key_bytes, AES.MODE_CBC, b"\x00" * 16).decrypt(ct_bytes)
                pad_v = full_pt[-1]
                if 1 <= pad_v <= 16 and full_pt.endswith(bytes([pad_v]) * pad_v):
                    full_pt = full_pt[:-pad_v]
                decrypted_stage2 = full_pt.decode("utf-8", errors="replace")
                recovered_key = cand
                break
        except Exception:
            continue

    result: dict[str, Any] = {
        "crypto_class": crypto_class,
        "key_variable": key_var,
        "recovered_key": recovered_key,
        "ciphertext_bytes": len(ct_bytes),
    }

    if decrypted_stage2:
        def _ps_var(name: str) -> str | None:
            mm = re.search(rf"\${re.escape(name)}\s*=\s*'([^']+)'", decrypted_stage2)
            return mm.group(1) if mm else None

        svcname = _ps_var("svcname")
        svcgroup = _ps_var("svcgroup")
        svcdllpath = _ps_var("svcdllpath")
        sregvalue = _ps_var("sregvalue")
        cregvalue = _ps_var("cregvalue")
        cregdata_b64 = _ps_var("cregdata")
        svchostdata_b64 = _ps_var("svchostdata")

        cregdata_sha256: str | None = None
        if cregdata_b64:
            try:
                cregdata_sha256 = hashlib.sha256(base64.b64decode(cregdata_b64)).hexdigest()
            except Exception:
                pass

        m_svchost_reg = re.search(r'-Path\s+"([^"]*SvcHost[^"]*)"', decrypted_stage2, re.IGNORECASE)
        svchost_reg_path = m_svchost_reg.group(1) if m_svchost_reg else None

        m_start_svc = re.search(r"(Start-Service\s+[^\r\n]+)", decrypted_stage2, re.IGNORECASE)
        start_service_line = m_start_svc.group(1).strip() if m_start_svc else None

        embedded_dll_info: dict[str, Any] | None = None
        if svchostdata_b64:
            try:
                dll_raw = base64.b64decode(svchostdata_b64)
                if dll_raw.startswith(b"MZ"):
                    embedded_dll_info = _inspect_embedded_service_dll(dll_raw)
            except Exception:
                pass

        # Identify Salt Typhoon / Demodex family signature (AesManaged + $svchostdata + $sregdata + $cregdata + svchost group)
        malware_family = (
            "Demodex"
            if (svchostdata_b64 and cregdata_b64 and svchost_reg_path and crypto_class and "AesManaged" in crypto_class)
            else None
        )

        result.update(
            {
                "malware_family": malware_family,
                "decrypted_stage2_bytes": len(decrypted_stage2),
                "service_name": svcname,
                "service_group": svcgroup,
                "service_dll_path": svcdllpath,
                "sregvalue": sregvalue,
                "cregvalue": cregvalue,
                "cregdata_sha256": cregdata_sha256,
                "svchost_registry_path": svchost_reg_path,
                "start_service_line": start_service_line,
                "embedded_service_dll": embedded_dll_info,
            }
        )

        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence / Defense Evasion",
                "title": f"{malware_family or 'Encrypted'} PowerShell AES Service DLL Dropper Decrypted",
                "description": (
                    f"Decrypted Stage-2 using {crypto_class} (key='{recovered_key}'): "
                    f"service={svcname}, dll={svcdllpath}, cregvalue={cregvalue}."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.003",
                "score_weight": 95,
                "source": "static",
                "evidence": {
                    "malware_family": malware_family,
                    "service_name": svcname,
                    "service_dll_path": svcdllpath,
                    "cregdata_sha256": cregdata_sha256,
                },
            }
        )

    return result, indicators, iocs
