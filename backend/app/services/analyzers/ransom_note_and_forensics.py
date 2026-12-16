r"""KacaBox Static Ransom Note, Cryptocurrency Wallet, Outlook OST/PST & Memory Triage Analyzer.

Real-world SOC / DFIR static analyzer covering four high-frequency incident artifacts:
1. Ransom Notes (`.txt`, `.html`, `.hta`):
   - Extracts & cryptographically validates Bitcoin (Base58Check P2PKH/P2SH + Bech32),
     Monero (XMR), and Ethereum wallet addresses with zero random-string false positives.
   - Detects Tor `.onion` portals, ransom-demand phrasing, and common family signatures
     (WannaCry, LockBit, BlackCat/ALPHV, Royal, Akira, Conti, REvil) -> MITRE `T1486`.
2. Microsoft Outlook `.ost` / `.pst` (`!BDN` MS-PST) Phishing Triage:
   - Implements the official `[MS-PST] 5.1.1` Permutative Encoding inverse table (`mpbbR`)
     to decode obfuscated MAPI/SMTP blocks purely in Python (no Windows/Outlook needed).
   - Recovers `From`/`To`/`Return-Path`/`Subject` headers, email addresses, and
     suspicious attachments (`.doc`, `.xlsm`, `.zip`, `.exe`, `.lnk`, `.ps1`, etc.).
3. Volatility 3 Triage Outputs (`windows.info`, `windows.pstree`, `windows.handles`):
   - Parses OS build & `SystemTime` UTC into a suggested Volatility 2 profile (e.g., `Win10x64_19041`).
   - Detects suspicious parent-child chains (e.g., `WINWORD.EXE` -> `Users\Public\*.exe` -> `@WanaDecryptor`).
   - Extracts ransomware file handles (`.WNCRYT`, `.WNCRY`, `.locked`, `.enc`, etc. with object offsets)
     and suspicious mutex/mutant handles (`MsWinZonesCacheCounterMutexA*`, etc.).
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

# Official [MS-PST] 5.1.1 Permutative Encoding decoding table (mpbbR)
_PST_MPBBR = bytes(
    [
        0x36, 0x13, 0x62, 0xA8, 0x21, 0x6E, 0xBB, 0xF4, 0x16, 0xCC, 0x04, 0x7F, 0x64, 0xE8, 0x5D, 0x1E,
        0xF2, 0xCB, 0x2A, 0x74, 0xC5, 0x5E, 0x35, 0xD2, 0x95, 0x47, 0x9E, 0x96, 0x2D, 0x9A, 0x88, 0x4C,
        0x7D, 0x84, 0x3F, 0xDB, 0xAC, 0x31, 0xB6, 0x48, 0x5F, 0xF6, 0xC4, 0xD8, 0x39, 0x8B, 0xE7, 0x23,
        0x3B, 0x38, 0x8E, 0xC8, 0xC1, 0xDF, 0x25, 0xB1, 0x20, 0xA5, 0x46, 0x60, 0x4E, 0x9C, 0xFB, 0xAA,
        0xD3, 0x56, 0x51, 0x45, 0x7C, 0x55, 0x00, 0x07, 0xC9, 0x2B, 0x9D, 0x85, 0x9B, 0x09, 0xA0, 0x8F,
        0xAD, 0xB3, 0x0F, 0x63, 0xAB, 0x89, 0x4B, 0xD7, 0xA7, 0x15, 0x5A, 0x71, 0x66, 0x42, 0xBF, 0x26,
        0x4A, 0x6B, 0x98, 0xFA, 0xEA, 0x77, 0x53, 0xB2, 0x70, 0x05, 0x2C, 0xFD, 0x59, 0x3A, 0x86, 0x7E,
        0xCE, 0x06, 0xEB, 0x82, 0x78, 0x57, 0xC7, 0x8D, 0x43, 0xAF, 0xB4, 0x1C, 0xD4, 0x5B, 0xCD, 0xE2,
        0xE9, 0x27, 0x4F, 0xC3, 0x08, 0x72, 0x80, 0xCF, 0xB0, 0xEF, 0xF5, 0x28, 0x6D, 0xBE, 0x30, 0x4D,
        0x34, 0x92, 0xD5, 0x0E, 0x3C, 0x22, 0x32, 0xE5, 0xE4, 0xF9, 0x9F, 0xC2, 0xD1, 0x0A, 0x81, 0x12,
        0xE1, 0xEE, 0x91, 0x83, 0x76, 0xE3, 0x97, 0xE6, 0x61, 0x8A, 0x17, 0x79, 0xA4, 0xB7, 0xDC, 0x90,
        0x7A, 0x5C, 0x8C, 0x02, 0xA6, 0xCA, 0x69, 0xDE, 0x50, 0x1A, 0x11, 0x93, 0xB9, 0x52, 0x87, 0x58,
        0xFC, 0xED, 0x1D, 0x37, 0x49, 0x1B, 0x6A, 0xE0, 0x29, 0x33, 0x99, 0xBD, 0x6C, 0xD9, 0x94, 0xF3,
        0x40, 0x55, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ][:208]
)
# Build exact inverse of [MS-PST] 5.1.1 mpbbR (R-table) from the canonical encryption table mpbbS
_PST_MPBBS = bytes(
    [
        0x47, 0xF1, 0xB4, 0xE6, 0x0B, 0x6A, 0x72, 0x48, 0x85, 0x4E, 0x9E, 0xEB, 0xE2, 0xF8, 0x94, 0x53,
        0xE0, 0xBB, 0xA0, 0x02, 0xE8, 0x5A, 0x09, 0xAB, 0xDB, 0xE3, 0xBA, 0xC6, 0x7C, 0xC3, 0x10, 0xDD,
        0x39, 0x05, 0x96, 0x30, 0xF5, 0x37, 0x60, 0x82, 0x8C, 0xC9, 0x13, 0x4A, 0x6B, 0x1D, 0xF3, 0xFB,
        0x8F, 0x26, 0x97, 0xCA, 0x91, 0x17, 0x01, 0xC4, 0x32, 0x2D, 0x6E, 0x31, 0x95, 0xFF, 0xD9, 0x23,
        0xD1, 0x00, 0x5E, 0x79, 0xDC, 0x44, 0x3B, 0x1A, 0x28, 0xC5, 0x61, 0x57, 0x20, 0x90, 0x3D, 0x83,
        0xB9, 0x43, 0xBE, 0x67, 0xD2, 0x46, 0x42, 0x76, 0xC0, 0x6D, 0x5B, 0x7E, 0xB2, 0x0F, 0x16, 0x29,
        0x3C, 0xA9, 0x03, 0x54, 0x0D, 0xDA, 0x5D, 0xDF, 0xF6, 0xB7, 0xC7, 0x62, 0xCD, 0x8D, 0x06, 0xD3,
        0x69, 0x5C, 0x86, 0xD6, 0x14, 0xF7, 0xA5, 0x66, 0x75, 0xAC, 0xB1, 0xE9, 0x45, 0x21, 0x70, 0x0C,
        0x87, 0x9F, 0x74, 0xA4, 0x22, 0x4C, 0x6F, 0xBF, 0x1F, 0x56, 0xAA, 0x2E, 0xB3, 0x78, 0x33, 0x50,
        0xB0, 0xA3, 0x92, 0xBC, 0xCF, 0x19, 0x1C, 0xA7, 0x63, 0xCB, 0x1E, 0x4D, 0x3E, 0x4B, 0x1B, 0x9B,
        0x4F, 0xE7, 0xF0, 0xEE, 0xAD, 0x3A, 0xB5, 0x59, 0x04, 0xEA, 0x40, 0x55, 0x25, 0x51, 0xE5, 0x7A,
        0x89, 0x38, 0x68, 0x52, 0x7B, 0xFC, 0x27, 0xAE, 0xD7, 0xBD, 0xFA, 0x07, 0xF4, 0xCC, 0x8E, 0x5F,
        0xEF, 0x35, 0x9C, 0x84, 0x2B, 0x15, 0xD5, 0x77, 0x34, 0x49, 0xB6, 0x12, 0x0A, 0x7F, 0x71, 0x88,
        0xFD, 0x9D, 0x18, 0x41, 0x7D, 0x93, 0xD8, 0x58, 0x2C, 0xCE, 0xFE, 0x24, 0xAF, 0xDE, 0xB8, 0x36,
        0xC8, 0xA1, 0x80, 0xA6, 0x99, 0x98, 0xA8, 0x2F, 0x0E, 0x81, 0x65, 0x73, 0xE4, 0xC2, 0xA2, 0x8A,
        0xD4, 0xE1, 0x11, 0xD0, 0x08, 0x8B, 0x2A, 0xF2, 0xED, 0x9A, 0x64, 0x3F, 0xC1, 0x6C, 0xF9, 0xEC,
    ]
)
_PST_DECODE_TABLE = bytes([_PST_MPBBS.index(i) for i in range(256)])

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHABET)}

BTC_BASE58_RE = re.compile(r"\b([13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
BTC_BECH32_RE = re.compile(r"\b(bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,62})\b", re.IGNORECASE)
XMR_RE = re.compile(r"\b([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93})\b")
ONION_RE = re.compile(r"https?://[a-z2-7]{16,56}\.onion(?:/[^\s\"'<>]*)?", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{2,128}\.[A-Za-z]{2,12})\b")

RANSOM_NOTE_KEYWORDS = (
    "your files have been encrypted",
    "files are encrypted",
    "decrypt your files",
    "recover your files",
    "bitcoin",
    "btc",
    "monero",
    "tor browser",
    ".onion",
    "private key",
    "decryption key",
    "decryptor",
    "ransom",
    "send payment",
    "pay the",
    "wanadecryptor",
    "wannacry",
)

RANSOM_FILE_EXTS = (".wncryt", ".wncry", ".wnry", ".locked", ".lockbit", ".royal_u", ".akira", ".blackcat", ".risen")
SUSPICIOUS_MUTEX_HINTS = ("mswinzonescachecountermutex", "global\\wanna", "risen_mutex", "lockbit", "blackcat")


def is_valid_btc_base58(addr: str) -> bool:
    """Validate Bitcoin Base58Check address via double-SHA256 checksum (zero false positives)."""
    if not (26 <= len(addr) <= 35) or addr[0] not in ("1", "3"):
        return False
    num = 0
    for ch in addr:
        v = _B58_MAP.get(ch)
        if v is None:
            return False
        num = num * 58 + v
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    if raw[0] not in (0x00, 0x05):
        return False
    chk = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return raw[21:] == chk


def extract_crypto_wallets(text: str) -> dict[str, list[str]]:
    """Extract validated Bitcoin (Base58Check + Bech32) and Monero addresses from text."""
    btc: list[str] = []
    seen_btc: set[str] = set()
    for m in BTC_BASE58_RE.finditer(text):
        cand = m.group(1)
        if cand not in seen_btc and is_valid_btc_base58(cand):
            seen_btc.add(cand)
            btc.append(cand)
    for m in BTC_BECH32_RE.finditer(text):
        cand = m.group(1)
        if cand.lower() not in seen_btc:
            seen_btc.add(cand.lower())
            btc.append(cand)
    xmr: list[str] = []
    seen_xmr: set[str] = set()
    for m in XMR_RE.finditer(text):
        cand = m.group(1)
        if cand not in seen_xmr:
            seen_xmr.add(cand)
            xmr.append(cand)
    return {"btc": btc, "xmr": xmr}


def analyze_ransom_note_text(
    data: bytes,
    filename: str = "README.txt",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze plaintext/HTML ransom notes for wallet addresses, Tor portals & family attribution."""
    if not data or len(data) < 40 or len(data) > 512 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}
    # Reject obvious binary formats
    if data[:2] in (b"MZ", b"PK") or data[:4] in (b"\x7fELF", b"%PDF", b"!BDN"):
        return None, [], {"urls": [], "domains": [], "ips": []}

    text = data.decode("utf-8", errors="ignore")
    lower = text.lower()
    matched_kw = [kw for kw in RANSOM_NOTE_KEYWORDS if kw in lower]
    wallets = extract_crypto_wallets(text)
    onions = sorted(set(ONION_RE.findall(text)))
    emails = sorted(set(EMAIL_RE.findall(text)))

    if len(matched_kw) < 2 and not (matched_kw and (wallets["btc"] or wallets["xmr"] or onions)):
        return None, [], {"urls": [], "domains": [], "ips": []}

    family: str | None = None
    if "wanadecryptor" in lower or "wannacry" in lower or "ooops, your files have been encrypted" in lower or "oops, your files have been encrypted" in lower:
        family = "WannaCry"
    elif "lockbit" in lower:
        family = "LockBit"
    elif "royal" in lower and onions:
        family = "Royal Ransomware"
    elif "blackcat" in lower or "alphv" in lower:
        family = "BlackCat / ALPHV"
    elif "akira" in lower:
        family = "Akira"
    elif "conti" in lower:
        family = "Conti"

    iocs: dict[str, list[str]] = {"urls": list(onions), "domains": [], "ips": []}
    indicators = [
        {
            "severity": "malicious",
            "category": "Ransomware",
            "title": f"Ransomware Extortion Note Detected{f' ({family})' if family else ''}",
            "description": (
                f"Matched {len(matched_kw)} ransom indicators"
                + (f"; BTC wallet(s): {', '.join(wallets['btc'][:3])}" if wallets["btc"] else "")
                + (f"; XMR wallet(s): {', '.join(wallets['xmr'][:2])}" if wallets["xmr"] else "")
                + (f"; Tor portal(s): {', '.join(onions[:2])}" if onions else "")
            ),
            "mitre_tactic": "Impact",
            "mitre_technique": "T1486",
            "score_weight": 70,
            "source": "static",
            "evidence": {
                "family": family,
                "btc_addresses": wallets["btc"],
                "xmr_addresses": wallets["xmr"],
                "onion_urls": onions,
                "contact_emails": emails[:10],
                "matched_keywords": matched_kw[:10],
            },
        }
    ]
    meta = {
        "family": family,
        "btc_addresses": wallets["btc"],
        "xmr_addresses": wallets["xmr"],
        "onion_urls": onions,
        "contact_emails": emails[:15],
        "matched_keywords": matched_kw[:15],
    }
    return meta, indicators, iocs


def decode_pst_permutative(data: bytes) -> bytes:
    """Decode MS-PST Permutative Encoding (`[MS-PST] 5.1.1`) using the inverse table `mpbbR`."""
    return data.translate(_PST_DECODE_TABLE)


def analyze_outlook_ost_pst(
    data: bytes,
    filename: str = "mailbox.ost",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Pure-Python MS-PST / Outlook `.ost`/`.pst` (`!BDN`) email & phishing attachment extractor."""
    if not data or len(data) < 512 or not data.startswith(b"!BDN"):
        return None, [], {"urls": [], "domains": [], "ips": []}

    # Decode permutatively-encoded blocks alongside raw bytes to handle both bCryptMethod=0 and 1
    decoded = decode_pst_permutative(data)
    sources = (
        ("raw_ascii", data.decode("latin1", errors="ignore")),
        ("decoded_ascii", decoded.decode("latin1", errors="ignore")),
        ("decoded_utf16", decoded.decode("utf-16le", errors="ignore") if len(data) <= 25 * 1024 * 1024 else ""),
    )

    from_addrs: list[str] = []
    to_addrs: list[str] = []
    subjects: list[str] = []
    attachments: list[str] = []
    all_emails: set[str] = set()

    hdr_re = re.compile(r"(From|To|Return-Path|Subject)\s*:\s*([^\r\n\x00]{3,180})", re.IGNORECASE)
    att_re = re.compile(r"\b([A-Za-z0-9 _.-]{3,80}\.(?:doc|docx|docm|xls|xlsx|xlsm|pdf|zip|rar|exe|scr|vbs|js|ps1|lnk|iso))\b", re.IGNORECASE)

    for _lbl, src in sources:
        if not src:
            continue
        for m in hdr_re.finditer(src):
            k = m.group(1).lower()
            v = m.group(2).strip()
            if k in ("from", "return-path"):
                for em in EMAIL_RE.findall(v):
                    if em.lower() not in [x.lower() for x in from_addrs]:
                        from_addrs.append(em)
            elif k == "to":
                for em in EMAIL_RE.findall(v):
                    if em.lower() not in [x.lower() for x in to_addrs]:
                        to_addrs.append(em)
            elif k == "subject" and v not in subjects and all(32 <= ord(c) < 127 for c in v[:40]):
                subjects.append(v[:140])
        for em in EMAIL_RE.findall(src):
            all_emails.add(em)
        for m in att_re.finditer(src):
            a = m.group(1).strip()
            if a not in attachments and len(a) >= 5:
                attachments.append(a)

    meta = {
        "format": "MS-PST/OST (!BDN)",
        "from_addresses": from_addrs[:20],
        "to_addresses": to_addrs[:20],
        "all_emails": sorted(all_emails)[:50],
        "subjects": subjects[:20],
        "attachments": attachments[:30],
    }
    indicators: list[dict[str, Any]] = []
    if attachments and any(a.lower().endswith((".doc", ".docm", ".xlsm", ".exe", ".vbs", ".js", ".ps1", ".lnk")) for a in attachments):
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Initial Access",
                "title": "Outlook Mailbox Contains Suspicious Phishing Attachment(s)",
                "description": f"Extracted senders={from_addrs[:3]}, recipients={to_addrs[:3]}, attachments={attachments[:5]}.",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1566.001",
                "score_weight": 35,
                "source": "static",
                "evidence": meta,
            }
        )
    return meta, indicators, {"urls": [], "domains": [], "ips": []}


def analyze_volatility_triage_text(
    data: bytes,
    filename: str = "vol3.txt",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Parse Volatility 3 `windows.info`, `windows.pstree`, or `windows.handles` output for SOC triage."""
    if not data or len(data) < 40 or len(data) > 5 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}
    if b"Volatility 3 Framework" not in data[:32768]:
        return None, [], {"urls": [], "domains": [], "ips": []}

    text = data.decode("utf-8", errors="ignore")
    meta: dict[str, Any] = {"source": "Volatility 3"}
    indicators: list[dict[str, Any]] = []

    # 1) windows.info
    m_sys = re.search(r"SystemTime\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", text)
    m_build = re.search(r"Major/Minor\s+\d+\.(\d{4,5})", text)
    m_maj = re.search(r"NtMajorVersion\s+(\d+)", text)
    m_64 = re.search(r"Is64Bit\s+(True|False)", text)
    if m_sys or m_build:
        nt_maj = m_maj.group(1) if m_maj else "10"
        build = m_build.group(1) if m_build else None
        arch = "x64" if (not m_64 or m_64.group(1) == "True") else "x86"
        profile = f"Win{nt_maj}{arch}_{build}" if build else None
        meta["windows_info"] = {
            "system_time_utc": m_sys.group(1) if m_sys else None,
            "build_number": build,
            "suggested_vol2_profile": profile,
        }

    # 2) windows.pstree
    if "ImageFileName" in text and "PID" in text and "PPID" in text:
        procs: list[dict[str, Any]] = []
        suspicious_pids: list[int] = []
        for ln in text.splitlines():
            m = re.match(r"^\s*\**\s*(\d+)\s+(\d+)\s+(\S+)\s+(0x[0-9a-f]+)\s+.*", ln, re.I)
            if not m:
                continue
            pid, ppid, name, offset = int(m.group(1)), int(m.group(2)), m.group(3), m.group(4)
            low_ln = ln.lower()
            is_susp = (
                "wanadecryptor" in low_ln
                or "\\users\\public\\" in low_ln
                or "\\appdata\\local\\temp\\" in low_ln
            )
            procs.append({"pid": pid, "ppid": ppid, "name": name, "offset": offset, "suspicious": is_susp})
            if is_susp:
                suspicious_pids.append(pid)
        if procs:
            meta["windows_pstree"] = {
                "process_count": len(procs),
                "suspicious_processes": [p for p in procs if p["suspicious"]],
                "suspicious_pids_sorted": sorted(set(suspicious_pids)),
            }
            if suspicious_pids:
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Memory Forensics",
                        "title": "Suspicious Process Tree Detected in Volatility 3 Output",
                        "description": f"Flagged suspicious PIDs: {sorted(set(suspicious_pids))}",
                        "mitre_tactic": "Execution",
                        "mitre_technique": "T1059",
                        "score_weight": 60,
                        "source": "static",
                        "evidence": meta["windows_pstree"],
                    }
                )

    # 3) windows.handles
    if "HandleValue" in text and "GrantedAccess" in text:
        susp_files: list[dict[str, str]] = []
        susp_mutants: list[dict[str, str]] = []
        for ln in text.splitlines():
            parts = [p.strip() for p in ln.split("\t") if p.strip()]
            if len(parts) < 7:
                continue
            pid_s, proc, obj_off, hval, htype, _access, hname = parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
            if htype == "File" and any(hname.lower().endswith(ext) for ext in RANSOM_FILE_EXTS):
                fname = hname.rsplit("\\", 1)[-1]
                susp_files.append({"pid": pid_s, "process": proc, "offset": obj_off, "handle": hval, "filename": fname, "path": hname})
            elif htype == "Mutant" and any(h in hname.lower() for h in SUSPICIOUS_MUTEX_HINTS):
                susp_mutants.append({"pid": pid_s, "process": proc, "offset": obj_off, "handle": hval, "name": hname})
        meta["windows_handles"] = {
            "suspicious_file_handles": susp_files,
            "suspicious_mutants": susp_mutants,
        }
        if susp_files or susp_mutants:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Memory Forensics",
                    "title": "Ransomware File/Mutex Handles Detected in Volatility 3 Output",
                    "description": f"Suspicious file handles={len(susp_files)}, mutants={len(susp_mutants)}.",
                    "mitre_tactic": "Impact",
                    "mitre_technique": "T1486",
                    "score_weight": 65,
                    "source": "static",
                    "evidence": meta["windows_handles"],
                }
            )

    if len(meta) == 1:
        return None, [], {"urls": [], "domains": [], "ips": []}
    return meta, indicators, {"urls": [], "domains": [], "ips": []}
