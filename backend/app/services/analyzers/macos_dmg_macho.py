"""KacaBox Resilient macOS UDIF `.dmg` Unpacker & Mach-O64 `crypt<N>` Static Decryptor.

Real-world macOS stealers (AMOS, Odyssey, Poseidon, Banshee, Cthulhu) commonly ship
inside Apple UDIF `.dmg` disk images with:
- Multi-megabyte random overlay padding and corrupted plist tails (`</plist>X`) that
  break `7z` and strict DMG tools.
- An HFS+ / APFS partition containing a Universal Fat Mach-O (`0xCAFEBABE`) or 64-bit
  Mach-O (`0xCFFAEDFE` / `0xFEEDFACF`) loader.
- Compile-time C++ `crypt<N>(const char (&)[N], uint32_t seed)` obfuscation using a
  32-bit LCG (`k = (k * mul) % mod`, where `mod` is derived from `__TIME__` `"HH:MM:SS"`
  in `__TEXT,__cstring`) to hide a 20–100 KB `osascript` AppleScript payload in `__TEXT,__const`.

This module unpacks `.dmg` partitions, carves Mach-O binaries, statically decrypts
`crypt<N>` payloads without executing untrusted code, and delegates to KacaBox's
macOS AppleScript analyzer.
"""

from __future__ import annotations

import bz2
import plistlib
import re
import struct
import zlib
from typing import Any

from app.services.analyzers.macos_applescript import (
    analyze_macos_applescript,
    analyze_plaintext_applescript_stealer,
)

MAX_DECOMPRESSED_PARTITION_BYTES = 64 * 1024 * 1024  # 64 MB safety guard


def is_udif_dmg(data: bytes, filename: str = "") -> bool:
    if len(data) >= 512 and data[-512:-508] == b"koly":
        return True
    return filename.lower().endswith(".dmg") and b"koly" in data[-1024:]


def is_macho_binary(data: bytes) -> bool:
    if len(data) < 32:
        return False
    magic = data[:4]
    if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"):
        return True
    if magic == b"\xca\xfe\xba\xbe":
        # Distinguish Fat Mach-O (`nfat_arch` in 1..16) from Java `.class` (`minor_ver`, `major_ver >= 45`)
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 1 <= nfat <= 16 and len(data) >= 8 + nfat * 20:
            cputype = struct.unpack_from(">I", data, 8)[0]
            if cputype in (0x01000007, 0x0100000C, 0x00000007, 0x0000000C, 0x00000012, 0x01000012):
                return True
    return False


def _extract_x86_64_slice(macho: bytes) -> tuple[bytes | None, list[dict[str, Any]]]:
    """Return the x86_64 Mach-O64 slice (from Fat or thin Mach-O) and architecture inventory."""
    archs: list[dict[str, Any]] = []
    if len(macho) < 32:
        return None, archs

    magic = macho[:4]
    if magic == b"\xca\xfe\xba\xbe":
        nfat = struct.unpack_from(">I", macho, 4)[0]
        if not (1 <= nfat <= 16) or len(macho) < 8 + nfat * 20:
            return None, archs
        x64_slice: bytes | None = None
        cpu_names = {
            0x01000007: "x86_64",
            0x0100000C: "arm64",
            0x00000007: "i386",
            0x0000000C: "arm",
        }
        for i in range(nfat):
            cputype, cpusub, off, size, _align = struct.unpack_from(">IIIII", macho, 8 + i * 20)
            archs.append({"cputype": hex(cputype), "arch": cpu_names.get(cputype, hex(cputype)), "offset": off, "size": size})
            if cputype == 0x01000007 and off + size <= len(macho):
                x64_slice = macho[off : off + size]
        return x64_slice, archs

    if magic == b"\xcf\xfa\xed\xfe":
        cputype = struct.unpack_from("<I", macho, 4)[0]
        archs.append({"cputype": hex(cputype), "arch": "x86_64" if cputype == 0x01000007 else hex(cputype), "offset": 0, "size": len(macho)})
        if cputype == 0x01000007:
            return macho, archs

    return None, archs


def _decrypt_macho64_crypt_lcg(x64: bytes) -> dict[str, Any] | None:
    """Statically detect & decrypt C++ `crypt<N>` XOR+LCG (`__TIME__` modulus) Mach-O64 payload."""
    if len(x64) < 64 or x64[:4] != b"\xcf\xfa\xed\xfe":
        return None

    _magic, _cpu, _sub, _ft, ncmds, _scmds, _flg, _res = struct.unpack_from("<IIIIIIII", x64, 0)
    pos = 32
    sections: dict[str, tuple[int, int, int]] = {}  # "SEG,SECT" -> (addr, size, fileoff)
    symtab: tuple[int, int, int, int] | None = None

    for _ in range(min(ncmds, 128)):
        if pos + 8 > len(x64):
            break
        cmd, cmdsize = struct.unpack_from("<II", x64, pos)
        if cmdsize < 8 or pos + cmdsize > len(x64):
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = x64[pos + 8 : pos + 24].split(b"\x00")[0].decode("ascii", errors="ignore")
            nsects = struct.unpack_from("<I", x64, pos + 64)[0]
            spos = pos + 72
            for _s in range(min(nsects, 64)):
                if spos + 80 > pos + cmdsize:
                    break
                sectname = x64[spos : spos + 16].split(b"\x00")[0].decode("ascii", errors="ignore")
                s_addr, s_size, s_off = struct.unpack_from("<QQI", x64, spos + 32)
                sections[f"{segname},{sectname}"] = (s_addr, s_size, s_off)
                spos += 80
        elif cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
            symtab = struct.unpack_from("<IIII", x64, pos + 8)
        pos += cmdsize

    const_sec = sections.get("__TEXT,__const")
    text_sec = sections.get("__TEXT,__text")
    cstring_sec = sections.get("__TEXT,__cstring")
    if not const_sec or not text_sec:
        return None

    _c_addr, c_size, c_off = const_sec
    if c_size < 128 or c_off + c_size > len(x64):
        return None

    # Check symbol names for `crypt` template hint (optional, works on stripped binaries too!)
    crypt_symbols: list[str] = []
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        for i in range(min(nsyms, 4096)):
            entry_off = symoff + i * 16
            if entry_off + 16 > len(x64):
                break
            n_strx = struct.unpack_from("<I", x64, entry_off)[0]
            if n_strx < strsize and stroff + n_strx < len(x64):
                end = x64.find(b"\x00", stroff + n_strx)
                if end != -1:
                    sname = x64[stroff + n_strx : end].decode("ascii", errors="ignore")
                    if "crypt" in sname.lower():
                        crypt_symbols.append(sname)

    # Locate `__TIME__` ("HH:MM:SS") in __TEXT,__cstring (or anywhere in __TEXT)
    cstr_blob = x64[cstring_sec[2] : cstring_sec[2] + cstring_sec[1]] if cstring_sec and cstring_sec[2] + cstring_sec[1] <= len(x64) else b""
    m_time = re.search(rb"([0-2]\d):([0-5]\d):([0-5]\d)", cstr_blob)
    if not m_time:
        return None
    hh, mm, ss = int(m_time.group(1)), int(m_time.group(2)), int(m_time.group(3))
    mod = hh * 3600 + mm * 60 + ss
    if mod <= 1:
        return None

    # Extract LCG multiplier from `imul eax, dword ptr [rbp - X], imm32` (`69 45 XX <imm32>`) in __TEXT,__text
    text_blob = x64[text_sec[2] : text_sec[2] + text_sec[1]]
    mul_candidates: list[int] = []
    for m_imul in re.finditer(rb"\x69[\x45\x4d\x55\x5d\x75\x7d].(.{4})", text_blob, re.DOTALL):
        imm = struct.unpack("<I", m_imul.group(1))[0]
        if 256 <= imm <= 0xFFFFFF and imm not in (0xE10, 0x3C) and imm not in mul_candidates:
            mul_candidates.append(imm)
    if 0x3785 not in mul_candidates:
        mul_candidates.append(0x3785)

    const_blob = x64[c_off : c_off + c_size]
    seed = struct.unpack_from("<I", const_blob, 0)[0]
    ct = const_blob[4:]

    for mul in mul_candidates:
        # Fast-test first 64 bytes before decrypting the entire buffer
        k = seed
        head = bytearray(min(64, len(ct)))
        for i in range(len(head)):
            head[i] = ct[i] ^ (k & 0xFF)
            k = ((k * mul) & 0xFFFFFFFF) % mod
        printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13)) / max(len(head), 1)
        if printable >= 0.85 and any(mk in head.lower() for mk in (b"osascript", b"script", b"#!/", b"curl", b"tell ", b"on ")):
            # Full decryption
            k = seed
            pt = bytearray(len(ct))
            for i, b in enumerate(ct):
                pt[i] = b ^ (k & 0xFF)
                k = ((k * mul) & 0xFFFFFFFF) % mod
            decrypted_text = pt.rstrip(b"\x00").decode("utf-8", errors="replace")
            return {
                "algorithm": "XOR+LCG(__TIME__)",
                "seed": hex(seed),
                "multiplier": hex(mul),
                "compile_time_str": f"{hh:02d}:{mm:02d}:{ss:02d}",
                "modulus": mod,
                "crypt_symbols": crypt_symbols,
                "decrypted_length": len(decrypted_text),
                "decrypted_text": decrypted_text,
            }
    return None


def analyze_macos_macho_payload(
    data: bytes,
    filename: str = "sample.macho",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Inspect thin/Universal Mach-O binaries for C++ `crypt<N>` encrypted AppleScript payloads."""
    if not is_macho_binary(data):
        return None, [], {"urls": [], "domains": [], "ips": []}

    x64_slice, archs = _extract_x86_64_slice(data)
    if not x64_slice:
        return None, [], {"urls": [], "domains": [], "ips": []}

    dec = _decrypt_macho64_crypt_lcg(x64_slice)
    if not dec:
        return None, [], {"urls": [], "domains": [], "ips": []}

    indicators: list[dict[str, Any]] = [
        {
            "severity": "malicious",
            "category": "Defense Evasion",
            "title": f"macOS Mach-O C++ crypt<N> Obfuscated Payload Decrypted ({dec['decrypted_length']} bytes)",
            "description": (
                f"Statically decrypted Mach-O64 XOR+LCG payload (seed={dec['seed']}, mul={dec['multiplier']}, "
                f"__TIME__={dec['compile_time_str']} -> mod={dec['modulus']})."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1027",
            "score_weight": 85,
            "source": "static",
            "evidence": {k: v for k, v in dec.items() if k != "decrypted_text"},
        }
    ]
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    as_meta, as_inds, as_iocs = analyze_plaintext_applescript_stealer(dec["decrypted_text"], filename)
    indicators.extend(as_inds)
    for k in ("urls", "domains", "ips"):
        for v in as_iocs.get(k, []):
            if v not in iocs[k]:
                iocs[k].append(v)

    result: dict[str, Any] = {
        "filename": filename,
        "architectures": archs,
        "crypt_lcg": {k: v for k, v in dec.items() if k != "decrypted_text"},
        "applescript_stealer": as_meta,
    }
    return result, indicators, iocs


def analyze_macos_dmg(
    data: bytes,
    filename: str = "sample.dmg",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Resiliently unpack Apple UDIF `.dmg` containers and analyze embedded Mach-O/AppleScript payloads."""
    if not is_udif_dmg(data, filename):
        return None, [], {"urls": [], "domains": [], "ips": []}

    koly_pos = len(data) - 512
    if data[koly_pos : koly_pos + 4] != b"koly":
        koly_pos = data.rfind(b"koly")
        if koly_pos == -1 or koly_pos + 240 > len(data):
            return None, [], {"urls": [], "domains": [], "ips": []}

    ver, hsz, _flg, _rdo, dfo, dfl, _rfo, _rfl = struct.unpack_from(">IIIQQQQQ", data, koly_pos + 4)
    xml_off, xml_len = struct.unpack_from(">QQ", data, koly_pos + 216)

    overlay_bytes = max(0, koly_pos - (xml_off + xml_len))
    xml_raw = data[xml_off : min(len(data), xml_off + xml_len)]
    plist_corrupted_tail = False
    end_idx = xml_raw.find(b"</plist>")
    if end_idx != -1 and end_idx + 8 < len(xml_raw):
        plist_corrupted_tail = True
        xml_raw = xml_raw[: end_idx + 8]

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if overlay_bytes > 65536 or plist_corrupted_tail:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Anti-Sandbox UDIF DMG Manipulation (overlay={overlay_bytes}B, corrupted_plist_tail={plist_corrupted_tail})",
                "description": (
                    f"DMG container has {overlay_bytes} bytes of appended overlay padding and "
                    f"corrupted_plist_tail={plist_corrupted_tail} that breaks standard archive extractors."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.001",
                "score_weight": 35,
                "source": "static",
            }
        )

    partitions_summary: list[dict[str, Any]] = []
    carved_macho_analyses: list[dict[str, Any]] = []
    carved_scpt_analyses: list[dict[str, Any]] = []

    try:
        plist = plistlib.loads(xml_raw)
    except Exception:
        return None, indicators, iocs

    blkx_list = plist.get("resource-fork", {}).get("blkx", [])
    for part in blkx_list:
        pname = str(part.get("Name", ""))
        mish = part.get("Data", b"")
        if not isinstance(mish, bytes) or len(mish) < 204 or mish[:4] != b"mish":
            continue
        num_blocks = struct.unpack_from(">I", mish, 200)[0]
        # Decompress non-zero blocks sequentially (for fast carving) respecting 64MB cap
        decomp = bytearray()
        for i in range(min(num_blocks, 4096)):
            boff = 204 + i * 40
            if boff + 40 > len(mish):
                break
            btype, _res, _sec_num, _sec_cnt, comp_off, comp_len = struct.unpack_from(">IIQQQQ", mish, boff)
            if len(decomp) >= MAX_DECOMPRESSED_PARTITION_BYTES:
                break
            src_start = dfo + comp_off
            src_end = src_start + comp_len
            if src_end > len(data):
                continue
            try:
                if btype == 0x80000005:  # zlib
                    decomp.extend(zlib.decompress(data[src_start:src_end]))
                elif btype == 0x80000006:  # bzip2
                    decomp.extend(bz2.decompress(data[src_start:src_end]))
                elif btype == 0x00000001:  # raw
                    decomp.extend(data[src_start:src_end])
            except Exception:
                continue

        partitions_summary.append({"name": pname, "block_count": num_blocks, "decompressed_bytes": len(decomp)})
        blob = bytes(decomp)

        # Carve Universal Fat Mach-O (`0xCAFEBABE`) from HFS+/APFS partition
        search_pos = 0
        while True:
            idx = blob.find(b"\xca\xfe\xba\xbe", search_pos)
            if idx == -1 or idx + 28 > len(blob):
                break
            search_pos = idx + 4
            nfat = struct.unpack_from(">I", blob, idx + 4)[0]
            if not (1 <= nfat <= 8) or idx + 8 + nfat * 20 > len(blob):
                continue
            cputype0 = struct.unpack_from(">I", blob, idx + 8)[0]
            if cputype0 not in (0x01000007, 0x0100000C, 0x00000007, 0x0000000C):
                continue
            max_end = 0
            valid = True
            for a in range(nfat):
                _ct, _cs, aoff, asize, _al = struct.unpack_from(">IIIII", blob, idx + 8 + a * 20)
                if asize == 0 or aoff + asize > 32 * 1024 * 1024:
                    valid = False
                    break
                max_end = max(max_end, aoff + asize)
            if valid and max_end > 0 and idx + max_end <= len(blob):
                macho_bytes = blob[idx : idx + max_end]
                m_meta, m_inds, m_iocs = analyze_macos_macho_payload(macho_bytes, f"{filename}::fat_macho@{idx}")
                if m_meta:
                    carved_macho_analyses.append(m_meta)
                    indicators.extend(m_inds)
                    for k in ("urls", "domains", "ips"):
                        for v in m_iocs.get(k, []):
                            if v not in iocs[k]:
                                iocs[k].append(v)

        # Carve Compiled AppleScript (`FasdUAS`) if directly inside the DMG
        scpt_idx = blob.find(b"FasdUAS")
        if scpt_idx != -1:
            scpt_slice = blob[scpt_idx : min(len(blob), scpt_idx + 512 * 1024)]
            s_meta, s_inds, s_iocs = analyze_macos_applescript(scpt_slice, f"{filename}::carved.scpt")
            if s_meta:
                carved_scpt_analyses.append(s_meta)
                indicators.extend(s_inds)
                for k in ("urls", "domains", "ips"):
                    for v in s_iocs.get(k, []):
                        if v not in iocs[k]:
                            iocs[k].append(v)

    result: dict[str, Any] = {
        "filename": filename,
        "udif_version": ver,
        "header_size": hsz,
        "data_fork_length": dfl,
        "xml_offset": xml_off,
        "xml_length": xml_len,
        "overlay_padding_bytes": overlay_bytes,
        "corrupted_plist_tail": plist_corrupted_tail,
        "partitions": partitions_summary,
        "carved_macho_analyses": carved_macho_analyses,
        "carved_applescript_analyses": carved_scpt_analyses,
    }
    return result, indicators, iocs


_MACOS_BROWSER_PATTERNS: list[tuple[str, str]] = [
    ("Google/Chrome", "Chrome"),
    ("Firefox/Profiles", "Firefox"),
    ("BraveSoftware/Brave-Browser", "Brave"),
    ("Microsoft Edge", "Edge"),
    ("Vivaldi/", "Vivaldi"),
    ("com.operasoftware.Opera/", "Opera"),
    ("com.operasoftware.OperaGX/", "OperaGX"),
    ("Safari/", "Safari"),
    ("Arc/User Data", "Arc"),
]

_MACOS_WALLET_PATTERNS: list[tuple[str, str]] = [
    ("electrum/wallets", "Electrum"),
    ("Coinomi/wallets", "Coinomi"),
    ("Exodus/exodus.wallet", "Exodus"),
    ("atomic/Local Storage", "Atomic"),
    ("Binance/app-store.json", "Binance"),
    ("Guarda/Local Storage", "Guarda"),
    ("WasabiWallet", "Wasabi"),
    ("Ledger Live", "Ledger"),
    ("Monero/wallets", "Monero"),
    ("MetaMask", "MetaMask"),
    ("Phantom", "Phantom"),
]

_MACOS_RECON_RE = re.compile(
    r"\b(?:system_profiler\s+[A-Za-z0-9_-]+|sw_vers(?:\s+-[a-zA-Z]+)?|sysctl\s+[a-z0-9._-]+|ioreg\s+-[a-zA-Z0-9 ]{2,40})\b"
)
_TG_MACOS_RE = re.compile(r"\b([A-Z0-9]{10}\.ru\.keepcoder\.Telegram|group\.ru\.keepcoder\.Telegram)\b")
_IPV4_STRICT_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b")
_DOMAIN_STRICT_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|pw|su|co|de|uk|fr|nl|me|tv|ws|pro)$",
    re.IGNORECASE,
)
_BENIGN_MACOS_DOMAINS = frozenset({"www.apple.com", "apple.com", "www.w3.org", "schemas.microsoft.com"})


def _demangle_macho_cpp(sym: str) -> str:
    """Demangle common Mach-O leading-underscore C / Itanium C++ symbol names."""
    s = sym.lstrip("_") if sym.startswith("_") and not sym.startswith("__Z") else sym
    if sym.startswith("__Z"):
        body = sym[3:]
        m = re.match(r"^(\d+)([A-Za-z0-9_]+)", body)
        if m:
            n = int(m.group(1))
            return m.group(2)[:n]
    return s


def is_macho_binary(data: bytes) -> bool:
    """Return True if bytes start with a Mach-O 32/64 or Universal Fat Mach-O header."""
    if not data or len(data) < 32:
        return False
    magic4 = data[:4]
    if magic4 in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"):
        return True
    if magic4 == b"\xca\xfe\xba\xbe":
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 1 <= nfat <= 12 and 8 + nfat * 20 <= len(data):
            cputype0 = struct.unpack_from(">I", data, 8)[0]
            return cputype0 in (0x01000007, 0x0100000C, 0x00000007, 0x0000000C)
    return False


def _extract_macho64_slice(data: bytes) -> tuple[bytes, list[str]]:
    """Return (x86_64 or first 64-bit Mach-O slice, list of arch names)."""
    archs: list[str] = []
    if data[:4] == b"\xcf\xfa\xed\xfe":
        ct = struct.unpack_from("<I", data, 4)[0]
        archs.append("x86_64" if ct == 0x01000007 else ("arm64" if ct == 0x0100000C else hex(ct)))
        return data, archs
    if data[:4] == b"\xca\xfe\xba\xbe":
        nfat = struct.unpack_from(">I", data, 4)[0]
        chosen: bytes | None = None
        for i in range(min(nfat, 12)):
            ct, _cs, off, sz, _al = struct.unpack_from(">IIIII", data, 8 + i * 20)
            name = "x86_64" if ct == 0x01000007 else ("arm64" if ct == 0x0100000C else hex(ct))
            archs.append(name)
            if off + sz <= len(data):
                sl = data[off : off + sz]
                if ct == 0x01000007:
                    chosen = sl
                elif chosen is None and sl[:4] == b"\xcf\xfa\xed\xfe":
                    chosen = sl
        if chosen is not None:
            return chosen, archs
    return b"", archs


def analyze_macos_macho_binary(
    data: bytes,
    filename: str = "sample",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Static Mach-O64 / Universal Fat Mach-O symbol table, stealer & backdoor analyzer."""
    if not is_macho_binary(data):
        return None, [], {"urls": [], "domains": [], "ips": []}

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    # First check if this Mach-O contains an obfuscated `crypt<N>` AppleScript stealer payload
    crypt_meta, crypt_inds, crypt_iocs = analyze_macos_macho_payload(data, filename)
    indicators.extend(crypt_inds)
    for k in ("urls", "domains", "ips"):
        for v in crypt_iocs.get(k, []):
            if v not in iocs[k]:
                iocs[k].append(v)

    sl, archs = _extract_macho64_slice(data)
    if not sl or len(sl) < 32 or sl[:4] != b"\xcf\xfa\xed\xfe":
        if crypt_meta:
            return crypt_meta, indicators, iocs
        return {"filename": filename, "architectures": archs}, indicators, iocs

    ncmds = struct.unpack_from("<I", sl, 16)[0]
    off = 32
    symbols: dict[str, str] = {}
    sym_table_ordered: list[str] = []
    sym_addr_to_name: dict[int, str] = {}
    sections: dict[tuple[str, str], tuple[int, int, int]] = {}
    indirect_sym_off = 0
    stubs_info: tuple[int, int, int, int] | None = None

    for _ in range(min(ncmds, 256)):
        if off + 8 > len(sl):
            break
        cmd, cmdsize = struct.unpack_from("<2I", sl, off)
        if cmdsize < 8 or off + cmdsize > len(sl):
            break
        if cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", sl, off + 8)
            for i in range(min(nsyms, 20000)):
                pos = symoff + i * 16
                if pos + 16 > len(sl):
                    break
                n_strx, _nt, _ns, _nd, n_value = struct.unpack_from("<IBBHQ", sl, pos)
                nm = ""
                if n_strx < strsize and stroff + n_strx < len(sl):
                    end = sl.find(b"\x00", stroff + n_strx, min(len(sl), stroff + strsize))
                    if end > stroff + n_strx:
                        nm = sl[stroff + n_strx : end].decode("utf-8", errors="ignore")
                sym_table_ordered.append(nm)
                if n_value > 0 and nm:
                    symbols[nm] = f"0x{n_value:X}"
                    sym_addr_to_name[n_value] = nm
        elif cmd == 0xB and cmdsize >= 64:  # LC_DYSYMTAB
            indirect_sym_off = struct.unpack_from("<I", sl, off + 56)[0]
        elif cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", sl, off + 64)[0]
            soff = off + 72
            for _ in range(min(nsects, 128)):
                if soff + 80 > off + cmdsize:
                    break
                sname = sl[soff : soff + 16].rstrip(b"\x00").decode("ascii", errors="ignore")
                segname = sl[soff + 16 : soff + 32].rstrip(b"\x00").decode("ascii", errors="ignore")
                addr, size, foff, _al, _ro, _nr, _fl, res1, res2 = struct.unpack_from("<QQIIIIIII", sl, soff + 32)
                sections[(segname, sname)] = (addr, size, foff)
                if sname == "__stubs" and size > 0:
                    stubs_info = (addr, size, res1, res2 or 6)
                soff += 80
        off += cmdsize

    # Map __TEXT.__stubs VAs to imported symbol names via LC_DYSYMTAB indirect symbol table
    stub_map: dict[int, str] = {}
    if stubs_info and indirect_sym_off > 0 and sym_table_ordered:
        st_addr, st_size, res1, stride = stubs_info
        for i in range(st_size // stride):
            ind_pos = indirect_sym_off + (res1 + i) * 4
            if ind_pos + 4 <= len(sl):
                sym_idx = struct.unpack_from("<I", sl, ind_pos)[0]
                if sym_idx < len(sym_table_ordered) and sym_table_ordered[sym_idx]:
                    stub_map[st_addr + i * stride] = sym_table_ordered[sym_idx]

    # Extract strings from __TEXT.__cstring (or full slice fallback)
    cstr_blob = sl
    if ("__TEXT", "__cstring") in sections:
        _ca, csz, coff = sections[("__TEXT", "__cstring")]
        if coff + csz <= len(sl) and csz > 0:
            cstr_blob = sl[coff : coff + csz]
    cstr_list = [s.decode("utf-8", errors="ignore") for s in cstr_blob.split(b"\x00") if len(s) >= 3]
    joined_cstr = "\n".join(cstr_list)

    # Targeted browsers & crypto wallets
    targeted_browsers: list[dict[str, str]] = []
    seen_br: set[str] = set()
    for pat, label in _MACOS_BROWSER_PATTERNS:
        if pat.lower() in joined_cstr.lower() and label not in seen_br:
            seen_br.add(label)
            matched_path = next((s for s in cstr_list if pat.lower() in s.lower()), pat)
            targeted_browsers.append({"browser": label, "path": matched_path})

    targeted_wallets: list[dict[str, str]] = []
    seen_wl: set[str] = set()
    for pat, label in _MACOS_WALLET_PATTERNS:
        if pat.lower() in joined_cstr.lower() and label not in seen_wl:
            seen_wl.add(label)
            matched_path = next((s for s in cstr_list if pat.lower() in s.lower()), pat)
            targeted_wallets.append({"wallet": label, "path": matched_path})

    telegram_identifiers = sorted(set(_TG_MACOS_RE.findall(joined_cstr)))
    recon_commands = sorted(set(_MACOS_RECON_RE.findall(joined_cstr)))
    keychain_paths = [s for s in cstr_list if "login.keychain" in s.lower() or "keychains/" in s.lower()]

    # Non-loopback IPv4 addresses & C2 domains in __cstring
    c2_ips: list[str] = []
    for ip in _IPV4_STRICT_RE.findall(joined_cstr):
        if not ip.startswith(("127.", "0.", "255.", "169.254.")) and ip not in c2_ips:
            c2_ips.append(ip)
            if ip not in iocs["ips"]:
                iocs["ips"].append(ip)

    c2_domains: list[str] = []
    for s in cstr_list:
        st = s.strip()
        if _DOMAIN_STRICT_RE.fullmatch(st) and st.lower() not in _BENIGN_MACOS_DOMAINS and st.lower() not in [d.lower() for d in c2_domains]:
            c2_domains.append(st)
            if st not in iocs["domains"]:
                iocs["domains"].append(st)

    # Objective-C HTTP selectors & verbs
    objc_meths: list[str] = []
    if ("__TEXT", "__objc_methname") in sections:
        _oa, osz, ooff = sections[("__TEXT", "__objc_methname")]
        if ooff + osz <= len(sl) and osz > 0:
            objc_meths = [s.decode("utf-8", errors="ignore") for s in sl[ooff : ooff + osz].split(b"\x00") if s]
    http_methods: list[str] = []
    if any("setHTTPMethod" in m for m in objc_meths) or any("NSURLSession" in s for s in sym_table_ordered):
        for verb in ("POST", "GET", "PUT", "DELETE"):
            if verb in cstr_list:
                http_methods.append(verb)

    # Disassemble __TEXT.__text functions (x86_64, <= 128KB) for XOR keys & C2 backdoor handlers
    xor_keys: list[dict[str, Any]] = []
    backdoor_profile: dict[str, Any] = {}
    if ("__TEXT", "__text") in sections and archs and archs[0] == "x86_64":
        t_addr, t_sz, t_off = sections[("__TEXT", "__text")]
        if 0 < t_sz <= 128 * 1024 and t_off + t_sz <= len(sl):
            try:
                from capstone import CS_ARCH_X86, CS_MODE_64, Cs

                c_info = sections.get(("__TEXT", "__cstring"))
                const_secs = [
                    sections[k]
                    for k in ((" __TEXT", "__const"), ("__TEXT", "__const"), ("__DATA", "__data"))
                    if k in sections and sections[k][1] > 0
                ]

                def _va_to_cstr(va: int) -> str | None:
                    if not c_info:
                        return None
                    ca, csz, coff = c_info
                    if ca <= va < ca + csz:
                        i = coff + (va - ca)
                        e = sl.find(b"\x00", i, min(coff + csz, i + 200))
                        if e > i:
                            return sl[i:e].decode("utf-8", errors="ignore")
                    return None

                def _va_read_bytes(va: int, length: int) -> bytes | None:
                    for sa, ssz, soff in const_secs:
                        if sa <= va and va + length <= sa + ssz and soff + (va - sa) + length <= len(sl):
                            p = soff + (va - sa)
                            return sl[p : p + length]
                    return None

                text_funcs = sorted(
                    (va, nm) for va, nm in sym_addr_to_name.items() if t_addr <= va < t_addr + t_sz
                )
                md = Cs(CS_ARCH_X86, CS_MODE_64)
                all_targets = dict(sym_addr_to_name)
                all_targets.update(stub_map)
                seen_xor_vas: set[int] = set()

                for fi, (fva, fnm) in enumerate(text_funcs):
                    fend = text_funcs[fi + 1][0] if fi + 1 < len(text_funcs) else (t_addr + t_sz)
                    fsz = min(fend - fva, 8192)
                    foff = t_off + (fva - t_addr)
                    if fsz <= 0 or foff + fsz > len(sl):
                        continue
                    insns = list(md.disasm(sl[foff : foff + fsz], fva))
                    dem = _demangle_macho_cpp(fnm)
                    fcalls: list[str] = []
                    fstrs: list[str] = []

                    # Track repeating-key XOR loop: lea reg, [rip+disp] ... and reg, 0x1f ... xor byte ptr
                    last_const_va: int | None = None
                    last_mask: int | None = None
                    for ins in insns:
                        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                            try:
                                tgt = int(ins.op_str, 16)
                                cn = all_targets.get(tgt)
                                if cn:
                                    fcalls.append(_demangle_macho_cpp(cn))
                            except ValueError:
                                pass
                        mrip = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
                        if mrip:
                            d = int(mrip.group(2), 16)
                            rva = ins.address + ins.size + (d if mrip.group(1) == "+" else -d)
                            cs_val = _va_to_cstr(rva)
                            if cs_val:
                                fstrs.append(cs_val)
                            elif ins.mnemonic == "lea":
                                last_const_va = rva
                        if ins.mnemonic == "and":
                            m_mask = re.search(r",\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                            if m_mask:
                                mv = int(m_mask.group(1), 0)
                                if mv in (7, 15, 31, 63, 127):
                                    last_mask = mv
                        if ins.mnemonic == "xor" and "byte ptr" in ins.op_str and last_const_va is not None and last_mask is not None:
                            klen = last_mask + 1
                            kbytes = _va_read_bytes(last_const_va, klen)
                            if kbytes and last_const_va not in seen_xor_vas:
                                seen_xor_vas.add(last_const_va)
                                xor_keys.append(
                                    {
                                        "va": f"0x{last_const_va:X}",
                                        "length": klen,
                                        "hex": kbytes.hex(),
                                        "function": dem,
                                    }
                                )

                    # Classify C2 backdoor roles from real calls + strings
                    if "popen" in fcalls:
                        if any("/dev/null" in s for s in fstrs):
                            backdoor_profile["bg_run_function"] = dem
                        else:
                            backdoor_profile["cmd_exec_function"] = dem
                    if any(k in dem.lower() for k in ("down", "write", "save")) and "fopen" in fcalls:
                        backdoor_profile["file_download_function"] = dem
                        backdoor_profile["file_download_open_api"] = "fopen"
                    if "sendpayload" in dem.lower() or (
                        any(k in dem.lower() for k in ("send", "upload", "transmit")) and "SendPost" in fcalls
                    ):
                        backdoor_profile.setdefault("send_payload_function", dem)
                    if any(k in dem.lower() for k in ("decrypt", "crypt")) and any(
                        "b64" in c.lower() or "base64" in c.lower() for c in fcalls
                    ):
                        backdoor_profile["payload_encoding"] = "Base64"
            except Exception:
                pass

    # Highlight notable function symbol offsets (`grab`, `chromium`, `send`, `http`, `main`, `userinfo`, `wallet`, `telegram`, `msg`, `crypt`)
    notable_symbols: dict[str, str] = {}
    for nm, addr_hex in symbols.items():
        low = nm.lower()
        if any(k in low for k in ("main", "grab", "chromium", "send", "http", "userinfo", "wallet", "telegram", "steal", "exfil", "keychain", "msg", "crypt", "xencoding", "b64")):
            notable_symbols[nm] = addr_hex

    # Hex-encoded AppleScript stealer extraction inside Mach-O64 slices (Poseidon / AMOS / Odyssey variants)
    hex_applescript_meta: dict[str, Any] | None = None
    if sl:
        m_hex = re.search(rb"[0-9a-fA-F]{200,}", sl)
        if m_hex and len(m_hex.group(0)) % 2 == 0:
            raw_hex = m_hex.group(0)
            try:
                decoded_script = bytes.fromhex(raw_hex.decode("ascii")).decode("utf-8", errors="ignore")
            except ValueError:
                decoded_script = ""
            if decoded_script and any(
                k in decoded_script.lower()
                for k in ("osascript", "do shell script", "find-generic-password", "cookies.sqlite")
            ):
                blob_off = m_hex.start()
                # Compute virtual address inside Mach-O64 slice (`__TEXT` base is typically 0x100000000)
                blob_va = 0x100000000 + blob_off
                for _sname, (s_addr, s_size, s_off) in sections.items():
                    if s_off <= blob_off < s_off + s_size:
                        blob_va = s_addr + (blob_off - s_off)
                        break
                short_va = blob_va - 0x100000000 if blob_va >= 0x100000000 else blob_va

                # Determine execution syscall (`system` vs `popen`) imported/called by the binary
                exec_syscall: str | None = None
                if b"_system\x00" in sl or "_system" in symbols:
                    exec_syscall = "system"
                elif b"_popen\x00" in sl or "_popen" in symbols:
                    exec_syscall = "popen"

                as_meta, as_inds, as_iocs = analyze_plaintext_applescript_stealer(
                    decoded_script, f"{filename}::hex_applescript"
                )
                hex_applescript_meta = {
                    "hex_blob_va": hex(blob_va),
                    "hex_blob_short_va": hex(short_va),
                    "hex_blob_length": len(raw_hex),
                    "decoded_length": len(decoded_script),
                    "execution_syscall": exec_syscall,
                    "applescript_analysis": as_meta,
                }
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Execution",
                        "title": (
                            f"Mach-O64 Hex-Encoded AppleScript Stealer Decoded "
                            f"(VA {hex(blob_va)}, exec via {exec_syscall or 'shell'})"
                        ),
                        "description": (
                            f"Statically decoded {len(decoded_script):,}-byte hex-encoded AppleScript "
                            f"at {hex(blob_va)} (offset {hex(short_va)}), executed via `{exec_syscall or 'system'}`."
                        ),
                        "mitre_tactic": "Execution",
                        "mitre_technique": "T1059.002",
                        "score_weight": 90,
                        "source": "static",
                        "evidence": {
                            "hex_blob_va": hex(blob_va),
                            "hex_blob_short_va": hex(short_va),
                            "execution_syscall": exec_syscall,
                            "decoded_length": len(decoded_script),
                        },
                    }
                )
                indicators.extend(as_inds)
                for k in ("urls", "domains", "ips"):
                    for v in as_iocs.get(k, []):
                        if v not in iocs[k]:
                            iocs[k].append(v)
                        if k == "ips" and v not in c2_ips:
                            c2_ips.append(v)

    # Emit MITRE ATT&CK indicators for macOS infostealers / backdoors
    if len(targeted_browsers) >= 2 or len(targeted_wallets) >= 2 or keychain_paths:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": (
                    f"macOS Mach-O Infostealer Detected ({len(targeted_browsers)} browsers, "
                    f"{len(targeted_wallets)} crypto wallets{', Keychain' if keychain_paths else ''})"
                ),
                "description": (
                    f"Targets browsers={[b['browser'] for b in targeted_browsers]}, "
                    f"wallets={[w['wallet'] for w in targeted_wallets]}, "
                    f"telegram={telegram_identifiers}, C2_IPs={c2_ips}."
                ),
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1555.001" if keychain_paths else "T1555.003",
                "score_weight": 95,
                "source": "static",
                "evidence": {
                    "targeted_browsers": targeted_browsers,
                    "targeted_wallets": targeted_wallets,
                    "telegram_identifiers": telegram_identifiers,
                    "keychain_paths": keychain_paths,
                    "c2_ips": c2_ips,
                },
            }
        )

    if backdoor_profile and (c2_domains or http_methods or xor_keys):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f"macOS Mach-O HTTP C2 Backdoor Detected ({', '.join(c2_domains[:2]) or 'HTTP C2'})",
                "description": (
                    f"HTTP methods={http_methods}; C2 domains={c2_domains}; "
                    f"exec={backdoor_profile.get('cmd_exec_function')}/{backdoor_profile.get('bg_run_function')}; "
                    f"encoding={backdoor_profile.get('payload_encoding')}; XOR keys={len(xor_keys)}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "c2_domains": c2_domains,
                    "http_methods": http_methods,
                    "backdoor_profile": backdoor_profile,
                    "xor_keys": xor_keys,
                },
            }
        )
        if backdoor_profile.get("cmd_exec_function") or backdoor_profile.get("bg_run_function"):
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Execution",
                    "title": "macOS Backdoor Shell Command Execution via popen()",
                    "description": (
                        f"Command execution via {backdoor_profile.get('cmd_exec_function')} and "
                        f"background execution via {backdoor_profile.get('bg_run_function')}."
                    ),
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1059.004",
                    "score_weight": 45,
                    "source": "static",
                    "evidence": backdoor_profile,
                }
            )

    if recon_commands:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Discovery",
                "title": f"macOS System Hardware Reconnaissance ({recon_commands[0]})",
                "description": f"Invokes macOS hardware/OS enumeration commands: {recon_commands}.",
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1082",
                "score_weight": 30,
                "source": "static",
                "evidence": {"recon_commands": recon_commands},
            }
        )

    result: dict[str, Any] = {
        "filename": filename,
        "architectures": archs,
        "symbol_count": len(symbols),
        "notable_symbols": notable_symbols,
        "targeted_browsers": targeted_browsers,
        "targeted_browser_count": len(targeted_browsers),
        "targeted_wallets": targeted_wallets,
        "targeted_wallet_count": len(targeted_wallets),
        "telegram_identifiers": telegram_identifiers,
        "keychain_paths": keychain_paths,
        "recon_commands": recon_commands,
        "c2_ips": c2_ips,
        "c2_domains": c2_domains,
        "http_methods": http_methods,
        "xor_keys": xor_keys,
        "backdoor_profile": backdoor_profile,
        "crypt_lcg_payload": crypt_meta,
        "hex_applescript_payload": hex_applescript_meta,
    }
    return result, indicators, iocs

