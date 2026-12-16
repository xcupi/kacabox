import hashlib
import io
import math
import re
import struct
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from app.core.config import get_settings
from app.services.analyzers.android_apk import analyze_android_apk, is_android_apk
from app.services.analyzers.browser_ext import (
    analyze_browser_extension,
    analyze_javascript_source,
    extract_crx_files,
)
from app.services.analyzers.ctf_deobfuscator import analyze_esoteric_or_broken_file
from app.services.analyzers.disk_triage import analyze_disk_triage_zip, is_disk_triage_zip
from app.services.analyzers.dotnet_pe import analyze_dotnet_pe
from app.services.analyzers.native_elf import analyze_elf_deep
from app.services.analyzers.native_pe import analyze_pe_deep
from app.services.analyzers.ole_vba import analyze_ole2_vba
from app.services.analyzers.pcap_pdf import analyze_pcap_http_and_pdf, analyze_pdf_deep
from app.services.analyzers.polyglot_media import analyze_polyglot_media
from app.services.analyzers.rtf_exploit import analyze_rtf_exploit
from app.services.analyzers.xlm_macro import analyze_xlm_excel
from app.services.clamav_client import scan_bytes_clamav
from app.services.scoring import compute_verdict_and_score
from app.services.yara_manager import yara_manager

URL_RE = re.compile(rb"https?://[a-zA-Z0-9._~:/?#\[\]@!$&()*+,;=%-]{6,256}")
IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(
    rb"\b(?:[a-zA-Z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|info|biz|cc|pw|su|co|id|gov|edu|mil)\b"
)
REG_PATH_RE = re.compile(
    rb"(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|Software\\\\[A-Za-z0-9_\\\\.-]{4,120})",
    re.IGNORECASE,
)
ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,180}")
UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,180}")

IGNORED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}
IGNORED_DOMAINS = {
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "schemas.openxmlformats.org",
    "purl.org",
    "ns.adobe.com",
    "gnu.org",
    "www.gnu.org",
    "fsf.org",
    "www.fsf.org",
    "translationproject.org",
    "creativecommons.org",
    "unicode.org",
    "www.unicode.org",
    "rust-lang.org",
    "doc.rust-lang.org",
    "crates.io",
    "docs.rs",
    "ietf.org",
    "www.ietf.org",
    "openssl.org",
    "www.openssl.org",
    "apache.org",
    "www.apache.org",
    "mozilla.org",
    "www.mozilla.org",
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    ent = 0.0
    for b in range(256):
        c = data.count(b)
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return round(ent, 5)


def detect_file_type(data: bytes, filename: str) -> tuple[str, str]:
    if not data:
        return "Empty File", "application/octet-stream"
    ext = Path(filename).suffix.lower()
    if data.startswith(b"MZ"):
        return "PE Executable (Windows)", "application/vnd.microsoft.portable-executable"
    if data.startswith(b"\x7fELF"):
        return "ELF Executable (Linux)", "application/x-elf"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"):
        return "Mach-O Executable (macOS)", "application/x-mach-binary"
    if data[:4] == b"\xca\xfe\xba\xbe" and not ext == ".class" and len(data) >= 28:
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 1 <= nfat <= 12:
            return "Universal Mach-O Executable (macOS)", "application/x-mach-binary"
    if data.startswith(b"%PDF-"):
        return "PDF Document", "application/pdf"
    if data.lstrip().startswith(b"{\\rtf"):
        return "RTF Document", "application/rtf"
    if len(data) >= 24 and data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        return "PCAP Network Capture", "application/vnd.tcpdump.pcap"
    if len(data) >= 8 and data[:4] == b"\x00asm":
        return "WebAssembly Module (WASM)", "application/wasm"
    if data.startswith(b"vhdxfile"):
        return "VHDX Virtual Hard Disk Image", "application/octet-stream"
    if data.startswith(b"regf"):
        return "Windows Registry Hive (REGF)", "application/octet-stream"
    if data.startswith(b"!BDN"):
        return "Microsoft Outlook OST/PST Mailbox", "application/vnd.ms-outlook"
    if data.startswith(b"ADSEGMENTEDFILE"):
        return "AccessData AD1 Forensic Image", "application/octet-stream"
    if data.startswith(b"NES\x1a"):
        return "iNES 6502 ROM", "application/octet-stream"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image", "image/jpeg"
    if data.startswith(b"BM") and len(data) >= 54:
        return "BMP Image", "image/bmp"
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        if len(data) >= 1474560 or b"FAT12" in data[:128]:
            return "FAT12 Floppy Disk Image", "application/octet-stream"
        return "16-bit x86 Boot Sector Image", "application/octet-stream"
    if data.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return "Windows Shortcut (LNK)", "application/x-ms-shortcut"
    if data.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"):
        return "Microsoft OneNote Section (.one)", "application/onenote"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if ext == ".msg" or b"_\x00_\x00p\x00r\x00o\x00p\x00e\x00r\x00t\x00i\x00e\x00s\x00_\x00v\x00e\x00r\x00s\x00i\x00o\x00n" in data:
            return "Microsoft Outlook Email Message (.msg)", "application/vnd.ms-outlook"
        return "OLE2 Compound Document (Office)", "application/x-ole-storage"
    if data.startswith(b"Cr24"):
        return "Chrome Extension Package (CRX)", "application/x-chrome-extension"
    if data.startswith(b"PK\x03\x04"):
        if ext in {".docx", ".xlsx", ".pptx", ".xlsm", ".docm"}:
            return f"Office OpenXML ({ext.lstrip('.').upper()})", "application/vnd.openxmlformats-officedocument"
        if ext == ".apk":
            return "Android APK Package", "application/vnd.android.package-archive"
        if ext == ".tpk":
            return "Tizen TPK Package", "application/zip"
        return "ZIP Archive", "application/zip"
    if ext in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".sh", ".py"}:
        return f"Script ({ext.lstrip('.').upper()})", "text/plain"
    if all(32 <= b <= 126 or b in (9, 10, 13) for b in data[:512]):
        return "ASCII Text / Script", "text/plain"
    return "Binary Data", "application/octet-stream"


def _parse_pe(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]], str | None]:
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    imphash: str | None = None

    try:
        import pefile

        pe = pefile.PE(data=data, fast_load=False)
        imphash = pe.get_imphash() or None
        sections = []
        high_entropy_sections = []
        for sec in pe.sections:
            name = sec.Name.decode("utf-8", errors="replace").rstrip("\x00")
            ent = round(sec.get_entropy(), 3)
            sections.append(
                {
                    "name": name,
                    "virtual_address": hex(sec.VirtualAddress),
                    "virtual_size": sec.Misc_VirtualSize,
                    "raw_size": sec.SizeOfRawData,
                    "entropy": ent,
                }
            )
            if ent >= 7.2 and sec.SizeOfRawData > 512:
                high_entropy_sections.append(f"{name} ({ent})")

        imports: dict[str, list[str]] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", errors="replace")
                funcs = [
                    (imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}")
                    for imp in entry.imports[:100]
                ]
                imports[dll] = funcs

        meta["pe"] = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "entry_point_va": hex(pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "imphash": imphash,
            "sections": sections,
            "imported_dlls": list(imports.keys()),
            "imports_sample": imports,
        }
        if high_entropy_sections:
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Anti-Reverse Engineering",
                    "title": "High-Entropy PE Section Detected (Likely Packed/Encrypted)",
                    "description": f"Sections with entropy >= 7.2: {', '.join(high_entropy_sections)}",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.002",
                    "score_weight": 20,
                    "source": "static",
                    "evidence": {"sections": high_entropy_sections},
                }
            )
    except Exception:
        if len(data) >= 64:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 24 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                machine, num_sections, timestamp = struct.unpack_from("<HHI", data, e_lfanew + 4)
                meta["pe"] = {
                    "machine": hex(machine),
                    "num_sections": num_sections,
                    "timestamp": timestamp,
                    "parser": "fallback",
                }
    return meta, indicators, imphash


def _parse_elf(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    if len(data) >= 20:
        ei_class = "ELF64" if data[4] == 2 else "ELF32"
        endian = "<" if data[5] == 1 else ">"
        e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
        meta["elf"] = {"class": ei_class, "type": e_type, "machine": e_machine}
    return meta, indicators


def _parse_lnk(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parse Windows Shortcut (.lnk) files via LnkParse3 or pure-Python ShellLink extractor."""
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    cmd_args = ""
    working_dir = ""
    target_path = ""

    try:
        import LnkParse3

        lnk = LnkParse3.lnk_file(io.BytesIO(data))
        parsed = lnk.get_json()
        string_data = parsed.get("string_data", {})
        cmd_args = str(string_data.get("command_line_arguments", ""))
        working_dir = str(string_data.get("working_dir", ""))
        target_path = str(parsed.get("link_info", {}).get("local_base_path", ""))
        meta["lnk"] = {
            "target_path": target_path,
            "command_line_arguments": cmd_args,
            "working_dir": working_dir,
            "parser": "LnkParse3",
        }
    except Exception:
        # Pure-Python fallback: extract UTF-16LE & ASCII command strings embedded in ShellLink
        u16_strings = [m.decode("utf-16le", errors="ignore") for m in UTF16LE_STR_RE.findall(data)]
        asc_strings = [m.decode("ascii", errors="ignore") for m in ASCII_STR_RE.findall(data)]
        combined = u16_strings + asc_strings
        cmd_args = " ".join(combined[:12])
        meta["lnk"] = {
            "extracted_strings": combined[:20],
            "parser": "fallback",
        }

    raw_u16 = [m.decode("utf-16le", errors="ignore") for m in UTF16LE_STR_RE.findall(data)]
    raw_asc = [m.decode("ascii", errors="ignore") for m in ASCII_STR_RE.findall(data)]
    raw_combined = " ".join((raw_u16 + raw_asc)[:20])
    if not cmd_args and raw_combined:
        cmd_args = raw_combined
        meta.setdefault("lnk", {})["extracted_strings"] = (raw_u16 + raw_asc)[:20]

    haystack = f"{target_path} {cmd_args} {working_dir} {raw_combined}".lower()
    suspicious_bins = ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "bitsadmin", "curl")
    hits = [b for b in suspicious_bins if b in haystack]
    if hits:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Malicious Windows Shortcut (LNK) Executing LOLBin/Script",
                "description": f"LNK invokes suspicious binary/interpreter: {', '.join(hits)}",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1204.002",
                "score_weight": 55,
                "source": "static",
                "evidence": {"matched_tools": hits, "command_line": cmd_args[:300]},
            }
        )
    return meta, indicators


def _parse_office_macros(data: bytes, filename: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Analyze OLE2 / OOXML Office documents for malicious VBA macros (oletools + fallback)."""
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []

    try:
        from oletools.olevba import VBA_Parser

        vba = VBA_Parser(filename=filename, data=data)
        has_macros = vba.detect_vba_macros()
        autoexec = []
        suspicious = []
        if has_macros:
            for kw_type, keyword, description in vba.analyze_macros():
                if kw_type == "AutoExec":
                    autoexec.append(keyword)
                elif kw_type == "Suspicious":
                    suspicious.append(f"{keyword}: {description}")
        vba.close()
        meta["office_macros"] = {
            "has_macros": has_macros,
            "autoexec_triggers": autoexec[:20],
            "suspicious_keywords": suspicious[:25],
            "parser": "oletools",
        }
        if has_macros and autoexec and suspicious:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Execution",
                    "title": "Malicious Office VBA Macro (AutoExec + Suspicious API)",
                    "description": f"AutoExec triggers {autoexec[:5]} combined with suspicious macro actions.",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1204.002",
                    "score_weight": 55,
                    "source": "static",
                    "evidence": {"autoexec": autoexec[:10], "suspicious": suspicious[:10]},
                }
            )
        elif has_macros:
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Execution",
                    "title": "Office Document Contains VBA Macros",
                    "description": "Embedded VBA macro project detected.",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1204.002",
                    "score_weight": 20,
                    "source": "static",
                    "evidence": {"autoexec": autoexec[:5]},
                }
            )
        return meta, indicators
    except Exception:
        # Pure-Python fallback scan for OLE2/VBA auto-execution and execution primitives
        lower = data.lower()
        auto_hits = [k.decode() for k in (b"autoopen", b"document_open", b"workbook_open", b"auto_open") if k in lower]
        exec_hits = [
            k.decode()
            for k in (b"wscript.shell", b"createobject", b"urldownloadtofile", b"powershell", b"cmd.exe", b"shell(")
            if k in lower
        ]
        if auto_hits or exec_hits:
            meta["office_macros"] = {
                "has_macros": True,
                "autoexec_triggers": auto_hits,
                "suspicious_keywords": exec_hits,
                "parser": "fallback",
            }
            if auto_hits and exec_hits:
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Execution",
                        "title": "Malicious Office VBA Macro Pattern Detected",
                        "description": f"Found AutoExec ({', '.join(auto_hits)}) + shell primitives ({', '.join(exec_hits)}).",
                        "mitre_tactic": "Execution",
                        "mitre_technique": "T1204.002",
                        "score_weight": 55,
                        "source": "static",
                        "evidence": {"autoexec": auto_hits, "exec": exec_hits},
                    }
                )
    return meta, indicators


def extract_archive_children(data: bytes, zip_password: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[tuple[str, bytes]]]:
    """Inspect ZIP archive (supporting standard/AES 'infected' password & init.properties) and safely unpack children."""
    settings = get_settings()
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    children: list[tuple[str, bytes]] = []
    max_children = settings.ARCHIVE_MAX_CHILDREN
    max_child_bytes = settings.ARCHIVE_MAX_CHILD_MB * 1024 * 1024

    zip_cls = zipfile.ZipFile
    try:
        import pyzipper

        zip_cls = pyzipper.AESZipFile  # Supports both standard ZipCrypto and AES-256 encrypted ZIPs
    except ImportError:
        pass

    try:
        with zip_cls(io.BytesIO(data), "r") as zf:
            entries = []
            encrypted = False
            init_props: dict[str, str] = {}
            all_infos = [info for info in zf.infolist() if not info.is_dir()]
            # Prioritize high-signal malware/analysis files over static web-mirror assets (.html/.css/.svg/.ttf)
            _low_prio_exts = {".html", ".htm", ".css", ".svg", ".ttf", ".woff", ".woff2", ".eot", ".ico", ".gif", ".md"}

            def _entry_prio(info: Any) -> int:
                nm = info.filename.lower()
                ext = Path(nm).suffix.lower()
                if "sitemirror" in nm or ext in _low_prio_exts:
                    return 2
                if ext in {".exe", ".dll", ".sys", ".elf", ".so", ".apk", ".jar", ".zip", ".pcap", ".pcapng", ".wasm", ".img", ".bin", ".py", ".nes", ".tpk", ".xls", ".doc", ".pdf", ".js"}:
                    return 0
                return 1

            all_infos.sort(key=_entry_prio)
            effective_max_children = max(max_children, 40)
            max_total_unpacked = 50 * 1024 * 1024
            total_unpacked = 0
            zip_bomb_entries: list[str] = []
            traversal_entries: list[str] = []
            for info in all_infos[:200]:
                is_enc = bool(info.flag_bits & 0x1)
                encrypted = encrypted or is_enc
                if ".." in Path(info.filename).parts or info.filename.startswith(("/", "\\")):
                    traversal_entries.append(info.filename)
                entries.append(
                    {
                        "filename": info.filename,
                        "file_size": info.file_size,
                        "encrypted": is_enc,
                    }
                )
                # Zip-bomb / decompression-bomb protection (high ratio + large uncompressed size)
                ratio = (info.file_size / info.compress_size) if info.compress_size > 0 else 0.0
                if info.file_size > 10 * 1024 * 1024 and ratio > 100.0:
                    zip_bomb_entries.append(f"{info.filename} ({info.file_size}B, ratio {ratio:.0f}x)")
                    continue
                if info.file_size > max_child_bytes or total_unpacked + info.file_size > max_total_unpacked:
                    continue
                pwd = zip_password.encode("utf-8") if is_enc else None
                try:
                    raw_child = zf.read(info, pwd=pwd)
                except Exception:
                    continue
                total_unpacked += len(raw_child)

                safe_name = Path(info.filename).name
                if not safe_name or safe_name in (".", ".."):
                    continue
                if safe_name.lower() == "init.properties":
                    for line in raw_child.decode("utf-8", errors="ignore").splitlines():
                        if "=" in line and not line.strip().startswith("#"):
                            k, v = line.split("=", 1)
                            init_props[k.strip()] = v.strip()
                elif len(children) < effective_max_children and raw_child:
                    children.append((safe_name, raw_child))

            meta["archive"] = {
                "entry_count": len(entries),
                "encrypted": encrypted,
                "entries": entries,
                "init_properties": init_props,
                "extracted_child_count": len(children),
                "zip_bomb_blocked": zip_bomb_entries,
                "path_traversal_entries": traversal_entries,
            }
            if zip_bomb_entries:
                indicators.append(
                    {
                        "severity": "suspicious",
                        "category": "Defense Evasion / Anti-Analysis",
                        "title": "Decompression Bomb / Extreme Compression Ratio Blocked",
                        "description": f"Blocked extreme-ratio archive member(s): {', '.join(zip_bomb_entries[:3])}",
                        "mitre_tactic": "Defense Evasion",
                        "mitre_technique": "T1027",
                        "score_weight": 25,
                        "source": "static",
                        "evidence": {"blocked": zip_bomb_entries[:10]},
                    }
                )
            if traversal_entries:
                indicators.append(
                    {
                        "severity": "suspicious",
                        "category": "Execution / Exploitation",
                        "title": "Archive Path Traversal (Zip Slip) Member Detected",
                        "description": f"Archive contains path traversal member(s): {', '.join(traversal_entries[:3])}",
                        "mitre_tactic": "Initial Access",
                        "mitre_technique": "T1190",
                        "score_weight": 30,
                        "source": "static",
                        "evidence": {"entries": traversal_entries[:10]},
                    }
                )
            if encrypted:
                indicators.append(
                    {
                        "severity": "informative",
                        "category": "Defense Evasion",
                        "title": "Password-Protected Archive Detected",
                        "description": f"Archive contains encrypted entries (unpacked {len(children)} child file(s)).",
                        "mitre_tactic": "Defense Evasion",
                        "mitre_technique": "T1027",
                        "score_weight": 10,
                        "source": "static",
                        "evidence": {"encrypted": True, "unpacked": len(children)},
                    }
                )
    except Exception:
        pass
    return meta, indicators, children


def _parse_pdf(data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    keywords = [b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/ObjStm"]
    found = {kw.decode(): data.count(kw) for kw in keywords if data.count(kw) > 0}
    indicators: list[dict[str, Any]] = []
    if any(k in found for k in ("/JavaScript", "/JS", "/Launch")) and any(k in found for k in ("/OpenAction", "/AA")):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Suspicious PDF Auto-Action with Embedded JavaScript/Launch",
                "description": f"PDF contains automatic trigger combined with scripting/launch actions: {found}",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1204.002",
                "score_weight": 55,
                "source": "static",
                "evidence": found,
            }
        )
    elif found:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Unusual Characteristics",
                "title": "Active PDF Objects Detected",
                "description": f"PDF includes active structural keywords: {found}",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1204.002",
                "score_weight": 20,
                "source": "static",
                "evidence": found,
            }
        )
    return {"pdf_keywords": found}, indicators


def extract_strings_and_iocs(data: bytes) -> dict[str, Any]:
    raw_urls = {m.decode("utf-8", errors="ignore") for m in URL_RE.findall(data)}
    urls = sorted(
        u
        for u in raw_urls
        if not any(f"://{d}" in u.lower() or f".{d}/" in u.lower() for d in IGNORED_DOMAINS)
    )[:100]
    ips = sorted(
        {
            ip
            for m in IPV4_RE.findall(data)
            if (ip := m.decode("ascii", errors="ignore")) not in IGNORED_IPS
        }
    )[:100]
    domains = sorted(
        {
            dom
            for m in DOMAIN_RE.findall(data)
            if (dom := m.decode("ascii", errors="ignore").lower()) not in IGNORED_DOMAINS
            and not any(dom.endswith(f".{d}") for d in IGNORED_DOMAINS)
        }
    )[:100]
    registry_paths = sorted({m.decode("utf-8", errors="ignore") for m in REG_PATH_RE.findall(data)})[:50]
    interesting_strings = [m.decode("ascii", errors="ignore") for m in ASCII_STR_RE.findall(data)[:150]]

    return {
        "urls": urls,
        "ips": ips,
        "domains": domains,
        "registry_paths": registry_paths,
        "interesting_strings": interesting_strings,
    }


def _build_js_indicators(js_meta: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Derive static behavioral indicators and IOCs from standalone JavaScript / WSH JScript analysis."""
    inds: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {
        "urls": list(js_meta.get("urls", [])),
        "domains": list(js_meta.get("domains", [])),
        "ips": [],
    }
    wsh = js_meta.get("wsh_jscript_analysis")
    if isinstance(wsh, dict):
        if wsh.get("comment_stego_detected"):
            inds.append(
                {
                    "severity": "malicious",
                    "category": "Defense Evasion",
                    "title": "Obfuscated WSH/JScript Comment-Steganography Loader",
                    "description": (
                        f"Self-reading JScript extracts {wsh.get('stego_line_count', 0)} hidden payload line(s) "
                        f"marked with '{wsh.get('comment_stego_prefix')}' and invokes dynamic execution."
                    ),
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027",
                    "score_weight": 55,
                    "source": "static",
                    "evidence": {
                        "prefix": wsh.get("comment_stego_prefix"),
                        "stego_line_count": wsh.get("stego_line_count"),
                        "activex_objects": wsh.get("activex_objects", []),
                        "authenticode_sig_block": wsh.get("authenticode_sig_block", False),
                    },
                }
            )
        if wsh.get("unc_shares") or wsh.get("msi_packages") or wsh.get("wmi_classes"):
            inds.append(
                {
                    "severity": "malicious",
                    "category": "Execution",
                    "title": "WSH/JScript Remote WebDAV/SMB Share Mounting & Payload Execution",
                    "description": (
                        f"Mounts remote share(s) {wsh.get('unc_shares', [])}, WMI {wsh.get('wmi_namespaces', [])} / "
                        f"{wsh.get('wmi_classes', [])}, MSI package(s) {wsh.get('msi_packages', [])}."
                    ),
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1218.007",
                    "score_weight": 55,
                    "source": "static",
                    "evidence": {
                        "unc_shares": wsh.get("unc_shares", []),
                        "wmi_namespaces": wsh.get("wmi_namespaces", []),
                        "wmi_classes": wsh.get("wmi_classes", []),
                        "msi_packages": wsh.get("msi_packages", []),
                        "drive_enum_calls": wsh.get("drive_enum_calls", []),
                    },
                }
            )
    return inds, iocs


def run_quickscan(
    data: bytes,
    filename: str,
    extract_children: bool = True,
    zip_password: str | None = None,
) -> dict[str, Any]:
    """Execute Stage 1 QuickScan: hashes, entropy, deep format parsing, strings/IOCs, YARA, ClamAV, and scoring."""
    settings = get_settings()
    active_zip_pwd = zip_password or settings.SAMPLE_ZIP_PASSWORD
    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    entropy = shannon_entropy(data)
    file_type, mime_type = detect_file_type(data, filename)

    metadata: dict[str, Any] = {
        "filename": filename,
        "size_bytes": len(data),
        "entropy": entropy,
        "file_type": file_type,
        "mime_type": mime_type,
    }
    indicators: list[dict[str, Any]] = []
    imphash: str | None = None
    unpacked_children: list[tuple[str, bytes]] = []

    extra_analyzer_iocs: list[dict[str, list[str]]] = []

    if data.startswith(b"MZ"):
        pe_meta, pe_inds, imphash = _parse_pe(data)
        metadata.update(pe_meta)
        indicators.extend(pe_inds)
        pe_deep, pe_deep_inds, pe_iocs = analyze_pe_deep(data, filename)
        if pe_deep:
            metadata["pe_deep"] = pe_deep
            indicators.extend(pe_deep_inds)
            extra_analyzer_iocs.append(pe_iocs)
        dn_meta, dn_inds, dn_iocs = analyze_dotnet_pe(data, filename)
        if dn_meta:
            metadata["dotnet_pe"] = dn_meta
            indicators.extend(dn_inds)
            extra_analyzer_iocs.append(dn_iocs)
            from app.services.analyzers.dotnet_stealer_il import analyze_dotnet_stealer_il

            il_meta, il_inds, il_iocs = analyze_dotnet_stealer_il(data, filename)
            if il_meta:
                metadata["dotnet_stealer_il"] = il_meta
                indicators.extend(il_inds)
                extra_analyzer_iocs.append(il_iocs)
            from app.services.analyzers.dotnet_rat_deep import analyze_dotnet_rat_deep

            rat_meta, rat_inds, rat_iocs = analyze_dotnet_rat_deep(data, filename)
            if rat_meta:
                metadata["dotnet_rat_deep"] = rat_meta
                indicators.extend(rat_inds)
                extra_analyzer_iocs.append(rat_iocs)
            from app.services.analyzers.dotnet_reactor_unpacker import analyze_dotnet_reactor_and_resources

            dr_meta, dr_inds, dr_iocs, dr_children = analyze_dotnet_reactor_and_resources(
                data, filename, recursive=extract_children
            )
            if dr_meta:
                metadata["dotnet_reactor"] = dr_meta
                indicators.extend(dr_inds)
                extra_analyzer_iocs.append(dr_iocs)
            if dr_children and extract_children:
                unpacked_children.extend(dr_children)
        from app.services.analyzers.pe_winhttp_stager import analyze_pe_winhttp_stager

        wh_meta, wh_inds, wh_iocs = analyze_pe_winhttp_stager(data, filename)
        if wh_meta:
            metadata["pe_winhttp_stager"] = wh_meta
            indicators.extend(wh_inds)
            extra_analyzer_iocs.append(wh_iocs)
        from app.services.analyzers.pe_ransomware_config import analyze_pe_ransomware_and_dropper

        rc_meta, rc_inds, rc_iocs = analyze_pe_ransomware_and_dropper(data, filename)
        if rc_meta:
            metadata["pe_ransomware_config"] = rc_meta
            indicators.extend(rc_inds)
            extra_analyzer_iocs.append(rc_iocs)
        from app.services.analyzers.pe_iat_dynamic_api import analyze_pe_iat_dynamic_api

        iat_meta, iat_inds, iat_iocs = analyze_pe_iat_dynamic_api(data, filename)
        if iat_meta:
            metadata["pe_iat_dynamic_api"] = iat_meta
            indicators.extend(iat_inds)
            extra_analyzer_iocs.append(iat_iocs)
        from app.services.analyzers.pe_native_backdoor import analyze_pe_native_backdoor

        nb_meta, nb_inds, nb_iocs = analyze_pe_native_backdoor(data, filename)
        if nb_meta:
            metadata["pe_native_backdoor"] = nb_meta
            indicators.extend(nb_inds)
            extra_analyzer_iocs.append(nb_iocs)
        from app.services.analyzers.pe64_cpp_stealer import analyze_pe64_cpp_stealer

        cpp_meta, cpp_inds, cpp_iocs = analyze_pe64_cpp_stealer(data, filename)
        if cpp_meta:
            metadata["pe64_cpp_stealer"] = cpp_meta
            indicators.extend(cpp_inds)
            extra_analyzer_iocs.append(cpp_iocs)
    elif data.startswith(b"\x7fELF"):
        elf_meta, elf_inds = _parse_elf(data)
        metadata.update(elf_meta)
        indicators.extend(elf_inds)
        elf_deep, elf_deep_inds, elf_iocs = analyze_elf_deep(data, filename)
        if elf_deep:
            metadata["elf_deep"] = elf_deep
            indicators.extend(elf_deep_inds)
            extra_analyzer_iocs.append(elf_iocs)
        from app.services.analyzers.elf_ransomware import analyze_elf_ransomware

        elf_rw_meta, elf_rw_inds, elf_rw_iocs = analyze_elf_ransomware(data, filename)
        if elf_rw_meta:
            metadata["elf_ransomware"] = elf_rw_meta
            indicators.extend(elf_rw_inds)
            extra_analyzer_iocs.append(elf_rw_iocs)
        from app.services.analyzers.elf_memfd_loader import analyze_elf_memfd_loader

        elf_ml_meta, elf_ml_inds, elf_ml_iocs = analyze_elf_memfd_loader(data, filename)
        if elf_ml_meta:
            metadata["elf_memfd_loader"] = elf_ml_meta
            indicators.extend(elf_ml_inds)
            extra_analyzer_iocs.append(elf_ml_iocs)
        from app.services.analyzers.android_firmware import analyze_android_runtime_elf

        art_meta, art_inds, art_iocs = analyze_android_runtime_elf(data, filename)
        if art_meta:
            metadata["android_runtime_elf"] = art_meta
            indicators.extend(art_inds)
            extra_analyzer_iocs.append(art_iocs)
        esoteric = analyze_esoteric_or_broken_file(data, filename)
        if esoteric:
            metadata["deobfuscation"] = esoteric
    elif "Mach-O" in file_type:
        from app.services.analyzers.go_macho_analyzer import analyze_go_macho
        from app.services.analyzers.macos_dmg_macho import analyze_macos_macho_binary

        macho_meta, macho_inds, macho_iocs = analyze_macos_macho_binary(data, filename)
        if macho_meta:
            metadata["macos_macho"] = macho_meta
            indicators.extend(macho_inds)
            extra_analyzer_iocs.append(macho_iocs)
        go_macho_meta, go_macho_inds, go_macho_iocs = analyze_go_macho(data, filename)
        if go_macho_meta:
            metadata["go_macho"] = go_macho_meta
            indicators.extend(go_macho_inds)
            extra_analyzer_iocs.append(go_macho_iocs)
    elif data.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00") or filename.lower().endswith(".lnk"):
        lnk_meta, lnk_inds = _parse_lnk(data)
        metadata.update(lnk_meta)
        indicators.extend(lnk_inds)
    elif b"%PDF-" in data[:1024]:
        pdf_meta, pdf_inds = _parse_pdf(data)
        metadata.update(pdf_meta)
        indicators.extend(pdf_inds)
        pdf_deep, pdf_deep_inds, pdf_iocs = analyze_pdf_deep(data, filename)
        if pdf_deep:
            metadata["pdf_deep"] = pdf_deep
            indicators.extend(pdf_deep_inds)
            extra_analyzer_iocs.append(pdf_iocs)
    elif data.lstrip().startswith(b"{\\rtf"):
        rtf_meta, rtf_inds, rtf_iocs = analyze_rtf_exploit(data, filename)
        if rtf_meta:
            metadata["rtf_exploit"] = rtf_meta
            indicators.extend(rtf_inds)
            extra_analyzer_iocs.append(rtf_iocs)
    elif len(data) >= 24 and data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        pcap_meta, pcap_inds, pcap_iocs = analyze_pcap_http_and_pdf(data, filename)
        if pcap_meta:
            metadata["pcap_analysis"] = pcap_meta
            indicators.extend(pcap_inds)
            extra_analyzer_iocs.append(pcap_iocs)
    elif len(data) >= 64 and data[:4] == b"MDMP":
        from app.services.analyzers.windows_minidump import analyze_windows_minidump

        mdmp_meta, mdmp_inds, mdmp_iocs = analyze_windows_minidump(data, filename)
        if mdmp_meta:
            metadata["windows_minidump"] = mdmp_meta
            indicators.extend(mdmp_inds)
            extra_analyzer_iocs.append(mdmp_iocs)
    elif len(data) >= 8 and data[:4] == b"\x00asm":
        from app.services.analyzers.wave6_formats import analyze_wasm_module

        wasm_meta = analyze_wasm_module(data, filename)
        if wasm_meta:
            metadata["wasm_analysis"] = wasm_meta
    elif len(data) >= 512 and data[510:512] == b"\x55\xaa":
        from app.services.analyzers import ctf_solvers_enabled
        from app.services.analyzers.wave6_formats import analyze_bootsector_16bit, analyze_fat12_floppy_rssb

        if len(data) >= 1474560 or b"FAT12" in data[:128]:
            if ctf_solvers_enabled():
                floppy_meta = analyze_fat12_floppy_rssb(data, filename)
                if floppy_meta:
                    metadata["fat12_floppy_analysis"] = floppy_meta
        else:
            boot_meta = analyze_bootsector_16bit(data, filename)
            if boot_meta:
                metadata["bootsector_analysis"] = boot_meta
    elif data.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"):
        from app.services.analyzers.msg_onenote_analyzer import analyze_onenote

        one_meta, one_inds, one_iocs = analyze_onenote(data, filename)
        if one_meta:
            metadata["onenote_analysis"] = one_meta
            indicators.extend(one_inds)
            extra_analyzer_iocs.append(one_iocs)
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        from app.services.analyzers.msg_onenote_analyzer import analyze_outlook_msg, is_outlook_msg

        if is_outlook_msg(data):
            msg_meta, msg_inds, msg_iocs = analyze_outlook_msg(data, filename)
            if msg_meta:
                metadata["outlook_msg"] = msg_meta
                indicators.extend(msg_inds)
                extra_analyzer_iocs.append(msg_iocs)
        off_meta, off_inds = _parse_office_macros(data, filename)
        metadata.update(off_meta)
        indicators.extend(off_inds)
        # Deep OLE2 / VBA Stream & Multi-Stage Deobfuscator
        ole_meta, ole_inds, ole_iocs = analyze_ole2_vba(data, filename)
        metadata["ole_vba_deep"] = ole_meta
        indicators.extend(ole_inds)
        extra_analyzer_iocs.append(ole_iocs)
        # Check if OLE2 is an Excel workbook (Workbook/Book/EncryptedPackage) -> run XLM 4.0 analyzer
        if (
            b"W\x00o\x00r\x00k\x00b\x00o\x00o\x00k" in data
            or b"B\x00o\x00o\x00k" in data
            or b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in data
            or filename.lower().endswith((".xls", ".xla", ".xlm", ".bin"))
        ):
            xlm_meta, xlm_inds, xlm_iocs = analyze_xlm_excel(data, filename)
            if xlm_meta.get("sheets") or xlm_meta.get("decryption_password") or xlm_meta.get("deobfuscated_formulas"):
                metadata["xlm_macro_deep"] = xlm_meta
                indicators.extend(xlm_inds)
                extra_analyzer_iocs.append(xlm_iocs)
    elif data.startswith(b"\xca\xfe\xba\xbe") and filename.lower().endswith(".class"):
        from app.services.analyzers.java_bytecode import analyze_java_jar_or_class

        jvm_meta, jvm_inds, jvm_iocs = analyze_java_jar_or_class(data, filename)
        if jvm_meta:
            metadata["java_bytecode"] = jvm_meta
            indicators.extend(jvm_inds)
            extra_analyzer_iocs.append(jvm_iocs)
    elif data.startswith(b"Cr24"):
        crx_res = extract_crx_files(data)
        if crx_res:
            crx_meta, crx_files = crx_res
            ext_meta, ext_inds = analyze_browser_extension(crx_files, crx_meta=crx_meta)
            metadata["browser_extension"] = ext_meta
            indicators.extend(ext_inds)
    elif data.startswith(b"PK\x03\x04"):
        if "Office OpenXML" in file_type:
            off_meta, off_inds = _parse_office_macros(data, filename)
            metadata.update(off_meta)
            indicators.extend(off_inds)
            from app.services.analyzers.ooxml_deep import analyze_ooxml_deep

            ooxml_meta, ooxml_inds, ooxml_iocs = analyze_ooxml_deep(data, filename)
            if ooxml_meta:
                metadata["ooxml_deep"] = ooxml_meta
                indicators.extend(ooxml_inds)
                extra_analyzer_iocs.append(ooxml_iocs)
        elif filename.lower().endswith(".jar"):
            from app.services.analyzers.wave6_formats import analyze_jar_archive
            from app.services.analyzers.android_firmware import analyze_android_dex_jar
            from app.services.analyzers.java_bytecode import analyze_java_jar_or_class

            jar_meta = analyze_jar_archive(data, filename)
            if jar_meta:
                metadata["jar_analysis"] = jar_meta
            jvm_meta, jvm_inds, jvm_iocs = analyze_java_jar_or_class(data, filename)
            if jvm_meta:
                metadata["java_bytecode"] = jvm_meta
                indicators.extend(jvm_inds)
                extra_analyzer_iocs.append(jvm_iocs)
            adj_meta, adj_inds, adj_iocs = analyze_android_dex_jar(data, filename)
            if adj_meta:
                metadata["android_dex_deep"] = adj_meta
                indicators.extend(adj_inds)
                extra_analyzer_iocs.append(adj_iocs)
        elif is_android_apk(data, filename):
            apk_meta, apk_inds, apk_iocs = analyze_android_apk(data, filename)
            if apk_meta:
                metadata["android_apk"] = apk_meta
                indicators.extend(apk_inds)
                extra_analyzer_iocs.append(apk_iocs)
            from app.services.analyzers import ctf_solvers_enabled

            if ctf_solvers_enabled():
                from app.services.analyzers.wave7_formats import analyze_flarebear_apk

                fb_meta = analyze_flarebear_apk(data, filename)
                if fb_meta:
                    metadata["flarebear_apk"] = fb_meta
        elif is_disk_triage_zip(data):
            triage_meta, triage_inds, triage_iocs = analyze_disk_triage_zip(
                data, filename, zip_password=active_zip_pwd
            )
            if triage_meta:
                metadata["disk_triage"] = triage_meta
                indicators.extend(triage_inds)
                extra_analyzer_iocs.append(triage_iocs)
        else:
            from app.services.analyzers import ctf_solvers_enabled

            tpk_meta = None
            brick_meta = None
            if ctf_solvers_enabled():
                from app.services.analyzers.wave6_formats import analyze_fleggo_brick_zip
                from app.services.analyzers.wave8_formats import analyze_tizen_tpk

                tpk_meta = analyze_tizen_tpk(data, filename)
                if tpk_meta:
                    metadata["tizen_tpk"] = tpk_meta
                brick_meta = analyze_fleggo_brick_zip(data, filename) if not tpk_meta else None
                if brick_meta:
                    metadata["fleggo_brick_archive"] = brick_meta
            if not brick_meta and not tpk_meta and extract_children:
                zip_meta, zip_inds, unpacked_children = extract_archive_children(data, active_zip_pwd)
                metadata.update(zip_meta)
                indicators.extend(zip_inds)
                child_map = {name: raw for name, raw in unpacked_children}
                if any(name.lower() == "manifest.json" for name in child_map) or any(
                    name.lower().endswith(".js") for name in child_map
                ):
                    ext_meta, ext_inds = analyze_browser_extension(child_map)
                    metadata["browser_extension"] = ext_meta
                    indicators.extend(ext_inds)
                from app.services.analyzers.python_package_implant import (
                    analyze_python_package_implant,
                    extract_python_package_modules,
                )

                pkg_name, py_mods = extract_python_package_modules(child_map)
                if py_mods:
                    py_pkg_meta, py_pkg_inds, py_pkg_iocs = analyze_python_package_implant(
                        py_mods, package_name=pkg_name or filename
                    )
                    if py_pkg_meta:
                        metadata["python_package_implant"] = py_pkg_meta
                        indicators.extend(py_pkg_inds)
                        extra_analyzer_iocs.append(py_pkg_iocs)
        if "disk_triage" not in metadata:
            esoteric = analyze_esoteric_or_broken_file(data, filename)
            if esoteric:
                metadata["deobfuscation"] = esoteric
    elif data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        poly_meta, poly_inds, poly_iocs = analyze_polyglot_media(data, filename)
        if poly_meta:
            metadata["polyglot_media"] = poly_meta
            indicators.extend(poly_inds)
            extra_analyzer_iocs.append(poly_iocs)
    elif data.startswith(b"BM"):
        from app.services.analyzers import ctf_solvers_enabled

        if ctf_solvers_enabled():
            from app.services.analyzers.wave7_formats import analyze_bmphide_image

            bh_meta = analyze_bmphide_image(data, filename)
            if bh_meta:
                metadata["bmphide_analysis"] = bh_meta
    elif data.startswith(b"NES\x1a"):
        from app.services.analyzers import ctf_solvers_enabled

        if ctf_solvers_enabled():
            from app.services.analyzers.wave7_formats import analyze_ines_rom

            nes_meta = analyze_ines_rom(data, filename)
            if nes_meta:
                metadata["ines_rom_analysis"] = nes_meta
    elif data.startswith(b"vhdxfile"):
        from app.services.analyzers.vhdx_ads_ransomware import analyze_vhdx_ads_dropper

        vhdx_meta, vhdx_inds, vhdx_iocs = analyze_vhdx_ads_dropper(data, filename)
        if vhdx_meta:
            metadata["vhdx_ads_ransomware"] = vhdx_meta
            indicators.extend(vhdx_inds)
            extra_analyzer_iocs.append(vhdx_iocs)
    elif data.startswith(b"regf"):
        from app.services.analyzers.wave8_formats import analyze_regf_gozi_hive

        reg_meta = analyze_regf_gozi_hive(data, filename)
        if reg_meta:
            metadata["regf_hive_analysis"] = reg_meta
            if reg_meta.get("c2_urls"):
                extra_analyzer_iocs.append({"urls": reg_meta["c2_urls"], "domains": [], "ips": []})
    elif (len(data) >= 512 and data[-512:-508] == b"koly") or (filename.lower().endswith(".dmg") and b"koly" in data[-1024:]):
        from app.services.analyzers.macos_dmg_macho import analyze_macos_dmg

        dmg_meta, dmg_inds, dmg_iocs = analyze_macos_dmg(data, filename)
        if dmg_meta:
            metadata["macos_dmg"] = dmg_meta
            indicators.extend(dmg_inds)
            extra_analyzer_iocs.append(dmg_iocs)
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce") or (
        data[:4] == b"\xca\xfe\xba\xbe" and __import__("app.services.analyzers.macos_dmg_macho", fromlist=["is_macho_binary"]).is_macho_binary(data)
    ):
        from app.services.analyzers.go_macho_analyzer import analyze_go_macho
        from app.services.analyzers.macos_dmg_macho import analyze_macos_macho_payload

        macho_meta, macho_inds, macho_iocs = analyze_macos_macho_payload(data, filename)
        if macho_meta:
            metadata["macos_macho"] = macho_meta
            indicators.extend(macho_inds)
            extra_analyzer_iocs.append(macho_iocs)
        if "go_macho" not in metadata:
            go_macho_meta, go_macho_inds, go_macho_iocs = analyze_go_macho(data, filename)
            if go_macho_meta:
                metadata["go_macho"] = go_macho_meta
                indicators.extend(go_macho_inds)
                extra_analyzer_iocs.append(go_macho_iocs)
    elif data.startswith(b"FasdUAS") or filename.lower().endswith(".scpt"):
        from app.services.analyzers.macos_applescript import analyze_macos_applescript

        scpt_meta, scpt_inds, scpt_iocs = analyze_macos_applescript(data, filename)
        if scpt_meta:
            metadata["macos_applescript"] = scpt_meta
            indicators.extend(scpt_inds)
            extra_analyzer_iocs.append(scpt_iocs)
    elif filename.lower().endswith(".applescript") or (
        __import__("app.services.analyzers.macos_applescript", fromlist=["is_plaintext_applescript_content"]).is_plaintext_applescript_content(data)
    ):
        from app.services.analyzers.macos_applescript import analyze_plaintext_applescript_stealer

        as_meta, as_inds, as_iocs = analyze_plaintext_applescript_stealer(
            data.decode("utf-8", errors="ignore"), filename
        )
        if as_meta:
            metadata["macos_applescript_stealer"] = as_meta
            indicators.extend(as_inds)
            extra_analyzer_iocs.append(as_iocs)
    elif filename.lower().endswith((".py", ".pth")) or (
        __import__("app.services.analyzers.python_pth_backdoor", fromlist=["is_python_script_content"]).is_python_script_content(data)
    ):
        from app.services.analyzers.python_pth_backdoor import analyze_python_pth_backdoor
        from app.services.analyzers.wave8_formats import (
            analyze_python_script_static,
            analyze_python_stealer_static,
        )

        py_meta = analyze_python_script_static(data, filename)
        if py_meta:
            metadata["python_script_analysis"] = py_meta
        stealer_meta, stealer_inds, stealer_iocs = analyze_python_stealer_static(data, filename)
        if stealer_meta:
            metadata["python_stealer"] = stealer_meta
            indicators.extend(stealer_inds)
            extra_analyzer_iocs.append(stealer_iocs)
        pth_meta, pth_inds, pth_iocs = analyze_python_pth_backdoor(data, filename)
        if pth_meta:
            metadata["python_pth_backdoor"] = pth_meta
            indicators.extend(pth_inds)
            extra_analyzer_iocs.append(pth_iocs)
    elif filename.lower().endswith(".mugatu") or (".gif." in filename.lower() and len(data) >= 1024 and len(data) % 8 == 0):
        from app.services.analyzers import ctf_solvers_enabled

        if ctf_solvers_enabled():
            from app.services.analyzers.wave7_formats import analyze_mugatu_encrypted_gif

            mug_meta = analyze_mugatu_encrypted_gif(data, filename)
            if mug_meta:
                metadata["mugatu_gif_analysis"] = mug_meta
    elif filename.lower().endswith(".eml") or data[:200].startswith((b"Received:", b"Return-Path:", b"Delivered-To:")):
        from app.services.analyzers.eml_phishing import analyze_eml_phishing

        eml_meta, eml_inds, eml_iocs = analyze_eml_phishing(data, filename)
        if eml_meta:
            metadata["eml_phishing"] = eml_meta
            indicators.extend(eml_inds)
            extra_analyzer_iocs.append(eml_iocs)
    elif filename.lower().endswith((".ps1", ".psm1")):
        from app.services.analyzers.ps_aes_dropper import analyze_ps_aes_dropper
        from app.services.analyzers.ps_encoded_script import (
            analyze_powershell_encoded_script,
            analyze_powershell_implant,
        )

        ps_meta, ps_inds, ps_iocs = analyze_ps_aes_dropper(data, filename)
        if ps_meta:
            metadata["ps_aes_dropper"] = ps_meta
            indicators.extend(ps_inds)
            extra_analyzer_iocs.append(ps_iocs)
        ps_enc_meta, ps_enc_inds, ps_enc_iocs = analyze_powershell_encoded_script(data, filename)
        if ps_enc_meta:
            metadata["ps_encoded_script"] = ps_enc_meta
            indicators.extend(ps_enc_inds)
            extra_analyzer_iocs.append(ps_enc_iocs)
        ps_imp_meta, ps_imp_inds, ps_imp_iocs = analyze_powershell_implant(data, filename)
        if ps_imp_meta:
            metadata["ps_implant"] = ps_imp_meta
            indicators.extend(ps_imp_inds)
            extra_analyzer_iocs.append(ps_imp_iocs)
        esoteric = analyze_esoteric_or_broken_file(data, filename)
        if esoteric:
            metadata["deobfuscation"] = esoteric
    elif filename.lower().endswith((".bat", ".cmd")):
        from app.services.analyzers.batch_script import analyze_batch_script

        bat_meta, bat_inds, bat_iocs = analyze_batch_script(data, filename)
        if bat_meta:
            metadata["batch_script"] = bat_meta
            indicators.extend(bat_inds)
            extra_analyzer_iocs.append(bat_iocs)
    elif filename.lower().endswith((".sh", ".bash")):
        from app.services.analyzers.bash_script import analyze_bash_script

        sh_meta, sh_inds, sh_iocs = analyze_bash_script(data, filename)
        if sh_meta:
            metadata["bash_script"] = sh_meta
            indicators.extend(sh_inds)
            extra_analyzer_iocs.append(sh_iocs)
    elif filename.lower().endswith((".vb", ".vbs", ".vba", ".vbe")):
        from app.services.analyzers.vba_script import analyze_vba_script

        vba_meta, vba_inds, vba_iocs = analyze_vba_script(data, filename)
        if vba_meta:
            metadata["vba_script"] = vba_meta
            indicators.extend(vba_inds)
            extra_analyzer_iocs.append(vba_iocs)
    elif filename.lower().endswith((".js", ".jse")):
        js_src = data.decode("utf-8", errors="ignore")
        js_meta = analyze_javascript_source(js_src, filename=filename)
        metadata["javascript_analysis"] = js_meta
        js_inds, js_iocs = _build_js_indicators(js_meta)
        indicators.extend(js_inds)
        extra_analyzer_iocs.append(js_iocs)
        esoteric = analyze_esoteric_or_broken_file(data, filename)
        if esoteric:
            metadata["deobfuscation"] = esoteric
    elif data.startswith(b"dex\n"):
        from app.services.analyzers.android_firmware import analyze_android_dex_deep

        dex_meta, dex_inds, dex_iocs = analyze_android_dex_deep(data, filename)
        if dex_meta:
            metadata["android_dex_deep"] = dex_meta
            indicators.extend(dex_inds)
            extra_analyzer_iocs.append(dex_iocs)
    elif data.startswith(b"IMAGEWTY"):
        from app.services.analyzers.android_firmware import analyze_allwinner_imagewty_header

        aw_meta, aw_inds, aw_iocs = analyze_allwinner_imagewty_header(data, filename)
        if aw_meta:
            metadata["allwinner_firmware"] = aw_meta
            indicators.extend(aw_inds)
            extra_analyzer_iocs.append(aw_iocs)
    elif len(data) >= 0x11000 and data[0x8000:0x8002] == b"\xaa\x50":
        from app.services.analyzers.esp32_firmware import analyze_esp32_firmware

        esp_meta, esp_inds, esp_iocs = analyze_esp32_firmware(data, filename)
        if esp_meta:
            metadata["esp32_firmware"] = esp_meta
            indicators.extend(esp_inds)
            extra_analyzer_iocs.append(esp_iocs)
    else:
        # Check for raw keylogger capture logs (`[SHIFT]`, `[BACKSPACE]`, `[KEYCODE ...]`, `[ENTER]`)
        if filename.lower().endswith((".txt", ".log")) and b"[KEYCODE " in data and b"[SHIFT]" in data:
            txt = data.decode("utf-8", errors="ignore")
            tokens = re.findall(r"\[[^\]]+\]|\S", txt)
            # Deduplicate polling-loop key repeats (debounce consecutive identical keys while tracking SHIFT/BACKSPACE)
            out_chars: list[str] = []
            prev_tok = ""
            shift_held = False
            run_len = 0
            for tok in tokens:
                if tok in ("[SHIFT]", "[KEYCODE 160]", "[KEYCODE 161]"):
                    shift_held = True
                    continue
                if tok in ("[CTRL]", "[KEYCODE 162]", "[KEYCODE 163]", "[KEYCODE 1]", "[KEYCODE 2]"):
                    prev_tok = tok
                    continue
                if tok == prev_tok:
                    run_len += 1
                    # Keep double letters only if very long hold or ignore polling bounce
                    continue
                prev_tok = tok
                run_len = 1
                if tok == "[BACKSPACE]":
                    if out_chars:
                        out_chars.pop()
                elif tok == "[ENTER]":
                    out_chars.append("\n")
                elif tok == "[SPACE]":
                    out_chars.append(" ")
                elif tok == "[KEYCODE 186]":
                    out_chars.append(":" if shift_held else ";")
                elif tok == "[KEYCODE 190]":
                    out_chars.append(">" if shift_held else ".")
                elif len(tok) == 1:
                    out_chars.append(tok.upper() if shift_held else tok.lower())
                shift_held = False
            reconstructed = "".join(out_chars)
            metadata["keylog_reconstruction"] = {
                "token_count": len(tokens),
                "reconstructed_text": reconstructed[:2000],
                "lines": [ln.strip() for ln in reconstructed.splitlines() if ln.strip()][:20],
            }
        elif (
            b"ActiveXObject" in data
            or b"WScript." in data
            or (b"////////" in data and b"new Function" in data)
        ):
            from app.services.analyzers.hta_deobfuscator import analyze_hta_script, is_hta_script_content

            if filename.lower().endswith(".hta") or is_hta_script_content(data):
                hta_meta, hta_inds, hta_iocs = analyze_hta_script(data, filename)
                if hta_meta:
                    metadata["hta_script"] = hta_meta
                    indicators.extend(hta_inds)
                    extra_analyzer_iocs.append(hta_iocs)
            js_src = data.decode("utf-8", errors="ignore")
            js_meta = analyze_javascript_source(js_src, filename=filename)
            metadata["javascript_analysis"] = js_meta
            js_inds, js_iocs = _build_js_indicators(js_meta)
            indicators.extend(js_inds)
            extra_analyzer_iocs.append(js_iocs)
        else:
            from app.services.analyzers.bash_script import analyze_bash_script, is_bash_script_content
            from app.services.analyzers.batch_script import analyze_batch_script, is_batch_script_content
            from app.services.analyzers.ps_encoded_script import (
                analyze_powershell_encoded_script,
                analyze_powershell_implant,
                is_powershell_script_content,
            )

            if is_bash_script_content(data):
                sh_meta, sh_inds, sh_iocs = analyze_bash_script(data, filename)
                if sh_meta:
                    metadata["bash_script"] = sh_meta
                    indicators.extend(sh_inds)
                    extra_analyzer_iocs.append(sh_iocs)
            elif is_batch_script_content(data):
                bat_meta, bat_inds, bat_iocs = analyze_batch_script(data, filename)
                if bat_meta:
                    metadata["batch_script"] = bat_meta
                    indicators.extend(bat_inds)
                    extra_analyzer_iocs.append(bat_iocs)
            elif is_powershell_script_content(data):
                ps_enc_meta, ps_enc_inds, ps_enc_iocs = analyze_powershell_encoded_script(data, filename)
                if ps_enc_meta:
                    metadata["ps_encoded_script"] = ps_enc_meta
                    indicators.extend(ps_enc_inds)
                    extra_analyzer_iocs.append(ps_enc_iocs)
                ps_imp_meta, ps_imp_inds, ps_imp_iocs = analyze_powershell_implant(data, filename)
                if ps_imp_meta:
                    metadata["ps_implant"] = ps_imp_meta
                    indicators.extend(ps_imp_inds)
                    extra_analyzer_iocs.append(ps_imp_iocs)
            from app.services.analyzers.ransom_note_and_forensics import (
                analyze_outlook_ost_pst,
                analyze_ransom_note_text,
                analyze_volatility_triage_text,
            )

            if data.startswith(b"!BDN"):
                ost_meta, ost_inds, ost_iocs = analyze_outlook_ost_pst(data, filename)
                if ost_meta:
                    metadata["outlook_ost_pst"] = ost_meta
                    indicators.extend(ost_inds)
                    extra_analyzer_iocs.append(ost_iocs)
            else:
                vt_meta, vt_inds, vt_iocs = analyze_volatility_triage_text(data, filename)
                if vt_meta:
                    metadata["volatility_triage"] = vt_meta
                    indicators.extend(vt_inds)
                    extra_analyzer_iocs.append(vt_iocs)
                else:
                    rn_meta, rn_inds, rn_iocs = analyze_ransom_note_text(data, filename)
                    if rn_meta:
                        metadata["ransom_note"] = rn_meta
                        indicators.extend(rn_inds)
                        extra_analyzer_iocs.append(rn_iocs)
                from app.services.analyzers.browser_exploit_html import analyze_browser_exploit_html

                be_meta, be_inds, be_iocs = analyze_browser_exploit_html(data, filename)
                if be_meta:
                    metadata["browser_exploit_html"] = be_meta
                    indicators.extend(be_inds)
                    extra_analyzer_iocs.append(be_iocs)
        esoteric = analyze_esoteric_or_broken_file(data, filename)
        if esoteric:
            metadata["deobfuscation"] = esoteric

    if entropy >= 7.5 and len(data) >= 1024:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Anti-Reverse Engineering",
                "title": "High Overall File Entropy (Possible Packing or Encryption)",
                "description": f"File Shannon entropy is {entropy} (>= 7.5).",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 20,
                "source": "static",
                "evidence": {"entropy": entropy},
            }
        )

    # YARA-Forge + Custom SOC rules scan (skip raw compressed bytes on huge >50MB triage ZIPs)
    if len(data) <= 50 * 1024 * 1024:
        indicators.extend(yara_manager.scan(data))

    # Optional local ClamAV scan (zero external cloud upload)
    clamav_res = scan_bytes_clamav(data) if len(data) <= 50 * 1024 * 1024 else {"available": False, "infected": False, "skipped": "size > 50MB"}
    metadata["clamav"] = clamav_res
    if clamav_res.get("infected"):
        sig = clamav_res.get("signature") or "ClamAV.Malware"
        indicators.append(
            {
                "severity": "malicious",
                "category": "Anti-Virus Detection",
                "title": f"ClamAV Detection: {sig}",
                "description": f"Local ClamAV engine flagged sample as {sig}.",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1204",
                "score_weight": 70,
                "source": "clamav",
                "evidence": clamav_res,
            }
        )

    iocs = (
        extract_strings_and_iocs(data)
        if len(data) <= 50 * 1024 * 1024
        else {"urls": [], "ips": [], "domains": [], "registry_paths": [], "interesting_strings": []}
    )
    # Merge IOCs discovered by deep analyzers (Browser Extension, OLE2/VBA, XLM Macros)
    extra_urls = set(iocs["urls"])
    extra_domains = set(iocs["domains"])
    extra_ips = set(iocs["ips"])
    if "browser_extension" in metadata:
        s = metadata["browser_extension"].get("summary", {})
        extra_urls.update(s.get("urls", []))
        extra_domains.update(s.get("domains", []))
    for src_iocs in extra_analyzer_iocs:
        extra_urls.update(src_iocs.get("urls", []))
        extra_domains.update(src_iocs.get("domains", []))
        extra_ips.update(src_iocs.get("ips", []))
    iocs["urls"] = sorted(extra_urls)[:100]
    iocs["domains"] = sorted(extra_domains)[:100]
    iocs["ips"] = sorted(extra_ips)[:100]
    if iocs["urls"] or iocs["ips"]:
        indicators.append(
            {
                "severity": "informative",
                "category": "Network Related",
                "title": "Embedded Network IOCs Extracted",
                "description": f"Found {len(iocs['urls'])} URL(s), {len(iocs['domains'])} domain(s), {len(iocs['ips'])} IP(s).",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071",
                "score_weight": 10 if iocs["urls"] else 5,
                "source": "static",
                "evidence": {
                    "urls_sample": iocs["urls"][:5],
                    "ips_sample": iocs["ips"][:5],
                    "domains_sample": iocs["domains"][:5],
                },
            }
        )

    verdict, threat_score = compute_verdict_and_score(indicators)

    malware_family = None
    tags: set[str] = set()
    if file_type.startswith("PE"):
        tags.add("pe")
    elif file_type.startswith("ELF"):
        tags.add("elf")
    elif file_type.startswith("PDF"):
        tags.add("pdf")
    elif "LNK" in file_type:
        tags.add("lnk")
    elif "Office" in file_type or "OLE2" in file_type:
        tags.add("office")
    elif "CRX" in file_type:
        tags.add("crx")
        tags.add("browser-extension")
    elif "Archive" in file_type:
        tags.add("archive")
    elif "Script" in file_type:
        tags.add("script")

    for ind in indicators:
        fam = (ind.get("evidence") or {}).get("family")
        if fam and not malware_family:
            malware_family = fam
        if ind.get("source") == "yara":
            tags.add("yara-hit")
        if ind.get("source") == "clamav":
            tags.add("clamav-hit")
            if not malware_family:
                malware_family = (ind.get("evidence") or {}).get("signature")
        if ind.get("mitre_technique"):
            tags.add(ind["mitre_technique"])

    return {
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5,
        "imphash": imphash,
        "file_size": len(data),
        "file_type": file_type,
        "mime_type": mime_type,
        "entropy": entropy,
        "verdict": verdict,
        "threat_score": threat_score,
        "malware_family": malware_family,
        "tags": sorted(tags),
        "static_metadata": metadata,
        "extracted_iocs": iocs,
        "indicators": indicators,
        "unpacked_children": unpacked_children,
    }
