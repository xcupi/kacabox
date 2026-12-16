r"""KacaBox Outlook `.msg` (OLE2 MAPI) & Microsoft OneNote `.one` (MS-ONESTORE) Static Analyzer.

Real-world phishing initial-access campaigns (QakBot, AsyncRAT, RedLine, IcedID, Emotet)
frequently deliver weaponized Microsoft OneNote (`.one`) documents inside Outlook `.msg`
emails, hiding an embedded `.hta`/`.vbs`/`.wsf`/`.bat`/`.ps1` script behind a fake
"double-click to open" image overlay.

Capabilities (100% static — NEVER executes embedded scripts):
1. **Outlook `.msg` (OLE2 MAPI)**:
   - Parses MAPI property streams (`__substg1.0_0037001F` Subject, `0C1A001F` Sender,
     `007D001F` Transport Headers) and `__attach_version1.0_#XXXXXXXX` attachment storages
     (`3707001F` Long Filename, `3704001F` Short Filename, `370E001F` MIME Type,
     `37010102` Binary Data).
   - Classifies attachment file types from magic bytes, MIME type, and extension (e.g., `onenote`,
     `iso`, `zip`, `hta`, `pdf`, `office`) and recursively analyzes embedded OneNote `.one`
     attachments.
2. **Microsoft OneNote `.one` (MS-ONESTORE)**:
   - Detects MS-ONESTORE header GUID (`E4525C7B-8CD8-A74D-AEB1-5378D02996D3`).
   - Extracts all embedded `FileDataStoreObject` payloads (`BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC`),
     classifying images (PNG/JPEG lure graphics) vs. executable/script payloads (HTA/HTML/VBS/JS/BAT/PS1/PE).
   - Extracts UTF-16LE OneNote attachment metadata: lured attachment filename, file extension
     (without dot), and original attacker build-path ("Inserted from" metadata, e.g. `Z:\build\one\attachment.hta`).
   - Statically deobfuscates embedded HTA/HTML/JavaScript/VBScript payloads (including delimiter
     substitution such as `.replace(new RegExp("...", "g"), "")` and `.split("...").join("")`),
     recovering C2 download URLs, `WshShell.RegWrite`/`RegRead`/`RegDelete` registry keys,
     and HTML/script indicator tags (`<h1>` / `var h1`).
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Any

import olefile

ONENOTE_SECTION_GUID = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"
ONENOTE_FDS_GUID = b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac"

_SCRIPT_EXTS = (
    "hta", "vbs", "vbe", "js", "jse", "wsf", "wsh", "bat", "cmd", "ps1", "lnk", "exe", "dll", "msi", "scr",
)

_EXT_TYPE_MAP = {
    "one": "onenote",
    "onetoc2": "onenote",
    "hta": "hta",
    "vbs": "vbscript",
    "js": "javascript",
    "wsf": "wsf",
    "iso": "iso",
    "img": "img",
    "zip": "zip",
    "rar": "rar",
    "7z": "7z",
    "pdf": "pdf",
    "doc": "word",
    "docx": "word",
    "docm": "word",
    "xls": "excel",
    "xlsx": "excel",
    "xlsm": "excel",
    "lnk": "lnk",
    "exe": "pe",
    "dll": "pe",
}


def is_onenote_file(data: bytes) -> bool:
    return len(data) >= 16 and data[:16] == ONENOTE_SECTION_GUID


def is_outlook_msg(data: bytes) -> bool:
    if len(data) < 512 or data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return False
    return b"_\x00_\x00p\x00r\x00o\x00p\x00e\x00r\x00t\x00i\x00e\x00s\x00_\x00v\x00e\x00r\x00s\x00i\x00o\x00n" in data or (
        b"_\x00_\x00s\x00u\x00b\x00s\x00t\x00g\x001\x00.\x000\x00_" in data
    )


def _classify_attachment_type(filename: str, mime: str, blob: bytes) -> str:
    if is_onenote_file(blob):
        return "onenote"
    m_low = (mime or "").lower()
    if "onenote" in m_low:
        return "onenote"
    if "." in (filename or ""):
        ext = filename.rsplit(".", 1)[-1].lower()
        if ext in _EXT_TYPE_MAP:
            return _EXT_TYPE_MAP[ext]
        return ext
    if blob.startswith(b"MZ"):
        return "pe"
    if blob.startswith(b"%PDF-"):
        return "pdf"
    if blob.startswith(b"PK\x03\x04"):
        return "zip"
    return "binary"


def _analyze_embedded_hta_script(text: str) -> dict[str, Any]:
    """Statically analyze & deobfuscate an embedded HTA / HTML / JS / VBS payload."""
    out: dict[str, Any] = {}

    # 1. Delimiter-removal deobfuscation (e.g. QakBot `.replace(new RegExp("50K", "g"), "")` or `.split("sep").join("")`)
    deobfuscated_parts: list[str] = []
    sep_match = re.search(
        r"""replace\(\s*new\s+RegExp\(\s*['"]([^'"]{2,16})['"]\s*,\s*['"]g['"]\s*\)\s*,\s*['"]['"]\s*\)"""
        r"""|\.split\(\s*['"]([^'"]{2,16})['"]\s*\)\.join\(\s*['"]['"]\s*\)"""
        r"""|\.replace\(\s*/([^/]{2,16})/g\s*,\s*['"]['"]\s*\)""",
        text,
    )
    if sep_match:
        sep = next(g for g in sep_match.groups() if g)
        out["obfuscation_delimiter"] = sep
        for dm in re.finditer(r"<div[^>]*>(.*?)</div>", text, re.I | re.S):
            cleaned = dm.group(1).replace(sep, "")
            if len(cleaned) >= 16:
                deobfuscated_parts.append(cleaned)
        if deobfuscated_parts:
            out["deobfuscated_preview"] = deobfuscated_parts[0][:500]

    combined = text + "\n" + "\n".join(deobfuscated_parts)

    # 2. Extract embedded URLs
    urls = list(dict.fromkeys(
        u.rstrip("'\");,<>")
        for u in re.findall(r"https?://[A-Za-z0-9._:/?&=%~+-]{6,240}", combined)
        if not any(b in u.lower() for b in ("w3.org", "schemas.microsoft.com", "apple.com/dtds"))
    ))
    if urls:
        out["urls"] = urls[:20]

    # 3. Extract WshShell / Registry operations (`RegWrite`, `RegRead`, `RegDelete`)
    reg_ops: list[dict[str, str]] = []
    reg_keys: list[str] = []
    for rm in re.finditer(
        r"(RegWrite|RegRead|RegDelete)\s*\(\s*['\"]((?:HKCU|HKLM|HKCR|HKU|HKEY_[A-Z_]+)[^'\"]{3,200})['\"]",
        combined,
        re.I,
    ):
        op = rm.group(1)
        raw_key = rm.group(2)
        norm_key = re.sub(r"\\{2,}", r"\\", raw_key)
        reg_ops.append({"operation": op, "key": norm_key})
        if norm_key not in reg_keys:
            reg_keys.append(norm_key)
    if reg_ops:
        out["registry_operations"] = reg_ops[:20]
        out["registry_keys"] = reg_keys[:20]

    # 4. Extract `<h1>` HTML tag content or JS `var h1 = "..."` identifier
    h1_values: list[str] = []
    for hm in re.finditer(r"<h1[^>]*>\s*([^<]{1,256}?)\s*</h1>", combined, re.I | re.S):
        val = hm.group(1).strip()
        if val and val not in h1_values:
            h1_values.append(val)
    for vm in re.finditer(r"\b(?:var|let|const)\s+h1\s*=\s*['\"]([^'\"]{1,256})['\"]", combined):
        val = vm.group(1).strip()
        if val and val not in h1_values:
            h1_values.append(val)
    if h1_values:
        out["h1_values"] = h1_values[:10]

    # 5. Extract execution primitives (`cmd.exe`, `powershell`, `curl`, `rundll32`, `regsvr32`, `mshta`, `WScript.Shell`)
    exec_primitives = sorted({
        m.group(0)
        for m in re.finditer(
            r"\b(?:WScript\.Shell|ActiveXObject|CreateObject|rundll32|regsvr32|mshta|powershell|cmd\.exe|curl|certutil|bitsadmin|XMLHTTP|ADODB\.Stream)\b",
            combined,
            re.I,
        )
    })
    if exec_primitives:
        out["execution_primitives"] = exec_primitives

    return out


def analyze_onenote(
    data: bytes, filename: str = ""
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically parse a Microsoft OneNote (`.one`) MS-ONESTORE file and its embedded objects."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if not is_onenote_file(data):
        return None, indicators, iocs

    # 1. Extract UTF-16LE embedded attachment metadata (filename + "Inserted from" full build path)
    u16_strings = [
        m.group(0).decode("utf-16le", errors="ignore").strip()
        for m in re.finditer(rb"(?:[ -~]\x00){4,220}", data)
    ]

    lured_filenames: list[str] = []
    lured_extensions: list[str] = []
    source_file_paths: list[str] = []

    ext_pat = "|".join(_SCRIPT_EXTS)
    win_path_re = re.compile(rf"^[A-Za-z]:\\[^<>\"|?*]+\.({ext_pat})$", re.I)
    bare_file_re = re.compile(rf"^[A-Za-z0-9._ ()-]+\.({ext_pat})$", re.I)

    for s in u16_strings:
        if win_path_re.match(s):
            if s not in source_file_paths:
                source_file_paths.append(s)
            base = s.rsplit("\\", 1)[-1]
            ext = base.rsplit(".", 1)[-1].lower()
            if base not in lured_filenames:
                lured_filenames.append(base)
            if ext not in lured_extensions:
                lured_extensions.append(ext)
        elif bare_file_re.match(s):
            ext = s.rsplit(".", 1)[-1].lower()
            if s not in lured_filenames:
                lured_filenames.append(s)
            if ext not in lured_extensions:
                lured_extensions.append(ext)

    # 2. Carve all MS-ONESTORE `FileDataStoreObject` blobs
    embedded_objects: list[dict[str, Any]] = []
    script_analyses: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = data.find(ONENOTE_FDS_GUID, pos)
        if idx == -1 or idx + 36 > len(data):
            break
        cb_length = struct.unpack_from("<Q", data, idx + 16)[0]
        blob_start = idx + 36
        if 0 < cb_length <= len(data) - blob_start and cb_length <= 32 * 1024 * 1024:
            blob = data[blob_start : blob_start + cb_length]
            sha256 = hashlib.sha256(blob).hexdigest()
            obj_type = "binary"
            if blob.startswith(b"\x89PNG\r\n\x1a\n"):
                obj_type = "png_image"
            elif blob.startswith(b"\xff\xd8\xff"):
                obj_type = "jpeg_image"
            elif blob.startswith(b"MZ"):
                obj_type = "pe_executable"
            elif re.search(rb"<(?:html|hta:application|script|div)\b", blob[:512], re.I):
                obj_type = "hta_html_script"
            elif re.search(rb"\b(?:CreateObject|WScript\.Shell|powershell|cmd\.exe|Sub\s+\w+|Function\s+\w+)\b", blob[:512], re.I):
                obj_type = "script"

            obj_entry: dict[str, Any] = {
                "offset": hex(idx),
                "size": cb_length,
                "sha256": sha256,
                "object_type": obj_type,
            }
            if obj_type in ("hta_html_script", "script"):
                text = blob.decode("utf-8", errors="ignore")
                sa = _analyze_embedded_hta_script(text)
                obj_entry["script_analysis"] = sa
                script_analyses.append(sa)
                for u in sa.get("urls", []):
                    if u not in iocs["urls"]:
                        iocs["urls"].append(u)
            embedded_objects.append(obj_entry)
        pos = idx + 16

    # Aggregate script findings to top-level for SOC clarity
    all_urls: list[str] = []
    all_reg_keys: list[str] = []
    all_h1: list[str] = []
    all_prims: list[str] = []
    for sa in script_analyses:
        for u in sa.get("urls", []):
            if u not in all_urls:
                all_urls.append(u)
        for rk in sa.get("registry_keys", []):
            if rk not in all_reg_keys:
                all_reg_keys.append(rk)
        for hv in sa.get("h1_values", []):
            if hv not in all_h1:
                all_h1.append(hv)
        for pr in sa.get("execution_primitives", []):
            if pr not in all_prims:
                all_prims.append(pr)

    result: dict[str, Any] = {
        "format": "Microsoft OneNote Section (.one)",
        "embedded_object_count": len(embedded_objects),
        "embedded_objects": embedded_objects,
        "lured_attachments": lured_filenames,
        "lured_extensions": lured_extensions,
        "source_file_paths": source_file_paths,
        "embedded_urls": all_urls,
        "registry_keys": all_reg_keys,
        "h1_values": all_h1,
        "execution_primitives": all_prims,
    }

    # Generate high-signal MITRE ATT&CK indicators
    if lured_filenames or script_analyses:
        ext_label = ", ".join(lured_extensions) if lured_extensions else "script"
        indicators.append({
            "severity": "malicious",
            "category": "Initial Access",
            "title": f"Weaponized Microsoft OneNote Embedding Executable/Script ({', '.join(lured_filenames[:3]) or ext_label})",
            "description": (
                f"OneNote document embeds {len(script_analyses)} script/HTA payload(s) "
                f"(lure filename: {', '.join(lured_filenames[:3]) or 'embedded'}; "
                f"source build path: {', '.join(source_file_paths[:2]) or 'n/a'})."
            ),
            "mitre_tactic": "Execution",
            "mitre_technique": "T1204.002",
            "score_weight": 45,
            "source": "static",
            "evidence": {
                "lured_attachments": lured_filenames,
                "lured_extensions": lured_extensions,
                "source_file_paths": source_file_paths,
            },
        })
    if any(sa.get("obfuscation_delimiter") for sa in script_analyses):
        seps = [sa["obfuscation_delimiter"] for sa in script_analyses if sa.get("obfuscation_delimiter")]
        indicators.append({
            "severity": "malicious",
            "category": "Defense Evasion",
            "title": f"Obfuscated Embedded HTA/HTML Script (Delimiter Removal: {seps[0]})",
            "description": (
                f"Embedded HTA/HTML uses dynamic delimiter removal (`{seps[0]}`) to conceal "
                f"malicious JScript/VBScript payload."
            ),
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1027",
            "score_weight": 25,
            "source": "static",
            "evidence": {"delimiters": seps, "h1_values": all_h1},
        })
    if all_urls:
        indicators.append({
            "severity": "malicious",
            "category": "Command and Control",
            "title": f"OneNote Embedded Payload Downloader URL ({all_urls[0]})",
            "description": f"Embedded script fetches next-stage payload from: {', '.join(all_urls[:5])}.",
            "mitre_tactic": "Command and Control",
            "mitre_technique": "T1105",
            "score_weight": 25,
            "source": "static",
            "evidence": {"urls": all_urls},
        })
    if all_reg_keys:
        indicators.append({
            "severity": "suspicious",
            "category": "Persistence",
            "title": f"Embedded Script Registry Modification ({all_reg_keys[0]})",
            "description": f"Embedded script manipulates Windows registry key(s): {', '.join(all_reg_keys[:5])}.",
            "mitre_tactic": "Defense Evasion",
            "mitre_technique": "T1112",
            "score_weight": 20,
            "source": "static",
            "evidence": {"registry_keys": all_reg_keys},
        })

    return result, indicators, iocs


def analyze_outlook_msg(
    data: bytes, filename: str = ""
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically parse an Outlook `.msg` (OLE2 MAPI) email and inspect embedded attachments."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if not is_outlook_msg(data):
        return None, indicators, iocs

    try:
        ole = olefile.OleFileIO(data)
    except Exception:
        return None, indicators, iocs

    def _read_u16(stream_name: str) -> str:
        if ole.exists(stream_name):
            raw = ole.openstream(stream_name).read()
            return raw.decode("utf-16le", errors="ignore").rstrip("\x00").strip()
        return ""

    def _read_ascii(stream_name: str) -> str:
        if ole.exists(stream_name):
            raw = ole.openstream(stream_name).read()
            return raw.decode("utf-8", errors="ignore").rstrip("\x00").strip()
        return ""

    try:
        subject = _read_u16("__substg1.0_0037001F") or _read_ascii("__substg1.0_0037001E")
        sender_name = _read_u16("__substg1.0_0C1A001F") or _read_ascii("__substg1.0_0C1A001E")
        sender_email = _read_u16("__substg1.0_0C1F001F") or _read_ascii("__substg1.0_0C1F001E")
        headers = _read_u16("__substg1.0_007D001F") or _read_ascii("__substg1.0_007D001E")

        attach_dirs = sorted({
            entry[0]
            for entry in ole.listdir()
            if entry and entry[0].startswith("__attach_version1.0_")
        })

        attachments: list[dict[str, Any]] = []
        for adir in attach_dirs:
            long_name = _read_u16(f"{adir}/__substg1.0_3707001F") or _read_ascii(f"{adir}/__substg1.0_3707001E")
            short_name = _read_u16(f"{adir}/__substg1.0_3704001F") or _read_ascii(f"{adir}/__substg1.0_3704001E")
            mime_type = _read_u16(f"{adir}/__substg1.0_370E001F") or _read_ascii(f"{adir}/__substg1.0_370E001E")
            att_name = long_name or short_name
            blob = b""
            if ole.exists(f"{adir}/__substg1.0_37010102"):
                blob = ole.openstream(f"{adir}/__substg1.0_37010102").read()

            att_type = _classify_attachment_type(att_name, mime_type, blob)
            att_entry: dict[str, Any] = {
                "storage": adir,
                "filename": att_name,
                "short_filename": short_name,
                "mime_type": mime_type,
                "file_type": att_type,
                "size": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest() if blob else None,
            }

            # Recursively analyze embedded OneNote attachment inside the phishing email
            if att_type == "onenote" and blob:
                one_meta, one_inds, one_iocs = analyze_onenote(blob, att_name)
                if one_meta:
                    att_entry["onenote_analysis"] = one_meta
                    indicators.extend(one_inds)
                    for k in ("urls", "domains", "ips"):
                        for v in one_iocs.get(k, []):
                            if v not in iocs[k]:
                                iocs[k].append(v)
            attachments.append(att_entry)
    finally:
        ole.close()

    result: dict[str, Any] = {
        "format": "Microsoft Outlook Email Message (.msg)",
        "subject": subject,
        "sender_name": sender_name,
        "sender_email": sender_email,
        "has_transport_headers": bool(headers),
        "attachment_count": len(attachments),
        "attachments": attachments,
    }

    suspicious_types = {"onenote", "hta", "vbscript", "javascript", "wsf", "iso", "img", "lnk", "pe"}
    flagged = [a for a in attachments if a["file_type"] in suspicious_types]
    if flagged:
        att_desc = ", ".join(f"{a['filename']} ({a['file_type']})" for a in flagged[:3])
        indicators.append({
            "severity": "malicious",
            "category": "Initial Access",
            "title": f"Phishing Outlook Message With High-Risk Attachment ({flagged[0]['file_type']})",
            "description": (
                f"Outlook `.msg` (subject: `{subject[:80]}`) delivers high-risk attachment(s): {att_desc}."
            ),
            "mitre_tactic": "Initial Access",
            "mitre_technique": "T1566.001",
            "score_weight": 40,
            "source": "static",
            "evidence": {
                "subject": subject,
                "sender_name": sender_name,
                "attachments": [
                    {"filename": a["filename"], "file_type": a["file_type"], "mime_type": a["mime_type"]}
                    for a in flagged
                ],
            },
        })

    return result, indicators, iocs
