"""KacaBox Deep OOXML (`.xlsm`, `.xlsx`, `.docm`, `.docx`, `.pptm`, `.pptx`) Static Analyzer.

Real-world SOC static analyzer for Office OpenXML documents (NEVER executes macros/scripts):
1. Parses `docProps/core.xml` & `docProps/app.xml` metadata (creator, last_modified_by,
   UTC creation/modification timestamps normalized to `YYYY-MM-DD HH:MM:SS`, Office app).
2. Anti-sandbox ZIP-bomb guard (`T1027` / `T1497`): inspects ZIP `infolist()` BEFORE
   decompressing, flags oversized/high-ratio members (e.g., 2GB zero-padded `oleObject*.bin`
   anti-sandbox bombs) without exhausting memory.
3. Parses `[MS-OLEDS]` `\x01Ole10Native` embedded packages inside `*/embeddings/oleObject*.bin`:
   extracts package label, original build/author path, temp command path, payload SHA-256,
   detects embedded WSF/VBScript/JScript/PE payloads, and statically decodes plaintext,
   Base64 (UTF-8 / UTF-16LE), and hex-encoded C2/payload URLs.
4. Inventories & SHA-256 hashes embedded media/binary artifacts (`*/media/*.emf`, `.wmf`,
   etc.) and inspects `*.rels` for external template/URL injection (`TargetMode="External"`).
5. Delegates embedded `*/vbaProject.bin` streams to `analyze_ole2_vba` so `.xlsm`/`.docm`
   receive full deep VBA deobfuscation alongside legacy OLE2 documents.
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from typing import Any
from urllib.parse import urlparse

import olefile


_MAX_SAFE_MEMBER_BYTES = 25 * 1024 * 1024  # 25 MB cap to defeat OOXML ZIP bombs
_ZIP_BOMB_RATIO = 100.0
_ZIP_BOMB_MIN_UNCOMPRESSED = 50 * 1024 * 1024  # 50 MB

_URL_RE = re.compile(r"https?://[^\s'\"<>\\]{6,220}", re.IGNORECASE)
_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")
_BENIGN_XML_HOSTS = {
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "www.w3.org",
    "purl.org",
    "ns.adobe.com",
}


def _normalize_w3cdtf_utc(ts: str) -> str:
    """Convert `2020-02-01T18:28:07Z` -> `2020-02-01 18:28:07`."""
    s = (ts or "").strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})", s)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return s


def _parse_core_and_app_xml(zf: zipfile.ZipFile) -> dict[str, Any]:
    props: dict[str, Any] = {}
    if "docProps/core.xml" in zf.namelist():
        try:
            raw = zf.read("docProps/core.xml")
            root = ET.fromstring(raw)
            for elem in root:
                tag = elem.tag.split("}")[-1].lower()
                txt = (elem.text or "").strip()
                if not txt:
                    continue
                if tag == "creator":
                    props["creator"] = txt
                elif tag == "lastmodifiedby":
                    props["last_modified_by"] = txt
                elif tag == "created":
                    props["created_raw"] = txt
                    props["created_utc"] = _normalize_w3cdtf_utc(txt)
                elif tag == "modified":
                    props["modified_raw"] = txt
                    props["modified_utc"] = _normalize_w3cdtf_utc(txt)
                elif tag == "title":
                    props["title"] = txt
                elif tag == "subject":
                    props["subject"] = txt
        except Exception:
            pass

    if "docProps/app.xml" in zf.namelist():
        try:
            raw = zf.read("docProps/app.xml")
            root = ET.fromstring(raw)
            for elem in root:
                tag = elem.tag.split("}")[-1].lower()
                txt = (elem.text or "").strip()
                if not txt:
                    continue
                if tag == "application":
                    props["application"] = txt
                elif tag == "appversion":
                    props["app_version"] = txt
                elif tag == "company":
                    props["company"] = txt
        except Exception:
            pass

    return props


def _extract_urls_from_payload(payload: bytes) -> list[str]:
    """Statically extract plaintext, UTF-16LE, Base64, and Hex-encoded URLs from an embedded payload."""
    urls: list[str] = []

    def _add(u: str) -> None:
        cleaned = u.rstrip(".,;'\")>]")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if not host or host in _BENIGN_XML_HOSTS or "." not in host:
            return
        if cleaned not in urls:
            urls.append(cleaned)

    txt = payload.decode("utf-8", errors="ignore")
    for u in _URL_RE.findall(txt):
        _add(u)

    # UTF-16LE scan
    if b"\x00" in payload[:4096]:
        txt16 = payload.decode("utf-16-le", errors="ignore")
        for u in _URL_RE.findall(txt16):
            _add(u)

    # Base64-encoded URLs inside scripts
    for b64_tok in _B64_RE.findall(txt)[:80]:
        pad = (-len(b64_tok)) % 4
        try:
            raw_b = base64.b64decode(b64_tok + "=" * pad)
        except Exception:
            continue
        for enc in ("utf-8", "utf-16-le"):
            dec = raw_b.decode(enc, errors="ignore")
            if "http" in dec.lower():
                for u in _URL_RE.findall(dec):
                    _add(u)

    # Hex-encoded URLs inside scripts
    for hex_tok in _HEX_RE.findall(txt)[:40]:
        try:
            dec = bytes.fromhex(hex_tok).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if "http" in dec.lower():
            for u in _URL_RE.findall(dec):
                _add(u)

    return urls


def _parse_ole10native_stream(nat: bytes) -> dict[str, Any] | None:
    """Parse Microsoft `[MS-OLEDS]` `\x01Ole10Native` embedded file package."""
    if len(nat) < 16:
        return None
    try:
        pos = 6  # uint32 total_size + uint16 flags1
        z1 = nat.find(b"\x00", pos)
        if z1 < 0 or z1 - pos > 260:
            return None
        label = nat[pos:z1].decode("utf-8", errors="ignore")
        pos = z1 + 1

        z2 = nat.find(b"\x00", pos)
        if z2 < 0 or z2 - pos > 520:
            return None
        orig_path = nat[pos:z2].decode("utf-8", errors="ignore")
        pos = z2 + 1

        if pos + 8 > len(nat):
            return None
        pos += 4  # flags2 (uint16) + unknown (uint16)
        cmd_len = struct.unpack_from("<I", nat, pos)[0]
        pos += 4
        if cmd_len > 1024 or pos + cmd_len + 4 > len(nat):
            return None
        cmd_path = nat[pos : pos + cmd_len].rstrip(b"\x00").decode("utf-8", errors="ignore")
        pos += cmd_len

        dlen = struct.unpack_from("<I", nat, pos)[0]
        pos += 4
        if dlen == 0 or pos + dlen > len(nat) + 16:
            return None
        payload = nat[pos : min(len(nat), pos + dlen)]

        head_low = payload[:256].lower()
        payload_kind = "binary"
        if payload.startswith(b"MZ"):
            payload_kind = "PE Executable"
        elif b"<package>" in head_low or b"<job" in head_low or b"<script" in head_low:
            payload_kind = "Windows Script File (WSF)"
        elif any(k in head_low for k in (b"wscript", b"createobject", b"powershell", b"function ", b"dim ", b"eval(")):
            payload_kind = "Script (VBS/JS/PS)"
        elif all(32 <= b < 127 or b in (9, 10, 13) for b in payload[:128]):
            payload_kind = "Text/Script"

        extracted_urls = _extract_urls_from_payload(payload)
        return {
            "label": label,
            "original_path": orig_path,
            "command_path": cmd_path,
            "payload_size": len(payload),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "payload_kind": payload_kind,
            "extracted_urls": extracted_urls,
        }
    except Exception:
        return None


def analyze_ooxml_deep(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically inspect OOXML metadata, ZIP bombs, Ole10Native packages, media hashes & rels."""
    if not data.startswith(b"PK\x03\x04") or len(data) < 64:
        return None, [], {"urls": [], "domains": [], "ips": []}

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return None, [], {"urls": [], "domains": [], "ips": []}

    try:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        if "[Content_Types].xml" not in names:
            return None, [], {"urls": [], "domains": [], "ips": []}

        doc_props = _parse_core_and_app_xml(zf)
        zip_bombs: list[dict[str, Any]] = []
        media_files: list[dict[str, Any]] = []
        ole_packages: list[dict[str, Any]] = []
        external_rels: list[dict[str, str]] = []
        vba_deep_meta: dict[str, Any] | None = None
        all_urls: list[str] = []
        indicators: list[dict[str, Any]] = []

        for info in infos:
            fname = info.filename
            if fname.endswith("/"):
                continue

            # Guard against OOXML ZIP bombs BEFORE decompressing
            ratio = (info.file_size / max(1, info.compress_size)) if info.compress_size else 0.0
            if info.file_size >= _ZIP_BOMB_MIN_UNCOMPRESSED or (
                info.file_size > _MAX_SAFE_MEMBER_BYTES and ratio >= _ZIP_BOMB_RATIO
            ):
                zip_bombs.append(
                    {
                        "member": fname,
                        "compressed_bytes": info.compress_size,
                        "uncompressed_bytes": info.file_size,
                        "compression_ratio": round(ratio, 1),
                    }
                )
                continue

            if info.file_size > _MAX_SAFE_MEMBER_BYTES:
                continue

            fl = fname.lower()
            # 1. Media / EMF / WMF inventory
            if "/media/" in fl or fl.endswith((".emf", ".wmf")):
                raw = zf.read(fname)
                media_files.append(
                    {
                        "member": fname,
                        "extension": "." + fl.rsplit(".", 1)[-1] if "." in fl else "",
                        "size_bytes": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                    }
                )

            # 2. Embedded OLE objects (`xl/embeddings/oleObject*.bin`, `word/embeddings/*`)
            elif "/embeddings/" in fl and fl.endswith(".bin"):
                raw = zf.read(fname)
                if olefile.isOleFile(io.BytesIO(raw)):
                    ole = olefile.OleFileIO(io.BytesIO(raw))
                    try:
                        if ole.exists(["\x01Ole10Native"]):
                            nat = ole.openstream(["\x01Ole10Native"]).read()
                            pkg = _parse_ole10native_stream(nat)
                            if pkg:
                                pkg["member"] = fname
                                ole_packages.append(pkg)
                                for u in pkg["extracted_urls"]:
                                    if u not in all_urls:
                                        all_urls.append(u)
                    finally:
                        ole.close()

            # 3. External relationships (`*.rels` with `TargetMode="External"`)
            elif fl.endswith(".rels"):
                txt = zf.read(fname).decode("utf-8", errors="ignore")
                for m in re.finditer(
                    r'<Relationship\b[^>]*Target="([^"]+)"[^>]*TargetMode="External"',
                    txt,
                    re.IGNORECASE,
                ):
                    tgt = m.group(1).strip()
                    external_rels.append({"rels_file": fname, "target": tgt})
                    if tgt.lower().startswith(("http://", "https://")) and tgt not in all_urls:
                        all_urls.append(tgt)

            # 4. Embedded `vbaProject.bin` -> delegate to deep OLE2 VBA analyzer
            elif fl.endswith("vbaproject.bin") and vba_deep_meta is None:
                from app.services.analyzers.ole_vba import analyze_ole2_vba

                raw = zf.read(fname)
                v_meta, v_inds, v_iocs = analyze_ole2_vba(raw, fname)
                if v_meta:
                    vba_deep_meta = v_meta
                    indicators.extend(v_inds)
                    for u in v_iocs.get("urls", []):
                        if u not in all_urls:
                            all_urls.append(u)
    finally:
        zf.close()

    if zip_bombs:
        zb = zip_bombs[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "OOXML Anti-Sandbox ZIP Bomb Detected",
                "description": (
                    f"Member '{zb['member']}' inflates from {zb['compressed_bytes']:,} bytes to "
                    f"{zb['uncompressed_bytes']:,} bytes (ratio {zb['compression_ratio']}x) to crash scanners."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497",
                "score_weight": 35,
                "source": "static",
            }
        )

    if ole_packages:
        labels = ", ".join(f"{p['label']} ({p['payload_kind']})" for p in ole_packages[:4])
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Embedded OLE10Native Dropper Package(s) in OOXML",
                "description": f"Found {len(ole_packages)} Ole10Native embedded package(s): {labels}.",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1204.002",
                "score_weight": 40,
                "source": "static",
            }
        )

    if all_urls:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Embedded Payload Download URL Extracted from OOXML",
                "description": f"Statically decoded download URL(s): {', '.join(all_urls[:4])}.",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 35,
                "source": "static",
            }
        )

    if external_rels:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "OOXML External Relationship Target",
                "description": f"Document references {len(external_rels)} external relationship target(s).",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1221",
                "score_weight": 25,
                "source": "static",
            }
        )

    domains: list[str] = []
    for u in all_urls:
        h = (urlparse(u).hostname or "").lower()
        if h and h not in domains:
            domains.append(h)

    meta: dict[str, Any] = {
        "filename": filename,
        "member_count": len(names),
        "document_properties": doc_props,
        "zip_bomb_entries": zip_bombs,
        "ole_packages": ole_packages,
        "media_files": media_files,
        "emf_files": [m for m in media_files if m["extension"] == ".emf"],
        "external_relationships": external_rels,
        "extracted_urls": all_urls,
    }
    if vba_deep_meta is not None:
        meta["vba_project_deep"] = {
            "stream_count": vba_deep_meta.get("stream_count"),
            "autoexec_events": vba_deep_meta.get("autoexec_events", []),
            "urls": vba_deep_meta.get("urls", []),
            "dropped_files": vba_deep_meta.get("dropped_files", []),
        }

    return meta, indicators, {"urls": all_urls, "domains": domains, "ips": []}
