r"""KacaBox Phishing Email (`.eml`) Deep Parser & LNK/PDF Attachment Chain Analyzer.

Purely static RFC-5322 email parsing + safe archive unpacking (NEVER executes attachments):
1. Parses `From`, `Return-Path`, `Subject`, `Authentication-Results`, and `Received` hop chain
   (identifying both last relay and initial originating mail server).
2. Extracts archive passwords advertised in email HTML/text bodies (`Archive password: ...`),
   safely unpacks ZIP attachments, and inspects embedded `.lnk` and `.pdf` files.
3. Deobfuscates PowerShell payloads embedded inside `.lnk` shortcuts:
   - `[System.Uri]::UnescapeDataString(...)` URLs & domains
   - `-join('Basic ...')` Base64 Basic Auth credentials (`user:pass`)
   - Registry lookups (`gp HKLM:\...` / `Get-ItemProperty`) -> normalized registry key paths
4. Extracts PDF text (`pdftotext`) and Document Code identifiers (`XX-XXX-XXX`).
"""

from __future__ import annotations

import base64
import email
import re
import subprocess
import tempfile
from email import policy
from email.utils import parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

DOC_CODE_RE = re.compile(r"\bDocument\s+Code[:\s]+([A-Z0-9]{2,5}-[A-Z0-9]{2,6}-[A-Z0-9]{2,6})\b", re.IGNORECASE)
PWD_HINT_RE = re.compile(r"(?:archive\s+)?password\s*[:=]\s*([A-Za-z0-9!@#$%^&*._-]{4,32})", re.IGNORECASE)
UNESCAPE_RE = re.compile(r"UnescapeDataString\(\s*['\"]([^'\"]+)['\"]\s*\)", re.IGNORECASE)
BASIC_JOIN_RE = re.compile(r"-join\s*\(\s*([^)]*Basic[^)]*)\)", re.IGNORECASE)
GP_REG_RE = re.compile(
    r"\(\s*(?:gp|Get-ItemProperty)\s+([A-Za-z]+:\\[^\s)'\"]+)\s*\)\.([A-Za-z0-9_]+)",
    re.IGNORECASE,
)


def _decode_lnk_powershell_payload(lnk_bytes: bytes) -> dict[str, Any]:
    """Extract and deobfuscate PowerShell command embedded in a Windows .lnk shortcut."""
    out: dict[str, Any] = {}
    # Extract UTF-16LE & ASCII printable runs and join the PowerShell command line
    try:
        from app.services.quickscan import _parse_lnk

        lnk_meta, _ = _parse_lnk(lnk_bytes)
        lnk_obj = lnk_meta.get("lnk") if isinstance(lnk_meta.get("lnk"), dict) else lnk_meta
        joined = "".join(lnk_obj.get("extracted_strings") or [])
    except Exception:
        joined = ""
    if not joined or "UnescapeDataString" not in joined:
        asc = "".join(m.group(0).decode("ascii", "ignore") for m in re.finditer(rb"[ -~]{4,}", lnk_bytes))
        u16 = "".join(re.findall(r"[ -~]{4,}", lnk_bytes.decode("utf-16-le", "ignore")))
        joined = joined + "\n" + asc + "\n" + u16

    # 1) Decode [System.Uri]::UnescapeDataString(...) URLs
    decoded_urls: list[str] = []
    for enc in UNESCAPE_RE.findall(joined):
        dec = unquote(enc)
        if dec not in decoded_urls:
            decoded_urls.append(dec)

    post_c2_url: str | None = None
    second_stage_url: str | None = None
    second_stage_domain: str | None = None
    if decoded_urls:
        post_c2_url = decoded_urls[0]
        if len(decoded_urls) >= 2:
            second_stage_url = decoded_urls[1]
            second_stage_domain = urlparse(second_stage_url).hostname

    # 2) Decode -join('Basic ...') Base64 Basic Auth credentials
    basic_creds: list[str] = []
    for jm in BASIC_JOIN_RE.findall(joined):
        chunks = re.findall(r"['\"]([^'\"]*)['\"]", jm)
        combined = "".join(chunks).strip()
        if combined.lower().startswith("basic "):
            b64_part = combined[6:].strip()
            try:
                cred = base64.b64decode(b64_part).decode("utf-8", errors="ignore")
                if ":" in cred and cred not in basic_creds:
                    basic_creds.append(cred)
            except Exception:
                pass

    # 3) Extract registry lookup (`(gp HKLM:\SOFTWARE\Microsoft\Cryptography).MachineGuid`)
    reg_keys: list[str] = []
    for hive_path, prop in GP_REG_RE.findall(joined):
        norm = hive_path.replace(":\\", "\\").rstrip("\\") + "\\" + prop
        if norm not in reg_keys:
            reg_keys.append(norm)

    if decoded_urls or basic_creds or reg_keys:
        out = {
            "decoded_urls": decoded_urls,
            "post_c2_url": post_c2_url,
            "second_stage_url": second_stage_url,
            "second_stage_domain": second_stage_domain,
            "basic_auth_credentials": basic_creds,
            "registry_keys_queried": reg_keys,
        }
    return out


def _extract_pdf_document_code(pdf_bytes: bytes) -> str | None:
    """Extract Document Code from PDF via `pdftotext`."""
    try:
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=True) as tf:
            tf.write(pdf_bytes)
            tf.flush()
            res = subprocess.run(["pdftotext", tf.name, "-"], capture_output=True, text=True, timeout=10)
            if res.returncode == 0 and res.stdout:
                m = DOC_CODE_RE.search(res.stdout)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return None


def analyze_eml_phishing(data: bytes, filename: str = "message.eml") -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze RFC-5322 `.eml` phishing emails and their nested ZIP/LNK/PDF attachment chains."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    try:
        msg = email.message_from_bytes(data, policy=policy.default)
    except Exception:
        return None, indicators, iocs

    from_hdr = str(msg.get("From", "") or "")
    _, sender_email = parseaddr(from_hdr)
    subject = str(msg.get("Subject", "") or "")
    if not sender_email and not subject:
        return None, indicators, iocs

    # Parse Received headers (bottom-most = initial originating server!)
    received_headers = [r.replace("\r", " ").replace("\n", " ") for r in (msg.get_all("Received") or [])]
    received_servers: list[str] = []
    for rh in received_headers:
        m_from = re.search(r"\bfrom\s+([A-Za-z0-9._-]+\.[A-Za-z]{2,})\b", rh, re.IGNORECASE)
        if m_from:
            received_servers.append(m_from.group(1))
    initial_originating_server = received_servers[-1] if received_servers else None

    # Extract body text & password hints
    body_text_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    attachment_blobs: list[tuple[str, bytes]] = []
    for part in msg.walk():
        fn = part.get_filename()
        ct = part.get_content_type()
        payload = part.get_payload(decode=True)
        if fn and payload:
            attachments.append({"filename": fn, "content_type": ct, "size": len(payload)})
            attachment_blobs.append((fn, payload))
        elif ct in ("text/plain", "text/html") and payload:
            txt = payload.decode("utf-8", errors="replace")
            if ct == "text/html":
                txt = re.sub(r"<[^>]+>", " ", txt)
                txt = txt.replace("&nbsp;", " ").replace("&amp;", "&")
            body_text_parts.append(re.sub(r"\s+", " ", txt))

    body_text = "\n".join(body_text_parts)
    pwd_matches = PWD_HINT_RE.findall(body_text)
    archive_password = pwd_matches[0] if pwd_matches else None

    # Unpack ZIP attachments safely via 7z and inspect embedded LNK & PDF artifacts
    lnk_analysis: dict[str, Any] = {}
    pdf_document_code: str | None = None
    unpacked_attachment_files: list[str] = []

    for att_name, att_bytes in attachment_blobs:
        if att_name.lower().endswith(".zip") or att_bytes.startswith(b"PK\x03\x04"):
            with tempfile.TemporaryDirectory(prefix="kacabox_eml_") as td:
                td_p = Path(td)
                zp = td_p / "att.zip"
                zp.write_bytes(att_bytes)
                out_dir = td_p / "out"
                out_dir.mkdir(exist_ok=True)
                cmd = ["7z", "x", "-y", f"-o{out_dir}"]
                if archive_password:
                    cmd.append(f"-p{archive_password}")
                cmd.append(str(zp))
                try:
                    subprocess.run(cmd, capture_output=True, timeout=15)
                except Exception:
                    continue
                for child in sorted(out_dir.rglob("*")):
                    if not child.is_file():
                        continue
                    unpacked_attachment_files.append(child.name)
                    cbytes = child.read_bytes()
                    if child.name.lower().endswith(".lnk") or cbytes.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
                        lnk_analysis = _decode_lnk_powershell_payload(cbytes)
                    elif child.name.lower().endswith(".pdf") or cbytes.startswith(b"%PDF-"):
                        code = _extract_pdf_document_code(cbytes)
                        if code:
                            pdf_document_code = code

    for u in lnk_analysis.get("decoded_urls") or []:
        if u not in iocs["urls"]:
            iocs["urls"].append(u)
        host = urlparse(u).hostname
        if host and host not in iocs["domains"]:
            iocs["domains"].append(host)

    result = {
        "sender_email": sender_email,
        "from_header": from_hdr,
        "subject": subject,
        "received_servers": received_servers,
        "initial_originating_server": initial_originating_server,
        "attachments": attachments,
        "primary_attachment_filename": attachments[0]["filename"] if attachments else None,
        "archive_password_hint": archive_password,
        "unpacked_attachment_files": unpacked_attachment_files,
        "pdf_document_code": pdf_document_code,
        "lnk_powershell_analysis": lnk_analysis,
    }

    if lnk_analysis or (archive_password and attachments):
        indicators.append(
            {
                "severity": "malicious" if lnk_analysis else "suspicious",
                "category": "Initial Access / Execution",
                "title": "Phishing Email with Password-Protected Archive & Malicious LNK Chain",
                "description": (
                    f"Sender={sender_email}, attachment={result['primary_attachment_filename']}, "
                    f"C2={lnk_analysis.get('post_c2_url')}, stage2_domain={lnk_analysis.get('second_stage_domain')}."
                ),
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1566.001",
                "score_weight": 90 if lnk_analysis else 45,
                "source": "static",
                "evidence": {
                    "sender_email": sender_email,
                    "initial_originating_server": initial_originating_server,
                    "post_c2_url": lnk_analysis.get("post_c2_url"),
                    "second_stage_domain": lnk_analysis.get("second_stage_domain"),
                    "basic_auth_credentials": lnk_analysis.get("basic_auth_credentials"),
                },
            }
        )

    return result, indicators, iocs
