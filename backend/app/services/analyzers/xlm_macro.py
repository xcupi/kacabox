"""KacaBox Excel 4.0 XLM Macro & BIFF8 Sheet/Decryption Analyzer.

Automatically decrypts Excel documents using standard default password ('VelvetSweatshop'),
parses BIFF8 BOUNDSHEET records (visible, hidden, very_hidden sheet names), runs
XLMMacroDeobfuscator to recover deobfuscated formulas, and extracts anti-analysis checks
(GET.WORKSPACE, reg.exe / VBAWarnings), C2 URLs, payload filenames, execution binaries,
and malware family classification.
"""

import io
import re
import struct
import tempfile
from pathlib import Path
from typing import Any

URL_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{5,256}")
DEFAULT_EXCEL_PASSWORDS = ["VelvetSweatshop"]


def _decrypt_excel_if_needed(data: bytes) -> tuple[bytes, str | None]:
    """Attempt automatic decryption of encrypted OLE2 Excel workbooks using known default passwords."""
    try:
        import msoffcrypto

        office = msoffcrypto.OfficeFile(io.BytesIO(data))
        if not office.is_encrypted():
            return data, None
        for pwd in DEFAULT_EXCEL_PASSWORDS:
            try:
                out = io.BytesIO()
                office.load_key(password=pwd)
                office.decrypt(out)
                decrypted = out.getvalue()
                if decrypted:
                    return decrypted, pwd
            except Exception:
                continue
    except Exception:
        pass
    return data, None


def _parse_biff8_sheets(data: bytes) -> list[dict[str, str]]:
    """Extract all Excel sheet names and visibility states from BIFF8 BOUNDSHEET (0x0085) records."""
    sheets: list[dict[str, str]] = []
    try:
        import olefile

        if not olefile.isOleFile(io.BytesIO(data)):
            return sheets
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            wb_stream = None
            for cand in ("Workbook", "Book"):
                if ole.exists(cand):
                    wb_stream = ole.openstream(cand).read()
                    break
            if not wb_stream:
                return sheets

        pos = 0
        length = len(wb_stream)
        vis_map = {0: "visible", 1: "hidden", 2: "very_hidden"}
        while pos + 4 <= length:
            rec_id, rec_len = struct.unpack_from("<HH", wb_stream, pos)
            pos += 4
            if pos + rec_len > length:
                break
            body = wb_stream[pos : pos + rec_len]
            pos += rec_len
            if rec_id == 0x0085 and len(body) >= 8:
                grbit = body[4]
                vis = vis_map.get(grbit & 0x03, "unknown")
                cch = body[6]
                flags = body[7]
                raw_name = body[8:]
                if flags & 0x01:
                    name = raw_name[: cch * 2].decode("utf-16le", errors="ignore")
                else:
                    name = raw_name[:cch].decode("latin-1", errors="ignore")
                sheets.append({"name": name, "visibility": vis})
    except Exception:
        pass
    return sheets


def analyze_xlm_excel(data: bytes, filename: str = "sample.xls") -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Decrypt (if VelvetSweatshop), inspect BIFF8 sheets, and run XLMMacroDeobfuscator."""
    indicators: list[dict[str, Any]] = []
    extra_iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    decrypted_data, decrypt_pwd = _decrypt_excel_if_needed(data)
    sheets = _parse_biff8_sheets(decrypted_data)
    hidden_sheets = [s["name"] for s in sheets if s["visibility"] == "hidden"]
    very_hidden_sheets = [s["name"] for s in sheets if s["visibility"] == "very_hidden"]

    formulas: list[str] = []
    try:
        import io as _io
        import os as _os
        import sys as _sys

        _buf = _io.StringIO()
        _orig_out, _orig_err = _sys.stdout, _sys.stderr
        _saved_fd1 = _os.dup(1)
        _devnull = _os.open(_os.devnull, _os.O_WRONLY)
        try:
            _sys.stdout.flush()
            _os.dup2(_devnull, 1)
            _sys.stdout = _buf
            _sys.stderr = _buf
            from XLMMacroDeobfuscator.deobfuscator import process_file

            _sys.stdout = _buf
            _sys.stderr = _buf
            with tempfile.NamedTemporaryFile(suffix=".xls", delete=True) as tf:
                tf.write(decrypted_data)
                tf.flush()
                res = process_file(
                    file=tf.name,
                    noninteractive=True,
                    noindent=True,
                    output_formula_format="[[CELL-ADDR]], [[INT-FORMULA]]",
                    return_deobfuscated=True,
                    silent=True,
                    quiet=True,
                )
            if isinstance(res, list):
                formulas = [str(x) for x in res]
        finally:
            for _s in (_sys.stdout, _orig_out, _sys.__stdout__):
                try:
                    _s.flush()
                except Exception:
                    pass
            _os.dup2(_saved_fd1, 1)
            _os.close(_saved_fd1)
            _os.close(_devnull)
            _sys.stdout = _orig_out
            _sys.stderr = _orig_err
    except Exception as exc:
        formulas = [f"XLMMacroDeobfuscator error: {exc}"]

    joined = "\n".join(formulas)
    urls = sorted(set(URL_RE.findall(joined)))
    extra_iocs["urls"] = urls[:30]

    # Extract anti-analysis checks, registry values, execution commands, and saved payload filenames
    xlm_functions = sorted(set(re.findall(r"\b(GET\.WORKSPACE|CALL|EXEC|RUN|ALERT|HALT|FORMULA|SET\.VALUE)\b", joined, re.IGNORECASE)))
    reg_values = sorted(set(re.findall(r"/v\s+([A-Za-z0-9_]+)", joined, re.IGNORECASE)))
    sandbox_reg_indicators: list[str] = []
    if "Excel\\Security" in joined and "reg.exe" in joined.lower():
        if "VBAWarnings" not in reg_values:
            reg_values.append("VBAWarnings")
        for m in re.finditer(r'SEARCH\s*\(\s*"+([0-9a-fxA-FX]{2,8})"+', joined):
            if m.group(1) not in sandbox_reg_indicators:
                sandbox_reg_indicators.append(m.group(1))

    exec_bins = sorted(set(re.findall(r"\b(regsvr32\.exe|rundll32\.exe|mshta\.exe|powershell\.exe|cmd\.exe|reg\.exe|msiexec\.exe)\b", joined, re.IGNORECASE)))
    saved_files = sorted(set(re.findall(r"([A-Za-z0-9_.-]+\.(?:ocx|dll|exe|dat|bin|vbs|ps1|tmp|html))", joined, re.IGNORECASE)))

    # Infer environment comparison strings (handling doubled CSV quotes like SEARCH(""Windows"",GET.WORKSPACE(1)))
    env_checks = sorted(set(re.findall(r'SEARCH\s*\(\s*"+([A-Za-z][A-Za-z0-9_-]{2,24})"+', joined, re.IGNORECASE)))

    # Infer downloaded payload type
    payload_type = None
    if "DllRegisterServer" in joined or any("rundll32" in b.lower() or "regsvr32" in b.lower() for b in exec_bins):
        payload_type = "DLL"
    elif any(f.lower().endswith(".exe") and f.lower() not in {"reg.exe", "rundll32.exe", "cmd.exe"} for f in saved_files):
        payload_type = "EXE"

    # Clean URLs (strip accidental concatenated formula calls)
    clean_urls: list[str] = []
    for u in urls:
        clean_u = re.split(r"(?:RUN\(|CALL\(|\"|,)", u)[0]
        if clean_u not in clean_urls:
            clean_urls.append(clean_u)
    urls = clean_urls
    extra_iocs["urls"] = urls[:30]

    # Infer malware family heuristics from XLM behavior
    inferred_family = None
    if "VBAWarnings" in reg_values and payload_type == "DLL" and "DllRegisterServer" in joined:
        inferred_family = "ZLoader"
    elif decrypt_pwd == "VelvetSweatshop" and "CreateDirectoryA" in joined and "URLDownloadToFileA" in joined:
        inferred_family = "Dridex"

    if formulas or hidden_sheets or very_hidden_sheets:
        indicators.append(
            {
                "severity": "malicious" if (urls or exec_bins or "GET.WORKSPACE" in [f.upper() for f in xlm_functions]) else "suspicious",
                "category": "Execution",
                "title": "Excel 4.0 (XLM) Macro Sheet Detected & Deobfuscated",
                "description": (
                    f"Password={decrypt_pwd}, Hidden={len(hidden_sheets)}, VeryHidden={len(very_hidden_sheets)}, "
                    f"URLs={urls[:3]}, Exec={exec_bins}"
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1204.002",
                "score_weight": 65 if (urls or exec_bins) else 35,
                "source": "static",
                "evidence": {
                    "family": inferred_family,
                    "decrypt_password": decrypt_pwd,
                    "hidden_sheets": hidden_sheets,
                    "very_hidden_sheets": very_hidden_sheets,
                    "urls": urls,
                    "exec_bins": exec_bins,
                },
            }
        )

    result = {
        "decryption_password": decrypt_pwd,
        "sheets": sheets,
        "hidden_sheets": hidden_sheets,
        "very_hidden_sheets": very_hidden_sheets,
        "xlm_functions": xlm_functions,
        "registry_values_checked": reg_values,
        "sandbox_registry_indicators": sandbox_reg_indicators,
        "environment_checks": env_checks,
        "payload_type": payload_type,
        "urls": urls,
        "saved_filenames": saved_files,
        "executed_binaries": exec_bins,
        "inferred_family": inferred_family,
        "deobfuscated_formulas": formulas[:200],
    }
    return result, indicators, extra_iocs
