"""KacaBox Static Windows Batch (`.bat` / `.cmd`) Downloader & Dropper Analyzer.

Purely static analysis (NEVER executes batch scripts):
1. Detects console/environment directives (`@echo off`, `setlocal`, `del %~s0` self-deletion)
   and double-extension masquerading (`.pdf.bat`, `.pdf.exe`, etc. — T1036.007).
2. Extracts LOLBin download operations (`bitsadmin /transfer /Priority ...`, `certutil`,
   `curl`, `powershell`, `mshta`) along with download priority, target URLs, and IPs.
3. Extracts `Call :<Subroutine>` targets and detects inline generated helper scripts
   (`VBScript` via `*.vbs`/`cscript`/`CreateObject`, `PowerShell`, `JScript`).
4. Extracts `start ...` payload execution commands and dropped/launched filenames.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse


_URL_RE = re.compile(r"https?://[^\s'\"<>\\`)]{5,240}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|png|txt)\.(?:bat|cmd|exe|scr|vbs|js|ps1|hta)\b",
    re.IGNORECASE,
)


def is_batch_script_content(data: bytes) -> bool:
    """Detect extensionless Windows Batch scripts from canonical directives."""
    if not data or len(data) > 5 * 1024 * 1024:
        return False
    low = data[:8192].lower()
    return b"@echo off" in low or (b"setlocal" in low and (b"bitsadmin" in low or b"call :" in low or b"cscript" in low))


def _is_valid_remote_ip(ip_s: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_s)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def analyze_batch_script(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze Windows Batch (`.bat`/`.cmd`) downloaders and droppers."""
    if not data or len(data) > 5 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}

    text = data.decode("utf-8", errors="ignore")
    lines = text.splitlines()
    if not lines:
        return None, [], {"urls": [], "domains": [], "ips": []}

    def _add(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    echo_suppression = ""
    env_localization = ""
    self_delete = False
    download_tools: list[str] = []
    download_priorities: list[str] = []
    called_subroutines: list[str] = []
    start_commands: list[str] = []
    helper_languages: list[str] = []
    helper_scripts: list[str] = []
    urls: list[str] = []
    domains: list[str] = []
    ips: list[str] = []
    masquerading_names: list[str] = []

    if _DOUBLE_EXT_RE.search(filename):
        _add(masquerading_names, filename)

    for raw_ln in lines:
        ln = raw_ln.strip()
        if not ln or ln.lower().startswith(("rem ", "::")):
            continue
        low = ln.lower()

        # 1. Echo suppression & environment localization
        if not echo_suppression and re.match(r"^@?echo\s+off\b", low):
            echo_suppression = ln.split("&")[0].strip()
        if not env_localization and re.match(r"^setlocal\b", low):
            env_localization = ln.split()[0]

        # 2. Self-deletion (`del %~s0`, `del "%~f0"`, `del %0`)
        if re.search(r"\b(?:del|erase)\b.*(?:%~[a-z]*0|%0)\b", low):
            self_delete = True

        # 3. Download LOLBins & priority
        if "bitsadmin" in low:
            _add(download_tools, "bitsadmin")
            m_pri = re.search(r"(?i)/priority\s+([A-Za-z_]+)", ln)
            if m_pri:
                _add(download_priorities, m_pri.group(1))
        for tool in ("certutil", "curl", "wget", "powershell", "mshta"):
            if re.search(rf"\b{tool}(?:\.exe)?\b", low) and any(
                k in low for k in ("http://", "https://", "urlcache", "download", "invoke-webrequest", "-o ", "-outfile")
            ):
                _add(download_tools, tool)

        # 4. Subroutine calls (`Call :UnZipFile ...`)
        m_call = re.match(r"(?i)^call\s+:([A-Za-z_][A-Za-z0-9_]*)", ln)
        if m_call:
            _add(called_subroutines, m_call.group(1))

        # 5. Payload start commands (`start "" "payload.exe"`)
        if re.match(r"(?i)^start\s+", ln):
            _add(start_commands, ln)

        # 6. Inline helper script generation & language detection
        if ".vbs" in low or "createobject(" in low or "cscript" in low or "wscript" in low:
            _add(helper_languages, "VBScript")
            for m_vbs in re.findall(r"""(?i)([A-Za-z0-9_%\\.:-]+\.vbs)\b""", ln):
                _add(helper_scripts, m_vbs)
        if ".ps1" in low or "expand-archive" in low:
            _add(helper_languages, "PowerShell")
        if ".js" in low and ("cscript" in low or "wscript" in low):
            _add(helper_languages, "JScript")

        # 7. Double-extension filenames referenced in script
        for m_de in re.findall(r"""["']?([A-Za-z0-9_.-]+\.(?:pdf|doc|docx|xls|xlsx|jpg|png)\.(?:exe|bat|cmd|scr|vbs|js|ps1))["']?""", ln, re.IGNORECASE):
            _add(masquerading_names, m_de)

    # 8. URLs, domains, IPs
    for u in _URL_RE.findall(text):
        _add(urls, u)
        host = (urlparse(u).hostname or "").strip()
        if _IPV4_RE.fullmatch(host) and _is_valid_remote_ip(host):
            _add(ips, host)
        elif host and "." in host:
            _add(domains, host.lower())
    for ip in _IPV4_RE.findall(text):
        if _is_valid_remote_ip(ip):
            _add(ips, ip)

    has_signal = any([download_tools, start_commands, called_subroutines, helper_languages, urls, self_delete])
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "filename": filename,
        "echo_suppression": echo_suppression,
        "env_localization": env_localization,
        "self_delete": self_delete,
        "download_tools": download_tools,
        "download_priorities": download_priorities,
        "called_subroutines": called_subroutines,
        "start_commands": start_commands,
        "helper_script_languages": helper_languages,
        "helper_scripts": helper_scripts,
        "masquerading_names": masquerading_names,
        "urls": urls,
        "domains": domains,
        "ips": ips,
    }

    indicators: list[dict[str, Any]] = []
    if download_tools or urls:
        is_bits = "bitsadmin" in download_tools
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Windows Batch LOLBin Payload Downloader" + (" (BITSAdmin)" if is_bits else ""),
                "description": (
                    f"Downloads payload via {', '.join(download_tools) or 'HTTP'} "
                    f"(priority={download_priorities or ['default']}) from {', '.join(urls[:4])}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1197" if is_bits else "T1105",
                "score_weight": 50,
                "source": "static",
            }
        )
    if start_commands or helper_languages:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Batch Dropper Helper Script & Payload Execution",
                "description": (
                    f"Uses {', '.join(helper_languages) or 'batch'} helper ({', '.join(called_subroutines) or 'inline'}) "
                    f"and executes: {', '.join(start_commands[:3])}."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.003",
                "score_weight": 35,
                "source": "static",
            }
        )
    if masquerading_names:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "Double File Extension Masquerading",
                "description": f"Masqueraded filenames detected: {', '.join(masquerading_names[:4])}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1036.007",
                "score_weight": 25,
                "source": "static",
            }
        )
    if self_delete:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Batch Script Self-Deletion (`del %~s0`)",
                "description": "Script deletes itself after launching the downloaded payload.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1070.004",
                "score_weight": 15,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": urls, "domains": domains, "ips": ips}
