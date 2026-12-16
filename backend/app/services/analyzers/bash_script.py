"""KacaBox Static Linux Bash / POSIX Shell Script Analyzer.

Purely static analysis (NEVER executes shell scripts on the host OS):
1. Detects `.sh`/`.bash` scripts and extensionless `#!/bin/bash` / `#!/bin/sh` scripts.
2. Parses `export VAR=...` environment variables (including `${VAR:-"default"}` defaults)
   and resolves `exec >"${VAR}"` / `exec 2>"${VAR}"` log redirection paths.
3. Detects fileless download-and-execute payloads (`python -c '...urllib...exec(...)'`,
   `curl ... | sh`, `wget ... | bash`, `base64 -d | sh`, `/dev/tcp/` reverse shells,
   and `exec /bin/bash -c "..."` wrapper payloads such as Hadoop YARN RCE containers).
4. Extracts copy/recon commands (`cp`, `ls -l`, `find`), C2 URLs, domains, and IPs.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse


_URL_RE = re.compile(r"https?://[^\s'\"<>\\`)]{5,240}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_FILELESS_RE = re.compile(
    r"(?i)(?:python[23]?\s+-c\s+|curl\s+[^|\n]+\|\s*(?:ba)?sh|wget\s+[^|\n]+\|\s*(?:ba)?sh|"
    r"base64\s+-d\s*\|\s*(?:ba)?sh|/dev/tcp/|perl\s+-e\s+|php\s+-r\s+|nc\s+-e\s+)"
)


def is_bash_script_content(data: bytes) -> bool:
    """Detect Bash / POSIX shell scripts even when extensionless."""
    if not data or len(data) > 5 * 1024 * 1024:
        return False
    first_line = data[:128].splitlines()[0].strip() if data[:128].splitlines() else b""
    if first_line.startswith(b"#!") and any(sh in first_line for sh in (b"/sh", b"/bash", b"/dash", b"/zsh", b"env bash", b"env sh")):
        return True
    sample = data[:8192]
    if b"export " in sample and (b"exec /bin/bash" in sample or b"set -o pipefail" in sample or b"#!/bin/" in sample):
        return True
    return False


def _clean_export_value(raw_val: str) -> str:
    val = raw_val.strip()
    # Unwrap `${VAR:-"default"}` or `${VAR:-default}`
    m_def = re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]+)\}", val)
    if m_def:
        val = m_def.group(1).strip()
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        val = val[1:-1]
    return val


def _resolve_shell_vars(text: str, env: dict[str, str]) -> str:
    def _sub(m: re.Match[str]) -> str:
        k = m.group(1) or m.group(2)
        return env.get(k, m.group(0))

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _sub, text)


def _is_valid_remote_ip(ip_s: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_s)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def analyze_bash_script(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze Bash/POSIX shell scripts for exports, redirections, fileless RCE & IOCs."""
    if not data or len(data) > 5 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}

    text = data.decode("utf-8", errors="ignore")
    lines = text.splitlines()
    if not lines:
        return None, [], {"urls": [], "domains": [], "ips": []}

    shebang = lines[0].strip() if lines[0].startswith("#!") else ""
    exports: dict[str, str] = {}
    stdout_logs: list[str] = []
    stderr_logs: list[str] = []
    copy_cmds: list[str] = []
    dir_list_cmds: list[str] = []
    exec_lines: list[str] = []
    fileless_lines: list[str] = []
    decoded_b64_cmds: list[str] = []
    urls: list[str] = []
    domains: list[str] = []
    ips: list[str] = []

    def _add(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    for raw_ln in lines:
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue

        # 1. `export KEY=VAL`
        m_exp = re.match(r"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.+)$", ln)
        if m_exp:
            k, v = m_exp.group(1), _clean_export_value(m_exp.group(2))
            exports[k] = _resolve_shell_vars(v, exports)
            continue

        # 2. `exec >"..."` / `exec 2>"..."`
        m_out = re.match(r'^exec\s+1?>\s*["\']?([^"\'\s]+)["\']?$', ln)
        if m_out:
            _add(stdout_logs, _resolve_shell_vars(m_out.group(1), exports))
            continue
        m_err = re.match(r'^exec\s+2>\s*["\']?([^"\'\s]+)["\']?$', ln)
        if m_err:
            _add(stderr_logs, _resolve_shell_vars(m_err.group(1), exports))
            continue

        # 3. Copy & directory-listing commands
        if re.match(r"^cp\s+", ln):
            _add(copy_cmds, "cp")
        m_ls = re.match(r"^(ls(?:\s+-[A-Za-z]+)*)\b", ln)
        if m_ls:
            _add(dir_list_cmds, m_ls.group(1))

        # 4. `exec /bin/bash -c "..."` wrapper or direct fileless command
        m_bash_c = re.match(r'^exec\s+(?:/bin/)?(?:ba)?sh\s+-c\s+"(.+)"\s*$', ln)
        if m_bash_c:
            inner = m_bash_c.group(1).strip()
            # Strip trailing shell redirections like `1>... 2>...`
            inner_clean = re.sub(r"\s+[12]?>+.*$", "", inner).strip()
            _add(exec_lines, inner_clean)
            if _FILELESS_RE.search(inner_clean):
                _add(fileless_lines, inner_clean)
        elif _FILELESS_RE.search(ln):
            ln_clean = re.sub(r"\s+[12]?>+.*$", "", ln).strip()
            _add(exec_lines, ln_clean)
            _add(fileless_lines, ln_clean)

    # 4b. Decode `echo <base64> | base64 -d` / `base64 --decode` inline payloads
    for m_b64 in re.finditer(
        r"""(?i)\becho\s+(?:-[neE]+\s+)?['"]?([A-Za-z0-9+/=]{16,})['"]?\s*\|\s*base64\s+(?:-d|--decode)""",
        text,
    ):
        blob = m_b64.group(1)
        pad = (-len(blob)) % 4
        try:
            dec = base64.b64decode(blob + "=" * pad).decode("utf-8", errors="ignore").strip()
            if dec and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in dec):
                _add(decoded_b64_cmds, dec)
        except Exception:
            pass

    # 5. Extract URLs, domains, and remote IPs (across raw script + decoded base64 commands)
    search_blob = text + "\n" + "\n".join(decoded_b64_cmds)
    for u in _URL_RE.findall(search_blob):
        _add(urls, u)
        host = (urlparse(u).hostname or "").strip()
        if _IPV4_RE.fullmatch(host) and _is_valid_remote_ip(host):
            _add(ips, host)
        elif host and "." in host:
            _add(domains, host.lower())

    for ip in _IPV4_RE.findall("\n".join(exec_lines + fileless_lines + decoded_b64_cmds)):
        if _is_valid_remote_ip(ip):
            _add(ips, ip)

    has_signal = any([fileless_lines, decoded_b64_cmds, exec_lines, urls, exports, shebang])
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "filename": filename,
        "shebang": shebang,
        "export_count": len(exports),
        "exports": exports,
        "stdout_log_paths": stdout_logs,
        "stderr_log_paths": stderr_logs,
        "copy_commands": copy_cmds,
        "directory_listing_commands": dir_list_cmds,
        "executed_payload_lines": exec_lines,
        "fileless_exec_lines": fileless_lines,
        "decoded_base64_commands": decoded_b64_cmds,
        "urls": urls,
        "domains": domains,
        "ips": ips,
    }

    indicators: list[dict[str, Any]] = []
    if fileless_lines:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Fileless Remote Download & In-Memory Execution in Shell Script",
                "description": f"Executes remote payload in memory: {fileless_lines[0][:160]}",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.004",
                "score_weight": 85,
                "source": "static",
            }
        )
    if any(k in exports for k in ("HADOOP_YARN_HOME", "NM_HTTP_PORT", "CONTAINER_ID")):
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Initial Access",
                "title": "Apache Hadoop YARN Container Launch Script Context",
                "description": (
                    f"Container script sets NM_HTTP_PORT={exports.get('NM_HTTP_PORT', 'N/A')}, "
                    f"CONTAINER_ID={exports.get('CONTAINER_ID', 'N/A')}."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1190",
                "score_weight": 20,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": urls, "domains": domains, "ips": ips}
