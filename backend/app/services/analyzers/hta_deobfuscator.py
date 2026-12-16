"""KacaBox Pure-Python Static HTA / JScript Deobfuscator & ActiveX Command Analyzer.

Purely static analysis (NEVER executes JScript/HTA on the host OS):
1. Extracts `<script>` blocks from `.hta` and extensionless HTML/HTA droppers.
2. Detects monoalphabetic / ROT13 / custom-alphabet substitution ciphers defined via
   paired character arrays (e.g. `alph` -> `ranalph` `.split("")`) and decoder functions.
3. Statically propagates JScript string variables, unescapes string literals, evaluates
   `+` concatenations and decoder calls in source order.
4. Resolves `new ActiveXObject(...)` ProgIDs and `.Run(...)`/`.Exec(...)` command lines,
   identifying LOLBins (`certutil.exe`, `InstallUtil.exe`, `%comspec%`, `mshta.exe`,
   `powershell.exe`), dropped file paths, and reconstructed C2 download URLs/IPs.
"""

from __future__ import annotations

import re
from typing import Any


_SCRIPT_BLOCK_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
_LOLBINS = (
    "certutil",
    "installutil",
    "mshta",
    "powershell",
    "regsvr32",
    "rundll32",
    "bitsadmin",
    "wscript",
    "cscript",
    "msiexec",
    "regasm",
    "regsvcs",
    "%comspec%",
    "cmd.exe",
)


def is_hta_script_content(data: bytes) -> bool:
    """Detect HTA / HTML-wrapped JScript droppers even without `.hta` extension."""
    if not data or len(data) > 5 * 1024 * 1024:
        return False
    low = data[:65536].lower()
    if b"<script" not in low:
        return False
    return any(tok in low for tok in (b"activexobject", b"wscript", b"hta:application", b"createobject"))


def _strip_js_line_comments(code: str) -> str:
    """Remove `//` comments outside single/double-quoted JS string literals."""
    out_lines: list[str] = []
    for line in code.splitlines():
        in_s = False
        in_d = False
        esc = False
        cut = len(line)
        for i, ch in enumerate(line):
            if esc:
                esc = False
                continue
            if ch == "\\" and (in_s or in_d):
                esc = True
                continue
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif ch == "/" and not in_s and not in_d and i + 1 < len(line) and line[i + 1] == "/":
                cut = i
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _unescape_js_string(raw: str) -> str:
    """Unescape standard JS string escape sequences."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt in ("\\", '"', "'"):
                out.append(nxt)
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _split_top_level_plus(expr: str) -> list[str]:
    """Split a JS string concatenation expression on `+` outside quotes/parentheses."""
    parts: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    esc = False
    depth = 0
    for ch in expr:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\" and (in_s or in_d):
            buf.append(ch)
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
        elif not in_s and not in_d:
            if ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "+" and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _detect_substitution_cipher(code: str) -> tuple[str | None, dict[str, str]]:
    """Detect monoalphabetic / ROT13 substitution tables & decoder function name."""
    # Find 26- or 52-char alphabet arrays assigned via `"..."` or `"...".split("")`
    alph_vars: list[tuple[str, str]] = []
    for m in re.finditer(
        r"""\b(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']([A-Za-z]{26,52})["'](?:\s*\.split\(\s*["']{2}\s*\))?""",
        code,
    ):
        alph_vars.append((m.group(1), m.group(2)))

    trans_map: dict[str, str] = {}
    if len(alph_vars) >= 2:
        src_name, src_alph = alph_vars[0]
        dst_name, dst_alph = alph_vars[1]
        if len(src_alph) == len(dst_alph):
            for a, b in zip(src_alph, dst_alph):
                trans_map[a] = b

    # Identify decoder function name (`var scram = function(...)` or `function scram(...)`)
    fn_name: str | None = None
    m_fn = re.search(
        r"""\b(?:var\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*function|function\s+([A-Za-z_][A-Za-z0-9_]*))\s*\(""",
        code,
    )
    if m_fn:
        fn_name = m_fn.group(1) or m_fn.group(2)

    return fn_name, trans_map


def _apply_trans(text: str, trans_map: dict[str, str]) -> str:
    return "".join(trans_map.get(ch, ch) for ch in text)


def _eval_js_expr(
    expr: str,
    env: dict[str, str],
    decoder_fn: str | None,
    trans_map: dict[str, str],
) -> str | None:
    expr = expr.strip().rstrip(";").strip()
    if not expr:
        return None
    parts = _split_top_level_plus(expr)
    if len(parts) > 1:
        pieces: list[str] = []
        for p in parts:
            v = _eval_js_expr(p, env, decoder_fn, trans_map)
            if v is None:
                return None
            pieces.append(v)
        return "".join(pieces)

    p = parts[0]
    if (p.startswith('"') and p.endswith('"')) or (p.startswith("'") and p.endswith("'")):
        return _unescape_js_string(p[1:-1])
    if p in env:
        return env[p]
    if decoder_fn and trans_map:
        m_call = re.fullmatch(rf"{re.escape(decoder_fn)}\s*\((.+)\)", p)
        if m_call:
            inner = _eval_js_expr(m_call.group(1), env, decoder_fn, trans_map)
            if inner is not None:
                return _apply_trans(inner, trans_map)
    return None


def analyze_hta_script(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically deobfuscate HTA / HTML-embedded JScript droppers and ActiveX commands."""
    if not is_hta_script_content(data):
        return None, [], {"urls": [], "domains": [], "ips": []}

    raw_text = data.decode("utf-8", errors="ignore")
    blocks = _SCRIPT_BLOCK_RE.findall(raw_text)
    if not blocks:
        return None, [], {"urls": [], "domains": [], "ips": []}

    code = "\n".join(_strip_js_line_comments(b) for b in blocks)
    decoder_fn, trans_map = _detect_substitution_cipher(code)

    env: dict[str, str] = {}
    resolved_vars: dict[str, str] = {}
    resolved_vars_trimmed: dict[str, str] = {}
    activex_objects: list[str] = []
    executed_commands: list[str] = []
    executed_commands_compact: list[str] = []

    # Skip function body lines when scanning top-level variable assignments
    in_fn_depth = 0
    for raw_line in code.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if re.search(r"\bfunction\s*[A-Za-z0-9_]*\s*\([^)]*\)\s*\{", line):
            in_fn_depth += line.count("{") - line.count("}")
            continue
        if in_fn_depth > 0:
            in_fn_depth += line.count("{") - line.count("}")
            continue

        # 1. `new ActiveXObject(expr)`
        m_ax = re.search(r"new\s+ActiveXObject\s*\(([^)]+)\)", line, re.IGNORECASE)
        if m_ax:
            ax_val = _eval_js_expr(m_ax.group(1), env, decoder_fn, trans_map)
            if ax_val and ax_val not in activex_objects:
                activex_objects.append(ax_val)

        # 2. `.Run(expr, ...)` / `.Exec(expr)` / `.ShellExecute(expr)`
        m_run = re.search(r"\.(?:Run|Exec|ShellExecute)\s*\(([^,)]+)", line, re.IGNORECASE)
        if m_run:
            cmd_val = _eval_js_expr(m_run.group(1), env, decoder_fn, trans_map)
            if cmd_val:
                executed_commands.append(cmd_val)
                compact = re.sub(r"&&\s+", "&&", cmd_val)
                compact = re.sub(r"\s+!([A-Za-z0-9_]+)!", r"!\1!", compact).strip()
                executed_commands_compact.append(compact)

        # 3. Variable assignment (`var x = expr;` or `x = expr;`)
        m_asg = re.match(r"^(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?);?$", line)
        if m_asg and "new ActiveXObject" not in line and not re.search(r"\.(?:Run|Exec|split)\s*\(", line):
            vname, rhs = m_asg.group(1), m_asg.group(2)
            val = _eval_js_expr(rhs, env, decoder_fn, trans_map)
            if val is not None:
                env[vname] = val
                if vname != "sample":
                    resolved_vars[vname] = val
                    compact_v = re.sub(r"&&\s+", "&&", val)
                    compact_v = re.sub(r"\s+!([A-Za-z0-9_]+)!", r"!\1!", compact_v).strip()
                    resolved_vars_trimmed[vname] = compact_v

    all_text = "\n".join(list(resolved_vars.values()) + executed_commands)
    lolbins = sorted({lb for lb in _LOLBINS if lb in all_text.lower()})
    win_paths = sorted(set(re.findall(r"[A-Za-z]:\\[^\s\"'<>]+", all_text)))

    # Reconstruct URLs (including cmd env-var tricks like `set t=http://&&... !t!192.168.x.x:8080/file.txt`)
    urls: list[str] = []
    ips: list[str] = []
    for u in re.findall(r"https?://[^\s\"'<>]+", all_text, re.IGNORECASE):
        if len(u) > 10 and u not in urls:
            urls.append(u)
    for m_ip_path in re.finditer(r"(\b(?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(/[^\s\"'<>]+)?", all_text):
        ip = m_ip_path.group(1)
        if ip not in ips:
            ips.append(ip)
        if m_ip_path.group(3):
            proto = "https://" if "https://" in all_text.lower() else "http://"
            port_part = f":{m_ip_path.group(2)}" if m_ip_path.group(2) else ""
            rec_url = f"{proto}{ip}{port_part}{m_ip_path.group(3)}"
            if rec_url not in urls:
                urls.append(rec_url)

    has_signal = any([activex_objects, executed_commands, bool(trans_map and resolved_vars)])
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    cipher_type = "none"
    if trans_map:
        cipher_type = "ROT13" if trans_map.get("A") == "N" and trans_map.get("a") == "n" else "Monoalphabetic Substitution"

    meta: dict[str, Any] = {
        "filename": filename,
        "script_block_count": len(blocks),
        "cipher_type": cipher_type,
        "decoder_function": decoder_fn,
        "activex_objects": activex_objects,
        "resolved_variables": resolved_vars,
        "resolved_variables_clean": resolved_vars_trimmed,
        "executed_commands": executed_commands,
        "executed_commands_clean": executed_commands_compact,
        "lolbins": lolbins,
        "dropped_paths": win_paths,
        "reconstructed_urls": urls,
        "ips": ips,
    }

    indicators: list[dict[str, Any]] = []
    if trans_map:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"HTA Obfuscated JScript ({cipher_type} Cipher)",
                "description": f"Decoded {len(resolved_vars)} obfuscated string variable(s) via `{decoder_fn}`.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 30,
                "source": "static",
            }
        )
    if activex_objects or executed_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "HTA ActiveXObject Staged LOLBin Execution",
                "description": (
                    f"Instantiates {', '.join(activex_objects) or 'ActiveXObject'} and executes "
                    f"{len(executed_commands)} command(s) using LOLBins {lolbins}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1218.005",
                "score_weight": 70,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": urls, "domains": [], "ips": ips}
