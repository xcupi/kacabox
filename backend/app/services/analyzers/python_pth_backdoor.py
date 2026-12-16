"""KacaBox Static Python `.pth` Persistence Dropper & Web-Log Backdoor Analyzer.

Purely static AST analysis (NEVER imports or executes target Python code):
1. Unwraps multi-stage Python droppers & `.pth` startup files:
   - Decodes `exec(base64.b64decode(...))` single-line `.pth` payloads.
   - Extracts embedded Python stages stored inside large string/bytes literals
     (including payloads prefixed by `import base64;exec(base64.b64decode(b"`
     or containing raw null bytes inside `b"\\x00"` replacement expressions).
2. Statically extracts across outer + all embedded stages:
   - Python `site-packages/*.pth` persistence paths
   - Web-log command-polling functions (`check()`, etc.), monitored log file paths,
     regex command extraction patterns (with variable resolution), and web/CSS
     staging output paths (e.g. `bootstrap.min.css`)
   - Signal-hooked self-protection functions (`protect()`, etc.) and hooked signals
     (`SIGTERM`, `SIGINT`, `SIGHUP`, etc.)
   - Anti-forensic license/file deletions (`os.unlink` + `glob.glob`), self-deletion
     (`os.unlink(__file__)`), and timestamp restoration (`os.utime` timestomping)
"""

from __future__ import annotations

import ast
import base64
import posixpath
import re
import warnings
from typing import Any


_B64_CALL_RE = re.compile(
    r"b64decode\(\s*b?['\"]([A-Za-z0-9+/=\s]{40,})['\"]\s*\)",
    re.IGNORECASE,
)

_B64_ONLY_RE = re.compile(rb"^[A-Za-z0-9+/=\s]{80,}$")


def is_python_script_content(data: bytes) -> bool:
    """Detect extensionless Python scripts and `.pth` auto-exec one-liners safely."""
    if not data or len(data) > 4 * 1024 * 1024:
        return False
    # Reject obvious binary headers
    if data[:4] in (b"MZ\x90\x00", b"\x7fELF", b"PK\x03\x04", b"%PDF", b"\xd0\xcf\x11\xe0"):
        return False
    head = data[:1024].decode("utf-8", errors="ignore").lstrip()
    if head.startswith("#!") and "python" in head.splitlines()[0].lower():
        return True
    if re.match(r"^(?:import\s+[A-Za-z_][A-Za-z0-9_.,\s]*|from\s+[A-Za-z_][A-Za-z0-9_.]*\s+import\s+)", head):
        return True
    if "base64.b64decode(" in head and ("exec(" in head or "subprocess.Popen" in head):
        return True
    return False


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_name(node: ast.Call) -> str:
    try:
        return ast.unparse(node.func)
    except Exception:
        return ""


def _sanitize_embedded_python(raw_bytes: bytes) -> str:
    """Clean raw embedded Python stage bytes so `ast.parse` succeeds cleanly."""
    # Escape raw NUL bytes (commonly present from unescaped `\x00` inside raw strings)
    cleaned = raw_bytes.replace(b"\x00", b"\\x00").decode("utf-8", errors="ignore")
    lines = cleaned.splitlines()
    # Strip leading `.pth` wrapper stub line if it opens an unclosed string literal
    while lines and "exec(" in lines[0] and "b64decode(" in lines[0]:
        try:
            ast.parse(lines[0])
            break
        except SyntaxError:
            lines.pop(0)
    # Strip trailing wrapper closing quotes/parens/padding (`=="))`, `"))`, etc.)
    while lines and (not lines[-1].strip() or re.fullmatch(r'[=+\s"\'\)\]]+', lines[-1].strip())):
        lines.pop()
    return "\n".join(lines)


def _try_parse_python(src: str) -> ast.AST | None:
    if not src or not src.strip():
        return None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        try:
            return ast.parse(src)
        except SyntaxError:
            pass
        # Try stripping trailing unmatched lines if a dropper glued wrapper syntax around Python code
        lines = src.splitlines()
        for trim_end in range(1, min(6, len(lines))):
            try:
                return ast.parse("\n".join(lines[:-trim_end]))
            except SyntaxError:
                continue
    return None


def _analyze_text_fallback_stage(
    stage_label: str,
    src: str,
    *,
    pth_paths: list[str],
    css_paths: list[str],
    web_paths: list[str],
    log_paths: list[str],
    regex_patterns: list[dict[str, Any]],
    signal_hooks: list[dict[str, Any]],
    log_monitor_functions: list[dict[str, Any]],
    protection_functions: list[str],
) -> tuple[bool, bool]:
    """Resilient line/block parser for embedded `.pth` Python stages with unescaped multiline strings."""
    self_delete = False
    timestomping = False

    def _add(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    # Track top-level `def <name>(` blocks (0 indentation)
    blocks: list[tuple[str, list[str]]] = []
    cur_name = "<module>"
    cur_lines: list[str] = []
    for ln in src.splitlines():
        m_top = re.match(r"^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", ln)
        if m_top:
            if cur_lines:
                blocks.append((cur_name, cur_lines))
            cur_name = m_top.group(1)
            cur_lines = [ln]
        else:
            cur_lines.append(ln)
    if cur_lines:
        blocks.append((cur_name, cur_lines))

    str_lit_re = re.compile(r"""(?P<q>['"])(?P<val>(?:\\.|(?!(?P=q)).)*)(?P=q)""")
    assign_re = re.compile(r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*r?(?P<q>['"])(?P<val>(?:\\.|(?!(?P=q)).)*)(?P=q)""")

    for fn_name, blines in blocks:
        env: dict[str, str] = {}
        fn_logs: list[str] = []
        fn_regexes: list[str] = []
        fn_signals: list[str] = []
        has_exec = False
        has_restore = False

        for ln in blines:
            m_asg = assign_re.match(ln)
            if m_asg:
                env[m_asg.group(1)] = m_asg.group("val")
            for m_lit in str_lit_re.finditer(ln):
                val = m_lit.group("val")
                if val.startswith("/") and val.endswith(".pth"):
                    _add(pth_paths, val)
                elif val.startswith("/") and val.endswith(".css"):
                    _add(css_paths, val)
                    _add(web_paths, val)
                elif val.startswith(("/var/www/", "/var/appweb/", "/usr/share/nginx/")) and "." in posixpath.basename(val):
                    _add(web_paths, val)
                elif val.startswith("/var/log/") and (val.endswith(".log") or "log" in posixpath.basename(val).lower()):
                    _add(log_paths, val)
                    _add(fn_logs, val)

            m_re = re.search(r"re\.(?:search|findall|match|compile)\(\s*([A-Za-z_][A-Za-z0-9_]*|r?['\"][^'\"]+['\"])", ln)
            if m_re:
                tok = m_re.group(1).strip()
                pat = env.get(tok) if tok in env else tok.lstrip("r").strip("'\"")
                if pat and len(pat) >= 3:
                    _add(fn_regexes, pat)
                    if not any(r["pattern"] == pat and r["function"] == f"{fn_name}()" for r in regex_patterns):
                        regex_patterns.append(
                            {"stage": stage_label, "function": f"{fn_name}()", "call": "re.search", "pattern": pat}
                        )

            m_sig = re.search(r"signal\.signal\(\s*signal\.([A-Z0-9_]+)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)", ln)
            if m_sig:
                sig_name, handler_name = m_sig.group(1), m_sig.group(2)
                _add(fn_signals, sig_name)
                if not any(s["signal"] == sig_name and s["enclosing_function"] == f"{fn_name}()" for s in signal_hooks):
                    signal_hooks.append(
                        {
                            "stage": stage_label,
                            "enclosing_function": f"{fn_name}()",
                            "signal": sig_name,
                            "handler": handler_name,
                        }
                    )

            if any(k in ln for k in ("subprocess.", "os.system(", "os.popen(", "exec(")):
                has_exec = True
            if "os.utime(" in ln:
                timestomping = True
                has_restore = True
            if "os.unlink(__file__)" in ln or "os.remove(__file__)" in ln:
                self_delete = True

        if fn_name != "<module>" and fn_logs and (fn_regexes or has_exec):
            if not any(m["function"] == f"{fn_name}()" for m in log_monitor_functions):
                log_monitor_functions.append(
                    {
                        "stage": stage_label,
                        "function": f"{fn_name}()",
                        "log_paths": fn_logs,
                        "regex_patterns": fn_regexes,
                        "executes_commands": has_exec,
                        "restores_timestamps": has_restore,
                    }
                )
        if fn_name != "<module>" and fn_signals:
            _add(protection_functions, f"{fn_name}()")

    return self_delete, timestomping


def _extract_python_stages(data: bytes) -> list[tuple[str, str, ast.AST | None]]:
    """Return list of `(stage_label, source_text, ast_tree_or_None)` for outer + decoded inner stages."""
    stages: list[tuple[str, str, ast.AST | None]] = []
    seen_hashes: set[int] = set()

    outer_src = data.replace(b"\x00", b"\\x00").decode("utf-8", errors="ignore")
    outer_tree = _try_parse_python(outer_src)
    stages.append(("outer", outer_src, outer_tree))
    seen_hashes.add(hash(outer_src))

    # Queue of source texts to inspect for embedded stages
    queue: list[tuple[str, str, ast.AST | None]] = [("outer", outer_src, outer_tree)]
    depth = 0
    while queue and depth < 5:
        depth += 1
        next_queue: list[tuple[str, str, ast.AST | None]] = []
        for label, src, tree in queue:
            # 1. Check direct `b64decode('...')` patterns in text (works for `.pth` one-liners)
            for idx, m in enumerate(_B64_CALL_RE.finditer(src)):
                blob = re.sub(r"\s+", "", m.group(1))
                pad = (-len(blob)) % 4
                try:
                    decoded_bytes = base64.b64decode(blob + "=" * pad)
                except Exception:
                    continue
                dec_src = _sanitize_embedded_python(decoded_bytes)
                if hash(dec_src) in seen_hashes:
                    continue
                dec_tree = _try_parse_python(dec_src)
                if dec_tree is not None or any(kw in dec_src for kw in ("def ", "import ", "signal.", "/var/log/")):
                    seen_hashes.add(hash(dec_src))
                    st_label = f"{label}.b64_{idx}"
                    stages.append((st_label, dec_src, dec_tree))
                    next_queue.append((st_label, dec_src, dec_tree))

            # 2. Check large embedded string/bytes literals inside the AST (raw Python OR Base64-encoded stages)
            if tree is not None:
                lit_idx = 0
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and len(node.value) >= 80:
                        raw_b = node.value if isinstance(node.value, bytes) else node.value.encode("utf-8", errors="ignore")
                        if any(kw in raw_b for kw in (b"def ", b"import ", b"signal.", b"subprocess", b"exec(")):
                            cand_src = _sanitize_embedded_python(raw_b)
                            if hash(cand_src) not in seen_hashes:
                                cand_tree = _try_parse_python(cand_src)
                                seen_hashes.add(hash(cand_src))
                                st_label = f"{label}.embedded_{lit_idx}"
                                lit_idx += 1
                                stages.append((st_label, cand_src, cand_tree))
                                next_queue.append((st_label, cand_src, cand_tree))
                        elif _B64_ONLY_RE.fullmatch(raw_b.strip()):
                            b64_clean = re.sub(rb"\s+", b"", raw_b)
                            pad = (-len(b64_clean)) % 4
                            try:
                                decoded_b = base64.b64decode(b64_clean + b"=" * pad)
                            except Exception:
                                continue
                            if any(kw in decoded_b for kw in (b"import ", b"def ", b"subprocess", b"urllib", b"while True", b"[Unit]")):
                                cand_src = _sanitize_embedded_python(decoded_b)
                                if hash(cand_src) not in seen_hashes:
                                    cand_tree = _try_parse_python(cand_src)
                                    seen_hashes.add(hash(cand_src))
                                    st_label = f"{label}.b64const_{lit_idx}"
                                    lit_idx += 1
                                    stages.append((st_label, cand_src, cand_tree))
                                    next_queue.append((st_label, cand_src, cand_tree))
        queue = next_queue

    return stages


def _collect_string_vars(node: ast.AST) -> dict[str, str]:
    """Collect simple `VAR = 'literal'` assignments within a subtree."""
    env: dict[str, str] = {}
    for sub in ast.walk(node):
        if isinstance(sub, ast.Assign):
            s = _const_str(sub.value)
            if s is not None:
                for t in sub.targets:
                    if isinstance(t, ast.Name):
                        env[t.id] = s
    return env


def _resolve_str_arg(arg: ast.AST, env: dict[str, str]) -> str | None:
    s = _const_str(arg)
    if s is not None:
        return s
    if isinstance(arg, ast.Name) and arg.id in env:
        return env[arg.id]
    return None


def _extract_parent_dir(path_str: str) -> str:
    d = posixpath.dirname(path_str)
    if not d:
        return ""
    return d if d.endswith("/") else d + "/"


def analyze_python_pth_backdoor(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze Python `.pth` persistence droppers and web-log/signal backdoors."""
    if not data or len(data) > 2 * 1024 * 1024:
        return None, [], {"urls": [], "domains": [], "ips": []}

    stages = _extract_python_stages(data)
    if not stages:
        return None, [], {"urls": [], "domains": [], "ips": []}

    pth_paths: list[str] = []
    css_paths: list[str] = []
    web_paths: list[str] = []
    log_paths: list[str] = []
    removed_paths: list[str] = []
    removed_directories: list[str] = []
    regex_patterns: list[dict[str, Any]] = []
    signal_hooks: list[dict[str, Any]] = []
    log_monitor_functions: list[dict[str, Any]] = []
    protection_functions: list[str] = []
    self_delete = False
    timestomping = False

    def _add_unique(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    for stage_label, stage_src, tree in stages:
        if tree is None:
            fb_del, fb_ts = _analyze_text_fallback_stage(
                stage_label,
                stage_src,
                pth_paths=pth_paths,
                css_paths=css_paths,
                web_paths=web_paths,
                log_paths=log_paths,
                regex_patterns=regex_patterns,
                signal_hooks=signal_hooks,
                log_monitor_functions=log_monitor_functions,
                protection_functions=protection_functions,
            )
            self_delete = self_delete or fb_del
            timestomping = timestomping or fb_ts
            continue
        mod_env = _collect_string_vars(tree)

        # Scan top-level + nested constants for paths
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                s = node.value
                if s.startswith("/") and s.endswith(".pth"):
                    _add_unique(pth_paths, s)
                elif s.startswith("/") and s.endswith(".css"):
                    _add_unique(css_paths, s)
                    _add_unique(web_paths, s)
                elif s.startswith(("/var/www/", "/var/appweb/", "/usr/share/nginx/")) and "." in posixpath.basename(s):
                    _add_unique(web_paths, s)
                elif s.startswith("/var/log/") and (s.endswith(".log") or "log" in posixpath.basename(s).lower()):
                    _add_unique(log_paths, s)

            elif isinstance(node, ast.Call):
                fn = _call_name(node)
                if fn in ("os.unlink", "os.remove", "unlink", "remove") and node.args:
                    arg0_src = ast.unparse(node.args[0])
                    if arg0_src == "__file__":
                        self_delete = True
                    else:
                        # Check for `glob.glob('/path/pattern*')[0]` or direct string literal
                        target_pat = _resolve_str_arg(node.args[0], mod_env)
                        if target_pat is None:
                            for sub in ast.walk(node.args[0]):
                                if isinstance(sub, ast.Call) and _call_name(sub).endswith("glob") and sub.args:
                                    target_pat = _resolve_str_arg(sub.args[0], mod_env)
                                    if target_pat:
                                        break
                        if target_pat:
                            _add_unique(removed_paths, target_pat)
                            pdir = _extract_parent_dir(target_pat)
                            if pdir:
                                _add_unique(removed_directories, pdir)
                elif fn in ("os.utime", "utime"):
                    timestomping = True

        # Analyze each top-level and nested function for log-monitoring and signal-protection roles
        # Use recursive parent-aware traversal so we associate nested helpers (`stop` inside `protect`,
        # `start_process`/`restore` inside `check`) with their enclosing top-level function.
        top_funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
        all_funcs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
        inspect_funcs = top_funcs if top_funcs else all_funcs

        for fn_node in inspect_funcs:
            fn_env = {**mod_env, **_collect_string_vars(fn_node)}
            fn_logs: list[str] = []
            fn_regexes: list[str] = []
            fn_signals: list[str] = []
            has_exec = False
            has_restore = False

            for sub in ast.walk(fn_node):
                if isinstance(sub, ast.Call):
                    cname = _call_name(sub)
                    if cname == "open" and sub.args:
                        p = _resolve_str_arg(sub.args[0], fn_env)
                        if p and (p.startswith("/var/log/") or p.endswith(".log")):
                            _add_unique(fn_logs, p)
                            _add_unique(log_paths, p)
                    elif cname in ("re.search", "re.findall", "re.match", "re.compile") and sub.args:
                        pat = _resolve_str_arg(sub.args[0], fn_env)
                        if pat:
                            _add_unique(fn_regexes, pat)
                            if not any(r["pattern"] == pat and r["function"] == fn_node.name for r in regex_patterns):
                                regex_patterns.append(
                                    {
                                        "stage": stage_label,
                                        "function": f"{fn_node.name}()",
                                        "call": cname,
                                        "pattern": pat,
                                    }
                                )
                    elif cname == "signal.signal" and len(sub.args) >= 2:
                        sig_src = ast.unparse(sub.args[0])
                        sig_name = sig_src.split(".")[-1]
                        handler_src = ast.unparse(sub.args[1])
                        _add_unique(fn_signals, sig_name)
                        signal_hooks.append(
                            {
                                "stage": stage_label,
                                "enclosing_function": f"{fn_node.name}()",
                                "signal": sig_name,
                                "handler": handler_src,
                            }
                        )
                    elif any(k in cname for k in ("subprocess", "os.system", "popen", "exec")):
                        has_exec = True
                    elif cname in ("os.utime", "utime"):
                        has_restore = True

            if fn_logs and (fn_regexes or has_exec):
                log_monitor_functions.append(
                    {
                        "stage": stage_label,
                        "function": f"{fn_node.name}()",
                        "log_paths": fn_logs,
                        "regex_patterns": fn_regexes,
                        "executes_commands": has_exec,
                        "restores_timestamps": has_restore,
                    }
                )
            if fn_signals:
                _add_unique(protection_functions, f"{fn_node.name}()")

    from app.services.analyzers.python_supply_chain import analyze_python_supply_chain_stages

    sc_summary, sc_inds, sc_iocs = analyze_python_supply_chain_stages(stages)

    has_signal = any([
        pth_paths,
        log_monitor_functions,
        signal_hooks,
        (self_delete and timestomping),
        (len(stages) > 1 and (css_paths or log_paths or removed_paths)),
        bool(sc_inds),
    ])
    if not has_signal:
        return None, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "filename": filename,
        "stage_count": len(stages),
        "stages": [lbl for lbl, _, _ in stages],
        "pth_persistence_paths": pth_paths,
        "css_paths": css_paths,
        "web_output_paths": web_paths,
        "monitored_log_paths": log_paths,
        "command_regex_patterns": regex_patterns,
        "log_monitor_functions": log_monitor_functions,
        "protection_functions": protection_functions,
        "signal_hooks": signal_hooks,
        "removed_paths": removed_paths,
        "removed_directories": removed_directories,
        "self_delete": self_delete,
        "timestomping": timestomping,
        "supply_chain": sc_summary,
    }

    indicators: list[dict[str, Any]] = []
    if pth_paths:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": "Python site-packages `.pth` Startup Persistence",
                "description": f"Writes Python `.pth` auto-execution backdoor to {', '.join(pth_paths)}.",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1546.004",
                "score_weight": 35,
                "source": "static",
            }
        )
    if log_monitor_functions:
        fn_desc = ", ".join(m["function"] for m in log_monitor_functions)
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Web-Log Embedded Command Backdoor (UPSTYLE-style)",
                "description": (
                    f"Function(s) {fn_desc} poll {', '.join(log_paths)} for regex-encoded commands "
                    f"and exfiltrate output via {', '.join(web_paths) or 'web root'}."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1505.003",
                "score_weight": 40,
                "source": "static",
            }
        )
    if signal_hooks:
        sigs = ", ".join(sorted({s["signal"] for s in signal_hooks}))
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "Signal-Hooked Backdoor Self-Protection",
                "description": (
                    f"Protection function(s) {', '.join(protection_functions)} intercept {sigs} "
                    f"to rewrite persistence files on termination."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1562",
                "score_weight": 25,
                "source": "static",
            }
        )
    if self_delete or timestomping or removed_paths:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Anti-Forensic Self-Deletion, Artifact Removal & Timestomping",
                "description": (
                    f"self_delete={self_delete}, timestomping={timestomping}, "
                    f"removed_dirs={removed_directories}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1070.006",
                "score_weight": 20,
                "source": "static",
            }
        )

    indicators.extend(sc_inds)
    return meta, indicators, sc_iocs
