"""KacaBox Static Multi-Module Python Package / Supply-Chain Implant Analyzer.

Purely static AST analysis (NEVER imports or executes target Python code):
1. Unpacks Python zipapps (`.pyz`, extensionless ZIPs, `.whl`, or nested ZIP archives)
   into an in-memory map of `.py` source files.
2. Detects anti-sandbox / environment guards:
   - `sys.platform` / `platform.system()` OS checks
   - `LANG` / `LC_ALL` / `locale` prefix filters
   - `os.cpu_count()` / `multiprocessing.cpu_count()` core count thresholds
   - Hidden dotfile / two-stage activation markers (`Path('/tmp/.marker')`, etc.)
3. Extracts C2 infrastructure, dead-drop fallback resolvers & exfiltration pipelines:
   - Hardcoded C2 URLs and IPv4 addresses (separating cloud IMDS `169.254.169.254`)
   - Dead-drop regex keywords (e.g., GitHub commit message markers with Base64/RSA sigs)
   - Hardcoded wordlists passed to `random.choice(...)` for dynamic repo/beacon naming
   - Standard compression libraries (`gzip`, `zlib`, `bz2`, `lzma`)
   - Symmetric encryption (`AES-256-GCM`, `AES-256-CBC`, etc.) & asymmetric key-wrapping
     (`RSA-OAEP-SHA256`, `RSA-PKCS1v15-SHA256`, etc.)
4. Extracts Linux persistence, geofencing & destructive wiper behavior:
   - `systemd` `.service` unit filenames and dropped payload filenames written beforehand
   - Timezone/locale geofence markers and probabilistic `random.randint` trigger values
   - Destructive shell commands (`rm -rf /`, `shred`, `dd`, `mkfs`, etc.)
5. Inventories modular credential collectors (`collectors/*.py`), including exact ordered
   return dictionary keys of each module's `collect()` function.
"""

from __future__ import annotations

import ast
import io
import ipaddress
import re
import zipfile
from typing import Any
from urllib.parse import urlparse


_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_COMPRESSION_MODS = ("gzip", "zlib", "bz2", "lzma")
_DESTRUCTIVE_BINS = {"rm", "shred", "wipefs", "mkfs", "dd", "srm"}


def _is_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def _open_zip_maybe_shebang(raw: bytes) -> zipfile.ZipFile | None:
    """Open a ZIP archive even when prefixed by a Python zipapp shebang (`#!/usr/bin/env python3`)."""
    idx = raw.find(b"PK\x03\x04")
    if idx < 0 or idx > 512:
        return None
    try:
        return zipfile.ZipFile(io.BytesIO(raw[idx:] if idx > 0 else raw))
    except Exception:
        return None


def extract_python_package_modules(
    child_map: dict[str, bytes],
    *,
    max_modules: int = 128,
    max_module_bytes: int = 512_000,
) -> tuple[str, dict[str, str]]:
    """Collect `.py` modules either directly from `child_map` or from a nested zipapp/wheel."""
    direct_py: dict[str, str] = {}
    for name, raw in child_map.items():
        if name.lower().endswith(".py") and len(raw) <= max_module_bytes:
            direct_py[name] = raw.decode("utf-8", errors="ignore")
            if len(direct_py) >= max_modules:
                break
    if len(direct_py) >= 2 or any(k.endswith("__main__.py") for k in direct_py):
        return "", direct_py

    # Check if any child entry is itself an inner ZIP / Python zipapp / wheel
    for child_name, raw in child_map.items():
        if len(raw) < 64 or len(raw) > 25 * 1024 * 1024:
            continue
        zf = _open_zip_maybe_shebang(raw)
        if zf is None:
            continue
        inner_py: dict[str, str] = {}
        try:
            for member in zf.namelist():
                if member.endswith("/") or not member.lower().endswith(".py"):
                    continue
                info = zf.getinfo(member)
                if info.file_size > max_module_bytes:
                    continue
                try:
                    src = zf.read(member).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                inner_py[member] = src
                if len(inner_py) >= max_modules:
                    break
        finally:
            zf.close()
        if len(inner_py) >= 2 or any(k.endswith("__main__.py") for k in inner_py):
            return child_name, inner_py

    return "", direct_py


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_int(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _str_list(node: ast.AST | None) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple)):
        vals = [_const_str(e) for e in node.elts]
        if vals and all(v is not None for v in vals):
            return [v for v in vals if v is not None]
    return []


def _call_name(node: ast.Call) -> str:
    try:
        return ast.unparse(node.func)
    except Exception:
        return ""


def _op_symbol(op: ast.cmpop) -> str:
    return {
        ast.Eq: "==",
        ast.NotEq: "!=",
        ast.Lt: "<",
        ast.LtE: "<=",
        ast.Gt: ">",
        ast.GtE: ">=",
        ast.In: "in",
        ast.NotIn: "not in",
        ast.Is: "is",
        ast.IsNot: "is not",
    }.get(type(op), type(op).__name__)


def _extract_path_arg(node: ast.AST) -> str | None:
    """Resolve `Path('/tmp/.x')` or `'/tmp/.x'` or `os.path.join('/tmp', '.x')`."""
    s = _const_str(node)
    if s is not None:
        return s
    if isinstance(node, ast.Call):
        fn = _call_name(node)
        if fn in ("Path", "pathlib.Path", "PurePosixPath") and node.args:
            parts = [_const_str(a) for a in node.args]
            if parts and all(p is not None for p in parts):
                return "/".join(p.rstrip("/") if i == 0 and p != "/" else p.strip("/") for i, p in enumerate(parts) if p is not None)
        if fn.endswith("path.join") and node.args:
            parts = [_const_str(a) for a in node.args]
            if parts and all(p is not None for p in parts):
                return "/".join(p.rstrip("/") if i == 0 and p != "/" else p.strip("/") for i, p in enumerate(parts) if p is not None)
    return None


def _extract_leading_keyword_from_regex(pattern: str) -> str | None:
    """Extract an uppercase literal command/beacon keyword leading a regex such as `FIRESCALE\\s+...`."""
    m = re.match(r"^(?:\^|\\b)?([A-Z][A-Z0-9_-]{3,})(?:\\s|\s|:|=|\()", pattern)
    if m:
        return m.group(1)
    return None


def _parse_module_anti_sandbox(mod_name: str, tree: ast.AST, out: dict[str, Any]) -> None:
    """Extract platform, locale, CPU-count, and hidden activation marker guards."""
    # Track simple string/env variable bindings inside this module
    lang_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            rhs_src = ""
            try:
                rhs_src = ast.unparse(node.value)
            except Exception:
                pass
            if any(tok in rhs_src for tok in ("LANG", "LC_ALL", "getlocale", "getdefaultlocale")):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        lang_vars.add(t.id)
            for t in node.targets:
                if isinstance(t, ast.Name):
                    vlow = t.id.lower()
                    path_val = _extract_path_arg(node.value)
                    if path_val and (
                        any(k in vlow for k in ("marker", "sentinel", "lock", "init", "stage", "flag"))
                        or (path_val.startswith(("/tmp/.", "/var/tmp/.", "/dev/shm/.")))
                    ):
                        out["activation_markers"].append(
                            {"module": mod_name, "variable": t.id, "path": path_val}
                        )

        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            left_src = ""
            comp_src = ""
            try:
                left_src = ast.unparse(node.left)
                comp_src = ast.unparse(node.comparators[0])
            except Exception:
                pass
            op = _op_symbol(node.ops[0])
            comp = node.comparators[0]

            # sys.platform / platform.system() checks (both `sys.platform != 'linux'` and `'linux' not in sys.platform`)
            if "sys.platform" in left_src or "platform.system" in left_src:
                val = _const_str(comp)
                if val is not None:
                    out["platform_checks"].append(
                        {"module": mod_name, "expr": left_src, "operator": op, "target": val}
                    )
            elif "sys.platform" in comp_src or "platform.system" in comp_src:
                val = _const_str(node.left)
                if val is not None:
                    out["platform_checks"].append(
                        {"module": mod_name, "expr": comp_src, "operator": op, "target": val}
                    )
            # os.cpu_count() / multiprocessing.cpu_count() checks
            elif "cpu_count" in left_src:
                ival = _const_int(comp)
                if ival is not None:
                    out["cpu_count_checks"].append(
                        {"module": mod_name, "expr": left_src, "operator": op, "threshold": ival}
                    )
            elif "cpu_count" in comp_src:
                ival = _const_int(node.left)
                if ival is not None:
                    out["cpu_count_checks"].append(
                        {"module": mod_name, "expr": comp_src, "operator": op, "threshold": ival}
                    )

        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "startswith" and node.args:
                recv = ""
                try:
                    recv = ast.unparse(node.func.value)
                except Exception:
                    pass
                is_lang = (
                    any(v == recv or recv.startswith(f"{v}.") for v in lang_vars)
                    or "LANG" in recv
                    or "LC_ALL" in recv
                    or "locale" in recv.lower()
                    or "lang" in recv.lower()
                )
                if is_lang:
                    p = _const_str(node.args[0])
                    if p is not None and 1 <= len(p) <= 10:
                        out["locale_checks"].append(
                            {"module": mod_name, "expr": recv, "prefix": p}
                        )
                    else:
                        plist = _str_list(node.args[0])
                        for item in plist:
                            out["locale_checks"].append(
                                {"module": mod_name, "expr": recv, "prefix": item}
                            )


def _parse_module_c2_crypto(mod_name: str, tree: ast.AST, out: dict[str, Any]) -> None:
    """Extract C2 URLs/IPs, dead-drop regex keywords, repo wordlists, compression, and crypto."""
    # Track string lists assigned in this module so random.choice(var) resolves them
    named_lists: dict[str, list[str]] = {}
    urandom_sizes: dict[str, int] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if not isinstance(t, ast.Name):
                    continue
                slist = _str_list(node.value)
                if len(slist) >= 3:
                    named_lists[t.id] = slist
                # Track os.urandom(N) key sizes
                if isinstance(node.value, ast.Call) and _call_name(node.value).endswith("urandom") and node.value.args:
                    sz = _const_int(node.value.args[0])
                    if sz in (16, 24, 32):
                        urandom_sizes[t.id] = sz * 8
                # Track re.compile(...) dead-drop patterns
                if isinstance(node.value, ast.Call) and _call_name(node.value) in ("re.compile", "compile") and node.value.args:
                    pat = _const_str(node.value.args[0])
                    if pat:
                        kw = _extract_leading_keyword_from_regex(pat)
                        if kw:
                            out["dead_drop_keywords"].append(
                                {"module": mod_name, "variable": t.id, "keyword": kw, "pattern": pat[:160]}
                            )

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if "http://" in val or "https://" in val:
                for u in _URL_RE.findall(val):
                    parsed = urlparse(u)
                    host = (parsed.hostname or "").strip()
                    if host == "169.254.169.254":
                        if u not in out["cloud_metadata_urls"]:
                            out["cloud_metadata_urls"].append(u)
                        continue
                    if u not in out["hardcoded_urls"]:
                        out["hardcoded_urls"].append(u)
                    if _IPV4_RE.fullmatch(host) and _is_public_ipv4(host):
                        if host not in out["c2_ips"]:
                            out["c2_ips"].append(host)
            if "BEGIN PUBLIC KEY" in val:
                out["embedded_public_keys"].append({"module": mod_name, "type": "PEM Public Key"})

        elif isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            if b"BEGIN PUBLIC KEY" in node.value:
                out["embedded_public_keys"].append({"module": mod_name, "type": "PEM Public Key"})

        elif isinstance(node, ast.Call):
            fn = _call_name(node)

            # Compression library calls
            for cmod in _COMPRESSION_MODS:
                if fn == f"{cmod}.compress" or fn.startswith(f"{cmod}.GzipFile") or fn.startswith(f"{cmod}.open"):
                    if cmod not in out["compression_modules"]:
                        out["compression_modules"].append(cmod)

            # random.choice(<wordlist>)
            if fn.endswith("random.choice") and node.args and isinstance(node.args[0], ast.Name):
                var = node.args[0].id
                if var in named_lists:
                    wl = named_lists[var]
                    if not any(w["module"] == mod_name and w["variable"] == var for w in out["repo_name_wordlists"]):
                        out["repo_name_wordlists"].append(
                            {
                                "module": mod_name,
                                "variable": var,
                                "count": len(wl),
                                "first_word": wl[0],
                                "sample": wl[:8],
                            }
                        )

            # Symmetric cipher detection (cryptography & PyCryptodome)
            if fn in ("Cipher", "ciphers.Cipher") and len(node.args) >= 2:
                alg_src = ast.unparse(node.args[0])
                mode_src = ast.unparse(node.args[1])
                alg = "AES" if "AES" in alg_src else ("ChaCha20" if "ChaCha20" in alg_src else alg_src.split("(")[0])
                mode_m = re.search(r"(GCM|CBC|CTR|CFB|OFB|ECB)", mode_src)
                mode = mode_m.group(1) if mode_m else "UNKNOWN"
                out["_sym_evidence"].append({"module": mod_name, "algorithm": alg, "mode": mode})
            elif fn.endswith("AESGCM") or fn.endswith("AESCCM"):
                out["_sym_evidence"].append({"module": mod_name, "algorithm": "AES", "mode": fn[-3:]})
            elif fn.endswith("AES.new"):
                call_src = ast.unparse(node)
                mode_m = re.search(r"MODE_(GCM|CBC|CTR|CFB|OFB|ECB)", call_src)
                out["_sym_evidence"].append({"module": mod_name, "algorithm": "AES", "mode": mode_m.group(1) if mode_m else "UNKNOWN"})

            # Asymmetric OAEP encryption vs PKCS1v15/PSS signing detection
            if fn.endswith("OAEP") or fn.endswith("PKCS1_OAEP.new"):
                call_src = ast.unparse(node)
                hash_m = re.search(r"(SHA256|SHA384|SHA512|SHA1)", call_src, re.IGNORECASE)
                hname = hash_m.group(1).upper() if hash_m else "SHA256"
                out["_asym_evidence"].append({"module": mod_name, "algorithm": "RSA", "padding": "OAEP", "hash": hname})
            elif fn.endswith("PKCS1v15") or fn.endswith("PSS"):
                out["_asym_signing"].append({"module": mod_name, "algorithm": "RSA", "padding": fn.split(".")[-1]})

            # Function-name hints like aes_256_gcm_encrypt / rsa_oaep_encrypt_sha256
            fl = fn.lower()
            m_sym_fn = re.search(r"(aes)_(128|192|256)_(gcm|cbc|ctr|cfb|ecb)", fl)
            if m_sym_fn:
                out["_sym_key_bits"].add(int(m_sym_fn.group(2)))
                out["_sym_evidence"].append(
                    {"module": mod_name, "algorithm": m_sym_fn.group(1).upper(), "mode": m_sym_fn.group(3).upper()}
                )

    for bits in urandom_sizes.values():
        out["_sym_key_bits"].add(bits)


def _parse_module_persistence_wiper(mod_name: str, tree: ast.AST, out: dict[str, Any]) -> None:
    """Extract systemd persistence units, dropped payloads, geofencing, and destructive shell commands."""
    for node in ast.walk(tree):
        # Detect os.path.join(..., "foo.service") or dropped payload filenames near systemd
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if not isinstance(t, ast.Name):
                    continue
                vlow = t.id.lower()
                # Geofencing markers (timezones / locales)
                slist = _str_list(node.value)
                if slist:
                    if any(k in vlow for k in ("tz", "timezone")):
                        out["geofence_timezones"].extend(x for x in slist if x not in out["geofence_timezones"])
                    elif any(k in vlow for k in ("locale", "lang", "country")):
                        out["geofence_locales"].extend(x for x in slist if x not in out["geofence_locales"])

                # os.path.join(dir, filename)
                if isinstance(node.value, ast.Call) and _call_name(node.value).endswith("path.join") and len(node.value.args) >= 2:
                    last_arg = _const_str(node.value.args[-1])
                    if last_arg:
                        if last_arg.endswith(".service"):
                            out["systemd_units"].append(
                                {"module": mod_name, "variable": t.id, "filename": last_arg}
                            )
                        elif any(k in vlow for k in ("bin", "payload", "drop", "exe", "script", "target")):
                            out["dropped_payloads"].append(
                                {"module": mod_name, "variable": t.id, "filename": last_arg}
                            )

                # Systemd [Unit] template string
                if isinstance(node.value, (ast.Constant, ast.JoinedStr)):
                    raw_src = ast.unparse(node.value).replace("\\n", "\n")
                    if "[Unit]" in raw_src and "[Service]" in raw_src:
                        desc_m = re.search(r"Description=([^\r\n'\"]+)", raw_src)
                        out["systemd_descriptions"].append(
                            {"module": mod_name, "description": desc_m.group(1).strip() if desc_m else ""}
                        )

        # Detect random.randint(a, b) + roll == N comparisons
        elif isinstance(node, ast.Call) and _call_name(node).endswith(("randint", "randrange")):
            if len(node.args) >= 2:
                lo = _const_int(node.args[0])
                hi = _const_int(node.args[1])
                if lo is not None and hi is not None:
                    out["random_rolls"].append({"module": mod_name, "call": _call_name(node), "min": lo, "max": hi})

        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            if isinstance(node.left, ast.Name) and any(k in node.left.id.lower() for k in ("roll", "die", "dice", "chance", "luck")):
                ival = _const_int(node.comparators[0])
                if ival is not None:
                    out["wiper_trigger_rolls"].append(
                        {"module": mod_name, "variable": node.left.id, "operator": _op_symbol(node.ops[0]), "value": ival}
                    )

        # Detect destructive subprocess / os.system commands
        elif isinstance(node, ast.Call):
            fn = _call_name(node)
            if fn in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "os.system") and node.args:
                arg0 = node.args[0]
                cmd_str: str | None = None
                cmd_parts = _str_list(arg0)
                if cmd_parts:
                    cmd_str = " ".join(cmd_parts)
                else:
                    s = _const_str(arg0)
                    if s:
                        cmd_str = s
                if cmd_str:
                    tokens = cmd_str.strip().split()
                    if tokens and tokens[0] in _DESTRUCTIVE_BINS:
                        out["destructive_commands"].append(
                            {"module": mod_name, "call": fn, "command": cmd_str}
                        )


def _parse_module_collectors(mod_name: str, tree: ast.AST) -> dict[str, Any] | None:
    """Extract collector function return dictionary keys in exact source order."""
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "collect":
            best_keys: list[str] = []
            for st in ast.walk(node):
                if isinstance(st, ast.Return) and isinstance(st.value, ast.Dict):
                    keys = [_const_str(k) for k in st.value.keys]
                    if keys and all(k is not None for k in keys):
                        clean_keys = [k for k in keys if k is not None]
                        if len(clean_keys) > len(best_keys):
                            best_keys = clean_keys
            return {
                "module": mod_name,
                "return_keys": best_keys,
                "return_keys_csv": ",".join(best_keys),
            }
    return None


def analyze_python_package_implant(
    modules: dict[str, str],
    package_name: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze a multi-module Python package / zipapp implant via AST."""
    if not modules:
        return None, [], {"urls": [], "domains": [], "ips": []}

    anti_sandbox: dict[str, Any] = {
        "platform_checks": [],
        "locale_checks": [],
        "cpu_count_checks": [],
        "activation_markers": [],
    }
    c2_crypto: dict[str, Any] = {
        "hardcoded_urls": [],
        "cloud_metadata_urls": [],
        "c2_ips": [],
        "dead_drop_keywords": [],
        "repo_name_wordlists": [],
        "compression_modules": [],
        "embedded_public_keys": [],
        "_sym_evidence": [],
        "_sym_key_bits": set(),
        "_asym_evidence": [],
        "_asym_signing": [],
    }
    persist_wiper: dict[str, Any] = {
        "systemd_units": [],
        "systemd_descriptions": [],
        "dropped_payloads": [],
        "geofence_timezones": [],
        "geofence_locales": [],
        "random_rolls": [],
        "wiper_trigger_rolls": [],
        "destructive_commands": [],
    }
    collectors: list[dict[str, Any]] = []
    parsed_count = 0

    for mod_name in sorted(modules.keys()):
        src = modules[mod_name]
        if not src.strip():
            continue
        try:
            tree = ast.parse(src, filename=mod_name)
        except SyntaxError:
            continue
        parsed_count += 1
        _parse_module_anti_sandbox(mod_name, tree, anti_sandbox)
        _parse_module_c2_crypto(mod_name, tree, c2_crypto)
        _parse_module_persistence_wiper(mod_name, tree, persist_wiper)
        col = _parse_module_collectors(mod_name, tree)
        if col:
            collectors.append(col)

    if parsed_count == 0:
        return None, [], {"urls": [], "domains": [], "ips": []}

    # Normalize symmetric & asymmetric crypto descriptors
    sym_schemes: list[str] = []
    key_bits = sorted(c2_crypto["_sym_key_bits"])
    default_bits = key_bits[-1] if key_bits else 256
    for ev in c2_crypto["_sym_evidence"]:
        scheme = f"{ev['algorithm']}-{default_bits}-{ev['mode']}"
        if scheme not in sym_schemes:
            sym_schemes.append(scheme)

    asym_schemes: list[str] = []
    for ev in c2_crypto["_asym_evidence"]:
        scheme = f"{ev['algorithm']}-{ev['padding']}-{ev['hash']}"
        if scheme not in asym_schemes:
            asym_schemes.append(scheme)

    c2_clean = {
        "hardcoded_urls": c2_crypto["hardcoded_urls"],
        "cloud_metadata_urls": c2_crypto["cloud_metadata_urls"],
        "c2_ips": c2_crypto["c2_ips"],
        "dead_drop_keywords": c2_crypto["dead_drop_keywords"],
        "repo_name_wordlists": c2_crypto["repo_name_wordlists"],
        "compression_modules": c2_crypto["compression_modules"],
        "symmetric_encryption": sym_schemes,
        "asymmetric_encryption": asym_schemes,
        "asymmetric_signing": sorted({f"{e['algorithm']}-{e['padding']}" for e in c2_crypto["_asym_signing"]}),
        "embedded_public_keys": c2_crypto["embedded_public_keys"],
    }

    # Only emit metadata if this looks like an actual Python package / implant with meaningful findings
    has_signal = any([
        anti_sandbox["platform_checks"],
        anti_sandbox["activation_markers"],
        c2_clean["c2_ips"],
        c2_clean["dead_drop_keywords"],
        c2_clean["symmetric_encryption"],
        persist_wiper["systemd_units"],
        persist_wiper["destructive_commands"],
        collectors,
    ])
    if not has_signal and not any(m.endswith("__main__.py") for m in modules):
        return None, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "package_name": package_name or "python_package",
        "module_count": len(modules),
        "parsed_modules": parsed_count,
        "modules": sorted(modules.keys()),
        "anti_sandbox": anti_sandbox,
        "c2_and_crypto": c2_clean,
        "persistence_and_wiper": persist_wiper,
        "collectors": collectors,
    }

    indicators: list[dict[str, Any]] = []
    if anti_sandbox["platform_checks"] or anti_sandbox["cpu_count_checks"] or anti_sandbox["activation_markers"]:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Python Package Anti-Sandbox & Environment Guards",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497.001",
                "score_weight": 20,
                "source": "static",
                "description": (
                    f"Python package anti-sandbox guards detected "
                    f"(platform={len(anti_sandbox['platform_checks'])}, "
                    f"locale={len(anti_sandbox['locale_checks'])}, "
                    f"cpu_checks={len(anti_sandbox['cpu_count_checks'])}, "
                    f"markers={len(anti_sandbox['activation_markers'])})."
                ),
            }
        )
    if c2_clean["c2_ips"] or c2_clean["dead_drop_keywords"]:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Python Implant C2 Infrastructure & Dead-Drop Fallback",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1102.001",
                "score_weight": 30,
                "source": "static",
                "description": (
                    f"Python implant C2 endpoints ({', '.join(c2_clean['c2_ips']) or 'none'}) "
                    f"and dead-drop keywords ({', '.join(d['keyword'] for d in c2_clean['dead_drop_keywords']) or 'none'})."
                ),
            }
        )
    if c2_clean["symmetric_encryption"] or c2_clean["asymmetric_encryption"]:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Exfiltration",
                "title": "Hybrid Encrypted Staging & Exfiltration Pipeline",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1560.002",
                "score_weight": 15,
                "source": "static",
                "description": (
                    f"Hybrid encrypted exfiltration pipeline: compression={c2_clean['compression_modules']}, "
                    f"symmetric={c2_clean['symmetric_encryption']}, asymmetric={c2_clean['asymmetric_encryption']}."
                ),
            }
        )
    if persist_wiper["systemd_units"]:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": "Linux Systemd Service Persistence",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.002",
                "score_weight": 25,
                "source": "static",
                "description": (
                    f"Linux systemd service persistence: "
                    f"{', '.join(u['filename'] for u in persist_wiper['systemd_units'])}."
                ),
            }
        )
    if persist_wiper["destructive_commands"]:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Impact",
                "title": "Geofenced Destructive Wiper Command",
                "mitre_tactic": "Impact",
                "mitre_technique": "T1485",
                "score_weight": 40,
                "source": "static",
                "description": (
                    f"Destructive wiper command(s) detected: "
                    f"{', '.join(c['command'] for c in persist_wiper['destructive_commands'])}."
                ),
            }
        )
    if collectors:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": "Modular Cloud & Password-Manager Credential Collectors",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1555",
                "score_weight": 25,
                "source": "static",
                "description": f"Modular credential harvesting across {len(collectors)} collector module(s).",
            }
        )

    iocs = {
        "urls": list(c2_clean["hardcoded_urls"]),
        "domains": [],
        "ips": list(c2_clean["c2_ips"]),
    }
    return meta, indicators, iocs
