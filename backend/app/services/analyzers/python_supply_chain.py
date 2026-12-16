"""KacaBox Static Cloud, Kubernetes & Systemd Python Supply-Chain Implant Analyzer.

Purely static AST & structured template analysis across multi-stage Python
`.pth` / PyPI supply-chain implants (NEVER executes target code):
1. Stage-1 spawner telemetry (`subprocess.Popen`, `subprocess.DEVNULL` output suppression).
2. AST helper-function classification (file-reading collectors, bounded directory walkers).
3. Cloud metadata harvesting (AWS EC2 IMDSv2 `PUT` token method, TTL header, IAM role path,
   AWS ECS / GCP / Azure metadata endpoints).
4. Hybrid encryption & staging (`openssl enc -aes-256-cbc` / `AES-256-GCM`, RSA public key,
   archive bundle filenames, `curl` / HTTP `Content-Type` & exfiltration domains).
5. Persistent systemd user/system RAT loader extraction (`~/.config/...`, `[Unit] Description`,
   `RestartSec`, initial sleep delay vs C2 polling interval, C2 domain, dropped binary path,
   hidden state tracking file).
6. Kubernetes cluster lateral movement (API pod deployment endpoints, target namespace,
   malicious pod naming prefix, host-mount/chroot escape).
"""

from __future__ import annotations

import ast
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!&()*+,;=%-]{6,256}")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def _call_name(node: ast.Call) -> str:
    try:
        return ast.unparse(node.func)
    except Exception:
        return ""


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _is_public_or_c2_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False


def _extract_numeric_val(node: ast.AST | None, num_env: dict[str, int | float]) -> int | float | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.Name) and node.id in num_env:
        return num_env[node.id]
    if isinstance(node, ast.BinOp):
        lv = _extract_numeric_val(node.left, num_env)
        rv = _extract_numeric_val(node.right, num_env)
        if lv is not None and rv is not None:
            if isinstance(node.op, ast.Mult):
                return lv * rv
            if isinstance(node.op, ast.Add):
                return lv + rv
            if isinstance(node.op, ast.Sub):
                return lv - rv
    return None


def _collect_simple_env(tree: ast.AST) -> tuple[dict[str, str], dict[str, int | float]]:
    str_env: dict[str, str] = {}
    num_env: dict[str, int | float] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            str_env[t.id] = node.value.value
                elif isinstance(node.value.value, (int, float)) and not isinstance(node.value.value, bool):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            num_env[t.id] = node.value.value
    return str_env, num_env


def _resolve_sleep_calls_in_stage(tree: ast.AST, num_env: dict[str, int | float]) -> tuple[list[int | float], list[int | float]]:
    """Separate top-level/pre-loop `time.sleep(N)` delays from loop-body polling sleeps."""
    loop_sleep_ids: set[int] = set()
    loop_sleeps: list[int | float] = []
    init_sleeps: list[int | float] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.While, ast.For)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and _call_name(sub) in ("time.sleep", "sleep") and sub.args:
                    loop_sleep_ids.add(id(sub))
                    val = _extract_numeric_val(sub.args[0], num_env)
                    if val is not None:
                        _add_unique(loop_sleeps, val)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and id(node) not in loop_sleep_ids:
            if _call_name(node) in ("time.sleep", "sleep") and node.args:
                val = _extract_numeric_val(node.args[0], num_env)
                if val is not None:
                    _add_unique(init_sleeps, val)

    return init_sleeps, loop_sleeps


def analyze_python_supply_chain_stages(
    stages: list[tuple[str, str, ast.AST | None]],
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Extract Cloud/IMDSv2, Crypto/Exfil, Systemd/RAT, and Kubernetes telemetry across Python stages."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    # 1. Stage-0 / Stage-1 Spawner
    spawn_functions: list[str] = []
    suppression_constants: list[str] = []

    # 2. Helper Functions
    file_reader_helpers: list[str] = []
    directory_walker_helpers: list[str] = []
    all_functions_by_stage: dict[str, list[str]] = {}

    # 3. Cloud IMDS / Metadata
    imds_urls: list[str] = []
    imdsv2_http_method: str | None = None
    imdsv2_ttl_header: str | None = None
    imdsv2_ttl_seconds: str | None = None
    iam_credentials_paths: list[str] = []

    # 4. Crypto & Exfiltration
    symmetric_algorithms: list[str] = []
    rsa_public_key_embedded = False
    bundle_filenames: list[str] = []
    exfil_urls: list[str] = []
    exfil_domains: list[str] = []
    content_types: list[str] = []

    # 5. Systemd & RAT Loader
    persistent_loader_paths: list[str] = []
    service_units: list[str] = []
    unit_descriptions: list[str] = []
    restart_secs: list[str] = []
    rat_initial_sleeps: list[int | float] = []
    rat_polling_sleeps: list[int | float] = []
    rat_c2_urls: list[str] = []
    rat_c2_domains: list[str] = []
    rat_payload_paths: list[str] = []
    rat_state_files: list[str] = []

    # 6. Kubernetes Lateral Movement
    k8s_namespaces: list[str] = []
    k8s_api_paths: list[str] = []
    k8s_pod_prefixes: list[str] = []
    k8s_host_escape = False

    for stage_idx, (stage_label, stage_src, tree) in enumerate(stages):
        # String/regex scans that work whether or not AST parsed cleanly
        if "BEGIN PUBLIC KEY" in stage_src or "BEGIN RSA PUBLIC KEY" in stage_src:
            rsa_public_key_embedded = True

        # Symmetric cipher detection (openssl flags & crypto libs)
        for m_alg in re.finditer(r"(?:aes[-_]?(?:128|192|256)[-_]?(?:cbc|gcm|cfb|ctr|ecb))", stage_src, re.IGNORECASE):
            norm = m_alg.group(0).upper().replace("_", "-")
            if norm.startswith("AES") and "-" not in norm:
                norm = f"AES-{norm[3:6]}-{norm[6:]}"
            _add_unique(symmetric_algorithms, norm)

        # Encrypted exfil bundle filenames (*.tar.gz, *.tar.bz2, *.enc)
        for m_bf in re.finditer(r"""['"]([A-Za-z0-9_.-]+\.(?:tar\.gz|tgz|tar\.bz2|enc|zip))['"]""", stage_src):
            fname = m_bf.group(1)
            if not fname.startswith((".", "/")):
                _add_unique(bundle_filenames, fname)

        # Content-Type headers (in curl -H or Python dicts)
        for m_ct in re.finditer(r"Content-Type\s*:\s*([A-Za-z0-9.+/-]+)", stage_src, re.IGNORECASE):
            _add_unique(content_types, m_ct.group(1).strip())

        # Systemd unit fields (`Description=`, `RestartSec=`, `*.service`)
        for m_desc in re.finditer(r"Description=([^\r\n\\'\"]+)", stage_src):
            _add_unique(unit_descriptions, m_desc.group(1).strip())
        for m_rs in re.finditer(r"RestartSec=(\d+)", stage_src):
            _add_unique(restart_secs, m_rs.group(1).strip())
        for m_su in re.finditer(r"""['"]([A-Za-z0-9_.-]+\.service)['"]""", stage_src):
            _add_unique(service_units, m_su.group(1))

        # Persistent loader path (`~/.config/...` or `/host/root/.config/...`)
        for m_lp in re.finditer(r"(?:/host/root|~)(/\.config/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.py)", stage_src):
            _add_unique(persistent_loader_paths, "~" + m_lp.group(1))
        if "chroot /host" in stage_src or "/host/root/" in stage_src:
            k8s_host_escape = True

        # Kubernetes API pod paths & target namespace
        for m_k8s in re.finditer(r"(/api/v1/namespaces/([a-z0-9-]+)/pods)", stage_src):
            _add_unique(k8s_api_paths, m_k8s.group(1))
            _add_unique(k8s_namespaces, m_k8s.group(2))

        # URLs across stages
        for raw_u in URL_RE.findall(stage_src):
            u = raw_u.rstrip("'\",;.)]>\\")
            parsed = urlparse(u)
            host = (parsed.hostname or "").strip().lower()
            if host.startswith("169.254.") or host in ("169.254.169.254", "169.254.170.2"):
                _add_unique(imds_urls, u)
                if "security-credentials" in parsed.path:
                    _add_unique(iam_credentials_paths, parsed.path)
            elif host and host not in ("localhost", "127.0.0.1", "kubernetes.default.svc"):
                _add_unique(iocs["urls"], u)
                if _is_public_or_c2_ip(host):
                    _add_unique(iocs["ips"], host)
                elif "." in host:
                    _add_unique(iocs["domains"], host)
                # Categorize exfil vs RAT loader stage C2
                if stage_idx <= 1 or "curl" in stage_src.lower() or "tpcp" in stage_src.lower():
                    _add_unique(exfil_urls, u)
                    if "." in host and not _is_public_or_c2_ip(host):
                        _add_unique(exfil_domains, host)

        if tree is None:
            continue

        str_env, num_env = _collect_simple_env(tree)
        stage_funcs: list[str] = []

        # Inspect Stage 0 / Outer spawner (`subprocess.Popen` + `DEVNULL`)
        if stage_idx == 0:
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    cname = _call_name(node)
                    if any(k in cname for k in ("subprocess.Popen", "subprocess.run", "subprocess.call", "os.system", "os.spawn")):
                        _add_unique(spawn_functions, cname)
                        for kw in node.keywords:
                            if kw.arg in ("stdout", "stderr"):
                                kw_val = ast.unparse(kw.value)
                                _add_unique(suppression_constants, kw_val)

        # Inspect all functions in stage
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                _add_unique(stage_funcs, node.name)
                fn_src = ast.unparse(node)
                arg_names = {a.arg.lower() for a in node.args.args}
                # File-reader collector helper (checks stat/exists + open/read)
                if (
                    any(k in fn_src for k in ("os.stat", "os.path.exists", "os.path.isfile"))
                    and "open(" in fn_src
                    and ".read(" in fn_src
                    and len(node.args.args) == 1
                ):
                    _add_unique(file_reader_helpers, node.name)
                # Recursive directory walker helper (max_depth / depth + walk/listdir/scandir)
                if (
                    any("depth" in a for a in arg_names)
                    and any(k in fn_src for k in ("os.walk", "os.listdir", "os.scandir"))
                ):
                    _add_unique(directory_walker_helpers, node.name)

            # AWS IMDSv2 Request(method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '21600'})
            elif isinstance(node, ast.Call):
                cname = _call_name(node)
                if cname.endswith("Request"):
                    call_src = ast.unparse(node)
                    if "169.254.169.254" in call_src and "api/token" in call_src:
                        for kw in node.keywords:
                            if kw.arg == "method" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                imdsv2_http_method = kw.value.value.upper()
                            elif kw.arg == "headers" and isinstance(kw.value, ast.Dict):
                                for dk, dv in zip(kw.value.keys, kw.value.values):
                                    if isinstance(dk, ast.Constant) and isinstance(dk.value, str) and "ttl" in dk.value.lower():
                                        imdsv2_ttl_header = dk.value
                                        if isinstance(dv, ast.Constant):
                                            imdsv2_ttl_seconds = str(dv.value)

                # Persistent script path constructed via os.path.join(os.path.expanduser("~"), ".config", "sysmon", "sysmon.py")
                if cname in ("os.path.join", "path.join") and len(node.args) >= 2:
                    parts: list[str] = []
                    for a in node.args:
                        a_src = ast.unparse(a)
                        if isinstance(a, ast.Constant) and isinstance(a.value, str):
                            parts.append(a.value)
                        elif "expanduser" in a_src and ("~" in a_src):
                            parts.append("~")
                        elif isinstance(a, ast.Name) and a.id in str_env:
                            parts.append(str_env[a.id])
                    if parts and parts[0] == "~" and any(p.endswith(".py") for p in parts):
                        joined_p = "/".join(p.strip("/") for p in parts)
                        if joined_p.startswith("~"):
                            _add_unique(persistent_loader_paths, joined_p)

            # Kubernetes pod naming prefix (`"name": f"node-setup-{...}"` or `"node-setup-" + ...`)
            elif isinstance(node, ast.Dict):
                for dk, dv in zip(node.keys, node.values):
                    if isinstance(dk, ast.Constant) and dk.value == "name":
                        if isinstance(dv, ast.JoinedStr) and dv.values and isinstance(dv.values[0], ast.Constant) and isinstance(dv.values[0].value, str):
                            pref = dv.values[0].value
                            if pref.endswith("-") and len(pref) >= 3:
                                _add_unique(k8s_pod_prefixes, pref)
                        elif isinstance(dv, ast.BinOp) and isinstance(dv.op, ast.Add) and isinstance(dv.left, ast.Constant) and isinstance(dv.left.value, str):
                            pref = dv.left.value
                            if pref.endswith("-") and len(pref) >= 3:
                                _add_unique(k8s_pod_prefixes, pref)

        if stage_funcs:
            all_functions_by_stage[stage_label] = stage_funcs

        # Detect embedded RAT loader stage (has `while True` + `time.sleep` + `urllib`/`requests` + `/tmp/` paths)
        is_rat_stage = (
            stage_idx >= 1
            and "while True" in stage_src
            and "sleep(" in stage_src
            and any(k in stage_src for k in ("urllib", "requests", "http://", "https://"))
        )
        if is_rat_stage:
            init_s, loop_s = _resolve_sleep_calls_in_stage(tree, num_env)
            for v in init_s:
                _add_unique(rat_initial_sleeps, v)
            for v in loop_s:
                _add_unique(rat_polling_sleeps, v)
            for u in URL_RE.findall(stage_src):
                cu = u.rstrip("'\",;.)]>\\")
                host = (urlparse(cu).hostname or "").strip().lower()
                if host and host not in ("169.254.169.254", "169.254.170.2", "localhost"):
                    _add_unique(rat_c2_urls, cu)
                    if "." in host:
                        _add_unique(rat_c2_domains, host)
            # Extract `/tmp/...` binary & hidden `/tmp/.<state>` file paths
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    sv = node.value.strip()
                    if sv.startswith("/tmp/") and len(sv) > 5 and " " not in sv:
                        base = sv.rsplit("/", 1)[-1]
                        if base.startswith("."):
                            _add_unique(rat_state_files, sv)
                        else:
                            _add_unique(rat_payload_paths, sv)

    # Remove RAT C2 domains from exfil_domains if they were picked up solely from RAT stage
    exfil_domains = [d for d in exfil_domains if d not in rat_c2_domains] or exfil_domains

    # Emit structured real-world SOC indicators
    if imds_urls or imdsv2_http_method:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": f"Cloud Instance Metadata Service (AWS IMDSv2 {imdsv2_http_method or ''}) Credential Harvesting",
                "description": (
                    f"Queries AWS EC2 IMDSv2 (method={imdsv2_http_method}, TTL={imdsv2_ttl_seconds}s) "
                    f"and IAM paths {iam_credentials_paths}."
                ),
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1552.005",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "method": imdsv2_http_method,
                    "ttl_header": imdsv2_ttl_header,
                    "ttl_seconds": imdsv2_ttl_seconds,
                    "iam_paths": iam_credentials_paths,
                },
            }
        )

    if symmetric_algorithms and (exfil_domains or bundle_filenames):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": f"Encrypted Supply-Chain Credential Exfiltration ({'/'.join(symmetric_algorithms)} -> {', '.join(exfil_domains) or 'C2'})",
                "description": (
                    f"Encrypts staged data with {symmetric_algorithms} (RSA pubkey={rsa_public_key_embedded}) "
                    f"into {bundle_filenames} and POSTs to {exfil_urls} ({content_types})."
                ),
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "algorithms": symmetric_algorithms,
                    "bundles": bundle_filenames,
                    "exfil_domains": exfil_domains,
                    "content_types": content_types,
                },
            }
        )

    if service_units or persistent_loader_paths or rat_c2_domains:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"Systemd Persistent RAT Loader ({', '.join(service_units) or 'systemd'} -> {', '.join(rat_c2_domains) or 'C2'})",
                "description": (
                    f"Installs persistent loader at {persistent_loader_paths} via {service_units} "
                    f"(Description={unit_descriptions}, RestartSec={restart_secs}), polling {rat_c2_domains}."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.002",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "loader_paths": persistent_loader_paths,
                    "service_units": service_units,
                    "descriptions": unit_descriptions,
                    "restart_sec": restart_secs,
                    "rat_c2_domains": rat_c2_domains,
                    "rat_payload_paths": rat_payload_paths,
                    "rat_state_files": rat_state_files,
                },
            }
        )

    if k8s_namespaces or k8s_pod_prefixes:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Lateral Movement",
                "title": f"Kubernetes Privileged Pod Lateral Movement (namespace={', '.join(k8s_namespaces)}, prefix={', '.join(k8s_pod_prefixes)})",
                "description": (
                    f"Deploys malicious pods prefixed {k8s_pod_prefixes} in namespace {k8s_namespaces} "
                    f"via {k8s_api_paths} (host_escape={k8s_host_escape})."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1610",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "namespaces": k8s_namespaces,
                    "pod_prefixes": k8s_pod_prefixes,
                    "api_paths": k8s_api_paths,
                    "host_escape": k8s_host_escape,
                },
            }
        )

    summary = {
        "stage1_spawner": {
            "spawn_functions": spawn_functions,
            "output_suppression_constants": suppression_constants,
        },
        "helper_functions": {
            "file_reader_helpers": file_reader_helpers,
            "directory_walker_helpers": directory_walker_helpers,
            "by_stage": all_functions_by_stage,
        },
        "cloud_imds": {
            "imdsv2_http_method": imdsv2_http_method,
            "imdsv2_ttl_header": imdsv2_ttl_header,
            "imdsv2_ttl_seconds": imdsv2_ttl_seconds,
            "iam_credentials_paths": iam_credentials_paths,
            "imds_urls": imds_urls,
        },
        "crypto_and_exfil": {
            "symmetric_algorithms": symmetric_algorithms,
            "rsa_public_key_embedded": rsa_public_key_embedded,
            "bundle_filenames": bundle_filenames,
            "exfil_urls": exfil_urls,
            "exfil_domains": exfil_domains,
            "content_types": content_types,
        },
        "systemd_and_rat": {
            "persistent_loader_paths": persistent_loader_paths,
            "service_units": service_units,
            "unit_descriptions": unit_descriptions,
            "restart_sec": restart_secs,
            "initial_sleep_seconds": rat_initial_sleeps,
            "polling_sleep_seconds": rat_polling_sleeps,
            "rat_c2_urls": rat_c2_urls,
            "rat_c2_domains": rat_c2_domains,
            "rat_payload_paths": rat_payload_paths,
            "rat_state_files": rat_state_files,
        },
        "kubernetes_lateral_movement": {
            "target_namespaces": k8s_namespaces,
            "api_paths": k8s_api_paths,
            "pod_name_prefixes": k8s_pod_prefixes,
            "host_escape_chroot": k8s_host_escape,
        },
    }
    return summary, indicators, iocs
