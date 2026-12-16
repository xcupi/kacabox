"""KacaBox Static macOS Compiled AppleScript (`FasdUAS` / `.scpt`) & OSA Malware Analyzer.

Purely static binary & script analyzer (NEVER executes AppleScript or shell commands):
1. Detects OSA compiled AppleScript (`FasdUAS` header + version) and counts
   `do shell script` (`sysoexec` / `sysoexecTEXT`) bytecode invocations.
2. Extracts both UTF-16BE (`utxt`) and ASCII/MacRoman (`TEXT`) string pools,
   capturing social-engineering dialog banners/copyrights, shell pipelines, and
   `echo <b64> | base64 -d > <path>` second-stage droppers.
3. Parses embedded macOS `LaunchAgents`/`LaunchDaemons` `.plist` persistence
   definitions (`Label`, `ProgramArguments`, `RunAtLoad`, `launchctl` commands).
4. Recursively decodes embedded Base64 second-stage payloads (AppleScript/shell)
   and extracts `property` metadata (e.g. hex build IDs), Telegram/web dead-drop
   resolvers, ordered hardcoded fallback C2 domains, and C2 check-in endpoint +
   liveness response tokens.
"""

from __future__ import annotations

import base64
import ipaddress
import plistlib
import re
from typing import Any
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!&()*+,;=%-]{6,256}")


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _is_routable_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False


def is_compiled_applescript(data: bytes, filename: str = "") -> bool:
    if data.startswith(b"FasdUAS"):
        return True
    if filename.lower().endswith(".scpt") and b"Fasd" in data[:32]:
        return True
    return False


def _extract_utf16be_strings(data: bytes, min_len: int = 8) -> list[str]:
    """Extract printable UTF-16BE (`utxt`) string runs across both byte alignments."""
    found: list[str] = []
    seen: set[str] = set()
    for off in (0, 1):
        dec = data[off:].decode("utf-16be", errors="ignore")
        for m in re.finditer(rf"[\x20-\x7e\r\n\t]{{{min_len},}}", dec):
            s = m.group(0).strip("\r\n\t ")
            if len(s) >= min_len and s not in seen:
                # Filter out random UTF-16BE noise (must contain letters or paths)
                if sum(c.isalnum() for c in s) >= max(4, len(s) // 4):
                    seen.add(s)
                    found.append(s)
    return found


def _extract_ascii_strings(data: bytes, min_len: int = 8) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(rb"[\x20-\x7e\xa9\r\n\t]{" + str(min_len).encode() + rb",}", data):
        s = m.group(0).decode("latin1", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            found.append(s)
    return found


def _parse_launch_agent_plists(texts: list[str]) -> list[dict[str, Any]]:
    """Extract macOS LaunchAgent / LaunchDaemon plist persistence definitions."""
    plists: list[dict[str, Any]] = []
    seen_keys: set[tuple[str | None, str | None]] = set()

    for txt in texts:
        if "LaunchAgents" not in txt and "LaunchDaemons" not in txt and "<plist" not in txt:
            continue

        # Identify plist output path from shell redirection (`> ".../LaunchAgents/foo.plist"`)
        m_path = re.search(
            r"""(?:>|unload|load)\s+['"]?([^'"\s\r\n]*Launch(?:Agents|Daemons)/([^'"\s\r\n/]+\.plist))['"]?""",
            txt,
        )
        plist_path = m_path.group(1) if m_path else None
        plist_filename = m_path.group(2) if m_path else None

        m_xml = re.search(r"<\?xml.*?</plist>", txt, re.DOTALL)
        if not m_xml:
            continue
        xml_str = m_xml.group(0)
        label: str | None = None
        prog_args: list[str] = []
        run_at_load: bool | None = None
        keep_alive: bool | None = None

        try:
            parsed = plistlib.loads(xml_str.encode("utf-8", errors="ignore"))
            if isinstance(parsed, dict):
                if isinstance(parsed.get("Label"), str):
                    label = parsed["Label"]
                if isinstance(parsed.get("ProgramArguments"), list):
                    prog_args = [str(x) for x in parsed["ProgramArguments"]]
                if isinstance(parsed.get("RunAtLoad"), bool):
                    run_at_load = parsed["RunAtLoad"]
                if isinstance(parsed.get("KeepAlive"), bool):
                    keep_alive = parsed["KeepAlive"]
        except Exception:
            # Resilient regex fallback for shell-interpolated plist templates
            ml = re.search(r"<key>Label</key>\s*<string>([^<]+)</string>", xml_str)
            if ml:
                label = ml.group(1).strip()
            ma = re.search(r"<key>ProgramArguments</key>\s*<array>(.*?)</array>", xml_str, re.DOTALL)
            if ma:
                prog_args = [x.strip() for x in re.findall(r"<string>([^<]+)</string>", ma.group(1))]

        dedup_key = (plist_filename, label)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        plists.append(
            {
                "plist_path": plist_path,
                "plist_filename": plist_filename,
                "label": label,
                "program_arguments": prog_args,
                "program_executable": prog_args[0] if prog_args else None,
                "run_at_load": run_at_load,
                "keep_alive": keep_alive,
            }
        )
    return plists


def _analyze_second_stage_applescript(src: str) -> dict[str, Any]:
    """Extract properties, dead-drop resolvers, fallback C2 domains & check-in logic from AppleScript."""
    properties: dict[str, str] = {}
    hex_build_ids: list[dict[str, str]] = []
    for m in re.finditer(r'^\s*property\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*"([^"]*)"', src, re.MULTILINE | re.IGNORECASE):
        pname, pval = m.group(1), m.group(2)
        properties[pname] = pval
        if re.fullmatch(r"[0-9a-fA-F]{16,64}", pval):
            hex_build_ids.append({"property": pname, "value": pval})

    telegram_channels: list[str] = []
    dead_drop_urls: list[str] = []
    for raw_u in URL_RE.findall(src):
        u = raw_u.rstrip("'\",;.)]>\\")
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        if host in ("t.me", "telegram.me", "telegram.dog"):
            _add_unique(dead_drop_urls, u)
            parts = [p for p in parsed.path.split("/") if p and p != "s"]
            if parts:
                _add_unique(telegram_channels, parts[0])

    # Extract ordered fallback hardcoded domains (`set domain to "example.com"` or `https?://...`)
    fallback_domains: list[str] = []
    for m in re.finditer(
        r'\bset\s+(?:domain|activedomain|c2|host|server)\s+to\s+"([a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,20})"',
        src,
        re.IGNORECASE,
    ):
        dom = m.group(1).strip().lower()
        if dom not in ("t.me", "telegram.me"):
            _add_unique(fallback_domains, dom)
    for raw_u in URL_RE.findall(src):
        u = raw_u.rstrip("'\",;.)]>\\")
        host = (urlparse(u).hostname or "").lower()
        if host and host not in ("t.me", "telegram.me", "localhost", "127.0.0.1") and "." in host:
            _add_unique(fallback_domains, host)

    # Extract C2 check-in endpoint path + query string (`& "/api.php?check=1"`)
    checkin_endpoints: list[str] = []
    for m in re.finditer(
        r"""(?:domain|activedomain|host|server)\s*&\s*"(/[A-Za-z0-9_./?&=%-]{1,96})""",
        src,
        re.IGNORECASE,
    ):
        ep = m.group(1).split()[0].rstrip("'\",;)")
        if len(ep) > 1:
            _add_unique(checkin_endpoints, ep)

    # Extract C2 liveness validation response string (`if <var> contains "ok"` / `is "alive"` / `= "pong"`)
    liveness_responses: list[str] = []
    for m in re.finditer(
        r'\bif\s+[A-Za-z_][A-Za-z0-9_]*\s+(?:is(?:\s+equal\s+to)?|contains|=)\s+"([A-Za-z0-9_.-]{2,32})"',
        src,
        re.IGNORECASE,
    ):
        resp = m.group(1).strip()
        if resp.lower() not in ("", "true", "false"):
            _add_unique(liveness_responses, resp)

    return {
        "properties": properties,
        "hex_build_ids": hex_build_ids,
        "telegram_channels": telegram_channels,
        "dead_drop_urls": dead_drop_urls,
        "fallback_domains": fallback_domains,
        "c2_checkin_endpoints": checkin_endpoints,
        "c2_liveness_responses": liveness_responses,
    }


def analyze_macos_applescript(
    data: bytes,
    filename: str = "sample.scpt",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze compiled macOS AppleScript (`FasdUAS`) binaries."""
    if not is_compiled_applescript(data, filename):
        return None, [], {"urls": [], "domains": [], "ips": []}

    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    # 1. Magic signature (first 16 bytes) & sysoexec (`do shell script`) count
    header_16 = data[:16].decode("latin1", errors="ignore").strip("\x00 ")
    sysoexec_text_count = data.count(b"sysoexecTEXT")
    sysoexec_count = sysoexec_text_count if sysoexec_text_count > 0 else data.count(b"sysoexec")

    # 2. Extract UTF-16BE & ASCII strings
    u16_strings = _extract_utf16be_strings(data)
    ascii_strings = _extract_ascii_strings(data)
    all_strings = u16_strings + ascii_strings

    # 3. Extract social-engineering copyright strings (MacRoman/Latin1 0xA9 `©`)
    copyright_strings: list[str] = []
    for s in all_strings:
        for m in re.finditer(r"(?:\xa9|©|\(c\)|Copyright)\s*([12]\d{3}\s+[A-Za-z0-9][A-Za-z0-9 .,&-]{2,60})", s, re.IGNORECASE):
            val = m.group(1).strip()
            _add_unique(copyright_strings, val)

    # 4. Extract `base64 -d` / `base64 -D` drop paths & decode embedded second-stage scripts
    drop_paths: list[str] = []
    decoded_stages: list[dict[str, Any]] = []
    seen_stage_hashes: set[int] = set()

    for s in all_strings:
        # Match redirection after `base64 -d` / `-D` / `--decode`
        for m_dp in re.finditer(
            r"""base64\s+(?:-d|-D|--decode)[^>\r\n]{0,40}>\s*['"]?([^'"\s\r\n;]+)['"]?""",
            s,
            re.IGNORECASE,
        ):
            dp = m_dp.group(1).strip()
            dp_tilde = dp.replace("$HOME/", "~/").replace("${HOME}/", "~/")
            _add_unique(drop_paths, dp_tilde)

        # Decode large Base64 blobs inside `echo "<b64>" | base64 -d`
        for m_b64 in re.finditer(r"[A-Za-z0-9+/]{120,}={0,2}", s):
            blob = m_b64.group(0)
            pad = (-len(blob)) % 4
            try:
                dec_bytes = base64.b64decode(blob + "=" * pad)
            except Exception:
                continue
            dec_txt = dec_bytes.decode("utf-8", errors="ignore")
            if len(dec_txt) < 40:
                continue
            printable_ratio = sum(1 for c in dec_txt if 32 <= ord(c) < 127 or c in "\r\n\t") / len(dec_txt)
            if printable_ratio < 0.85 or hash(dec_txt) in seen_stage_hashes:
                continue
            seen_stage_hashes.add(hash(dec_txt))
            stage_analysis = _analyze_second_stage_applescript(dec_txt)
            decoded_stages.append(
                {
                    "b64_length": len(blob),
                    "decoded_length": len(dec_txt),
                    "line_count": len(dec_txt.splitlines()),
                    "analysis": stage_analysis,
                }
            )
            for u in stage_analysis["dead_drop_urls"]:
                _add_unique(iocs["urls"], u)
            for d in stage_analysis["fallback_domains"]:
                if _is_routable_ip(d):
                    _add_unique(iocs["ips"], d)
                else:
                    _add_unique(iocs["domains"], d)

    # 5. Parse embedded LaunchAgents / LaunchDaemons plists & launchctl commands
    launch_agents = _parse_launch_agent_plists(all_strings)
    launchctl_commands: list[str] = []
    for s in all_strings:
        for m_lc in re.finditer(r"launchctl\s+(?:load|unload|bootstrap|bootout)\s+[^\r\n;]+", s):
            _add_unique(launchctl_commands, m_lc.group(0).strip())

    # Aggregate stage-2 fields cleanly for top-level triage summary
    agg_properties: dict[str, str] = {}
    agg_build_ids: list[dict[str, str]] = []
    agg_tg: list[str] = []
    agg_fallbacks: list[str] = []
    agg_endpoints: list[str] = []
    agg_responses: list[str] = []
    for st in decoded_stages:
        a = st["analysis"]
        agg_properties.update(a["properties"])
        agg_build_ids.extend(a["hex_build_ids"])
        for x in a["telegram_channels"]:
            _add_unique(agg_tg, x)
        for x in a["fallback_domains"]:
            _add_unique(agg_fallbacks, x)
        for x in a["c2_checkin_endpoints"]:
            _add_unique(agg_endpoints, x)
        for x in a["c2_liveness_responses"]:
            _add_unique(agg_responses, x)

    # 6. Emit MITRE ATT&CK indicators
    if sysoexec_count > 0:
        indicators.append(
            {
                "severity": "malicious" if (decoded_stages or launch_agents) else "suspicious",
                "category": "Execution",
                "title": f"Compiled macOS AppleScript ({header_16}) with {sysoexec_count} Shell Invocation(s)",
                "description": (
                    f"Contains {sysoexec_count} `do shell script` (sysoexec) invocations; "
                    f"drops {drop_paths}, decoded {len(decoded_stages)} second-stage payload(s)."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059.002",
                "score_weight": 85 if (decoded_stages or launch_agents) else 45,
                "source": "static",
                "evidence": {
                    "magic_signature": header_16,
                    "sysoexec_count": sysoexec_count,
                    "drop_paths": drop_paths,
                    "copyright_strings": copyright_strings,
                },
            }
        )

    if launch_agents:
        first_la = launch_agents[0]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"macOS LaunchAgent Persistence ({first_la.get('plist_filename') or first_la.get('label')})",
                "description": (
                    f"Writes LaunchAgent plist {first_la.get('plist_filename')} with Label={first_la.get('label')} "
                    f"invoking {first_la.get('program_executable')}."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.001",
                "score_weight": 85,
                "source": "static",
                "evidence": first_la,
            }
        )

    if agg_tg or agg_fallbacks:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f"Dead-Drop Resolver & Fallback C2 (Telegram={agg_tg}, Fallback={agg_fallbacks[:2]})",
                "description": (
                    f"Resolves active C2 via Telegram channel(s) {agg_tg} with fallback domain(s) {agg_fallbacks}; "
                    f"check-in endpoint(s)={agg_endpoints}, liveness response(s)={agg_responses}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1102.001",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "telegram_channels": agg_tg,
                    "fallback_domains": agg_fallbacks,
                    "checkin_endpoints": agg_endpoints,
                    "liveness_responses": agg_responses,
                    "hex_build_ids": agg_build_ids,
                },
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "magic_signature": header_16,
        "sysoexec_count": sysoexec_count,
        "copyright_strings": copyright_strings,
        "drop_paths": drop_paths,
        "launch_agents": launch_agents,
        "launchctl_commands": launchctl_commands,
        "decoded_stage_count": len(decoded_stages),
        "decoded_stages": decoded_stages,
        "properties": agg_properties,
        "hex_build_ids": agg_build_ids,
        "telegram_channels": agg_tg,
        "fallback_domains": agg_fallbacks,
        "c2_checkin_endpoints": agg_endpoints,
        "c2_liveness_responses": agg_responses,
    }
    return meta, indicators, iocs


_BENIGN_DOMAINS = frozenset({"apple.com", "www.apple.com", "w3.org", "www.w3.org", "schema.org", "localhost"})


def is_plaintext_applescript_content(data: bytes) -> bool:
    """Detect plaintext or `osascript -e` macOS AppleScript stealer scripts."""
    if not data or len(data) > 4 * 1024 * 1024:
        return False
    if data[:4] in (b"MZ\x90\x00", b"\x7fELF", b"PK\x03\x04", b"%PDF", b"\xd0\xcf\x11\xe0"):
        return False
    sample = data[:4096].decode("utf-8", errors="ignore")
    markers = ("osascript -e", "do shell script", "display dialog", "tell application", "run script ")
    return sum(1 for mk in markers if mk in sample) >= 2


def analyze_plaintext_applescript_stealer(
    text: str,
    filename: str = "sample.applescript",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze plaintext or `run script`-escaped macOS AppleScript infostealers (AMOS/Odyssey/Poseidon)."""
    if not text or len(text) < 40:
        return None, [], {"urls": [], "domains": [], "ips": []}

    # Unescape `run script "..."` / `osascript -e` double/triple escaped quotes cleanly
    norm = text.replace('\\\\"', '"').replace('\\"', '"')

    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    # 1. C2 Base URLs (excluding benign DTD/Apple domains)
    c2_base_urls: list[str] = []
    for raw_u in URL_RE.findall(norm):
        u = raw_u.rstrip("'\",;.)]>\\")
        parsed = urlparse(u)
        host = (parsed.hostname or "").strip().lower()
        if not host or host in _BENIGN_DOMAINS or host.endswith(".apple.com"):
            continue
        base = f"{parsed.scheme}://{parsed.netloc}"
        _add_unique(c2_base_urls, base)
        _add_unique(iocs["urls"], u)
        if _is_routable_ip(host):
            _add_unique(iocs["ips"], host)
        elif "." in host:
            _add_unique(iocs["domains"], host)

    # 2. Campaign HTTP headers (`-H "buildid: <hex>"`, etc.)
    build_ids: list[str] = []
    for m_bid in re.finditer(r"buildid\s*:\s*([0-9a-fA-F]{16,64})", norm, re.IGNORECASE):
        _add_unique(build_ids, m_bid.group(1))

    # 3. Social engineering fake password prompt dialogs (`display dialog "<prompt>" ... with title "<title>"`)
    fake_password_dialogs: list[dict[str, str]] = []
    for m_dlg in re.finditer(
        r'display\s+dialog\s+"([^"]{4,260})"[^\r\n]{0,240}?with\s+title\s+"([^"]{2,160})"',
        norm,
        re.IGNORECASE,
    ):
        entry = {"prompt": m_dlg.group(1), "title": m_dlg.group(2)}
        if entry not in fake_password_dialogs:
            fake_password_dialogs.append(entry)

    # 4. macOS password verification commands (`dscl . authonly`, etc.)
    password_verification_commands: list[str] = []
    for m_dscl in re.finditer(r"\bdscl\s+\S+\s+authonly\b", norm, re.IGNORECASE):
        _add_unique(password_verification_commands, m_dscl.group(0))

    # 5. Persistence LaunchDaemon / LaunchAgent directories
    persistence_directories: list[str] = []
    for m_ld in re.finditer(r"(?:/Library/Launch(?:Daemons|Agents)/|~/Library/LaunchAgents/)", norm):
        _add_unique(persistence_directories, m_ld.group(0))

    # 6. Staging ZIP archive paths (`ditto -c -k ... <zip>` / `--data-binary @<zip>`)
    staging_archive_paths: list[str] = []
    for m_zip in re.finditer(r"ditto\s+-c\s+-k[^\r\n]{0,160}?(/[A-Za-z0-9_./-]+\.zip)", norm, re.IGNORECASE):
        _add_unique(staging_archive_paths, m_zip.group(1))
    for m_db in re.finditer(r"--data-binary\s+@(/[A-Za-z0-9_./-]+\.(?:zip|tar\.gz|gz))", norm, re.IGNORECASE):
        _add_unique(staging_archive_paths, m_db.group(1))

    # 7. Telegram `tdata` targeted session files (preserving order — first file read is `key_datas`)
    telegram_stolen_files: list[str] = []
    for m_tg in re.finditer(r"tdata[^\r\n]{0,300}", norm, re.IGNORECASE):
        chunk = m_tg.group(0)
        for m_tf in re.finditer(r'"([A-Za-z0-9_.-]{3,40})"', chunk):
            cand = m_tf.group(1)
            if cand.lower() in ("key_datas", "key_data", "settings0", "settings1", "usertag", "map0", "map1") or cand.startswith("D877F783D5D3EF8C"):
                _add_unique(telegram_stolen_files, cand)

    # 8. Embedded Base64 second-stage C2 bot decoding (`app_id`, API endpoints, bot commands)
    stage2_app_ids: list[str] = []
    stage2_api_endpoints: list[str] = []
    stage2_poll_endpoints: list[str] = []
    stage2_bot_commands: list[str] = []
    decoded_stage2_count = 0

    seen_b64: set[int] = set()
    for m_b64 in re.finditer(r"[A-Za-z0-9+/]{180,}={0,2}", norm):
        blob = m_b64.group(0)
        pad = (-len(blob)) % 4
        try:
            dec = base64.b64decode(blob + "=" * pad).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(dec) < 60 or hash(dec) in seen_b64:
            continue
        printable = sum(1 for c in dec if 32 <= ord(c) < 127 or c in "\r\n\t") / len(dec)
        if printable < 0.85:
            continue
        seen_b64.add(hash(dec))
        decoded_stage2_count += 1
        dnorm = dec.replace('\\\\"', '"').replace('\\"', '"')

        for m_aid in re.finditer(r'\bset\s+app_id\s+to\s+"([^"]{2,64})"', dnorm, re.IGNORECASE):
            _add_unique(stage2_app_ids, m_aid.group(1))
        for m_ep in re.finditer(r'"(/api/[A-Za-z0-9_/-]+/)"', dnorm):
            ep = m_ep.group(1)
            _add_unique(stage2_api_endpoints, ep)
            if any(k in ep.lower() for k in ("action", "cmd", "command", "task", "poll", "job")):
                _add_unique(stage2_poll_endpoints, ep)
        for m_cmd in re.finditer(r'is\s+equal\s+to\s+"(uninstall|repeat|doshell|enablesocks5|exec|update|shell)"', dnorm, re.IGNORECASE):
            _add_unique(stage2_bot_commands, m_cmd.group(1))

    # 9. AppleScript Stealer Handler & Keychain Analysis (Poseidon / AMOS / Odyssey / Banshee)
    handlers: list[str] = []
    firefox_collector_function: str | None = None
    chromium_collector_function: str | None = None
    uuid_extract_length: int | None = None
    grab_folder_size_limit_mb: int | None = None
    firefox_wallet_pref_file: str | None = None
    keychain_password_commands: list[str] = []

    for hm in re.finditer(
        r"(?ms)^\s*on\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)(.*?)^\s*end\s+\1\b",
        text,
    ):
        hname = hm.group(1)
        hargs = hm.group(2)
        hbody = hm.group(3)
        _add_unique(handlers, hname)

        # Firefox collector handler (collects cookies.sqlite / key4.db / logins.json or invokes firewallets)
        if firefox_collector_function is None and (
            any(k in hbody for k in ("cookies.sqlite", "key4.db", "logins.json", "formhistory.sqlite"))
            or "firewallets(" in hbody
        ):
            firefox_collector_function = hname

        # Chromium browser/plugin collector handler
        if chromium_collector_function is None and (
            "chromium" in hname.lower() or "chromium_map" in hargs.lower()
        ) and any(k in hbody.lower() for k in ("plugin", "local extension", "cookies", "login data", "profile")):
            chromium_collector_function = hname

        # UUID fixed-width inclusive range (`text <var> thru (<var> + N)` -> inclusive length N + 1)
        if uuid_extract_length is None and ("uuid" in hname.lower() or "uuid" in hbody.lower()):
            um = re.search(
                r"text\s+([A-Za-z_][A-Za-z0-9_]*)\s+thru\s+\(\s*\1\s*\+\s*(\d{1,4})\s*\)",
                hbody,
                re.IGNORECASE,
            )
            if um:
                uuid_extract_length = int(um.group(2)) + 1

        # Recursive folder grabber byte limit (`<N> * 1024 * 1024`)
        if grab_folder_size_limit_mb is None and ("limit" in hname.lower() or "grab" in hname.lower()):
            sm = re.search(r"\b(\d{1,4})\s*\*\s*1024\s*\*\s*1024\b", hbody)
            if sm:
                grab_folder_size_limit_mb = int(sm.group(1))

        # Firefox wallet preference lookup file (e.g. `GetUUID(firepath & "/prefs.js", ...)`)
        if firefox_wallet_pref_file is None and ("wallet" in hname.lower() or "fire" in hname.lower()):
            pm = re.search(r'"/([A-Za-z0-9_.-]+\.(?:js|json|sqlite|db))"', hbody, re.IGNORECASE)
            if pm:
                firefox_wallet_pref_file = pm.group(1)

    # macOS Keychain master-password shell commands (`security ... find-generic-password ...`)
    for km in re.finditer(
        r'do\s+shell\s+script\s+"((?:[^"\\]|\\.)*find-generic-password(?:[^"\\]|\\.)*)"',
        text,
        re.IGNORECASE,
    ):
        unesc = km.group(1).replace('\\\\"', '"').replace('\\"', '"').strip()
        _add_unique(keychain_password_commands, unesc)

    exfil_ips = list(iocs["ips"])

    has_signal = any([
        c2_base_urls,
        build_ids,
        fake_password_dialogs,
        password_verification_commands,
        persistence_directories,
        staging_archive_paths,
        stage2_app_ids,
        stage2_api_endpoints,
        keychain_password_commands,
        firefox_collector_function,
        chromium_collector_function,
    ])
    if not has_signal:
        return None, [], iocs

    if keychain_password_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": "macOS Keychain Master Password Extraction via `security find-generic-password`",
                "description": f"Queries macOS Keychain via shell command: `{keychain_password_commands[0]}`.",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1555.001",
                "score_weight": 85,
                "source": "static",
                "evidence": {"keychain_password_commands": keychain_password_commands},
            }
        )

    if fake_password_dialogs or password_verification_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": "macOS Fake Password Dialog Phishing & `dscl` Credential Verification",
                "description": (
                    f"Prompts victim via fake `display dialog` ({fake_password_dialogs[:1]}) "
                    f"and verifies password using {password_verification_commands}."
                ),
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1056.002",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "dialogs": fake_password_dialogs,
                    "verification_commands": password_verification_commands,
                },
            }
        )

    if c2_base_urls or staging_archive_paths or build_ids:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exfiltration",
                "title": f"macOS AppleScript Infostealer Exfiltration ({', '.join(c2_base_urls[:2])})",
                "description": (
                    f"Stages stolen data (Telegram={telegram_stolen_files}) into {staging_archive_paths} "
                    f"and uploads to {c2_base_urls} (buildid={build_ids})."
                ),
                "mitre_tactic": "Exfiltration",
                "mitre_technique": "T1041",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "c2_base_urls": c2_base_urls,
                    "build_ids": build_ids,
                    "staging_archive_paths": staging_archive_paths,
                    "telegram_stolen_files": telegram_stolen_files,
                },
            }
        )

    if persistence_directories or stage2_api_endpoints:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"macOS LaunchDaemon Persistence & Stage-2 C2 Bot (app_id={stage2_app_ids[:1]})",
                "description": (
                    f"Installs persistence in {persistence_directories} running Base64 stage-2 bot "
                    f"(app_id={stage2_app_ids}, APIs={stage2_api_endpoints}, cmds={stage2_bot_commands})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.004",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "persistence_directories": persistence_directories,
                    "stage2_app_ids": stage2_app_ids,
                    "stage2_api_endpoints": stage2_api_endpoints,
                    "stage2_poll_endpoints": stage2_poll_endpoints,
                    "stage2_bot_commands": stage2_bot_commands,
                },
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "c2_base_urls": c2_base_urls,
        "build_ids": build_ids,
        "fake_password_dialogs": fake_password_dialogs,
        "password_verification_commands": password_verification_commands,
        "persistence_directories": persistence_directories,
        "staging_archive_paths": staging_archive_paths,
        "telegram_stolen_files": telegram_stolen_files,
        "decoded_stage2_count": decoded_stage2_count,
        "stage2_app_ids": stage2_app_ids,
        "stage2_api_endpoints": stage2_api_endpoints,
        "stage2_poll_endpoints": stage2_poll_endpoints,
        "stage2_bot_commands": stage2_bot_commands,
        "handlers": handlers,
        "firefox_collector_function": firefox_collector_function,
        "chromium_collector_function": chromium_collector_function,
        "uuid_extract_length": uuid_extract_length,
        "grab_folder_size_limit_mb": grab_folder_size_limit_mb,
        "grab_folder_size_limit_str": f"{grab_folder_size_limit_mb} MB" if grab_folder_size_limit_mb is not None else None,
        "firefox_wallet_pref_file": firefox_wallet_pref_file,
        "keychain_password_commands": keychain_password_commands,
        "exfil_ips": exfil_ips,
    }
    return meta, indicators, iocs
