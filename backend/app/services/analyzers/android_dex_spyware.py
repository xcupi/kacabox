"""KacaBox Pure-Python Android AXML Manifest & Dalvik DEX Spyware/RAT Analyzer.

Purely static analysis (zero apktool/jadx/androguard dependency, NEVER executes APKs):
1. Parses Android Binary XML (`AndroidManifest.xml`) `RES_STRING_POOL_TYPE` and
   `START_ELEMENT` chunks to extract exact `package_name`, `services`, `receivers`,
   `activities`, and dangerous spyware permissions.
2. Parses Dalvik DEX (`dex\\n`) `string_ids`, `type_ids`, `field_ids`, `method_ids`,
   `class_defs`, `static_values`, and Dalvik bytecode (`const-string` / `invoke-*`)
   with exact Dalvik opcode widths:
   - Extracts `BuildConfig` static field maps (`BUILD_TYPE`, `APPLICATION_ID`, etc.)
   - Inventories app-package classes & methods (filtering AndroidX/Support noise)
   - Detects C2 command dispatchers (`smslogs`, `capscreen`, `recordmic`, `updateApp`, etc.)
   - Extracts call-log harvesting methods & fields (`CallLogLister` / `listCallLog`)
   - Extracts battery telemetry fields (`health`, `level`, ..., `voltage`)
   - Filters non-boilerplate C2 URLs & domains into KacaBox IOCs
"""

from __future__ import annotations

import re
import struct
from typing import Any
from urllib.parse import urlparse


_DANGEROUS_PERMS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.CALL_PHONE",
}

_BATTERY_KEYS = {"health", "level", "plugged", "present", "scale", "status", "technology", "temperature", "voltage"}
_CALLLOG_KEYS = {"_id", "type", "date", "duration", "number", "name", "raw_contact_id", "cached_name", "countryiso", "geocoded_location"}
_RAT_CMD_HINTS = (
    "sms", "call", "mic", "screen", "cam", "update", "download", "upload",
    "delete", "ping", "vibrate", "toast", "loc", "dir", "contact", "record", "shell",
)
_BENIGN_URL_HOSTS = {
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "apache.org",
    "www.apache.org",
    "xmlpull.org",
}

# Exact Dalvik bytecode instruction width in 16-bit code units (opcodes 0x00..0xE2)
_DALVIK_WIDTH: dict[int, int] = {
    # 1-unit (10x, 12x, 11n, 11x, 10t)
    **{op: 1 for op in (
        0x00, 0x01, 0x04, 0x07, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x1D, 0x1E, 0x21, 0x27, 0x28,
        *range(0x7B, 0x90), *range(0xB0, 0xD0),
    )},
    # 2-unit (22x, 21t, 21s, 21h, 21c, 23x, 22b, 22t, 22s, 22c, 20t)
    **{op: 2 for op in (
        0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F,
        0x20, 0x22, 0x23, 0x29, *range(0x2D, 0x6E), *range(0x90, 0xB0), *range(0xD0, 0xE3),
    )},
    # 3-unit (32x, 30t, 31t, 31i, 31c, 35c, 3rc)
    **{op: 3 for op in (
        0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C,
        0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78,
    )},
    # 5-unit (51l: const-wide)
    0x18: 5,
}


def parse_android_manifest_axml(axml: bytes) -> dict[str, Any]:
    """Parse Android Binary XML (`AndroidManifest.xml`) into structured manifest metadata."""
    out: dict[str, Any] = {
        "package_name": "",
        "version_name": "",
        "platform_build_version": "",
        "activities": [],
        "services": [],
        "receivers": [],
        "permissions": [],
        "dangerous_permissions": [],
    }
    if len(axml) < 16 or struct.unpack_from("<H", axml, 0)[0] != 0x0003:
        return out

    strings: list[str] = []
    pos = 8
    while pos + 8 <= len(axml):
        ctype, hsz, csz = struct.unpack_from("<HHI", axml, pos)
        if csz < 8 or pos + csz > len(axml):
            break
        if ctype == 0x0001 and pos + 28 <= len(axml):  # RES_STRING_POOL_TYPE
            scnt, _, flags, sstart, _ = struct.unpack_from("<IIIII", axml, pos + 8)
            is_utf8 = bool(flags & (1 << 8))
            if pos + hsz + 4 * scnt <= len(axml):
                offsets = struct.unpack_from(f"<{scnt}I", axml, pos + hsz)
                base = pos + sstart
                for off in offsets:
                    p = base + off
                    if p >= len(axml):
                        strings.append("")
                        continue
                    try:
                        if is_utf8:
                            u16 = axml[p]
                            p += 2 if (u16 & 0x80) else 1
                            u8 = axml[p]
                            p += 2 if (u8 & 0x80) else 1
                            strings.append(axml[p : p + u8].decode("utf-8", errors="replace"))
                        else:
                            ln = struct.unpack_from("<H", axml, p)[0]
                            p += 2
                            strings.append(axml[p : p + 2 * ln].decode("utf-16-le", errors="replace"))
                    except Exception:
                        strings.append("")
        elif ctype == 0x0102 and pos + 36 <= len(axml):  # RES_XML_START_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", axml, pos + 20)[0]
            attr_cnt = struct.unpack_from("<H", axml, pos + 28)[0]
            tag = strings[name_idx] if name_idx < len(strings) else ""
            attrs: dict[str, str] = {}
            ap = pos + 36
            for _ in range(attr_cnt):
                if ap + 20 > pos + csz:
                    break
                _, an_idx, raw_idx, _, _ = struct.unpack_from("<IIIII", axml, ap)
                ap += 20
                an = strings[an_idx] if an_idx < len(strings) else ""
                if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                    attrs[an] = strings[raw_idx]
            if tag == "manifest":
                out["package_name"] = attrs.get("package", "")
                out["version_name"] = attrs.get("versionName", "")
                out["platform_build_version"] = attrs.get("platformBuildVersionName", "")
            elif tag == "uses-permission":
                perm = attrs.get("name", "")
                if perm and perm not in out["permissions"]:
                    out["permissions"].append(perm)
                    if perm in _DANGEROUS_PERMS:
                        out["dangerous_permissions"].append(perm)
            elif tag in ("activity", "service", "receiver"):
                cname = attrs.get("name", "")
                if cname.startswith(".") and out["package_name"]:
                    cname = out["package_name"] + cname
                key = {"activity": "activities", "service": "services", "receiver": "receivers"}[tag]
                if cname and cname not in out[key]:
                    out[key].append(cname)
        pos += csz

    out["permissions"].sort()
    out["dangerous_permissions"].sort()
    return out


def _read_uleb128(buf: bytes, p: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while p < len(buf):
        b = buf[p]
        p += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, p
        shift += 7
    return res, p


def _scan_dalvik_method(
    dex: bytes,
    code_off: int,
    dex_strs: list[str],
    dex_methods: list[tuple[str, str]],
) -> tuple[list[str], list[str]]:
    """Extract `const-string` literals and `invoke-*` calls from a Dalvik method accurately."""
    if code_off <= 0 or code_off + 16 > len(dex):
        return [], []
    insns_size = struct.unpack_from("<I", dex, code_off + 12)[0]
    if insns_size == 0 or code_off + 16 + insns_size * 2 > len(dex):
        return [], []
    units = struct.unpack_from(f"<{insns_size}H", dex, code_off + 16)

    loaded_strs: list[str] = []
    invoked: list[str] = []
    i = 0
    n = len(units)
    while i < n:
        u0 = units[i]
        # Skip Dalvik pseudo-instruction payloads (packed-switch 0x0100, sparse-switch 0x0200, fill-array 0x0300)
        if u0 == 0x0100 and i + 1 < n:
            i += 4 + 2 * units[i + 1]
            continue
        if u0 == 0x0200 and i + 1 < n:
            i += 2 + 4 * units[i + 1]
            continue
        if u0 == 0x0300 and i + 3 < n:
            ew = units[i + 1]
            sz = units[i + 2] | (units[i + 3] << 16)
            i += 4 + ((sz * ew + 1) // 2)
            continue

        op = u0 & 0xFF
        if op == 0x1A and i + 1 < n:  # const-string
            sid = units[i + 1]
            if sid < len(dex_strs):
                loaded_strs.append(dex_strs[sid])
            i += 2
            continue
        if op == 0x1B and i + 2 < n:  # const-string/jumbo
            sid = units[i + 1] | (units[i + 2] << 16)
            if sid < len(dex_strs):
                loaded_strs.append(dex_strs[sid])
            i += 3
            continue
        if op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78) and i + 2 < n:
            mid = units[i + 1]
            if mid < len(dex_methods):
                invoked.append(f"{dex_methods[mid][0]}.{dex_methods[mid][1]}")
            i += 3
            continue
        i += _DALVIK_WIDTH.get(op, 1)

    return loaded_strs, invoked


def _decode_dex_encoded_array(dex: bytes, off: int, dex_strs: list[str]) -> list[Any]:
    if off <= 0 or off >= len(dex):
        return []
    sz, p = _read_uleb128(dex, off)
    vals: list[Any] = []
    for _ in range(min(sz, 64)):
        if p >= len(dex):
            break
        hdr = dex[p]
        p += 1
        vt = hdr & 0x1F
        va = (hdr >> 5) & 0x07
        if vt == 0x17:  # VALUE_STRING
            idx = int.from_bytes(dex[p : p + va + 1], "little")
            p += va + 1
            vals.append(dex_strs[idx] if idx < len(dex_strs) else "")
        elif vt == 0x1F:  # VALUE_BOOLEAN
            vals.append(bool(va))
        elif vt == 0x1E:  # VALUE_NULL
            vals.append(None)
        elif vt in (0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11):
            vals.append(int.from_bytes(dex[p : p + va + 1], "little"))
            p += va + 1
        else:
            break
    return vals


def analyze_dex_spyware(
    dex: bytes,
    package_name: str = "",
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Statically parse Dalvik DEX classes, BuildConfig, telemetry harvesters & C2 dispatchers."""
    if len(dex) < 0x70 or not dex.startswith(b"dex\n"):
        return {}, [], {"urls": [], "domains": [], "ips": []}

    try:
        str_cnt, str_off, typ_cnt, typ_off, _pro_cnt, _pro_off, fld_cnt, fld_off, mth_cnt, mth_off, cls_cnt, cls_off = (
            struct.unpack_from("<12I", dex, 56)
        )
        dex_strs: list[str] = []
        for i in range(min(str_cnt, 100_000)):
            off = struct.unpack_from("<I", dex, str_off + 4 * i)[0]
            _, p = _read_uleb128(dex, off)
            end = dex.find(b"\x00", p)
            dex_strs.append(dex[p:end].decode("utf-8", errors="replace") if end != -1 else "")

        dex_types = [
            dex_strs[struct.unpack_from("<I", dex, typ_off + 4 * i)[0]]
            for i in range(min(typ_cnt, 65_536))
        ]
        dex_fields: list[tuple[str, str]] = []
        for i in range(min(fld_cnt, 100_000)):
            cidx, _tidx, nidx = struct.unpack_from("<HHI", dex, fld_off + 8 * i)
            dex_fields.append(
                (dex_types[cidx] if cidx < len(dex_types) else "", dex_strs[nidx] if nidx < len(dex_strs) else "")
            )
        dex_methods: list[tuple[str, str]] = []
        for i in range(min(mth_cnt, 100_000)):
            cidx, _pidx, nidx = struct.unpack_from("<HHI", dex, mth_off + 8 * i)
            dex_methods.append(
                (dex_types[cidx] if cidx < len(dex_types) else "", dex_strs[nidx] if nidx < len(dex_strs) else "")
            )
    except Exception:
        return {}, [], {"urls": [], "domains": [], "ips": []}

    # Determine app package prefix in Dalvik descriptor form (`Lcom/example/appcode/`)
    pkg_prefix = ""
    if package_name:
        segs = package_name.split(".")
        pkg_prefix = "L" + "/".join(segs[: min(3, len(segs))]) + "/"

    app_classes: list[dict[str, Any]] = []
    build_configs: list[dict[str, Any]] = []
    call_log_harvesters: list[dict[str, Any]] = []
    battery_collectors: list[dict[str, Any]] = []
    c2_dispatchers: list[dict[str, Any]] = []
    c2_urls: list[str] = []
    c2_domains: list[str] = []

    for s in dex_strs:
        if s.startswith(("http://", "https://")) and len(s) >= 12:
            parsed = urlparse(s)
            host = (parsed.hostname or "").lower()
            if host and host not in _BENIGN_URL_HOSTS and "." in host:
                if s not in c2_urls:
                    c2_urls.append(s)
                if host not in c2_domains:
                    c2_domains.append(host)

    for i in range(min(cls_cnt, 16_384)):
        cidx, _acc, _sidx, _ioff, _srcidx, _aoff, cdoff, svoff = struct.unpack_from("<8I", dex, cls_off + 32 * i)
        if cidx >= len(dex_types):
            continue
        cname = dex_types[cidx]
        is_build_cfg = cname.endswith("/BuildConfig;")
        is_app_cls = (
            (bool(pkg_prefix) and cname.startswith(pkg_prefix))
            or (not pkg_prefix and not cname.startswith(("Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Ldalvik/", "Lkotlin/", "Lcom/google/")))
        )
        if not is_build_cfg and not is_app_cls:
            continue
        if not cdoff or "/R$" in cname or cname.endswith("/R;"):
            continue

        p = cdoff
        sf, p = _read_uleb128(dex, p)
        inf, p = _read_uleb128(dex, p)
        dm, p = _read_uleb128(dex, p)
        vm, p = _read_uleb128(dex, p)

        sfields: list[str] = []
        fid = 0
        for _ in range(sf):
            diff, p = _read_uleb128(dex, p)
            fid += diff
            _, p = _read_uleb128(dex, p)
            sfields.append(dex_fields[fid][1] if fid < len(dex_fields) else "")
        for _ in range(inf):
            _, p = _read_uleb128(dex, p)
            _, p = _read_uleb128(dex, p)

        if is_build_cfg and svoff and sfields:
            vals = _decode_dex_encoded_array(dex, svoff, dex_strs)
            bc_map = {k: v for k, v in zip(sfields, vals)}
            bc_map["class"] = cname
            build_configs.append(bc_map)

        method_names: list[str] = []
        for cnt in (dm, vm):
            mid = 0
            for _ in range(cnt):
                diff, p = _read_uleb128(dex, p)
                mid += diff
                _, p = _read_uleb128(dex, p)
                code_off, p = _read_uleb128(dex, p)
                if mid >= len(dex_methods):
                    continue
                mname = dex_methods[mid][1]
                if mname not in ("<init>", "<clinit>") and mname not in method_names:
                    method_names.append(mname)
                if not is_app_cls or not code_off:
                    continue

                loaded_strs, invoked = _scan_dalvik_method(dex, code_off, dex_strs, dex_methods)
                if not loaded_strs:
                    continue

                # 1. Call-log harvester detection
                cl_fields: list[str] = []
                for s in loaded_strs:
                    if s in _CALLLOG_KEYS and s not in cl_fields:
                        cl_fields.append(s)
                if len(cl_fields) >= 4 or ("calllog" in cname.lower() and len(cl_fields) >= 3):
                    call_log_harvesters.append(
                        {
                            "class": cname,
                            "method": mname,
                            "fields": cl_fields,
                            "field_count": len(cl_fields),
                        }
                    )

                # 2. Battery telemetry detection
                bat_fields: list[str] = []
                for s in loaded_strs:
                    if s in _BATTERY_KEYS and s not in bat_fields:
                        bat_fields.append(s)
                if len(bat_fields) >= 5:
                    battery_collectors.append(
                        {
                            "class": cname,
                            "method": mname,
                            "fields": bat_fields,
                            "field_count": len(bat_fields),
                            "last_field": bat_fields[-1],
                        }
                    )

                # 3. C2 command dispatcher detection (exact string comparisons against RAT commands)
                cmd_tokens: list[str] = []
                for s in loaded_strs:
                    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{2,20}", s):
                        sl = s.lower()
                        if any(h in sl for h in _RAT_CMD_HINTS) and s not in cmd_tokens:
                            cmd_tokens.append(s)
                if len(cmd_tokens) >= 6:
                    categorized: dict[str, list[str]] = {
                        "sms_commands": [c for c in cmd_tokens if "sms" in c.lower()],
                        "update_commands": [c for c in cmd_tokens if "update" in c.lower()],
                        "screenshot_commands": [c for c in cmd_tokens if "screen" in c.lower()],
                        "mic_commands": [c for c in cmd_tokens if "mic" in c.lower()],
                        "call_commands": [c for c in cmd_tokens if "call" in c.lower() or "recordcal" in c.lower()],
                    }
                    c2_dispatchers.append(
                        {
                            "class": cname,
                            "method": mname,
                            "command_count": len(cmd_tokens),
                            "commands": cmd_tokens,
                            **categorized,
                        }
                    )

        if is_app_cls and method_names:
            app_classes.append({"class": cname, "methods": method_names[:25]})

    meta: dict[str, Any] = {
        "app_class_count": len(app_classes),
        "app_classes": app_classes[:40],
        "build_configs": build_configs,
        "call_log_harvesters": call_log_harvesters,
        "battery_collectors": battery_collectors,
        "c2_dispatchers": c2_dispatchers,
        "c2_urls": c2_urls,
        "c2_domains": c2_domains,
    }

    indicators: list[dict[str, Any]] = []
    if c2_dispatchers or c2_urls:
        cmd_cnt = sum(d["command_count"] for d in c2_dispatchers)
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "Android RAT C2 Command Dispatcher & Endpoint",
                "description": (
                    f"Detected {len(c2_dispatchers)} C2 command handler(s) ({cmd_cnt} RAT commands) "
                    f"and {len(c2_urls)} C2 URL(s): {', '.join(c2_urls[:3]) or 'dynamic'}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1437.001",
                "score_weight": 55,
                "source": "static",
            }
        )
    if call_log_harvesters or battery_collectors:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Collection",
                "title": "Android Spyware Telemetry & Call-Log Harvesting",
                "description": (
                    f"Call-log harvester(s)={len(call_log_harvesters)}, "
                    f"battery telemetry collector(s)={len(battery_collectors)}."
                ),
                "mitre_tactic": "Collection",
                "mitre_technique": "T1433",
                "score_weight": 35,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": c2_urls, "domains": c2_domains, "ips": []}
