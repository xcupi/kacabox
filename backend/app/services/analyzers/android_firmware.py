"""Static analyzer for Android firmware (Allwinner IMAGEWTY), tampered ARM runtime
libraries (libandroid_runtime.so), and multi-stage Dalvik DEX / JAR payloads
(e.g., BadBox / ShadowStream / Triada-style firmware backdoors).

All analysis is strictly static (pure-Python parsing, crypto decryption, and
Dalvik bytecode inspection — zero sample execution).
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import struct
import zipfile
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# Dalvik opcode lengths in 16-bit code units
_DEX_OP_LEN: dict[int, int] = {
    0x00: 1, 0x01: 1, 0x02: 2, 0x03: 3, 0x04: 1, 0x05: 2, 0x06: 3, 0x07: 1, 0x08: 2, 0x09: 3,
    0x0A: 1, 0x0B: 1, 0x0C: 1, 0x0D: 1, 0x0E: 1, 0x0F: 1, 0x10: 1, 0x11: 1, 0x12: 1, 0x13: 2,
    0x14: 3, 0x15: 2, 0x16: 2, 0x17: 3, 0x18: 5, 0x19: 2, 0x1A: 2, 0x1B: 3, 0x1C: 2, 0x1D: 1,
    0x1E: 1, 0x1F: 2, 0x20: 2, 0x21: 1, 0x22: 2, 0x23: 2, 0x24: 3, 0x25: 3, 0x26: 3, 0x27: 1,
    0x28: 1, 0x29: 2, 0x2A: 3, 0x2B: 3, 0x2C: 3,
}
for _o in range(0x2D, 0x3E):
    _DEX_OP_LEN[_o] = 2
for _o in range(0x44, 0x6E):
    _DEX_OP_LEN[_o] = 2
for _o in range(0x6E, 0x79):
    _DEX_OP_LEN[_o] = 3
for _o in range(0x7B, 0x90):
    _DEX_OP_LEN[_o] = 1
for _o in range(0x90, 0xB0):
    _DEX_OP_LEN[_o] = 2
for _o in range(0xB0, 0xD0):
    _DEX_OP_LEN[_o] = 1
for _o in range(0xD0, 0xE3):
    _DEX_OP_LEN[_o] = 2
for _o in range(0xFA, 0x100):
    _DEX_OP_LEN[_o] = 3

# Android WindowManager.LayoutParams flag constants (descending bit values)
_WINDOW_LAYOUT_FLAGS: list[tuple[int, str]] = [
    (0x00000200, "FLAG_LAYOUT_NO_LIMITS"),
    (0x00000100, "FLAG_LAYOUT_IN_SCREEN"),
    (0x00000080, "FLAG_KEEP_SCREEN_ON"),
    (0x00000040, "FLAG_DITHER"),
    (0x00000020, "FLAG_NOT_TOUCH_MODAL"),
    (0x00000010, "FLAG_NOT_TOUCHABLE"),
    (0x00000008, "FLAG_NOT_FOCUSABLE"),
    (0x00000004, "FLAG_BLUR_BEHIND"),
    (0x00000002, "FLAG_DIM_BEHIND"),
    (0x00000001, "FLAG_ALLOW_LOCK_WHILE_SCREEN_ON"),
]

_HEX32_RE = re.compile(r"^[0-9A-Fa-f]{32}$")
_URL_RE = re.compile(r"https?://[A-Za-z0-9._:/?&=+%#-]{4,}")
_HOST_PORT_RE = re.compile(r"^%s:(\d{2,5})$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _read_uleb128(buf: bytes, off: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while off < len(buf):
        b = buf[off]
        off += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, off


def _parse_dex_tables(data: bytes) -> dict[str, Any] | None:
    if len(data) < 112 or not data.startswith(b"dex\n"):
        return None
    str_cnt, str_off = struct.unpack_from("<II", data, 56)
    type_cnt, type_off = struct.unpack_from("<II", data, 64)
    field_cnt, field_off = struct.unpack_from("<II", data, 80)
    meth_cnt, meth_off = struct.unpack_from("<II", data, 88)
    cls_cnt, cls_off = struct.unpack_from("<II", data, 96)

    if str_cnt > 250000 or cls_cnt > 100000:
        return None

    strings: list[str] = []
    for i in range(str_cnt):
        if str_off + (i + 1) * 4 > len(data):
            break
        so = struct.unpack_from("<I", data, str_off + i * 4)[0]
        if so >= len(data):
            strings.append("")
            continue
        _, p = _read_uleb128(data, so)
        end = data.find(b"\x00", p)
        if end == -1:
            end = len(data)
        strings.append(data[p:end].decode("utf-8", errors="replace"))

    types: list[str] = []
    for i in range(type_cnt):
        if type_off + (i + 1) * 4 > len(data):
            break
        idx = struct.unpack_from("<I", data, type_off + i * 4)[0]
        types.append(strings[idx] if idx < len(strings) else "")

    fields: list[tuple[str, str, str]] = []
    for i in range(field_cnt):
        if field_off + (i + 1) * 8 > len(data):
            break
        cidx, tidx, nidx = struct.unpack_from("<HHI", data, field_off + i * 8)
        fields.append((
            types[cidx] if cidx < len(types) else "",
            types[tidx] if tidx < len(types) else "",
            strings[nidx] if nidx < len(strings) else "",
        ))

    methods: list[tuple[str, str]] = []
    for i in range(meth_cnt):
        if meth_off + (i + 1) * 8 > len(data):
            break
        cidx, _pidx, nidx = struct.unpack_from("<HHI", data, meth_off + i * 8)
        methods.append((
            types[cidx] if cidx < len(types) else "",
            strings[nidx] if nidx < len(strings) else "",
        ))

    classes: list[dict[str, Any]] = []
    for i in range(cls_cnt):
        if cls_off + (i + 1) * 32 > len(data):
            break
        cidx, _acc, _sidx, _ioff, _sfidx, _aoff, cdoff, svoff = struct.unpack_from("<IIIIIIII", data, cls_off + i * 32)
        classes.append({
            "name": types[cidx] if cidx < len(types) else "",
            "cdoff": cdoff,
            "svoff": svoff,
        })

    return {
        "strings": strings,
        "types": types,
        "fields": fields,
        "methods": methods,
        "classes": classes,
    }


def _read_static_string_values(data: bytes, svoff: int, strings: list[str]) -> list[str]:
    if not svoff or svoff >= len(data):
        return []
    out: list[str] = []
    p = svoff
    cnt, p = _read_uleb128(data, p)
    for _ in range(min(cnt, 256)):
        if p >= len(data):
            break
        b = data[p]
        p += 1
        vtype = b & 0x1F
        varg = b >> 5
        if vtype == 0x17:  # VALUE_STRING
            n = varg + 1
            if p + n > len(data):
                break
            idx = int.from_bytes(data[p : p + n], "little")
            p += n
            if idx < len(strings):
                out.append(strings[idx])
        elif vtype in (0x1E, 0x1F):  # NULL / BOOLEAN
            continue
        elif vtype in (0x1C, 0x1D):  # ARRAY / ANNOTATION -> stop parsing complex nested values
            break
        else:
            p += varg + 1
    return out


def decrypt_xencrypt_zip(enc_data: bytes, key: bytes = b"a1$x1>") -> bytes:
    """Decrypt BadBox/ShadowStream XEncryptUtil.b chunk-encrypted archive (1024-byte blocks: XOR + ROR1)."""
    out = bytearray()
    klen = len(key)
    for off in range(0, len(enc_data), 1024):
        chunk = bytearray(enc_data[off : off + 1024])
        for i in range(len(chunk)):
            chunk[i] ^= key[i % klen]
        if len(chunk) > 1:
            out.append(chunk[-1])
            out.extend(chunk[:-1])
        else:
            out.extend(chunk)
    return bytes(out)


def decrypt_asshow_aes_cbc_jar(enc_data: bytes, hex_key: str = "01020304050001020304060660708090") -> bytes:
    """Decrypt com.asshow.asshow Stage 3 .data payload (AES-128-CBC with key == IV) into a JAR."""
    key = bytes.fromhex(hex_key)
    return unpad(AES.new(key, AES.MODE_CBC, iv=key).decrypt(enc_data), 16)


def decode_window_layout_flags(flag_mask: int) -> list[str]:
    """Decode Android WindowManager.LayoutParams integer bitmask into flag names (descending value)."""
    return [name for bit, name in _WINDOW_LAYOUT_FLAGS if flag_mask & bit]


def _tc_decode(s: str, key: bytes = b"sijifniwu9nwnfl") -> str | None:
    if len(s) < 4 or len(s) % 4 != 0:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", s):
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
        return None
    dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    try:
        txt = dec.decode("utf-8", errors="strict")
    except Exception:
        return None
    if txt and all(32 <= ord(c) < 127 for c in txt):
        return txt
    return None


def analyze_allwinner_imagewty_header(data: bytes, filename: str = "") -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Inspect Allwinner IMAGEWTY Android TV box firmware header and partition table."""
    if len(data) < 0x400 or not data.startswith(b"IMAGEWTY"):
        return {}, [], {"urls": [], "domains": [], "ips": []}

    hdr_ver, hdr_size = struct.unpack_from("<II", data, 8)
    item_cnt = struct.unpack_from("<I", data, 0x3C)[0]
    items: list[dict[str, Any]] = []
    table_off = 0x400
    for i in range(min(item_cnt, 128)):
        ent_off = table_off + i * 0x400
        if ent_off + 0x400 > len(data):
            break
        maintype = data[ent_off + 0x08 : ent_off + 0x10].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        subtype = data[ent_off + 0x10 : ent_off + 0x20].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        fname = data[ent_off + 0x24 : ent_off + 0x124].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        dlen, _, doff = struct.unpack_from("<III", data, ent_off + 0x124)
        items.append({"maintype": maintype, "subtype": subtype, "filename": fname, "offset": doff, "size": dlen})

    meta = {
        "format": "Allwinner IMAGEWTY",
        "header_version": hex(hdr_ver),
        "header_size": hdr_size,
        "item_count": item_cnt,
        "partitions": [it["filename"] for it in items if it["filename"]][:40],
    }
    inds = [
        {
            "severity": "informative",
            "category": "Firmware Analysis",
            "title": "Allwinner IMAGEWTY Android Firmware Image Parsed",
            "description": f"Parsed {len(items)} firmware partition entries (including super/boot/system images).",
            "mitre_tactic": "Persistence",
            "mitre_technique": "T1542",
            "score_weight": 0,
            "source": "static",
            "evidence": {"item_count": item_cnt, "sample_partitions": meta["partitions"][:10]},
        }
    ]
    return meta, inds, {"urls": [], "domains": [], "ips": []}


def analyze_android_runtime_elf(data: bytes, filename: str = "") -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Detect tampered Android libandroid_runtime.so with embedded XOR-encoded Stage 1 DEX."""
    if not data.startswith(b"\x7fELF"):
        return {}, [], {"urls": [], "domains": [], "ips": []}

    has_log_hook = b"android_util_Log_println_native" in data
    has_cutecode = b"Cutecode" in data
    # Search for single-byte XOR'd "dex\n035\x00" (e.g. XOR 0x2f -> b"KJM%\x1f\x1c\x1a\x2f")
    dex_magic = b"dex\n035\x00"
    embedded_dex: bytes | None = None
    embedded_xor_key: int | None = None
    embedded_offset: int | None = None

    for k in (0x2F, 0x5A, 0xAA, 0xFF):
        pat = bytes(b ^ k for b in dex_magic)
        pos = data.find(pat)
        if pos != -1 and pos + 40 <= len(data):
            hdr = bytes(b ^ k for b in data[pos : pos + 40])
            file_size = struct.unpack_from("<I", hdr, 32)[0]
            if 1024 <= file_size <= len(data) - pos:
                embedded_dex = bytes(b ^ k for b in data[pos : pos + file_size])
                embedded_xor_key = k
                embedded_offset = pos
                break

    if not (has_cutecode or embedded_dex):
        return {}, [], {"urls": [], "domains": [], "ips": []}

    meta: dict[str, Any] = {
        "family": "BadBox/ShadowStream Android Runtime Implant",
        "log_hook_symbol": "android_util_Log_println_native" if has_log_hook else None,
        "obfuscation_symbol": "Cutecode" if has_cutecode else None,
    }
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if embedded_dex is not None and embedded_xor_key is not None and embedded_offset is not None:
        dex_sha256 = hashlib.sha256(embedded_dex).hexdigest()
        meta["embedded_stage1_dex"] = {
            "offset": hex(embedded_offset),
            "size_bytes": len(embedded_dex),
            "xor_key": hex(embedded_xor_key),
            "sha256": dex_sha256,
        }
        indicators.append(
            {
                "severity": "malicious",
                "category": "Firmware Persistence / Runtime Implant",
                "title": "Tampered libandroid_runtime.so with XOR-Encoded Stage 1 DEX",
                "description": (
                    f"Recovered {len(embedded_dex)}-byte Stage 1 DEX at {hex(embedded_offset)} "
                    f"(XOR {hex(embedded_xor_key)}, SHA256 {dex_sha256})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1542",
                "score_weight": 90,
                "source": "static",
                "evidence": meta["embedded_stage1_dex"],
            }
        )
        # Recursively inspect the recovered Stage 1 DEX
        dex_meta, dex_inds, dex_iocs = analyze_android_dex_deep(embedded_dex, "stage1.dex")
        if dex_meta:
            meta["stage1_dex_analysis"] = dex_meta
            indicators.extend(dex_inds)
            for k_ioc in ("urls", "domains", "ips"):
                iocs[k_ioc] = sorted(set(iocs[k_ioc]) | set(dex_iocs.get(k_ioc, [])))

    return meta, indicators, iocs


def analyze_android_dex_deep(
    data: bytes,
    filename: str = "",
    manifest_text: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Deep static analyzer for Android Dalvik DEX / multi-stage plugin JAR payloads."""
    parsed = _parse_dex_tables(data)
    if not parsed:
        return {}, [], {"urls": [], "domains": [], "ips": []}

    strings: list[str] = parsed["strings"]
    fields = parsed["fields"]
    methods = parsed["methods"]
    classes = parsed["classes"]

    meta: dict[str, Any] = {
        "class_count": len(classes),
        "string_count": len(strings),
        "dex_sha256": hashlib.sha256(data).hexdigest(),
    }
    indicators: list[dict[str, Any]] = []
    urls: set[str] = set()
    domains: set[str] = set()
    ips: set[str] = set()

    # 1. Extract manifest attributes if provided (e.g. Stage 3 b.jar)
    if manifest_text:
        mf_attrs: dict[str, str] = {}
        for line in manifest_text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                mf_attrs[k.strip()] = v.strip()
        if mf_attrs:
            meta["jar_manifest"] = mf_attrs
            if "i" in mf_attrs:
                meta["entry_class_manifest_attr"] = {"attribute": "i", "value": mf_attrs["i"]}

    # 2. Check Stage 1 TCUtils (Base64 + XOR key "sijifniwu9nwnfl")
    tc_decoded: list[str] = []
    if "sijifniwu9nwnfl" in strings:
        for s in strings:
            dec = _tc_decode(s)
            if dec:
                tc_decoded.append(dec)
        meta["tcutils_decoded_count"] = len(tc_decoded)
        target_procs = [p for p in ("system_server", "zygote", "zygote64") if p in tc_decoded]
        if target_procs:
            meta["targeted_system_processes"] = target_procs
        persist_dirs = [d for d in tc_decoded if d.startswith("/data/system/")]
        if persist_dirs:
            meta["persistence_directories"] = sorted(set(persist_dirs))

    # 3. Extract embedded X.509 certificate fingerprints (e.g. Base64 PEM certs)
    cert_fps: list[str] = []
    for s in strings:
        if "BEGIN CERTIFICATE" in s:
            body = "".join(
                ln.strip()
                for ln in s.splitlines()
                if ln.strip() and not ln.strip().startswith("-----")
            )
            try:
                der = base64.b64decode(body)
                fp = ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
                cert_fps.append(fp)
            except Exception:
                pass
    if cert_fps:
        meta["embedded_cert_sha256"] = sorted(set(cert_fps))

    # 4. Decrypt AES-128-ECB Base64 URLs using any 32-hex key present in strings or TCUtils-decoded strings
    all_str_pool = list(strings) + tc_decoded
    aes_hex_keys = [s for s in all_str_pool if _HEX32_RE.match(s)]
    aes_ecb_urls: list[str] = []
    if aes_hex_keys:
        candidate_b64 = [
            s for s in all_str_pool
            if 24 <= len(s) <= 256 and len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/=]+", s)
        ]
        for hk in aes_hex_keys[:8]:
            try:
                kbytes = bytes.fromhex(hk)
                cipher = AES.new(kbytes, AES.MODE_ECB)
            except Exception:
                continue
            for b64s in candidate_b64:
                try:
                    raw = base64.b64decode(b64s, validate=True)
                    if not raw or len(raw) % 16 != 0:
                        continue
                    pt = unpad(cipher.decrypt(raw), 16).decode("utf-8", errors="strict")
                    if pt.startswith(("http://", "https://")):
                        aes_ecb_urls.append(pt)
                        urls.add(pt)
                except Exception:
                    continue
    if aes_ecb_urls:
        meta["decrypted_aes_ecb_urls"] = sorted(set(aes_ecb_urls))

    # 5. Decrypt com.asshow.asshow AES-256-CFB/NoPadding config strings (key padded with '0' to 32 bytes, zero IV)
    if "ky6u2nd6d" in strings:
        asshow_key = "ky6u2nd6d".ljust(32, "0").encode("utf-8")
        asshow_decoded: list[str] = []
        for s in strings:
            if len(s) >= 6 and len(s) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", s):
                try:
                    pt = AES.new(asshow_key, AES.MODE_CFB, iv=b"\x00" * 16, segment_size=128).decrypt(
                        bytes.fromhex(s)
                    ).decode("utf-8", errors="strict")
                    if pt and all(32 <= ord(c) < 127 for c in pt):
                        asshow_decoded.append(pt)
                        if pt.startswith(("http://", "https://")):
                            urls.add(pt)
                except Exception:
                    continue
        if asshow_decoded:
            meta["asshow_decoded_strings"] = asshow_decoded
            hex_keys_32 = [x for x in asshow_decoded if _HEX32_RE.match(x)]
            if hex_keys_32:
                meta["stage3_aes_cbc_key_hex"] = hex_keys_32[0]

    # 6. Decode com.liberty.lib byte-array XOR strings (detects Xposed anti-analysis & C2 hosts)
    liberty_decoded: list[str] = []
    has_liberty = any(c["name"].startswith("Lcom/liberty/lib/") for c in classes)
    if has_liberty:
        for cls in classes:
            if not cls["name"].startswith("Lcom/liberty/lib/") or not cls["cdoff"]:
                continue
            p = cls["cdoff"]
            sf_cnt, p = _read_uleb128(data, p)
            if_cnt, p = _read_uleb128(data, p)
            dm_cnt, p = _read_uleb128(data, p)
            vm_cnt, p = _read_uleb128(data, p)
            for _ in range(sf_cnt + if_cnt):
                _, p = _read_uleb128(data, p)
                _, p = _read_uleb128(data, p)
            for cnt in (dm_cnt, vm_cnt):
                mid = 0
                for _ in range(cnt):
                    diff, p = _read_uleb128(data, p)
                    mid += diff
                    _, p = _read_uleb128(data, p)
                    coff, p = _read_uleb128(data, p)
                    if not coff or coff + 16 > len(data):
                        continue
                    insns_size = struct.unpack_from("<I", data, coff + 12)[0]
                    if coff + 16 + insns_size * 2 > len(data):
                        continue
                    insns = struct.unpack_from(f"<{insns_size}H", data, coff + 16)
                    reg_arr: dict[int, bytes] = {}
                    reg_str: dict[int, str] = {}
                    j = 0
                    while j < insns_size:
                        w = insns[j]
                        if w == 0x0100 and j + 1 < insns_size:
                            j += 4 + insns[j + 1] * 2
                            continue
                        if w == 0x0200 and j + 1 < insns_size:
                            j += 2 + insns[j + 1] * 4
                            continue
                        if w == 0x0300 and j + 3 < insns_size:
                            ew = insns[j + 1]
                            sz = insns[j + 2] | (insns[j + 3] << 16)
                            j += 4 + (sz * ew + 1) // 2
                            continue
                        op = w & 0xFF
                        ln = _DEX_OP_LEN.get(op, 1)
                        if op == 0x26 and j + 2 < insns_size:
                            reg = w >> 8
                            rel = struct.unpack("<i", struct.pack("<HH", insns[j + 1], insns[j + 2]))[0]
                            tgt = j + rel
                            if 0 <= tgt + 3 < insns_size and insns[tgt] == 0x0300:
                                ew = insns[tgt + 1]
                                sz = insns[tgt + 2] | (insns[tgt + 3] << 16)
                                start_b = coff + 16 + (tgt + 4) * 2
                                reg_arr[reg] = data[start_b : start_b + sz * ew]
                        elif op == 0x1A and j + 1 < insns_size:
                            sidx = insns[j + 1]
                            if sidx < len(strings):
                                reg_str[w >> 8] = strings[sidx]
                        elif op == 0x71 and j + 2 < insns_size:
                            midx = insns[j + 1]
                            if midx < len(methods) and methods[midx][0] == "Lcom/liberty/lib/a;":
                                args = insns[j + 2]
                                r0 = args & 0xF
                                r1 = (args >> 4) & 0xF
                                if r0 in reg_arr and r1 in reg_str:
                                    ks = reg_str[r1].encode("utf-8")
                                    if ks:
                                        dec_s = bytes(b ^ ks[k % len(ks)] for k, b in enumerate(reg_arr[r0])).decode(
                                            "utf-8", errors="replace"
                                        )
                                        liberty_decoded.append(dec_s)
                                        for m in _URL_RE.findall(dec_s):
                                            urls.add(m)
                        j += ln
        if liberty_decoded:
            anti_hooks = []
            if any("XposedBridge" in s for s in liberty_decoded):
                anti_hooks.append("Xposed")
            if anti_hooks:
                meta["anti_analysis_frameworks"] = anti_hooks
            meta["liberty_decoded_sample"] = sorted(set(s for s in liberty_decoded if "." in s or "/" in s))[:30]

    # 7. Extract com.debby residential proxy domains + port
    debby_domains = [s for s in strings if ".na.lb." in s and _DOMAIN_RE.match(s)]
    if debby_domains:
        debby_ports = []
        for s in strings:
            m = _HOST_PORT_RE.match(s)
            if m:
                debby_ports.append(int(m.group(1)))
        meta["residential_proxies"] = {
            "domains": debby_domains,
            "ports": sorted(set(debby_ports)),
        }
        domains.update(debby_domains)

    # 8. Detect hidden overlay WindowManager$LayoutParams flags (e.g., Stage 3 ad-fraud)
    if any(f[0] == "Landroid/view/WindowManager$LayoutParams;" and f[2] == "flags" for f in fields):
        flag_vals: list[int] = []
        for cls in classes:
            if not cls["cdoff"]:
                continue
            p = cls["cdoff"]
            sf_cnt, p = _read_uleb128(data, p)
            if_cnt, p = _read_uleb128(data, p)
            dm_cnt, p = _read_uleb128(data, p)
            vm_cnt, p = _read_uleb128(data, p)
            for _ in range(sf_cnt + if_cnt):
                _, p = _read_uleb128(data, p)
                _, p = _read_uleb128(data, p)
            for cnt in (dm_cnt, vm_cnt):
                mid = 0
                for _ in range(cnt):
                    diff, p = _read_uleb128(data, p)
                    mid += diff
                    _, p = _read_uleb128(data, p)
                    coff, p = _read_uleb128(data, p)
                    if not coff or coff + 16 > len(data):
                        continue
                    insns_size = struct.unpack_from("<I", data, coff + 12)[0]
                    if coff + 16 + insns_size * 2 > len(data):
                        continue
                    insns = struct.unpack_from(f"<{insns_size}H", data, coff + 16)
                    reg_int: dict[int, int] = {}
                    j = 0
                    while j < insns_size:
                        w = insns[j]
                        if w == 0x0100 and j + 1 < insns_size:
                            j += 4 + insns[j + 1] * 2
                            continue
                        if w == 0x0200 and j + 1 < insns_size:
                            j += 2 + insns[j + 1] * 4
                            continue
                        if w == 0x0300 and j + 3 < insns_size:
                            ew = insns[j + 1]
                            sz = insns[j + 2] | (insns[j + 3] << 16)
                            j += 4 + (sz * ew + 1) // 2
                            continue
                        op = w & 0xFF
                        ln = _DEX_OP_LEN.get(op, 1)
                        if op == 0x13 and j + 1 < insns_size:
                            reg_int[w >> 8] = struct.unpack("<h", struct.pack("<H", insns[j + 1]))[0]
                        elif op == 0x14 and j + 2 < insns_size:
                            reg_int[w >> 8] = struct.unpack("<i", struct.pack("<HH", insns[j + 1], insns[j + 2]))[0]
                        elif op == 0x59 and j + 1 < insns_size:  # iput vA, vB, field@CCCC
                            fidx = insns[j + 1]
                            if fidx < len(fields) and fields[fidx] == ("Landroid/view/WindowManager$LayoutParams;", "I", "flags"):
                                rval = (w >> 8) & 0xF
                                if rval in reg_int:
                                    flag_vals.append(reg_int[rval])
                        j += ln
        if flag_vals:
            decoded_sets = [
                {"raw": v, "hex": hex(v), "flags": decode_window_layout_flags(v)}
                for v in sorted(set(flag_vals))
            ]
            meta["hidden_overlay_window_flags"] = decoded_sets

    # Collect plaintext URLs from DEX strings
    for s in strings:
        if s.startswith(("http://", "https://")) and len(s) < 200 and "%s" not in s:
            urls.add(s)

    # Extract domains from discovered URLs
    for u in urls:
        m = re.match(r"https?://([^/:]+)", u)
        if m:
            host = m.group(1)
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
                ips.add(host)
            elif _DOMAIN_RE.match(host):
                domains.add(host)

    # Build indicators
    if meta.get("decrypted_aes_ecb_urls"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": "AES-128-ECB Encrypted Android C2 Endpoints Decoded",
                "description": f"Decoded {len(meta['decrypted_aes_ecb_urls'])} encrypted C2 URL(s) from Dalvik DEX.",
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 75,
                "source": "static",
                "evidence": {"urls": meta["decrypted_aes_ecb_urls"]},
            }
        )
    if meta.get("residential_proxies"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Proxy / Botnet Infrastructure",
                "title": "Embedded Residential Proxy SDK Infrastructure Detected",
                "description": (
                    f"Proxy domains: {', '.join(meta['residential_proxies']['domains'])} "
                    f"(port {meta['residential_proxies']['ports']})."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1090.002",
                "score_weight": 70,
                "source": "static",
                "evidence": meta["residential_proxies"],
            }
        )
    if meta.get("hidden_overlay_window_flags"):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Ad-Fraud / Hidden Overlay",
                "title": "Hidden Android Overlay Window Flags Detected",
                "description": f"WindowManager.LayoutParams flags: {meta['hidden_overlay_window_flags']}",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1564",
                "score_weight": 60,
                "source": "static",
                "evidence": {"flags": meta["hidden_overlay_window_flags"]},
            }
        )

    return meta, indicators, {"urls": sorted(urls), "domains": sorted(domains), "ips": sorted(ips)}


def analyze_android_dex_jar(data: bytes, filename: str = "") -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze a JAR archive containing Android classes.dex + META-INF/MANIFEST.MF."""
    if not data.startswith(b"PK\x03\x04"):
        return {}, [], {"urls": [], "domains": [], "ips": []}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            if "classes.dex" not in names:
                return {}, [], {"urls": [], "domains": [], "ips": []}
            dex_bytes = zf.read("classes.dex")
            mf_text = (
                zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="replace")
                if "META-INF/MANIFEST.MF" in names
                else None
            )
    except Exception:
        return {}, [], {"urls": [], "domains": [], "ips": []}

    return analyze_android_dex_deep(dex_bytes, filename=filename, manifest_text=mf_text)
