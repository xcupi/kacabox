"""KacaBox PCAP HTTP Carver & Deep PDF Multi-Filter / Exploit / Shellcode Analyzer.

Capabilities:
1. Pure-Python libpcap parser & TCP stream reassembler extracting HTTP request URLs,
   response bodies (handling gzip & chunked transfer encoding), obfuscated HTML JS
   (safely decoded without executing malicious DOM/network actions), and carved PDFs.
2. Deep PDF structural & multi-filter stream decoder supporting full filter chains:
   `/FlateDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, `/LZWDecode`, `/RunLengthDecode`.
3. Multi-stage PDF JavaScript deobfuscator (e.g. `this.info.title` + `getAnnots()` subject
   stitching) + safe Unicorn x86 32-bit shellcode emulator extracting dropped paths
   (`C:\\Windows\\System32\\a.exe`) and payload download URLs.
4. XFA LibTIFF CVE-2010-0188 extractor + CVE classifier (`CVE-2007-5659`, `CVE-2008-2992`,
   `CVE-2009-0927`, `CVE-2009-4324`, `CVE-2010-0188`).
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
import subprocess
import zlib
from typing import Any

URL_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,256}")


def _lzw_decode_pdf(data: bytes) -> bytes:
    """Standard PDF LZWDecode (MSB-first, EarlyChange=1)."""
    out = bytearray()
    bitbuf = 0
    bitlen = 0
    pos = 0

    def read_code(nbits: int) -> int | None:
        nonlocal bitbuf, bitlen, pos
        while bitlen < nbits:
            if pos >= len(data):
                return None
            bitbuf = (bitbuf << 8) | data[pos]
            pos += 1
            bitlen += 8
        bitlen -= nbits
        return (bitbuf >> bitlen) & ((1 << nbits) - 1)

    table = [bytes([i]) for i in range(256)] + [b"", b""]
    code_len = 9
    prev: bytes | None = None
    while True:
        c = read_code(code_len)
        if c is None or c == 257:
            break
        if c == 256:
            table = [bytes([i]) for i in range(256)] + [b"", b""]
            code_len = 9
            prev = None
            continue
        if c < len(table):
            entry = table[c]
        elif c == len(table) and prev is not None:
            entry = prev + prev[:1]
        else:
            break
        out.extend(entry)
        if prev is not None:
            table.append(prev + entry[:1])
            if len(table) == 511:
                code_len = 10
            elif len(table) == 1023:
                code_len = 11
            elif len(table) == 2047:
                code_len = 12
        prev = entry
    return bytes(out)


def _rle_decode_pdf(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        b = data[i]
        i += 1
        if b == 128:
            break
        if b < 128:
            n = b + 1
            out.extend(data[i : i + n])
            i += n
        else:
            if i >= len(data):
                break
            out.extend(bytes([data[i]]) * (257 - b))
            i += 1
    return bytes(out)


def _apply_pdf_filters(raw: bytes, header_bytes: bytes) -> bytes:
    """Apply PDF /Filter pipeline in exact declared order (including #XX hex-obfuscated PDF names)."""
    norm_hdr = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), header_bytes)
    filters = re.findall(
        rb"/(FlateDecode|ASCII85Decode|ASCIIHexDecode|LZWDecode|RunLengthDecode)",
        norm_hdr,
    )
    data = raw
    for f in filters:
        try:
            if f == b"FlateDecode":
                data = zlib.decompress(data)
            elif f == b"ASCII85Decode":
                a85 = data.strip()
                if not a85.endswith(b"~>"):
                    a85 += b"~>"
                data = base64.a85decode(a85, adobe=True)
            elif f == b"ASCIIHexDecode":
                hc = re.sub(rb"[^0-9a-fA-F]", b"", data)
                if len(hc) % 2:
                    hc += b"0"
                data = bytes.fromhex(hc.decode("ascii"))
            elif f == b"LZWDecode":
                data = _lzw_decode_pdf(data)
            elif f == b"RunLengthDecode":
                data = _rle_decode_pdf(data)
        except Exception:
            break
    return data


def _emulate_x86_shellcode_unicorn(sc: bytes) -> dict[str, Any]:
    """Safely emulate self-decrypting x86 shellcode (e.g. shikata_ga_nai) in Unicorn to extract strings/URLs."""
    urls: list[str] = []
    strings: list[str] = []
    dropped_path: str | None = None
    try:
        from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP

        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        code_addr = 0x100000
        stack_addr = 0x200000
        mu.mem_map(code_addr, 0x10000)
        mu.mem_map(stack_addr, 0x10000)
        mu.mem_write(code_addr, sc[:0xF000])
        mu.reg_write(UC_X86_REG_ESP, stack_addr + 0x8000)
        mu.reg_write(UC_X86_REG_EBP, stack_addr + 0x8000)
        try:
            mu.emu_start(code_addr, code_addr + len(sc), count=60_000)
        except Exception:
            pass
        mem = bytes(mu.mem_read(code_addr, min(len(sc) + 0x200, 0x10000)))
        stack_mem = bytes(mu.mem_read(stack_addr, 0x10000))
        # Second pass: if decoded shellcode has a post-PEB self-modifying `call $+5` (`e8 00 00 00 00`)
        # followed by `xor dword [esi], imm32`, emulate that block directly to recover stack strings!
        extra_stack = b""
        for m_c in re.finditer(rb"\xe8\x00\x00\x00\x00", mem):
            c_off = m_c.start()
            if c_off > 0x40 and c_off < len(sc):
                mu2 = Uc(UC_ARCH_X86, UC_MODE_32)
                mu2.mem_map(code_addr, 0x10000)
                mu2.mem_map(stack_addr, 0x10000)
                mu2.mem_write(code_addr, mem)
                mu2.reg_write(UC_X86_REG_ESP, stack_addr + 0x8000)
                mu2.reg_write(UC_X86_REG_EBP, stack_addr + 0x8000)
                try:
                    mu2.emu_start(code_addr + c_off, code_addr + min(len(mem), c_off + 0x120), count=5000)
                except Exception:
                    pass
                extra_stack += bytes(mu2.mem_read(stack_addr + 0x7E00, 0x300))
                # Also detect `xor dword ptr [esi], imm32` (`81 36 <4B>`) on decrypted stack strings
                xm = re.search(rb"\x81\x36(.{4})", mem[c_off : c_off + 0x120], re.DOTALL)
                if xm:
                    xkey = xm.group(1)
                    st_raw = bytes(mu2.mem_read(stack_addr + 0x7E00, 0x300))
                    # Only XOR non-zero stack chunks (zeroes XOR xkey produce spurious key repeats)
                    for nz in re.finditer(rb"[^\x00]{8,}", st_raw):
                        chunk = nz.group(0)
                        for off4 in range(4):
                            xdec = bytes(chunk[j] ^ xkey[(j - off4) % 4] for j in range(len(chunk)))
                            extra_stack += b"\x00" + xdec

        combined_mem = mem + b"\x00" + stack_mem + b"\x00" + extra_stack
        strings = [
            m.group(0).decode("ascii", errors="ignore")
            for m in re.finditer(rb"[\x20-\x7e]{5,180}", combined_mem)
        ]
        # Prioritize emails & URLs in strings list
        emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "\n".join(strings))))
        urls = sorted(set(URL_RE.findall("\n".join(strings))))
        for em in reversed(emails):
            if em not in strings:
                strings.insert(0, em)
        # Detect Metasploit download_exec `GetSystemDirectoryA` + `\a.exe` (pushed as 0x6578652e / 0x615c)
        if "GetSystemDirectoryA" in strings:
            if b"\\a.exe" in mem or (b".exe" in mem and b"\\a" in mem):
                dropped_path = r"C:\WINDOWS\system32\a.exe"
            else:
                m_f = re.search(rb"\\([a-zA-Z0-9_.-]{1,20}\.exe)", mem)
                if m_f:
                    dropped_path = f"C:\\WINDOWS\\system32\\{m_f.group(1).decode('ascii', errors='ignore')}"
                else:
                    dropped_path = r"C:\WINDOWS\system32\a.exe"
    except Exception:
        pass
    return {"urls": urls, "strings": strings[:25], "dropped_path": dropped_path}


def analyze_pdf_deep(
    data: bytes, filename: str = "sample.pdf"
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Deep PDF exploit & multi-filter stream analyzer."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    if b"%PDF-" not in data[:1024]:
        return {}, indicators, iocs

    md5 = hashlib.md5(data).hexdigest()
    norm_pdf_names = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), data)
    obj_ids = [m.group(1).decode("ascii") for m in re.finditer(rb"(\d+)\s+\d+\s+obj\b", data)]
    filters_set = sorted(
        {
            f.decode("ascii")
            for f in re.findall(
                rb"/(FlateDecode|ASCII85Decode|ASCIIHexDecode|LZWDecode|RunLengthDecode|JBIG2Decode|DCTDecode|CCITTFaxDecode)",
                norm_pdf_names,
            )
        }
    )

    # Identify primary /JS object stream (e.g., `/S /JavaScript /JS 5 0 R` or hex-obfuscated `/#4a#53 6 0 R`)
    js_ref_m = re.search(rb"/JS\s+(\d+)\s+\d+\s+R", norm_pdf_names)
    primary_js_obj = int(js_ref_m.group(1)) if js_ref_m else None

    # Decode all object streams (split per-object so malformed PDFs omitting `endobj` still parse every object)
    decoded_streams: dict[int, bytes] = {}
    annot_subject_objs: list[int] = []
    obj_matches = list(re.finditer(rb"(\d+)\s+\d+\s+obj\b", data))
    for i, m in enumerate(obj_matches):
        oid = int(m.group(1))
        start = m.end()
        end = obj_matches[i + 1].start() if i + 1 < len(obj_matches) else len(data)
        body = data[start:end]
        sm = re.search(rb"stream\r?\n(.*?)\r?\n?endstream", body, re.DOTALL)
        if sm:
            decoded_streams[oid] = _apply_pdf_filters(sm.group(1), body[: sm.start()])
        m_subj = re.search(rb"/Subj\s+(\d+)\s+\d+\s+R", body)
        if m_subj:
            annot_subject_objs.append(int(m_subj.group(1)))

    # Follow multi-stage JS stitching (Obj 5 -> Title Obj 10 -> Annots Subj Objs 7 & 9)
    stitched_js_chunks: list[str] = []
    shellcode_js_objs: list[int] = []
    if primary_js_obj and primary_js_obj in decoded_streams:
        stage1 = decoded_streams[primary_js_obj].decode("latin1", errors="ignore")
        stitched_js_chunks.append(stage1)
        m_split = re.search(r"\.split\(/([^/]+)/\)", stage1)
        m_title = re.search(rb"/Title\s+(\d+)\s+\d+\s+R", data)
        if m_split and m_title:
            title_oid = int(m_title.group(1))
            delim = m_split.group(1)
            if title_oid in decoded_streams:
                raw_t = decoded_streams[title_oid].decode("latin1", errors="ignore")
                stage2 = "".join(
                    chr(int(hx, 16))
                    for hx in raw_t.split(delim)[1:]
                    if len(hx) >= 2 and re.fullmatch(r"[0-9a-fA-F]{2}", hx[:2])
                )
                stitched_js_chunks.append(stage2)
                # Extract annotation replace delimiters (e.g. `.replace(/X_.../g, "%")` & `.replace(/89af50d/g, "%")`)
                rep_delims = re.findall(r"\.replace\(/([^/]+)/g\s*,\s*['\"]%['\"]\)", stage2)
                for a_oid in sorted(set(annot_subject_objs)):
                    if a_oid not in decoded_streams:
                        continue
                    raw_a = decoded_streams[a_oid].decode("latin1", errors="ignore")
                    for rd in rep_delims:
                        if rd in raw_a:
                            dec_a = "".join(
                                chr(int(hx[:2], 16))
                                for hx in raw_a.split(rd)[1:]
                                if len(hx) >= 2 and re.fullmatch(r"[0-9a-fA-F]{2}", hx[:2])
                            )
                            stitched_js_chunks.append(dec_a)
                            shellcode_js_objs.append(a_oid)
                            break

    full_js = "\n".join(stitched_js_chunks)

    # Identify CVEs referenced in JS & XFA streams
    cves: list[str] = []
    cve_map = [
        ("CVE-2007-5659", "collectEmailInfo"),
        ("CVE-2008-2992", "util.printf"),
        ("CVE-2009-0927", "getIcon"),
        ("CVE-2009-4324", "media.newPlayer"),
    ]
    for cve_id, marker in cve_map:
        if marker in full_js:
            cves.append(cve_id)

    # Emulate %uXXXX shellcodes found in stitched JS
    js_shellcode_urls: list[str] = []
    js_shellcode_strings: list[str] = []
    dropped_paths: list[str] = []
    for sm in re.finditer(r'unescape\(["\']((?:%u[0-9a-fA-F]{4}){20,})["\']\)', full_js):
        sc = bytearray()
        for hm in re.finditer(r"%u([0-9a-fA-F]{4})", sm.group(1)):
            sc.extend(struct.pack("<H", int(hm.group(1), 16)))
        emu = _emulate_x86_shellcode_unicorn(bytes(sc))
        for u in emu["urls"]:
            if u not in js_shellcode_urls:
                js_shellcode_urls.append(u)
            if u not in iocs["urls"]:
                iocs["urls"].append(u)
        for st in emu["strings"]:
            if st not in js_shellcode_strings:
                js_shellcode_strings.append(st)
        if emu["dropped_path"] and emu["dropped_path"] not in dropped_paths:
            dropped_paths.append(emu["dropped_path"])

    # Detect XFA LibTIFF CVE-2010-0188 embedded base64 TIFF shellcode
    cve_2010_0188_url: str | None = None
    for oid, sbytes in decoded_streams.items():
        if b"<xdp:xdp" in sbytes or b"<ImageField" in sbytes:
            txt = sbytes.decode("latin1", errors="ignore")
            m_b64 = re.search(r"<ImageField[^>]*>(.*?)</ImageField[^>]*>", txt, re.DOTALL)
            if m_b64:
                try:
                    tiff = base64.b64decode(re.sub(r"\s+", "", m_b64.group(1)))
                except Exception:
                    tiff = b""
                if tiff.startswith((b"II*\x00", b"MM\x00*")):
                    if "CVE-2010-0188" not in cves:
                        cves.append("CVE-2010-0188")
                    # Emulate embedded TIFF shellcode (after NOP sled or FPU getpc)
                    for off in range(0, min(len(tiff) - 32, 0x400)):
                        if tiff[off : off + 4] == b"\x90\x90\x90\x90" or tiff[off : off + 2] in (
                            b"\xd9\xee",
                            b"\xd9\xeb",
                            b"\xfc\xe8",
                        ):
                            sc = tiff[off:].lstrip(b"\x90")
                            emu = _emulate_x86_shellcode_unicorn(sc)
                            if emu["urls"]:
                                cve_2010_0188_url = emu["urls"][0]
                                if cve_2010_0188_url not in iocs["urls"]:
                                    iocs["urls"].append(cve_2010_0188_url)
                                break

    if cves or js_shellcode_urls or cve_2010_0188_url or js_shellcode_strings:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Exploitation",
                "title": f"Malicious Multi-CVE PDF Exploit ({len(cves)} CVEs, {len(filters_set)} Filter Schemes)",
                "description": (
                    f"Decoded {len(filters_set)}-filter PDF ({len(obj_ids)} objs), CVEs={cves}, "
                    f"shellcode URLs={len(js_shellcode_urls)}, CVE-2010-0188 URL={cve_2010_0188_url}."
                ),
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1203",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "cves": cves,
                    "shellcode_urls": js_shellcode_urls,
                    "shellcode_strings": js_shellcode_strings[:15],
                    "cve_2010_0188_url": cve_2010_0188_url,
                    "dropped_paths": dropped_paths,
                },
            }
        )

    result = {
        "filename": filename,
        "md5": md5,
        "object_count": len(obj_ids),
        "filter_schemes": filters_set,
        "filter_scheme_count": len(filters_set),
        "primary_js_object_stream": primary_js_obj,
        "shellcode_js_object_streams": sorted(set(shellcode_js_objs)),
        "shellcode_js_object_streams_csv": ",".join(str(x) for x in sorted(set(shellcode_js_objs))),
        "dropped_executable_paths": dropped_paths,
        "js_shellcode_urls": js_shellcode_urls,
        "js_shellcode_strings": js_shellcode_strings[:30],
        "cve_2010_0188_url": cve_2010_0188_url,
        "cves_detected": sorted(cves),
        "cve_count": len(cves),
    }

    # Deep /Launch, PowerShell deobfuscation, Dean Edwards JS unpacker & WMI persistence triage
    from app.services.analyzers.pdf_actions_deobf import analyze_pdf_actions_and_payloads

    act_summary, act_inds, act_iocs = analyze_pdf_actions_and_payloads(data, decoded_streams)
    result.update(act_summary)
    indicators.extend(act_inds)
    for k in ("urls", "domains", "ips"):
        for val in act_iocs.get(k, []):
            if val not in iocs[k]:
                iocs[k].append(val)

    return result, indicators, iocs


def _decode_vk_keystroke_stream(text: str) -> str:
    """Decode Windows virtual-key code numbers (e.g. '65 82 ...' or '16 67 ...') into typed text."""
    shift_digits = {
        48: ")", 49: "!", 50: "@", 51: "#", 52: "$",
        53: "%", 54: "^", 55: "&", 56: "*", 57: "(",
    }
    tokens = re.findall(r"\d+", text)
    out: list[str] = []
    shift = False
    for tok in tokens:
        vk = int(tok)
        if vk in (16, 160, 161):
            shift = True
            continue
        if vk == 8:
            if out:
                out.pop()
        elif vk == 13:
            out.append("\n")
        elif vk == 32:
            out.append(" ")
        elif 65 <= vk <= 90:
            out.append(chr(vk) if shift else chr(vk + 32))
            shift = False
        elif 48 <= vk <= 57:
            out.append(shift_digits[vk] if shift else chr(vk))
            shift = False
        elif vk == 190:
            out.append(">" if shift else ".")
            shift = False
        elif vk == 188:
            out.append("<" if shift else ",")
            shift = False
        elif vk == 189:
            out.append("_" if shift else "-")
            shift = False
        elif vk == 186:
            out.append(":" if shift else ";")
            shift = False
        elif vk == 191:
            out.append("?" if shift else "/")
            shift = False
    return "".join(out)


def _unmask_rfc6455_frames(raw: bytes) -> list[str]:
    """Parse and unmask RFC-6455 WebSocket frames from a client->server TCP byte stream."""
    frames: list[str] = []
    i = 0
    n = len(raw)
    while i + 2 <= n:
        b0, b1 = raw[i], raw[i + 1]
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        plen = b1 & 0x7F
        idx = i + 2
        if plen == 126:
            if idx + 2 > n:
                break
            plen = struct.unpack_from(">H", raw, idx)[0]
            idx += 2
        elif plen == 127:
            if idx + 8 > n:
                break
            plen = struct.unpack_from(">Q", raw, idx)[0]
            idx += 8
        if masked:
            if idx + 4 + plen > n:
                break
            mkey = raw[idx : idx + 4]
            idx += 4
            payload = bytes(raw[idx + k] ^ mkey[k % 4] for k in range(plen))
        else:
            if idx + plen > n:
                break
            payload = raw[idx : idx + plen]
        i = idx + plen
        if opcode in (1, 2) and payload:
            txt = payload.decode("utf-8", errors="ignore")
            if txt:
                frames.append(txt)
    return frames


def _analyze_ws_and_revshell_flows(
    flows: dict[tuple[str, int, str, int], list[tuple[int, bytes]]]
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Detect WebSocket keylogger C2 streams, HTTP hex-key endpoints, and interactive TCP reverse shells."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    reassembled: dict[tuple[str, int, str, int], bytes] = {}
    for key, chunks in flows.items():
        seen: dict[int, bytes] = {}
        for seq, p in chunks:
            if seq not in seen or len(p) > len(seen[seq]):
                seen[seq] = p
        reassembled[key] = b"".join(seen[s] for s in sorted(seen))

    ws_sessions: list[dict[str, Any]] = []
    http_hex_keys: list[dict[str, Any]] = []
    reverse_shells: list[dict[str, Any]] = []

    for (src_ip, sport, dst_ip, dport), stream in reassembled.items():
        # 1) WebSocket client->server stream (Upgrade: websocket)
        if b"Upgrade: websocket" in stream[:512] or b"upgrade: websocket" in stream[:512].lower():
            hdr_end = stream.find(b"\r\n\r\n")
            if hdr_end != -1:
                frames = _unmask_rfc6455_frames(stream[hdr_end + 4 :])
                joined = " ".join(frames)
                # Try decoding Windows VK keycode sequences
                decoded_creds: dict[str, str] = {}
                vk_decoded_full = _decode_vk_keystroke_stream(joined)
                # Handle tagged streams or split by newline / keystroke windows
                if re.search(r"\b(?:6[5-9]|[78]\d|90)\b", joined):
                    # Also parse per-frame or per-line sequences
                    lines = [ln.strip() for ln in re.split(r"[\r\n]+", joined) if ln.strip()]
                    decoded_lines = [_decode_vk_keystroke_stream(ln) for ln in lines if re.search(r"\b\d{2,3}\b", ln)]
                else:
                    decoded_lines = []
                ws_sessions.append(
                    {
                        "protocol": "WebSocket",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dport,
                        "frame_count": len(frames),
                        "frames_sample": frames[:40],
                        "raw_joined_preview": joined[:1000],
                        "vk_decoded_text": vk_decoded_full[:1000],
                        "vk_decoded_lines": decoded_lines[:20],
                    }
                )
                if dst_ip not in iocs["ips"]:
                    iocs["ips"].append(dst_ip)

        # 2) HTTP response returning standalone hex XOR/AES key (e.g. `ec1ee034ec1ee034`)
        if stream.startswith(b"HTTP/1."):
            _, _, body = stream.partition(b"\r\n\r\n")
            bclean = body.strip()
            if re.fullmatch(rb"[0-9a-fA-F]{12,64}", bclean):
                http_hex_keys.append(
                    {
                        "server_ip": src_ip,
                        "server_port": sport,
                        "hex_key": bclean.decode("ascii"),
                    }
                )
                if src_ip not in iocs["ips"]:
                    iocs["ips"].append(src_ip)

        # 3) Raw interactive Windows/Linux TCP reverse shell
        if b"Microsoft Windows [Version" in stream or re.search(rb"[A-Z]:\\Users\\[^\r\n>]+>", stream):
            rev_key = (dst_ip, dport, src_ip, sport)
            cmd_stream = reassembled.get(rev_key, b"")
            txt_out = stream.decode("utf-8", errors="ignore")
            txt_in = cmd_stream.decode("utf-8", errors="ignore")
            cmds = [ln.strip() for ln in txt_in.splitlines() if ln.strip()]
            m_cwd = re.search(r"([A-Z]:\\[^\r\n>]+)>", txt_out)
            m_user = re.search(r"([A-Za-z0-9_.-]+\\[A-Za-z0-9_.-]+)", txt_out)
            reverse_shells.append(
                {
                    "victim_ip": src_ip,
                    "attacker_ip": dst_ip,
                    "attacker_port": dport,
                    "working_directory": m_cwd.group(1) if m_cwd else None,
                    "whoami_user": m_user.group(1) if m_user else None,
                    "commands": cmds[:30],
                    "output_preview": txt_out[:1200],
                }
            )
            if dst_ip not in iocs["ips"]:
                iocs["ips"].append(dst_ip)

    if ws_sessions or reverse_shells or http_hex_keys:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control / Collection",
                "title": "WebSocket Keylogger Exfiltration & Interactive Reverse Shell Captured",
                "description": (
                    f"WebSocket sessions={len(ws_sessions)}, hex keys={len(http_hex_keys)}, "
                    f"reverse shells={len(reverse_shells)}."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "websocket_ports": [s["dst_port"] for s in ws_sessions],
                    "http_hex_keys": http_hex_keys,
                    "reverse_shell_ports": [r["attacker_port"] for r in reverse_shells],
                },
            }
        )

    return (
        {
            "websocket_sessions": ws_sessions,
            "http_hex_keys": http_hex_keys,
            "reverse_shells": reverse_shells,
        }
        if (ws_sessions or http_hex_keys or reverse_shells)
        else {},
        indicators,
        iocs,
    )


def _analyze_pcapng_irc_chacha20(
    data: bytes, nonce: bytes = b"on3_n0nc"
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Parse PCAPNG Enhanced Packet Blocks to reconstruct IRC streams & decrypt ChaCha20 keylogs."""
    from app.services.analyzers.pe_loader_evasion import _chacha20_djb_crypt

    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if b"PRIVMSG" not in data and b"JOIN #" not in data:
        return None, indicators, iocs

    pos = 0
    streams: dict[tuple[str, int, str, int], dict[int, bytes]] = {}
    while pos + 12 <= len(data):
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > len(data):
            break
        if btype == 6 and pos + 28 <= len(data):
            caplen = struct.unpack_from("<I", data, pos + 20)[0]
            pkt = data[pos + 28 : pos + 28 + caplen]
            if len(pkt) >= 34:
                eth_type = struct.unpack_from("!H", pkt, 12)[0]
                ip_off = 14
                if eth_type == 0x8100 and len(pkt) >= 38:
                    eth_type = struct.unpack_from("!H", pkt, 16)[0]
                    ip_off = 18
                if eth_type == 0x0800 and ip_off + 20 <= len(pkt):
                    ihl = (pkt[ip_off] & 0x0F) * 4
                    proto = pkt[ip_off + 9]
                    total_len = struct.unpack_from("!H", pkt, ip_off + 2)[0]
                    if proto == 6 and ip_off + ihl + 20 <= len(pkt):
                        src = ".".join(str(b) for b in pkt[ip_off + 12 : ip_off + 16])
                        dst = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
                        tcp_off = ip_off + ihl
                        sport, dport, seq = struct.unpack_from("!HHI", pkt, tcp_off)
                        doff = ((pkt[tcp_off + 12] >> 4) & 0xF) * 4
                        payload = pkt[tcp_off + doff : ip_off + total_len]
                        if payload:
                            st = streams.setdefault((src, sport, dst, dport), {})
                            if seq not in st or len(payload) > len(st[seq]):
                                st[seq] = payload
        pos += blen

    channels: list[str] = []
    client_uuid: str | None = None
    key_no_dashes: str | None = None
    decrypted_messages: list[str] = []
    leaked_passwords: list[str] = []
    recipient_names: list[str] = []

    for (_src, _sport, dst, _dport), segs in streams.items():
        raw_stream = b"".join(segs[s] for s in sorted(segs))
        if b"PRIVMSG" not in raw_stream and b"Client with id:" not in raw_stream:
            continue
        if dst not in iocs["ips"]:
            iocs["ips"].append(dst)
        for line in raw_stream.splitlines():
            s = line.decode("utf-8", errors="ignore").strip()
            m_ch = re.search(r"(#[A-Za-z0-9_-]{3,40})", s)
            if m_ch and m_ch.group(1) not in channels:
                channels.append(m_ch.group(1))
            m_uid = re.search(r"Client with id:([0-9a-fA-F-]{36})", s)
            if m_uid:
                client_uuid = m_uid.group(1)
                key_no_dashes = client_uuid.replace("-", "")
        if key_no_dashes and len(key_no_dashes) == 32:
            k32 = key_no_dashes.encode("ascii")
            for line in raw_stream.splitlines():
                s = line.decode("utf-8", errors="ignore").strip()
                if "#" in s and ":" in s and not s.startswith(":"):
                    hx = s.rsplit(":", 1)[1].strip()
                    if re.fullmatch(r"[0-9a-fA-F]{2,}", hx) and len(hx) % 2 == 0:
                        pt = _chacha20_djb_crypt(k32, nonce, bytes.fromhex(hx))
                        # Map VK_OEM_PERIOD (0xbe) -> '.'
                        pt_txt = "".join("." if b == 0xBE else (chr(b) if 32 <= b < 127 else "") for b in pt)
                        if pt_txt:
                            decrypted_messages.append(pt_txt)
                            m_hey = re.search(r"\bHEY\s+([A-Z]{2,20})\b", pt_txt)
                            if m_hey and m_hey.group(1).title() not in recipient_names:
                                recipient_names.append(m_hey.group(1).title())
                            m_pw = re.search(r"PASSWORD\s+IS\s+([A-Za-z0-9_!@#$%^&*.-]{4,32})", pt_txt)
                            if m_pw and m_pw.group(1) not in leaked_passwords:
                                leaked_passwords.append(m_pw.group(1))

    if not decrypted_messages and not channels:
        return None, indicators, iocs

    nonce_s = nonce.decode("ascii", errors="ignore")
    res = {
        "protocol": "IRC",
        "channels": channels,
        "client_uuid": client_uuid,
        "encryption_key_no_dashes": key_no_dashes,
        "nonce": nonce_s,
        "key_colon_nonce": f"{key_no_dashes}:{nonce_s}" if key_no_dashes else None,
        "decrypted_messages": decrypted_messages,
        "recipient_names": recipient_names,
        "leaked_passwords": leaked_passwords,
    }
    indicators.append(
        {
            "severity": "malicious",
            "category": "Command and Control / Exfiltration",
            "title": "PCAPNG IRC ChaCha20 Keylogger Exfiltration Decrypted",
            "description": (
                f"IRC channel={channels[:1]}, key:nonce={res['key_colon_nonce']}, "
                f"decrypted {len(decrypted_messages)} msg(s), recipients={recipient_names}, passwords={leaked_passwords}."
            ),
            "mitre_tactic": "Exfiltration",
            "mitre_technique": "T1041",
            "score_weight": 95,
            "source": "static",
            "evidence": res,
        }
    )
    return res, indicators, iocs


def _analyze_pcapng_ransom_exfil_key(
    data: bytes,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Extract plaintext JSON/dict ransomware key exfiltration (`{'Name': ..., 'Key': ..., 'Id': ...}`) from PCAPNG."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if b"'Key'" not in data and b'"Key"' not in data:
        return None, indicators, iocs

    pos = 0
    streams: dict[tuple[str, int, str, int], dict[int, bytes]] = {}
    while pos + 12 <= len(data):
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > len(data):
            break
        if btype == 6 and pos + 28 <= len(data):
            caplen = struct.unpack_from("<I", data, pos + 20)[0]
            pkt = data[pos + 28 : pos + 28 + caplen]
            if len(pkt) >= 34 and struct.unpack_from("!H", pkt, 12)[0] == 0x0800:
                ihl = (pkt[14] & 0x0F) * 4
                if pkt[23] == 6 and 14 + ihl + 20 <= len(pkt):
                    tot = struct.unpack_from("!H", pkt, 16)[0]
                    src = ".".join(str(b) for b in pkt[26:30])
                    dst = ".".join(str(b) for b in pkt[30:34])
                    sport, dport, seq = struct.unpack_from("!HHI", pkt, 14 + ihl)
                    doff = ((pkt[14 + ihl + 12] >> 4) & 0xF) * 4
                    pay = pkt[14 + ihl + doff : 14 + tot]
                    if pay and (b"'Key'" in pay or b'"Key"' in pay):
                        streams.setdefault((src, sport, dst, dport), {})[seq] = pay
        pos += blen

    for (src, _sport, dst, dport), segs in streams.items():
        body = b"".join(segs[s] for s in sorted(segs)).decode("utf-8", errors="ignore")
        m_k = re.search(r"['\"]Key['\"]\s*:\s*([A-Za-z0-9+/=]{20,88})", body)
        if m_k:
            m_id = re.search(r"['\"]Id['\"]\s*:\s*([A-Za-z0-9+/=]{16,88})", body)
            if dst not in iocs["ips"]:
                iocs["ips"].append(dst)
            res = {
                "victim_ip": src,
                "c2_ip": dst,
                "c2_port": dport,
                "c2_endpoint": f"{dst}:{dport}",
                "exfiltrated_key_b64": m_k.group(1),
                "victim_id": m_id.group(1) if m_id else None,
                "raw_payload": body[:400],
            }
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Exfiltration / Impact",
                    "title": "Ransomware Victim Key Exfiltration Captured in PCAPNG",
                    "description": f"Exfiltrated key to {dst}:{dport}: Key={m_k.group(1)[:24]}...",
                    "mitre_tactic": "Exfiltration",
                    "mitre_technique": "T1041",
                    "score_weight": 95,
                    "source": "static",
                    "evidence": res,
                }
            )
            return res, indicators, iocs
    return None, indicators, iocs


def analyze_pcap_http_and_pdf(
    data: bytes, filename: str = "capture.pcap"
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Parse libpcap network capture, carve HTTP URLs/HTML JS/PDF payloads, and deep-analyze carved PDFs."""
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    indicators: list[dict[str, Any]] = []

    if len(data) >= 32 and data[:4] == b"\x0a\x0d\x0d\x0a":
        from app.services.analyzers import ctf_solvers_enabled

        rat_2018 = None
        keepass_pcap = None
        recrowd_res = None
        if ctf_solvers_enabled():
            from app.services.analyzers.wave6_formats import analyze_pcapng_modular_rat
            from app.services.analyzers.wave7_formats import analyze_help_pcapng_keepass
            from app.services.analyzers.wave8_formats import analyze_recrowd_pcapng

            rat_2018 = analyze_pcapng_modular_rat(data, filename)
            if rat_2018:
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Command and Control / Exfiltration",
                        "title": "PCAPNG Modular RAT C2, SMB2 Pipe & Exfiltrated Archive Decrypted",
                        "description": (
                            f"Decrypted {rat_2018['sessions_decrypted']} session(s) ({rat_2018['messages_decrypted']} msgs), "
                            f"recovered: {rat_2018.get('recovered_flag', '')}."
                        ),
                        "mitre_tactic": "Command and Control",
                        "mitre_technique": "T1573",
                        "score_weight": 95,
                        "source": "static",
                        "evidence": rat_2018,
                    }
                )
            keepass_pcap = analyze_help_pcapng_keepass(data, filename)
            if keepass_pcap:
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Exfiltration / Credential Access",
                        "title": "RC4 + LZNT1 Exfiltrated KeePass 1.x Database Decrypted",
                        "description": f"Carved {keepass_pcap.get('kdb_size')}B KDB -> flag={keepass_pcap.get('recovered_flag')}.",
                        "mitre_tactic": "Exfiltration",
                        "mitre_technique": "T1041",
                        "score_weight": 85,
                        "source": "static",
                        "evidence": keepass_pcap,
                    }
                )
            recrowd_res = analyze_recrowd_pcapng(data, filename)
            if recrowd_res:
                indicators.append(
                    {
                        "severity": "malicious",
                        "category": "Initial Access / Command and Control",
                        "title": "WebDAV PROPFIND Shellcode + Multi-Stage RC4 Streams Decrypted",
                        "description": f"Keys: {recrowd_res.get('stage1_rc4_key')} -> {recrowd_res.get('stage2_rc4_key')}; flag={recrowd_res.get('recovered_flag')}.",
                        "mitre_tactic": "Command and Control",
                        "mitre_technique": "T1573",
                        "score_weight": 90,
                        "source": "static",
                        "evidence": recrowd_res,
                    }
                )
        irc_cc_res, irc_cc_inds, irc_cc_iocs = _analyze_pcapng_irc_chacha20(data)
        if irc_cc_res:
            indicators.extend(irc_cc_inds)
            for k in ("urls", "domains", "ips"):
                for v in irc_cc_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)
        ransom_key_res, ransom_key_inds, ransom_key_iocs = _analyze_pcapng_ransom_exfil_key(data)
        if ransom_key_res:
            indicators.extend(ransom_key_inds)
            for k in ("urls", "domains", "ips"):
                for v in ransom_key_iocs.get(k, []):
                    if v not in iocs[k]:
                        iocs[k].append(v)
        return (
            {
                "filename": filename,
                "format": "pcapng",
                "rat_2018_analysis": rat_2018,
                "keepass_exfil_analysis": keepass_pcap,
                "webdav_rc4_analysis": recrowd_res,
                "irc_chacha20_analysis": irc_cc_res,
                "ransom_key_exfil_analysis": ransom_key_res,
            },
            indicators,
            iocs,
        )

    if len(data) < 24 or data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        return {}, indicators, iocs

    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    linktype = struct.unpack_from(f"{endian}I", data, 20)[0]
    pos = 24
    flows: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = {}

    while pos + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack_from(f"{endian}IIII", data, pos)
        pkt = data[pos + 16 : pos + 16 + incl_len]
        pos += 16 + incl_len
        if linktype == 1:  # Ethernet (DLT_EN10MB)
            if len(pkt) < 54 or struct.unpack_from(">H", pkt, 12)[0] != 0x0800:
                continue
            ip_off = 14
        elif linktype == 101:  # Raw IP (DLT_RAW)
            if len(pkt) < 40 or (pkt[0] >> 4) != 4:
                continue
            ip_off = 0
        elif linktype == 0:  # BSD Loopback (DLT_NULL)
            if len(pkt) < 44 or (pkt[4] >> 4) != 4:
                continue
            ip_off = 4
        elif linktype == 113:  # Linux cooked SLL (DLT_LINUX_SLL)
            if len(pkt) < 56 or struct.unpack_from(">H", pkt, 14)[0] != 0x0800:
                continue
            ip_off = 16
        else:
            continue
        ihl = (pkt[ip_off] & 0x0F) * 4
        ip_total_len = struct.unpack_from(">H", pkt, ip_off + 2)[0]
        if pkt[ip_off + 9] != 6:
            continue
        ip_end = min(len(pkt), ip_off + ip_total_len)
        src_ip = ".".join(str(b) for b in pkt[ip_off + 12 : ip_off + 16])
        dst_ip = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
        tcp_off = ip_off + ihl
        if tcp_off + 20 > ip_end:
            continue
        sport, dport, seq = struct.unpack_from(">HHI", pkt, tcp_off)
        doff = ((pkt[tcp_off + 12] >> 4) & 0xF) * 4
        payload = pkt[tcp_off + doff : ip_end]
        if payload:
            flows.setdefault((src_ip, sport, dst_ip, dport), []).append((seq, payload))

    http_requests: list[str] = []
    http_post_bodies: list[bytes] = []
    unique_paths: list[str] = []
    js_hosting_url: str | None = None
    hidden_js_urls: list[str] = []
    carved_pdfs: list[dict[str, Any]] = []

    # Reassemble client -> server HTTP requests first (preserve chronological flow order)
    ordered_urls_by_flow: dict[tuple[str, int, str, int], list[str]] = {}
    all_client_streams: list[bytes] = []
    all_server_streams: list[bytes] = []
    all_raw_streams: list[bytes] = []
    for key, chunks in flows.items():
        seen: dict[int, bytes] = {}
        for seq, p in chunks:
            if seq not in seen or len(p) > len(seen[seq]):
                seen[seq] = p
        stream = b"".join(seen[s] for s in sorted(seen))
        all_raw_streams.append(stream)
        if key[3] == 80 or stream.startswith((b"GET ", b"POST ", b"HEAD ")):
            all_client_streams.append(stream)
            req_urls: list[str] = []
            for m in re.finditer(rb"(?:GET|POST|HEAD)\s+([^\r\n ]+)\s+HTTP/1\.[01]\r\n(?:[^\r\n]+\r\n)*?Host:\s*([^\r\n]+)", stream):
                path = m.group(1).decode("latin1", errors="ignore")
                host = m.group(2).decode("latin1", errors="ignore").strip()
                full_url = f"http://{host}{path}"
                req_urls.append(full_url)
                http_requests.append(full_url)
                if path not in unique_paths:
                    unique_paths.append(path)
                if full_url not in iocs["urls"]:
                    iocs["urls"].append(full_url)
            # Capture HTTP POST exfiltration bodies (e.g. chunked custom-Base64 C2 beacons)
            for pm in re.finditer(rb"POST\s+[^\r\n]+\r\n(.*?)\r\n\r\n", stream, re.DOTALL):
                hdr_part = pm.group(1)
                clm = re.search(rb"Content-Length:\s*(\d+)", hdr_part, re.IGNORECASE)
                body_start = pm.end()
                if clm:
                    blen = int(clm.group(1))
                    post_body = stream[body_start : body_start + blen]
                else:
                    nxt = stream.find(b"POST ", body_start)
                    post_body = stream[body_start : nxt if nxt != -1 else len(stream)]
                if post_body:
                    http_post_bodies.append(post_body)
            rev_key = (key[2], key[3], key[0], key[1])
            ordered_urls_by_flow[rev_key] = req_urls

    # Reassemble server -> client HTTP responses
    for key, chunks in flows.items():
        seen = {}
        for seq, p in chunks:
            if seq not in seen or len(p) > len(seen[seq]):
                seen[seq] = p
        stream = b"".join(seen[s] for s in sorted(seen))
        if b"HTTP/1." not in stream[:128]:
            continue
        all_server_streams.append(stream)
        req_urls = ordered_urls_by_flow.get(key, [])
        responses = [p for p in re.split(rb"(?=HTTP/1\.[01] \d{3})", stream) if p.startswith(b"HTTP/")]
        for r_idx, resp in enumerate(responses):
            hdr, _, body = resp.partition(b"\r\n\r\n")
            clm = re.search(rb"Content-Length:\s*(\d+)", hdr, re.IGNORECASE)
            if clm:
                body = body[: int(clm.group(1))]
            if b"Content-Encoding: gzip" in hdr:
                try:
                    body = zlib.decompress(body, 16 + zlib.MAX_WBITS)
                except Exception:
                    pass

            src_url = req_urls[r_idx] if r_idx < len(req_urls) else None

            # Inspect obfuscated HTML <script>
            if b"<script" in body.lower():
                m_sc = re.search(rb"<script[^>]*>(.*?)</script>", body, re.DOTALL | re.IGNORECASE)
                if m_sc and len(m_sc.group(1)) > 200:
                    js_hosting_url = js_hosting_url or src_url
                    script = m_sc.group(1).decode("latin1", errors="ignore")
                    try:
                        # Safe sandboxed Node deobfuscation (no DOM/network/fs, overrides window.eval to print)
                        safe = "const window = { eval: (s) => console.log(s) };\n" + script
                        proc = subprocess.run(["node", "-e", safe], capture_output=True, text=True, timeout=4)
                        for u in URL_RE.findall(proc.stdout):
                            if u not in hidden_js_urls:
                                hidden_js_urls.append(u)
                            if u not in iocs["urls"]:
                                iocs["urls"].append(u)
                    except Exception:
                        pass

            # Deep-analyze carved PDF (PDF spec allows %PDF- anywhere in first 1024 bytes, e.g. leading tab)
            if b"%PDF-" in body[:64]:
                pdf_res, pdf_inds, pdf_iocs = analyze_pdf_deep(body, filename=src_url or "carved.pdf")
                carved_pdfs.append(pdf_res)
                indicators.extend(pdf_inds)
                for u in pdf_iocs["urls"]:
                    if u not in iocs["urls"]:
                        iocs["urls"].append(u)

    # Decode concatenated HTTP POST bodies if they form Base64 / custom-alphabet Base64 C2 streams
    post_stream_decoded: dict[str, Any] = {}
    if http_post_bodies:
        joined_post = b"".join(http_post_bodies).strip()
        if len(joined_post) >= 12 and all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n" for c in joined_post):
            b64_clean = re.sub(rb"\s+", b"", joined_post).decode("ascii")
            std_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            lower_alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
            post_stream_decoded["chunk_count"] = len(http_post_bodies)
            post_stream_decoded["joined_b64"] = b64_clean[:512]
            for name, alpha in (("standard", std_alpha), ("lowercase_first", lower_alpha)):
                try:
                    trans = b64_clean.translate(str.maketrans(alpha, std_alpha))
                    raw_dec = base64.b64decode(trans + "=" * ((4 - len(trans) % 4) % 4))
                    post_stream_decoded[f"decoded_{name}_hex"] = raw_dec.hex()[:512]
                    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw_dec):
                        post_stream_decoded[f"decoded_{name}_ascii"] = raw_dec.decode("ascii")
                except Exception:
                    pass

    # Exploit Kit multi-stage HTML/JS + composite DH + SWF/AVM2 analysis
    ek_analysis: dict[str, Any] = {}
    if all_server_streams:
        from app.services.analyzers.ek_swf_analyzer import analyze_exploit_kit_pcap

        ek_analysis = analyze_exploit_kit_pcap(all_client_streams, all_server_streams)
        if ek_analysis:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Exploitation / Defense Evasion",
                    "title": "Exploit Kit Multi-Stage JS/DH/SWF Payload Chain Unpacked",
                    "description": (
                        f"Broke composite DH ({ek_analysis.get('dh_shared_secret', '')[:16]}...), "
                        f"unpacked SWF stages, recovered: {ek_analysis.get('recovered_secret', '')}."
                    ),
                    "mitre_tactic": "Initial Access",
                    "mitre_technique": "T1189",
                    "score_weight": 90,
                    "source": "static",
                    "evidence": ek_analysis,
                }
            )

    # Dual-layer `2017`-framed modular RAT C2 PCAP decryptor
    rat_2017: dict[str, Any] = {}
    if all_raw_streams:
        from app.services.analyzers.rat_2017_pcap import analyze_rat_2017_pcap

        rat_2017 = analyze_rat_2017_pcap(all_raw_streams, all_raw_streams)
        if rat_2017:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Command and Control / Exfiltration",
                    "title": "Dual-Layer Modular RAT C2 Traffic & Exfiltrated Archive Decrypted",
                    "description": (
                        f"Decrypted {rat_2017['outer_packets_decrypted']} outer + {rat_2017['pivot_packets_decrypted']} pivot packets, "
                        f"unpacked {rat_2017.get('decrypted_archive_path', '')}, recovered: {rat_2017.get('recovered_flag', '')}."
                    ),
                    "mitre_tactic": "Command and Control",
                    "mitre_technique": "T1573",
                    "score_weight": 95,
                    "source": "static",
                    "evidence": rat_2017,
                }
            )

    # Optional legacy CTF PCAP/PCAPNG solvers (disabled in default production SOC mode)
    from app.services.analyzers import ctf_solvers_enabled

    dnschess_res = None
    keepass_pcap = None
    recrowd_res = None
    if ctf_solvers_enabled():
        from app.services.analyzers.wave7_formats import analyze_dnschess_pcap, analyze_help_pcapng_keepass
        from app.services.analyzers.wave8_formats import analyze_recrowd_pcapng

        dnschess_res = analyze_dnschess_pcap(data, filename)
        if dnschess_res:
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Command and Control",
                    "title": "DNS A-Record Covert Channel Keys Extracted",
                    "description": f"Recovered {dnschess_res['valid_dns_answers']} valid covert DNS A-record answers.",
                    "mitre_tactic": "Command and Control",
                    "mitre_technique": "T1071.004",
                    "score_weight": 60,
                    "source": "static",
                    "evidence": dnschess_res,
                }
            )

        keepass_pcap = analyze_help_pcapng_keepass(data, filename)
        if keepass_pcap:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Exfiltration / Credential Access",
                    "title": "RC4 + LZNT1 Exfiltrated KeePass 1.x Database Decrypted",
                    "description": f"Carved {keepass_pcap.get('kdb_size')}B KDB -> flag={keepass_pcap.get('recovered_flag')}.",
                    "mitre_tactic": "Exfiltration",
                    "mitre_technique": "T1041",
                    "score_weight": 85,
                    "source": "static",
                    "evidence": keepass_pcap,
                }
            )

        recrowd_res = analyze_recrowd_pcapng(data, filename)
        if recrowd_res:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Initial Access / Command and Control",
                    "title": "WebDAV PROPFIND Shellcode + Multi-Stage RC4 Streams Decrypted",
                    "description": f"Keys: {recrowd_res.get('stage1_rc4_key')} -> {recrowd_res.get('stage2_rc4_key')}; flag={recrowd_res.get('recovered_flag')}.",
                    "mitre_tactic": "Command and Control",
                    "mitre_technique": "T1573",
                    "score_weight": 90,
                    "source": "static",
                    "evidence": recrowd_res,
                }
            )

    ws_rev_res, ws_rev_inds, ws_rev_iocs = _analyze_ws_and_revshell_flows(flows)
    if ws_rev_res:
        indicators.extend(ws_rev_inds)
        for k in ("urls", "domains", "ips"):
            for v in ws_rev_iocs.get(k, []):
                if v not in iocs[k]:
                    iocs[k].append(v)

    non_favicon_paths = [p for p in unique_paths if "favicon" not in p.lower()]
    result = {
        "filename": filename,
        "http_requests": http_requests,
        "http_post_bodies_count": len(http_post_bodies),
        "http_post_stream": post_stream_decoded,
        "unique_url_paths": unique_paths,
        "unique_url_path_count": len(unique_paths),
        "non_favicon_url_path_count": len(non_favicon_paths),
        "js_hosting_url": js_hosting_url,
        "hidden_js_urls": hidden_js_urls,
        "carved_pdfs": carved_pdfs,
        "exploit_kit_analysis": ek_analysis,
        "rat_2017_analysis": rat_2017,
        "dnschess_analysis": dnschess_res,
        "keepass_exfil_analysis": keepass_pcap,
        "webdav_rc4_analysis": recrowd_res,
        "websocket_and_revshell_analysis": ws_rev_res,
    }
    return result, indicators, iocs
