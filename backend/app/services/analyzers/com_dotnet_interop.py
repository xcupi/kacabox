"""KacaBox Native-to-.NET COM Interop & Linear-Keygen Payload Analyzer.

Purely static x86-64 disassembly (Capstone) & PE structure inspection (NEVER executes binaries):
1. Detects COM runtime initialization (`ole32.dll`, `CoInitialize*`, `CoCreateInstance`, `CoUninitialize`)
   and identifies native-to-.NET bridging (`COM Interop`) via COM vtable dispatch + CLR/managed markers.
2. Resolves `CoCreateInstance` CLSID & IID GUIDs from RIP-relative `lea rcx/r8, [rip + disp]` operands.
3. Disassembles `.text` indirect COM vtable calls (`call qword ptr [rax + disp]`), recording exact
   machine-code opcode bytes (`ff 50 68`, `ff 50 58`, `ff 50 60`), call order, and associated string arguments
   (classifying first managed call, decryption call, and encrypted payload execution call).
4. Categorizes key Win32 networking & enumeration APIs (DNS resolution `getaddrinfo`, SMB share
   enumeration `NetShareEnum`, etc.).
5. Detects linear keystream generators (`key[i] = (i * mul + add) & 0xFF`) from scalar `imul`+`add`
   instructions or SIMD byte-vector tables in `.rdata`, and automatically decrypts embedded Base64+XOR
   killswitch domains & Stage-2 PowerShell/command payloads!
"""

from __future__ import annotations

import base64
import re
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

B64_CANDIDATE_RE = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}\.[a-zA-Z]{2,16}$")


def _fmt_guid(raw16: bytes) -> str:
    d1, d2, d3 = struct.unpack_from("<IHH", raw16, 0)
    d4 = raw16[8:10].hex()
    d5 = raw16[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def _read_cstr_at_va(img: bytes, base: int, va: int, max_len: int = 1024) -> str | None:
    off = va - base
    if off < 0 or off >= len(img):
        return None
    end = img.find(b"\x00", off, min(len(img), off + max_len))
    if end == -1 or end == off:
        return None
    raw = img[off:end]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode("ascii", errors="ignore")
    # Also try UTF-16LE wide string
    if off + 4 <= len(img) and img[off + 1] == 0:
        wchars: list[str] = []
        p = off
        while p + 2 <= min(len(img), off + max_len * 2):
            ch = struct.unpack_from("<H", img, p)[0]
            if ch == 0:
                break
            if 32 <= ch < 127:
                wchars.append(chr(ch))
            else:
                return None
            p += 2
        if len(wchars) >= 4:
            return "".join(wchars)
    return None


def _is_plausible_base64(s: str) -> bytes | None:
    if len(s) < 16 or len(s) % 4 != 0:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s):
        return None
    # Avoid plain English words that happen to be multiple of 4 (must have mixed case/digits/padding/symbols)
    has_non_alpha = any(c in "+/=" or c.isdigit() for c in s)
    has_mixed = any(c.isupper() for c in s) and any(c.islower() for c in s)
    if not (has_non_alpha or (has_mixed and len(s) >= 24)):
        return None
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        return None


def analyze_com_dotnet_interop(pe: Any, data: bytes) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    """Analyze x86-64 native PE binaries bridging to .NET via COM Interop and linear-keygen XOR encryption."""
    meta: dict[str, Any] = {}
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if pe.OPTIONAL_HEADER.Magic != 0x20B:  # PE32+ (x86-64) only
        return meta, indicators, iocs

    # 1) Inspect imports for COM (ole32.dll) and networking APIs
    imports_by_dll: dict[str, list[str]] = {}
    iat_map: dict[int, str] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="ignore")
            dll_l = dll.lower()
            apis: list[str] = []
            for imp in entry.imports:
                if imp.name:
                    aname = imp.name.decode("utf-8", errors="ignore")
                    apis.append(aname)
                    iat_map[imp.address] = aname
            imports_by_dll[dll_l] = apis

    com_dll: str | None = None
    com_apis: list[str] = []
    for dll_l, apis in imports_by_dll.items():
        if any(a.startswith("CoInitialize") or a == "CoCreateInstance" for a in apis):
            com_dll = dll_l
            com_apis = [a for a in apis if a.startswith(("Co", "CLSID", "IID"))]
            break

    if not com_dll or "CoCreateInstance" not in com_apis:
        return meta, indicators, iocs

    all_apis = [a for apis in imports_by_dll.values() for a in apis]
    dns_resolution_apis = [a for a in all_apis if a.lower() in ("getaddrinfo", "getaddrinfow", "gethostbyname", "dnsquery_a", "dnsquery_w")]
    share_enum_apis = [a for a in all_apis if a in ("NetShareEnum", "WNetEnumResourceW", "WNetEnumResourceA")]

    # Build mapped image for RIP-relative VA lookups
    base = pe.OPTIONAL_HEADER.ImageBase
    try:
        img = pe.get_memory_mapped_image()
    except Exception:
        return meta, indicators, iocs

    # Find .text section
    text_sec = None
    for s in pe.sections:
        if s.Name.decode("utf-8", errors="ignore").rstrip("\x00") == ".text":
            text_sec = s
            break
    if not text_sec or text_sec.SizeOfRawData > 512 * 1024:
        return meta, indicators, iocs

    text_va = base + text_sec.VirtualAddress
    text_bytes = text_sec.get_data()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(text_bytes, text_va))

    # Helper to parse RIP-relative target address from `[rip + 0x...]` or `[rip - 0x...]`
    def _rip_target(ins: Any) -> int | None:
        m = re.search(r"\[rip\s*([+-])\s*0x([0-9a-f]+)\]", ins.op_str)
        if not m:
            return None
        disp = int(m.group(2), 16)
        return ins.address + ins.size + (disp if m.group(1) == "+" else -disp)

    # 2) Extract CoCreateInstance CLSID & IID GUIDs from RIP-relative `lea rcx/r8, [rip + disp]`
    clsid_guids: list[dict[str, str]] = []
    iid_guids: list[dict[str, str]] = []
    for i, ins in enumerate(insns):
        if ins.mnemonic == "call":
            tgt = _rip_target(ins)
            if tgt and iat_map.get(tgt) == "CoCreateInstance":
                # Walk backwards up to 12 instructions for rcx (rclsid) and r8 (riid)
                for back in range(max(0, i - 14), i):
                    bi = insns[back]
                    if bi.mnemonic == "lea":
                        btgt = _rip_target(bi)
                        if btgt and 0 <= btgt - base <= len(img) - 16:
                            guid_str = _fmt_guid(img[btgt - base : btgt - base + 16])
                            if bi.op_str.startswith("rcx,"):
                                clsid_guids.append({"guid": guid_str, "va": f"0x{btgt:x}", "call_va": f"0x{ins.address:x}"})
                            elif bi.op_str.startswith("r8,"):
                                iid_guids.append({"guid": guid_str, "va": f"0x{btgt:x}", "call_va": f"0x{ins.address:x}"})

    # 3) Inspect indirect COM vtable calls: `call qword ptr [rax + disp]` (e.g. ff 50 68, ff 50 58, ff 50 60)
    vtable_calls: list[dict[str, Any]] = []
    for i, ins in enumerate(insns):
        if ins.mnemonic == "call" and re.match(r"qword ptr \[(?:rax|rcx|rdx|rbx)\s*\+\s*0x[0-9a-f]+\]", ins.op_str):
            raw_hex = " ".join(f"{b:02x}" for b in ins.bytes)
            # Look backwards up to 25 instructions for any RIP-relative ASCII/UTF-16 strings (e.g. Base64 args)
            nearby_strings: list[str] = []
            for back in range(max(0, i - 25), i):
                bi = insns[back]
                if bi.mnemonic == "lea":
                    stgt = _rip_target(bi)
                    if stgt:
                        sval = _read_cstr_at_va(img, base, stgt)
                        if sval and sval not in nearby_strings:
                            nearby_strings.append(sval)
            b64_args = [s for s in nearby_strings if _is_plausible_base64(s) is not None]
            vtable_calls.append(
                {
                    "va": f"0x{ins.address:x}",
                    "instruction": f"{ins.mnemonic} {ins.op_str}",
                    "opcode_bytes": raw_hex,
                    "vtable_offset": re.search(r"0x[0-9a-f]+", ins.op_str).group(0),  # type: ignore[union-attr]
                    "nearby_strings": nearby_strings[:4],
                    "base64_args": b64_args[:2],
                }
            )

    # 4) Detect linear keygen `(i * mul + add) & 0xFF` from `imul` + `add` instructions
    linear_keygens: list[dict[str, Any]] = []
    seen_pairs: set[tuple[int, int]] = set()
    for i, ins in enumerate(insns):
        if ins.mnemonic == "imul":
            m_mul = re.search(r",\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
            if m_mul:
                mul_val = int(m_mul.group(1), 0)
                if 2 <= mul_val <= 251:
                    for fwd in range(i + 1, min(len(insns), i + 6)):
                        fi = insns[fwd]
                        if fi.mnemonic == "add":
                            m_add = re.search(r",\s*(0x[0-9a-f]+|\d+)$", fi.op_str)
                            if m_add:
                                add_val = int(m_add.group(1), 0)
                                if 1 <= add_val <= 255 and (mul_val, add_val) not in seen_pairs:
                                    seen_pairs.add((mul_val, add_val))
                                    linear_keygens.append(
                                        {
                                            "mul_const": mul_val,
                                            "add_const": add_val,
                                            "add_const_hex": f"{add_val:x}h",
                                            "add_const_0x": f"0x{add_val:x}",
                                            "va": f"0x{ins.address:x}",
                                            "instructions": [
                                                f"{ins.mnemonic} {ins.op_str}",
                                                f"{fi.mnemonic} {fi.op_str}",
                                            ],
                                        }
                                    )
                                    break

    # 5) Decrypt all embedded Base64 blobs referenced near vtable calls (or in .rdata) using recovered linear keygen
    decrypted_blobs: list[dict[str, Any]] = []
    killswitch_domains: list[str] = []
    decrypted_payloads: list[dict[str, Any]] = []

    candidate_b64s: list[str] = []
    for vc in vtable_calls:
        for b in vc.get("base64_args") or []:
            if b not in candidate_b64s:
                candidate_b64s.append(b)
    # Also scan .rdata for any additional Base64 blobs
    for s in pe.sections:
        if s.Name.decode("utf-8", errors="ignore").rstrip("\x00") in (".rdata", ".data"):
            for m in B64_CANDIDATE_RE.finditer(s.get_data()):
                cand = m.group(0).decode("ascii", errors="ignore")
                if cand not in candidate_b64s and _is_plausible_base64(cand) is not None:
                    candidate_b64s.append(cand)

    for kg in linear_keygens[:4]:
        mul_v = kg["mul_const"]
        add_v = kg["add_const"]
        key32 = bytes((idx * mul_v + add_v) & 0xFF for idx in range(32))
        for b64_s in candidate_b64s[:40]:
            raw = _is_plausible_base64(b64_s)
            if not raw:
                continue
            pt = bytes(raw[k] ^ key32[k % len(key32)] for k in range(len(raw)))
            if len(pt) >= 6 and all(32 <= b < 127 or b in (9, 10, 13) for b in pt):
                txt = pt.decode("ascii", errors="ignore").strip()
                entry = {
                    "b64_preview": b64_s[:48] + ("..." if len(b64_s) > 48 else ""),
                    "b64_len": len(b64_s),
                    "decrypted_len": len(txt),
                    "decrypted_text": txt,
                    "keygen": f"(i * {mul_v} + 0x{add_v:x}) & 0xff",
                }
                decrypted_blobs.append(entry)
                if DOMAIN_RE.match(txt):
                    if txt not in killswitch_domains:
                        killswitch_domains.append(txt)
                    if txt not in iocs["domains"]:
                        iocs["domains"].append(txt)
                elif len(txt) >= 32:
                    decrypted_payloads.append(entry)
                    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", txt):
                        if ip not in iocs["ips"]:
                            iocs["ips"].append(ip)

    # Classify the vtable calls into roles using argument lengths & decrypted content:
    # - Short/no-b64 or initial call -> first_managed_call
    # - Short b64 arg (decrypts to domain/config) -> decryption_call
    # - Long b64 arg (decrypts to script/shellcode) -> payload_execution_call
    call_roles: dict[str, Any] = {}
    for vc in vtable_calls:
        bargs = vc.get("base64_args") or []
        if not bargs and "first_managed_call" not in call_roles:
            # Skip Release() (`+ 0x10`) if present; prefer custom COM interface methods (>= 0x38, past IDispatch)
            off_int = int(vc["vtable_offset"], 16)
            if off_int >= 0x38:
                call_roles["first_managed_call"] = vc
        elif bargs:
            longest = max(bargs, key=len)
            if len(longest) <= 64 and "decryption_call" not in call_roles:
                call_roles["decryption_call"] = vc
            elif len(longest) > 64 and "payload_execution_call" not in call_roles:
                call_roles["payload_execution_call"] = vc

    # Detect COM Interop (.NET bridging) when custom COM vtable (>= 0x38) is invoked via CoCreateInstance
    has_custom_com_vtable = any(int(vc["vtable_offset"], 16) >= 0x38 for vc in vtable_calls)
    bridging_feature = "COM Interop" if (com_dll == "ole32.dll" and (has_custom_com_vtable or clsid_guids)) else None

    com_info = {
        "com_init_dll": com_dll,
        "com_apis": com_apis,
        "dotnet_bridging_feature": bridging_feature,
        "clsid_guids": clsid_guids,
        "iid_guids": iid_guids,
        "dns_resolution_apis": dns_resolution_apis,
        "network_share_apis": share_enum_apis,
        "vtable_calls": vtable_calls[:20],
        "vtable_call_roles": call_roles,
        "linear_keygens": linear_keygens[:6],
        "killswitch_domains": killswitch_domains,
        "decrypted_blobs": decrypted_blobs[:10],
        "decrypted_payloads": decrypted_payloads[:5],
    }
    meta["com_dotnet_interop"] = com_info

    if killswitch_domains or decrypted_payloads or (clsid_guids and has_custom_com_vtable):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution / Command and Control",
                "title": "Native-to-.NET COM Interop Loader & Encrypted Payload Decrypted",
                "description": (
                    f"COM Interop via {com_dll} (CLSID={[g['guid'] for g in clsid_guids[:2]]}); "
                    f"killswitch={killswitch_domains}; decrypted {len(decrypted_payloads)} payload(s)."
                ),
                "mitre_tactic": "Execution",
                "mitre_technique": "T1559.001",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "clsid_guids": [g["guid"] for g in clsid_guids],
                    "killswitch_domains": killswitch_domains,
                    "vtable_opcodes": {k: v["opcode_bytes"] for k, v in call_roles.items()},
                },
            }
        )

    return meta, indicators, iocs
