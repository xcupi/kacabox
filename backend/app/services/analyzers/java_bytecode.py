"""KacaBox Static JVM `.class` & `.jar` Bytecode Malware Analyzer.

Purely static pure-Python JVM classfile (`0xCAFEBABE`) parser & bytecode walker
(zero JDK/external decompiler required, NEVER executes Java code):
1. Parses JVM Constant Pool (tags 1..20), class/superclass headers, `META-INF/MANIFEST.MF`,
   and method `Code` attributes with exact JVM opcode length decoding.
2. Extracts method-attributed strings, string arrays (`anewarray` + `aastore`), and API calls.
3. Detects Java dropper & RAT behaviors:
   - Anti-VM evasion (`wmic`, `dmidecode`, VM vendor arrays, exact method name & vendor count)
   - Locale / language geofencing (`Locale.getDefault().getLanguage()` + ISO-639-1 mapping)
   - Embedded archive extraction (`ZipInputStream`/`ZipEntry` method, archive name, target path)
   - Staged payload execution (`Runtime.exec`/`ProcessBuilder`, `java -jar <path>`, disguised
     non-`.jar` extensions like `.png`/`.dat`)
"""

from __future__ import annotations

import base64
import io
import ntpath
import re
import struct
import zipfile
from typing import Any


_ISO_639_1_LANGUAGES: dict[str, str] = {
    "it": "Italian",
    "pt": "Portuguese",
    "es": "Spanish",
    "fr": "French",
    "de": "German",
    "en": "English",
    "ru": "Russian",
    "uk": "Ukrainian",
    "pl": "Polish",
    "nl": "Dutch",
    "tr": "Turkish",
    "zh": "Chinese",
    "ja": "Japanese",
    "ko": "Korean",
    "ar": "Arabic",
    "he": "Hebrew",
    "fa": "Persian",
}

_VM_VENDOR_HINTS = (
    "vmware",
    "virtualbox",
    "vbox",
    "oracle",
    "microsoft corporation",
    "xen",
    "qemu",
    "kvm",
    "parallels",
    "hyper-v",
    "innotek",
    "bochs",
    "bhyve",
)

# Fixed-length JVM bytecode instruction sizes (total bytes including opcode)
# Variable-length opcodes: 0xAA (tableswitch), 0xAB (lookupswitch), 0xC4 (wide)
_JVM_OP_LEN: dict[int, int] = {
    # 2-byte opcodes (opcode + 1 operand byte)
    0x10: 2, 0x12: 2, 0x15: 2, 0x16: 2, 0x17: 2, 0x18: 2, 0x19: 2,
    0x36: 2, 0x37: 2, 0x38: 2, 0x39: 2, 0x3A: 2, 0xA9: 2, 0xBC: 2,
    # 3-byte opcodes (opcode + 2 operand bytes)
    0x11: 3, 0x13: 3, 0x14: 3, 0x84: 3,
    0x99: 3, 0x9A: 3, 0x9B: 3, 0x9C: 3, 0x9D: 3, 0x9E: 3,
    0x9F: 3, 0xA0: 3, 0xA1: 3, 0xA2: 3, 0xA3: 3, 0xA4: 3,
    0xA5: 3, 0xA6: 3, 0xA7: 3, 0xA8: 3,
    0xB2: 3, 0xB3: 3, 0xB4: 3, 0xB5: 3, 0xB6: 3, 0xB7: 3, 0xB8: 3,
    0xBB: 3, 0xBD: 3, 0xC0: 3, 0xC1: 3, 0xC6: 3, 0xC7: 3,
    # 4-byte opcodes
    0xC5: 4,
    # 5-byte opcodes
    0xB9: 5, 0xBA: 5, 0xC8: 5, 0xC9: 5,
}


def is_jvm_class_bytes(data: bytes) -> bool:
    """Distinguish JVM `.class` (`0xCAFEBABE`) from Apple Mach-O Fat binaries."""
    if len(data) < 16 or data[:4] != b"\xca\xfe\xba\xbe":
        return False
    _minor, major = struct.unpack_from(">HH", data, 4)
    # JVM classfile major versions range from 45 (JDK 1.1) through ~75 (future JDKs)
    return 45 <= major <= 80


def _parse_class_bytecode(bc: bytes, cp: list[Any], cp_str: Any) -> dict[str, Any]:
    """Walk JVM method bytecode with accurate instruction lengths."""
    strings: list[str] = []
    calls: list[str] = []
    call_events: list[dict[str, Any]] = []
    string_arrays: list[list[str]] = []
    named_string_arrays: dict[str, list[str]] = {}

    cur_array: list[str] | None = None
    last_ldc: str | None = None
    recent_ldc: list[str] = []

    k = 0
    n = len(bc)
    while k < n:
        op = bc[k]

        if op == 0x12 and k + 1 < n:  # ldc
            idx = bc[k + 1]
            if 0 < idx < len(cp) and cp[idx] and cp[idx][0] == 8:
                s = cp_str(idx)
                strings.append(s)
                last_ldc = s
                recent_ldc.append(s)
                if len(recent_ldc) > 6:
                    recent_ldc.pop(0)
            k += 2
            continue

        if op == 0x13 and k + 2 < n:  # ldc_w
            idx = struct.unpack_from(">H", bc, k + 1)[0]
            if 0 < idx < len(cp) and cp[idx] and cp[idx][0] == 8:
                s = cp_str(idx)
                strings.append(s)
                last_ldc = s
                recent_ldc.append(s)
                if len(recent_ldc) > 6:
                    recent_ldc.pop(0)
            k += 3
            continue

        if op == 0xBD and k + 2 < n:  # anewarray
            idx = struct.unpack_from(">H", bc, k + 1)[0]
            cls_name = cp_str(idx) if 0 < idx < len(cp) else ""
            if cls_name == "java/lang/String":
                if cur_array:
                    string_arrays.append(cur_array)
                cur_array = []
            k += 3
            continue

        if op == 0x53:  # aastore
            if cur_array is not None and last_ldc is not None:
                cur_array.append(last_ldc)
                last_ldc = None
            k += 1
            continue

        if op in (0xB3, 0xB5) and k + 2 < n:  # putstatic / putfield
            idx = struct.unpack_from(">H", bc, k + 1)[0]
            if cur_array:
                string_arrays.append(cur_array)
                if 0 < idx < len(cp):
                    fref = cp_str(idx)
                    fname = fref.split(".")[-1].split(":")[0]
                    if fname:
                        named_string_arrays[fname] = list(cur_array)
                cur_array = None
            k += 3
            continue

        if op in (0x3A, 0x4B, 0x4C, 0x4D, 0x4E):  # astore*
            if cur_array:
                string_arrays.append(cur_array)
                cur_array = None

        if op in (0xB6, 0xB7, 0xB8) and k + 2 < n:  # invokevirtual/special/static
            idx = struct.unpack_from(">H", bc, k + 1)[0]
            if 0 < idx < len(cp):
                callee = cp_str(idx)
                calls.append(callee)
                call_events.append({"target": callee, "recent_strings": list(recent_ldc[-3:])})
            k += 3
            continue

        if op == 0xB9 and k + 4 < n:  # invokeinterface
            idx = struct.unpack_from(">H", bc, k + 1)[0]
            if 0 < idx < len(cp):
                callee = cp_str(idx)
                calls.append(callee)
                call_events.append({"target": callee, "recent_strings": list(recent_ldc[-3:])})
            k += 5
            continue

        if op == 0xAA:  # tableswitch
            pad = (4 - ((k + 1) % 4)) % 4
            off = k + 1 + pad
            if off + 12 <= n:
                _default, low, high = struct.unpack_from(">iii", bc, off)
                cnt = max(0, high - low + 1)
                k = off + 12 + 4 * cnt
            else:
                break
            continue

        if op == 0xAB:  # lookupswitch
            pad = (4 - ((k + 1) % 4)) % 4
            off = k + 1 + pad
            if off + 8 <= n:
                _default, npairs = struct.unpack_from(">ii", bc, off)
                k = off + 8 + 8 * max(0, npairs)
            else:
                break
            continue

        if op == 0xC4 and k + 1 < n:  # wide
            sub_op = bc[k + 1]
            k += 6 if sub_op == 0x84 else 4
            continue

        k += _JVM_OP_LEN.get(op, 1)

    if cur_array:
        string_arrays.append(cur_array)

    return {
        "strings": strings,
        "calls": calls,
        "call_events": call_events,
        "string_arrays": string_arrays,
        "named_string_arrays": named_string_arrays,
    }


def parse_jvm_class(data: bytes) -> dict[str, Any] | None:
    """Parse a single JVM `.class` binary into structured class & method metadata."""
    if not is_jvm_class_bytes(data):
        return None
    try:
        _magic, minor, major, cp_count = struct.unpack_from(">IHHH", data, 0)
        pos = 10
        cp: list[Any] = [None] * cp_count
        i = 1
        while i < cp_count:
            if pos >= len(data):
                return None
            tag = data[pos]
            pos += 1
            if tag == 1:  # Utf8
                ln = struct.unpack_from(">H", data, pos)[0]
                pos += 2
                cp[i] = ("Utf8", data[pos : pos + ln].decode("utf-8", errors="replace"))
                pos += ln
            elif tag in (3, 4):  # Integer / Float
                cp[i] = (tag, struct.unpack_from(">I", data, pos)[0])
                pos += 4
            elif tag in (5, 6):  # Long / Double (occupies 2 slots)
                cp[i] = (tag, struct.unpack_from(">Q", data, pos)[0])
                pos += 8
                i += 1
            elif tag in (7, 8, 16, 19, 20):  # Class/String/MethodType/Module/Package
                cp[i] = (tag, struct.unpack_from(">H", data, pos)[0])
                pos += 2
            elif tag in (9, 10, 11, 12, 17, 18):  # Refs/NameAndType/Dynamic/InvokeDynamic
                cp[i] = (tag, struct.unpack_from(">HH", data, pos))
                pos += 4
            elif tag == 15:  # MethodHandle
                cp[i] = (tag, struct.unpack_from(">BH", data, pos))
                pos += 3
            else:
                return None
            i += 1

        def cp_str(idx: int, depth: int = 0) -> str:
            if depth > 4 or idx <= 0 or idx >= cp_count or cp[idx] is None:
                return ""
            e = cp[idx]
            if e[0] == "Utf8":
                return str(e[1])
            if e[0] in (7, 8, 16, 19, 20):
                return cp_str(e[1], depth + 1)
            if e[0] == 12:
                return f"{cp_str(e[1][0], depth + 1)}:{cp_str(e[1][1], depth + 1)}"
            if e[0] in (9, 10, 11):
                return f"{cp_str(e[1][0], depth + 1)}.{cp_str(e[1][1], depth + 1)}"
            return ""

        _access, this_cls, super_cls, iface_cnt = struct.unpack_from(">HHHH", data, pos)
        pos += 8 + 2 * iface_cnt

        fields_cnt = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        fields: list[str] = []
        for _ in range(fields_cnt):
            _facc, fn_idx, fd_idx, facnt = struct.unpack_from(">HHHH", data, pos)
            pos += 8
            fields.append(f"{cp_str(fn_idx)}:{cp_str(fd_idx)}")
            for _ in range(facnt):
                _an, alen = struct.unpack_from(">HI", data, pos)
                pos += 6 + alen

        methods_cnt = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        methods: list[dict[str, Any]] = []
        for _ in range(methods_cnt):
            _macc, mn_idx, md_idx, macnt = struct.unpack_from(">HHHH", data, pos)
            pos += 8
            mname = cp_str(mn_idx)
            mdesc = cp_str(md_idx)
            parsed_code = {
                "strings": [],
                "calls": [],
                "call_events": [],
                "string_arrays": [],
                "named_string_arrays": {},
            }
            for _ in range(macnt):
                an_idx, alen = struct.unpack_from(">HI", data, pos)
                pos += 6
                adata = data[pos : pos + alen]
                pos += alen
                if cp_str(an_idx) == "Code" and len(adata) >= 8:
                    code_len = struct.unpack_from(">I", adata, 4)[0]
                    bc = adata[8 : 8 + code_len]
                    parsed_code = _parse_class_bytecode(bc, cp, cp_str)
            methods.append(
                {
                    "name": mname,
                    "descriptor": mdesc,
                    "strings": parsed_code["strings"],
                    "calls": parsed_code["calls"],
                    "call_events": parsed_code["call_events"],
                    "string_arrays": parsed_code["string_arrays"],
                    "named_string_arrays": parsed_code["named_string_arrays"],
                }
            )

        return {
            "class_name": cp_str(this_cls),
            "super_class": cp_str(super_cls),
            "version": f"{major}.{minor}",
            "constant_pool_count": cp_count,
            "fields": fields,
            "methods": methods,
        }
    except Exception:
        return None


_SUSPICIOUS_MAVEN_KEYWORDS = (
    "memshell",
    "webshell",
    "shell",
    "tomcat",
    "exploit",
    "payload",
    "inject",
    "backdoor",
    "hook",
    "stealer",
    "bypass",
    "godzilla",
    "behinder",
    "shiro",
    "agent",
)

_KNOWN_LIB_GROUP_PREFIXES = (
    "org.javassist",
    "org.apache",
    "com.fasterxml",
    "org.slf4j",
    "commons-",
    "com.google",
    "io.netty",
    "org.bouncycastle",
    "org.springframework",
)


def _detect_non_ascii_language(text: str) -> str | None:
    if any("\u3040" <= ch <= "\u30ff" for ch in text):
        return "Japanese"
    if any("\uac00" <= ch <= "\ud7af" for ch in text):
        return "Korean"
    if any("\u4e00" <= ch <= "\u9fff" for ch in text):
        return "Chinese"
    if any("\u0400" <= ch <= "\u04ff" for ch in text):
        return "Russian"
    if any("\u0600" <= ch <= "\u06ff" for ch in text):
        return "Arabic"
    return None


def _parse_maven_poms(zf: zipfile.ZipFile, jar_entries: list[str]) -> list[dict[str, Any]]:
    """Extract Maven pom.xml metadata, suspicious META-INF directories, and non-ASCII origin comments."""
    projects: list[dict[str, Any]] = []
    for entry in jar_entries:
        if not (entry.startswith("META-INF/maven/") and entry.endswith("/pom.xml")):
            continue
        parts = entry.split("/")
        # META-INF/maven/<groupId>/<artifactId>/pom.xml
        dir_name = parts[-2] if len(parts) >= 5 else ""
        try:
            raw = zf.read(entry).decode("utf-8", errors="replace")
        except Exception:
            continue
        # Strip <dependencies> and <build><plugins> before reading top-level project tags
        head = re.split(r"<dependencies\b|<build\b", raw, maxsplit=1)[0]
        m_gid = re.search(r"<groupId>\s*([^<]+?)\s*</groupId>", head)
        m_aid = re.search(r"<artifactId>\s*([^<]+?)\s*</artifactId>", head)
        m_name = re.search(r"<name>\s*([^<]+?)\s*</name>", head)
        m_final = re.search(r"<finalName>\s*([^<]+?)\s*</finalName>", raw)
        group_id = m_gid.group(1).strip() if m_gid else ""
        artifact_id = m_aid.group(1).strip() if m_aid else dir_name
        project_name = (m_name.group(1).strip() if m_name else None) or (m_final.group(1).strip() if m_final else None)

        non_ascii_comments: list[dict[str, str]] = []
        for m_c in re.finditer(r"<!--([\s\S]*?)-->", raw):
            ctext = m_c.group(1).strip()
            lang = _detect_non_ascii_language(ctext)
            if lang:
                non_ascii_comments.append({"text": ctext, "language": lang})

        is_known_lib = group_id.lower().startswith(_KNOWN_LIB_GROUP_PREFIXES)
        suspicious_dir = (not is_known_lib) and (
            any(k in dir_name.lower() for k in _SUSPICIOUS_MAVEN_KEYWORDS)
            or bool(non_ascii_comments)
        )
        projects.append(
            {
                "path": entry,
                "filename": "pom.xml",
                "directory_name": dir_name,
                "group_id": group_id,
                "artifact_id": artifact_id,
                "project_name": project_name,
                "is_known_library": is_known_lib,
                "suspicious_directory": suspicious_dir,
                "non_ascii_comments": non_ascii_comments,
            }
        )
    return projects


def _try_aes_ecb_decrypt_b64(b64_str: str, key_bytes: bytes) -> str | None:
    """Safely attempt AES-ECB-PKCS5/7 decryption of a Base64 literal using a recovered key."""
    if len(key_bytes) not in (16, 24, 32):
        return None
    try:
        ct = base64.b64decode(b64_str, validate=True)
    except Exception:
        return None
    if len(ct) < 16 or len(ct) % 16 != 0:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        dec = Cipher(algorithms.AES(key_bytes), modes.ECB()).decryptor()
        pt = dec.update(ct) + dec.finalize()
        pad = pt[-1]
        if not (1 <= pad <= 16) or pt[-pad:] != bytes([pad]) * pad:
            return None
        unpadded = pt[:-pad]
        if not unpadded or not all(32 <= b < 127 or b in (9, 10, 13) for b in unpadded):
            return None
        return unpadded.decode("ascii")
    except Exception:
        return None


def _analyze_java_memshell(
    classes: list[dict[str, Any]],
    maven_projects: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Static detector for Java/Tomcat Javassist in-memory webshells & credential harvesters."""
    hook_classes: list[dict[str, Any]] = []
    webshell_transformers: list[dict[str, Any]] = []
    credential_transformers: list[dict[str, Any]] = []
    all_aes_keys: list[dict[str, Any]] = []
    all_reflection_arrays: list[dict[str, Any]] = []
    decrypted_responses: list[dict[str, str]] = []
    staging_files: list[str] = []
    pid_programs: list[str] = []

    for cls in classes:
        cls_name = cls["class_name"]
        cls_file = f"{cls_name}.class"
        if cls_name.startswith(("javassist/", "org/apache/", "javax/", "com/sun/", "org/springframework/")):
            continue
        method_names = {m["name"] for m in cls["methods"]}
        all_cls_strs: list[str] = []
        for m in cls["methods"]:
            all_cls_strs.extend(m.get("strings", []))

        # 1. Detect JVM Agent / Tomcat Attach Hook Class
        has_agent_entry = bool({"premain", "agentmain"} & method_names)
        target_container = next(
            (
                s
                for s in all_cls_strs
                if any(
                    k in s
                    for k in (
                        "org.apache.catalina.startup.Bootstrap",
                        "weblogic.Server",
                        "org.eclipse.jetty",
                        "org.jboss",
                        "org.springframework.boot",
                    )
                )
            ),
            None,
        )
        pid_cmds: list[str] = []
        for s in all_cls_strs:
            base_cmd = s.rsplit("/", 1)[-1].strip()
            if base_cmd in ("pgrep", "jps", "pidof", "ps") or re.search(r"\b(pgrep|jps|pidof)\b", s):
                prog = base_cmd if base_cmd in ("pgrep", "jps", "pidof", "ps") else re.search(r"\b(pgrep|jps|pidof)\b", s).group(1)
                if prog not in pid_cmds:
                    pid_cmds.append(prog)
                if prog not in pid_programs:
                    pid_programs.append(prog)
        if has_agent_entry or (target_container and pid_cmds):
            hook_classes.append(
                {
                    "class_file": cls_file,
                    "class_name": cls_name,
                    "agent_methods": sorted({"premain", "agentmain"} & method_names),
                    "target_container": target_container,
                    "pid_discovery_programs": pid_cmds,
                }
            )

        # 2. Analyze Javassist-injected Java source payloads inside class methods
        for m in cls["methods"]:
            mname = m["name"]
            for s in m.get("strings", []):
                if len(s) < 120:
                    continue
                is_java_payload = any(
                    tok in s
                    for tok in (
                        "getParameter(",
                        "SecretKeySpec",
                        "Cipher.getInstance",
                        "HttpServletRequest",
                        "$proceed(",
                        "javax.crypto",
                    )
                )
                if not is_java_payload:
                    continue

                params = list(dict.fromkeys(re.findall(r'getParameter\s*\(\s*"([^"]+)"\s*\)', s)))
                passwords = list(
                    dict.fromkeys(
                        re.findall(r'(?:accessPwd|accessPass|authPwd|authKey|password|pass|pwd)\s*=\s*"([^"]{6,128})"', s, re.I)
                    )
                )
                ciphers = list(dict.fromkeys(re.findall(r'Cipher\.getInstance\s*\(\s*"([^"]+)"\s*\)', s)))
                cipher_alg: str | None = None
                cipher_mode: str | None = None
                if ciphers:
                    cparts = ciphers[0].split("/")
                    cipher_alg = cparts[0]
                    if len(cparts) >= 2:
                        cipher_mode = cparts[1]
                key_vars = list(dict.fromkeys(re.findall(r"SecretKeySpec\s+([A-Za-z_][A-Za-z0-9_]*)\s*=", s)))

                # Extract decimal byte[] literals (`new byte[]{...}`)
                byte_arrays: list[dict[str, Any]] = []
                snippet_keys: list[dict[str, Any]] = []
                for m_ba in re.finditer(r"new\s+byte\s*\[\s*\]\s*\{([^}]+)\}", s):
                    raw_nums = m_ba.group(1)
                    try:
                        vals = [int(x.strip()) for x in raw_nums.split(",") if x.strip()]
                    except ValueError:
                        continue
                    if not vals or not all(-128 <= v <= 255 for v in vals):
                        continue
                    bvals = bytes(v & 0xFF for v in vals)
                    dec_str = ", ".join(str(v) for v in vals)
                    ascii_val = bvals.decode("ascii") if all(32 <= b < 127 for b in bvals) else None
                    # Determine context around this byte array
                    ctx_before = s[max(0, m_ba.start() - 40) : m_ba.start()]
                    purpose = "generic"
                    if "SecretKeySpec" in ctx_before:
                        purpose = "crypto_key"
                    elif ascii_val and (
                        ascii_val in ("defineClass", "getDeclaredMethod", "getMethod", "invoke", "forName", "loadClass")
                        or "Method" in s[max(0, m_ba.start() - 120) : min(len(s), m_ba.end() + 120)]
                    ):
                        purpose = "reflection_method"
                    ba_entry = {
                        "class_file": cls_file,
                        "method": mname,
                        "decimal_array": dec_str,
                        "byte_length": len(bvals),
                        "decoded_ascii": ascii_val,
                        "purpose": purpose,
                    }
                    byte_arrays.append(ba_entry)
                    if purpose == "crypto_key" and ascii_val:
                        snippet_keys.append(ba_entry)
                        if ba_entry not in all_aes_keys:
                            all_aes_keys.append(ba_entry)
                    elif purpose == "reflection_method":
                        if ba_entry not in all_reflection_arrays:
                            all_reflection_arrays.append(ba_entry)

                # Also extract literal SecretKeySpec("...".getBytes(...), "AES") keys
                for m_sk in re.finditer(r'SecretKeySpec\s*\(\s*"([^"]{16,64})"\s*\.getBytes', s):
                    lit_key = m_sk.group(1)
                    sk_entry = {
                        "class_file": cls_file,
                        "method": mname,
                        "decimal_array": None,
                        "byte_length": len(lit_key),
                        "decoded_ascii": lit_key,
                        "purpose": "crypto_key",
                    }
                    snippet_keys.append(sk_entry)
                    if not any(k.get("decoded_ascii") == lit_key for k in all_aes_keys):
                        all_aes_keys.append(sk_entry)

                # Attempt AES-ECB decryption of embedded Base64 literals (e.g., encrypted response/banner)
                excluded_lits = set(passwords) | {k["decoded_ascii"] for k in snippet_keys if k.get("decoded_ascii")}
                for m_b64 in re.finditer(r'"([A-Za-z0-9+/]{24,}={0,2})"', s):
                    b64_cand = m_b64.group(1)
                    if b64_cand in excluded_lits:
                        continue
                    for k_ent in snippet_keys:
                        ka = k_ent.get("decoded_ascii")
                        if not ka:
                            continue
                        pt = _try_aes_ecb_decrypt_b64(b64_cand, ka.encode("utf-8"))
                        if pt:
                            d_ent = {
                                "class_file": cls_file,
                                "method": mname,
                                "ciphertext_b64": b64_cand,
                                "key": ka,
                                "mode": cipher_mode or "ECB",
                                "plaintext": pt,
                            }
                            if d_ent not in decrypted_responses:
                                decrypted_responses.append(d_ent)
                            break

                # Credential staging file paths (excluding standard system shells/binaries)
                snippet_paths: list[str] = []
                for m_p in re.finditer(r'"(/(?:tmp|var|dev|opt|home|root|etc)[A-Za-z0-9_./-]{2,120})"', s):
                    pth = m_p.group(1)
                    if pth not in snippet_paths:
                        snippet_paths.append(pth)
                    if pth not in staging_files:
                        staging_files.append(pth)

                rec = {
                    "class_file": cls_file,
                    "class_name": cls_name,
                    "method": mname,
                    "trigger_parameters": params,
                    "primary_trigger_parameter": params[0] if params else None,
                    "hardcoded_passwords": passwords,
                    "cipher_transformations": ciphers,
                    "cipher_algorithm": cipher_alg,
                    "cipher_mode": cipher_mode,
                    "secret_key_variables": key_vars,
                    "byte_arrays": byte_arrays,
                    "staging_files": snippet_paths,
                }
                is_webshell = bool(params) or "HttpServletRequest" in s or any(
                    b["purpose"] == "reflection_method" for b in byte_arrays
                )
                is_cred = (
                    not is_webshell
                    and (
                        ("username" in s.lower() and "password" in s.lower())
                        or "capture" in mname.lower()
                        or "password" in mname.lower()
                        or bool(snippet_paths)
                    )
                )
                if is_webshell:
                    webshell_transformers.append(rec)
                elif is_cred:
                    credential_transformers.append(rec)

    suspicious_maven = [p for p in maven_projects if p.get("suspicious_directory")]
    if not (hook_classes or webshell_transformers or credential_transformers):
        return None, []

    inds: list[dict[str, Any]] = []
    if webshell_transformers:
        ws = webshell_transformers[0]
        inds.append(
            {
                "severity": "malicious",
                "category": "Persistence",
                "title": f"Java In-Memory Webshell Injection ({ws['class_file']}::{ws['method']})",
                "description": (
                    f"Javassist transformer injects servlet webshell triggered by parameter '{ws.get('primary_trigger_parameter')}' "
                    f"with hardcoded password and {ws.get('cipher_algorithm')}/{ws.get('cipher_mode')} encryption "
                    f"(decrypted responses: {[d['plaintext'] for d in decrypted_responses[:2]]})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1505.003",
                "score_weight": 90,
                "source": "static",
                "evidence": {
                    "class_file": ws["class_file"],
                    "method": ws["method"],
                    "trigger_parameter": ws.get("primary_trigger_parameter"),
                    "cipher_algorithm": ws.get("cipher_algorithm"),
                    "cipher_mode": ws.get("cipher_mode"),
                    "decrypted_responses": decrypted_responses[:4],
                },
            }
        )
    if hook_classes:
        hc = hook_classes[0]
        inds.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"JVM Agent Process Hooking ({hc['class_file']})",
                "description": (
                    f"Attaches Java agent ({', '.join(hc['agent_methods']) or 'attach'}) to "
                    f"{hc.get('target_container') or 'target JVM'} using PID discovery tool(s) {hc['pid_discovery_programs']}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055",
                "score_weight": 45,
                "source": "static",
                "evidence": hc,
            }
        )
    if credential_transformers:
        ct = credential_transformers[0]
        inds.append(
            {
                "severity": "malicious",
                "category": "Credential Access",
                "title": f"Java Authentication Credential Harvester ({ct['class_file']}::{ct['method']})",
                "description": (
                    f"Hooks authentication routine to encrypt captured credentials ({ct.get('cipher_algorithm')}/{ct.get('cipher_mode')}, "
                    f"key var: {ct['secret_key_variables']}) and stage them to {ct['staging_files']}."
                ),
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1056",
                "score_weight": 70,
                "source": "static",
                "evidence": ct,
            }
        )
    if all_reflection_arrays:
        inds.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Java Reflection Method Name Byte-Array Obfuscation",
                "description": (
                    f"Constructs reflective method name(s) {[r['decoded_ascii'] for r in all_reflection_arrays[:3]]} "
                    f"at runtime from decimal byte arrays."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027",
                "score_weight": 30,
                "source": "static",
                "evidence": {"methods": all_reflection_arrays[:4]},
            }
        )

    summary: dict[str, Any] = {
        "hook_classes": hook_classes,
        "pid_discovery_programs": pid_programs,
        "webshell_transformers": webshell_transformers,
        "credential_transformers": credential_transformers,
        "aes_keys": all_aes_keys,
        "reflection_obfuscated_methods": all_reflection_arrays,
        "decrypted_responses": decrypted_responses,
        "credential_staging_files": staging_files,
        "suspicious_maven_projects": suspicious_maven,
    }
    return summary, inds


def analyze_java_jar_or_class(
    data: bytes,
    filename: str = "",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze a Java `.jar` archive or standalone JVM `.class` file."""
    classes: list[dict[str, Any]] = []
    manifest_info: dict[str, str] = {}
    jar_entries: list[str] = []
    maven_projects: list[dict[str, Any]] = []

    if is_jvm_class_bytes(data):
        parsed = parse_jvm_class(data)
        if parsed:
            classes.append(parsed)
    elif data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                jar_entries = zf.namelist()
                maven_projects = _parse_maven_poms(zf, jar_entries)
                if "META-INF/MANIFEST.MF" in jar_entries:
                    mtxt = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore")
                    for line in mtxt.splitlines():
                        if ":" in line:
                            k, v = line.split(":", 1)
                            manifest_info[k.strip()] = v.strip()
                class_entries = [n for n in jar_entries if n.endswith(".class")]
                lib_prefixes = (
                    "com/sun/jna/",
                    "org/apache/",
                    "com/google/",
                    "javax/",
                    "kotlin/",
                    "org/slf4j/",
                    "org/json/",
                    "com/fasterxml/",
                    "io/netty/",
                    "javassist/",
                    "org/objectweb/asm/",
                    "net/bytebuddy/",
                    "org/springframework/",
                    "org/bouncycastle/",
                    "META-INF/versions/",
                )
                priority_cls_paths = [
                    manifest_info.get(k, "").replace(".", "/") + ".class"
                    for k in ("Main-Class", "Agent-Class", "Premain-Class")
                    if manifest_info.get(k)
                ]
                app_entries = [n for n in class_entries if not n.startswith(lib_prefixes)]
                lib_entries = [n for n in class_entries if n.startswith(lib_prefixes)]
                ordered_entries: list[str] = []
                for p_cls in priority_cls_paths:
                    if p_cls in class_entries and p_cls not in ordered_entries:
                        ordered_entries.append(p_cls)
                for n in app_entries:
                    if n not in ordered_entries:
                        ordered_entries.append(n)
                # Keep a small slice of library entries only if few app classes exist
                for n in lib_entries[: max(0, 128 - len(ordered_entries))]:
                    if n not in ordered_entries:
                        ordered_entries.append(n)

                for name in ordered_entries[:128]:
                    info = zf.getinfo(name)
                    if info.file_size > 2 * 1024 * 1024:
                        continue
                    parsed = parse_jvm_class(zf.read(name))
                    if parsed:
                        classes.append(parsed)
        except Exception:
            return None, [], {"urls": [], "domains": [], "ips": []}
    else:
        return None, [], {"urls": [], "domains": [], "ips": []}

    if not classes:
        return None, [], {"urls": [], "domains": [], "ips": []}

    anti_vm_methods: list[str] = []
    anti_vm_commands: list[str] = []
    vm_vendors: list[str] = []
    locale_checks: list[dict[str, Any]] = []
    extraction_methods: list[str] = []
    embedded_archives: list[str] = []
    extraction_paths: list[str] = []
    exec_commands: list[str] = []
    target_payload_paths: list[str] = []
    target_payload_filenames: list[str] = []
    disguised_jar_exec = False

    # Native JNA/JNI bridge, architecture checks, target process injection & embedded shellcode
    native_bridge_libraries: list[str] = []
    native_library_loads: list[dict[str, Any]] = []
    system_properties: list[str] = []
    target_process_arrays: dict[str, list[str]] = {}
    x64_target_processes: list[str] = []
    x86_target_processes: list[str] = []
    embedded_shellcodes: list[dict[str, Any]] = []
    inj_alloc_apis: list[str] = []
    inj_write_apis: list[str] = []
    inj_exec_apis: list[str] = []
    inj_all_apis: list[str] = []

    _ALLOC_APIS = {"VirtualAllocEx", "VirtualAlloc", "NtAllocateVirtualMemory"}
    _WRITE_APIS = {"WriteProcessMemory", "NtWriteVirtualMemory", "RtlMoveMemory"}
    _EXEC_APIS = {"CreateRemoteThread", "CreateThread", "NtCreateThreadEx", "QueueUserAPC", "ResumeThread"}
    _OTHER_INJ_APIS = {"CreateProcess", "CreateProcessA", "CreateProcessW", "OpenProcess", "NtUnmapViewOfSection", "SetThreadContext"}

    def _add(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    for cls in classes:
        for m in cls["methods"]:
            mname = m["name"]
            strs: list[str] = m["strings"]
            calls: list[str] = m["calls"]
            call_events: list[dict[str, Any]] = m.get("call_events", [])
            arrays: list[list[str]] = m["string_arrays"]
            named_arrays: dict[str, list[str]] = m.get("named_string_arrays", {})

            # 1. Anti-VM detection (WMIC / vendor string arrays / VM checks)
            method_vendors: list[str] = []
            for arr in arrays:
                if sum(1 for item in arr if any(v in item.lower() for v in _VM_VENDOR_HINTS)) >= 2:
                    method_vendors = list(arr)
                    break
            if not method_vendors:
                matched = [s for s in strs if any(v in s.lower() for v in _VM_VENDOR_HINTS)]
                if len(matched) >= 2:
                    method_vendors = matched

            method_vm_cmds = [
                s for s in strs
                if any(tok in s.lower() for tok in ("wmic ", "dmidecode", "systemd-detect-virt", "vboxcontrol"))
            ]
            if method_vendors or method_vm_cmds:
                _add(anti_vm_methods, mname)
                for cmd in method_vm_cmds:
                    _add(anti_vm_commands, cmd)
                for v in method_vendors:
                    _add(vm_vendors, v)

            # 2. Locale / language geofencing
            if any("java/util/Locale." in c for c in calls):
                codes = [s for s in strs if re.fullmatch(r"[a-z]{2}(?:_[A-Z]{2})?", s)]
                for code in codes:
                    base_code = code.split("_")[0].lower()
                    locale_checks.append(
                        {
                            "class": cls["class_name"],
                            "method": mname,
                            "locale_code": code,
                            "language": _ISO_639_1_LANGUAGES.get(base_code, code),
                        }
                    )

            # 3. Embedded ZIP/JAR extraction
            if any("java/util/zip/Zip" in c for c in calls):
                _add(extraction_methods, mname)
                for s in strs:
                    if re.search(r"\.(?:zip|jar|7z)$", s, re.IGNORECASE):
                        _add(embedded_archives, s.lstrip("/"))
                    elif re.match(r"^[A-Za-z]:\\.+\\$", s) or s.startswith(("/tmp/", "/var/tmp/")):
                        _add(extraction_paths, s)

            # 4. Secondary payload execution (`Runtime.exec` / `ProcessBuilder`)
            has_exec = any("Runtime.exec" in c or "ProcessBuilder" in c for c in calls)
            if has_exec and mname not in anti_vm_methods:
                jar_prefix = next((s for s in strs if "java -jar" in s.lower()), None)
                win_paths = [
                    s for s in strs
                    if re.match(r"^[A-Za-z]:\\[^\\]+\\.+", s) and not s.endswith("\\")
                ]
                for wp in win_paths:
                    _add(target_payload_paths, wp)
                    fname = ntpath.basename(wp)
                    _add(target_payload_filenames, fname)
                    if jar_prefix:
                        full_cmd = f"{jar_prefix.rstrip()} {wp}"
                        _add(exec_commands, full_cmd)
                        if not fname.lower().endswith(".jar"):
                            disguised_jar_exec = True
                # Direct full command string
                for s in strs:
                    if any(k in s.lower() for k in ("cmd /c", "cmd.exe", "powershell", "java -jar ")) and len(s.strip()) > 10:
                        _add(exec_commands, s.strip())

            # 5. JNA / JNI Native Bridge, System Properties, Target Processes, Shellcode & Win32 Injection
            # Only inspect application classes (skip bundled third-party library internals like com/sun/jna/*)
            if not cls["class_name"].startswith(
                ("com/sun/jna/", "org/apache/", "com/google/", "javax/", "kotlin/", "org/slf4j/", "org/json/")
            ):
                for ev in call_events:
                    tgt = ev["target"]
                    rstrs = ev.get("recent_strings", [])
                    cls_part, _, rest = tgt.partition(".")
                    meth_part = rest.split(":", 1)[0]

                    # Native library loading (`com/sun/jna/Native.loadLibrary` / `Native.load` / `System.loadLibrary`)
                    if cls_part == "com/sun/jna/Native" and meth_part in ("loadLibrary", "load"):
                        _add(native_bridge_libraries, "com.sun.jna.Native")
                        lib_name = next(
                            (s for s in reversed(rstrs) if re.fullmatch(r"[A-Za-z0-9_.-]{2,40}", s) and "\\" not in s),
                            None,
                        )
                        if lib_name:
                            entry = {
                                "class": cls["class_name"],
                                "method": mname,
                                "bridge": "com.sun.jna.Native",
                                "api": meth_part,
                                "library": lib_name,
                            }
                            if entry not in native_library_loads:
                                native_library_loads.append(entry)
                    elif cls_part == "java/lang/System" and meth_part in ("loadLibrary", "load"):
                        _add(native_bridge_libraries, "java.lang.System")
                        lib_name = rstrs[-1] if rstrs else None
                        native_library_loads.append(
                            {
                                "class": cls["class_name"],
                                "method": mname,
                                "bridge": "java.lang.System",
                                "api": meth_part,
                                "library": lib_name,
                            }
                        )

                    # System property queries (`System.getProperty("sun.arch.data.model")`, etc.)
                    if cls_part == "java/lang/System" and meth_part == "getProperty" and rstrs:
                        _add(system_properties, rstrs[-1])

                    # Win32 Process Injection APIs invoked via JNA/JNI interfaces
                    if meth_part in _ALLOC_APIS:
                        _add(inj_alloc_apis, meth_part)
                        _add(inj_all_apis, meth_part)
                    elif meth_part in _WRITE_APIS:
                        _add(inj_write_apis, meth_part)
                        _add(inj_all_apis, meth_part)
                    elif meth_part in _EXEC_APIS:
                        _add(inj_exec_apis, meth_part)
                        _add(inj_all_apis, meth_part)
                    elif meth_part in _OTHER_INJ_APIS:
                        _add(inj_all_apis, meth_part)

            # Target process arrays (`ProcessArrayx64`, `ProcessArrayx32`, or System32/SysWOW64 executable lists)
            for fname, arr in named_arrays.items():
                exe_items = [x for x in arr if x.lower().endswith((".exe", ".com"))]
                if len(exe_items) >= 2:
                    target_process_arrays[fname] = list(arr)
                    fl = fname.lower()
                    if "64" in fl or (all("system32" in x.lower() for x in exe_items) and "32" not in fl and "86" not in fl):
                        for x in exe_items:
                            _add(x64_target_processes, x)
                    elif "32" in fl or "86" in fl or any("syswow64" in x.lower() for x in exe_items):
                        for x in exe_items:
                            _add(x86_target_processes, x)

            # Embedded hex-encoded shellcode strings (even-length >= 64 hex chars in app classes)
            if not cls["class_name"].startswith(("com/sun/jna/", "org/apache/", "com/google/")):
                for s in strs:
                    if len(s) >= 64 and len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
                        # Exclude pure hashes (64/96/128 chars) unless paired with shellcode prologue or injection APIs
                        is_sc_prologue = s.lower().startswith(("fce8", "fc48", "4883ec", "558bec", "eb", "9090", "e800000000"))
                        if len(s) > 128 or is_sc_prologue:
                            sc_entry = {
                                "class": cls["class_name"],
                                "method": mname,
                                "encoding": "hex",
                                "char_length": len(s),
                                "byte_length": len(s) // 2,
                                "prefix": s[:24],
                            }
                            if sc_entry not in embedded_shellcodes:
                                embedded_shellcodes.append(sc_entry)

    # Also record non-class embedded archives inside JAR entries
    for entry in jar_entries:
        if entry.lower().endswith((".zip", ".jar", ".exe", ".dll", ".bin")):
            _add(embedded_archives, entry)

    memshell_meta, memshell_inds = _analyze_java_memshell(classes, maven_projects)

    meta: dict[str, Any] = {
        "filename": filename,
        "manifest": manifest_info,
        "maven_projects": maven_projects,
        "class_count": len(classes),
        "classes": [
            {
                "name": c["class_name"],
                "super_class": c["super_class"],
                "version": c["version"],
                "methods": [m["name"] for m in c["methods"]],
            }
            for c in classes
        ],
        "anti_vm": {
            "methods": anti_vm_methods,
            "commands": anti_vm_commands,
            "vendors": vm_vendors,
            "vendor_count": len(vm_vendors),
        },
        "locale_geofencing": locale_checks,
        "archive_extraction": {
            "methods": extraction_methods,
            "embedded_archives": embedded_archives,
            "extraction_paths": extraction_paths,
        },
        "payload_execution": {
            "target_paths": target_payload_paths,
            "target_filenames": target_payload_filenames,
            "commands": exec_commands,
            "disguised_jar_extension": disguised_jar_exec,
        },
        "native_injection": {
            "bridge_libraries": native_bridge_libraries,
            "library_loads": native_library_loads,
            "system_properties": system_properties,
            "target_process_arrays": target_process_arrays,
            "x64_target_processes": x64_target_processes,
            "x64_target_process_count": len(x64_target_processes),
            "x86_target_processes": x86_target_processes,
            "x86_target_process_count": len(x86_target_processes),
            "embedded_shellcodes": embedded_shellcodes,
            "memory_allocation_apis": inj_alloc_apis,
            "memory_write_apis": inj_write_apis,
            "execution_apis": inj_exec_apis,
            "all_injection_apis": inj_all_apis,
        },
        "memshell_analysis": memshell_meta,
    }

    indicators: list[dict[str, Any]] = list(memshell_inds)
    if (inj_alloc_apis and inj_write_apis and inj_exec_apis) or (embedded_shellcodes and native_bridge_libraries):
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": (
                    f"Java Native Process Injection & Shellcode Loader "
                    f"({' -> '.join(inj_alloc_apis[:1] + inj_write_apis[:1] + inj_exec_apis[:1]) or 'Shellcode'})"
                ),
                "description": (
                    f"Loads native libraries via {native_bridge_libraries} ({[x['api'] + ':' + str(x['library']) for x in native_library_loads if x.get('library')]}) "
                    f"and injects {embedded_shellcodes[0]['char_length'] if embedded_shellcodes else 'embedded'}-char hex shellcode "
                    f"into target processes (x64={len(x64_target_processes)}, x86={len(x86_target_processes)}) "
                    f"using {', '.join(inj_all_apis)}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1055",
                "score_weight": 85,
                "source": "static",
                "evidence": {
                    "bridge_libraries": native_bridge_libraries,
                    "library_loads": native_library_loads,
                    "system_properties": system_properties,
                    "x64_target_process_count": len(x64_target_processes),
                    "shellcode_lengths": [sc["char_length"] for sc in embedded_shellcodes],
                    "injection_apis": inj_all_apis,
                },
            }
        )
    elif native_bridge_libraries:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Execution",
                "title": f"Java Native Library Bridge ({', '.join(native_bridge_libraries)})",
                "description": f"Loads native OS library via {native_library_loads[:3]}.",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1106",
                "score_weight": 30,
                "source": "static",
            }
        )
    if anti_vm_methods:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": "Java Anti-VM Hardware/Vendor Evasion",
                "description": (
                    f"Method(s) {', '.join(anti_vm_methods)} inspect {len(vm_vendors)} VM vendor(s) "
                    f"via {', '.join(anti_vm_commands) or 'system properties'}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1497.001",
                "score_weight": 30,
                "source": "static",
            }
        )
    if locale_checks:
        langs = ", ".join(sorted({lc["language"] for lc in locale_checks}))
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": "Java Locale Geofencing Guard",
                "description": f"Restricts execution based on system language: {langs}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1614.001",
                "score_weight": 20,
                "source": "static",
            }
        )
    if extraction_methods or embedded_archives:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Embedded Archive Dropper Extraction",
                "description": (
                    f"Method(s) {', '.join(extraction_methods) or 'archive'} extract "
                    f"{', '.join(embedded_archives)} to {', '.join(extraction_paths) or 'disk'}."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1027.009",
                "score_weight": 25,
                "source": "static",
            }
        )
    if exec_commands:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Execution",
                "title": "Secondary JAR Payload Execution" + (" (Disguised Extension)" if disguised_jar_exec else ""),
                "description": f"Launches staged payload via: {', '.join(exec_commands)}.",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1059",
                "score_weight": 35,
                "source": "static",
            }
        )

    return meta, indicators, {"urls": [], "domains": [], "ips": []}
