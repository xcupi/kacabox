r"""KacaBox macOS Mach-O64 Go Static Reverse-Engineering Analyzer (`.gopclntab` + ARM64/x64 Capstone).

Purely static parsing & disassembly for macOS Go binaries (Apple Silicon ARM64 & Intel x86_64;
NEVER executes untrusted binaries):
1. Parses Thin Mach-O64 (`0xFEEDFACF` / `0xCFFAEDFE`) and Universal Fat Mach-O (`0xCAFEBABE`),
   extracting `LC_SEGMENT_64` segments/sections (`__TEXT,__text`, `__TEXT,__rodata`,
   `__DATA_CONST,__rodata`, `__DATA_CONST,__gopclntab`, `__DATA,__go_buildinfo`).
2. Parses Go 1.18–1.24 `__gopclntab` (`\xf1\xff\xff\xff\x00\x00` / `\xf0\xff\xff\xff\x00\x00`)
   to recover all internal functions, source file paths, and root Go module import path.
3. Disassembles key agent routines (`main.*`, `config.*`, `persistence.*`, `mutex.*`, `handlers.*`)
   via Capstone ARM64, tracking Go's register ABI (`ADRP+ADD` `.rodata` pointers + `(ptr, len)`
   pooled string slicing, `MOVZ/MOVK` 64-bit immediates, and `abi.Type` reflection names).
4. Extracts actionable real-world macOS SOC telemetry:
   - Anti-sandbox chunked `time.Sleep` caps (`time.Until` + clamp) and supervisor loop delays.
   - WebSocket C2 URL format templates, `Sec-WebSocket-Protocol` subprotocols, RFC 7230
     `CanonicalMIMEHeaderKey` auth headers, atomic read-limit ceilings, close-code backoff state
     machines, and initial wire-protocol handshake structs.
   - Environment-variable controls including TLS certificate verification bypasses.
   - macOS `LaunchAgent` / `LaunchDaemon` embedded XML plist templates (`Label`, log paths).
   - IOKit `ioreg` hardware fingerprinting (`IOPlatformExpertDevice`, `IOPlatformUUID`).
   - Single-instance POSIX `flock` lockfile patterns and RAT command dispatchers.
"""

from __future__ import annotations

import plistlib
import re
import struct
from collections import Counter
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

GOPCLNTAB_MAGICS = (b"\xf1\xff\xff\xff\x00\x00", b"\xf0\xff\xff\xff\x00\x00")

_GO_STDLIB_ROOTS = frozenset({
    "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto",
    "database", "debug", "embed", "encoding", "errors", "expvar", "flag", "fmt", "go",
    "hash", "html", "image", "index", "internal", "io", "iter", "log", "maps", "math",
    "mime", "net", "os", "path", "plugin", "reflect", "regexp", "runtime", "slices",
    "sort", "strconv", "strings", "structs", "sync", "syscall", "testing", "text",
    "time", "unicode", "unique", "unsafe", "vendor", "weak",
})

_THIRD_PARTY_PREFIXES = (
    "github.com/", "golang.org/", "google.golang.org/", "gopkg.in/", "nhooyr.io/",
    "go.uber.org/", "go.opentelemetry.io/", "k8s.io/", "sigs.k8s.io/", "gvisor.dev/",
    "honnef.co/", "modernc.org/", "gorm.io/", "cel.dev/",
)


def canonical_mime_header_key(raw: str) -> str:
    """Apply RFC 7230 / Go `net/textproto.CanonicalMIMEHeaderKey` capitalization."""
    out: list[str] = []
    upper = True
    for ch in raw:
        if upper and "a" <= ch <= "z":
            out.append(ch.upper())
        elif not upper and "A" <= ch <= "Z":
            out.append(ch.lower())
        else:
            out.append(ch)
        upper = ch == "-"
    return "".join(out)


def _extract_macho64_slices(data: bytes) -> list[tuple[str, int, bytes]]:
    """Return list of `(arch_name, cputype, slice_bytes)` from Thin or Fat Mach-O64."""
    if len(data) < 32:
        return []
    cpu_names = {
        0x0100000C: "arm64",
        0x01000007: "x86_64",
    }
    magic = data[:4]
    if magic == b"\xcf\xfa\xed\xfe":
        cputype = struct.unpack_from("<I", data, 4)[0]
        if cputype in cpu_names:
            return [(cpu_names[cputype], cputype, data)]
        return []
    if magic == b"\xca\xfe\xba\xbe":
        nfat = struct.unpack_from(">I", data, 4)[0]
        if not (1 <= nfat <= 16) or len(data) < 8 + nfat * 20:
            return []
        slices: list[tuple[str, int, bytes]] = []
        for i in range(nfat):
            cputype, _cpusub, off, size, _align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if cputype in cpu_names and off + size <= len(data):
                slices.append((cpu_names[cputype], cputype, data[off : off + size]))
        # Prefer arm64 first if present, else x86_64
        slices.sort(key=lambda s: 0 if s[0] == "arm64" else 1)
        return slices
    return []


def _parse_macho64_sections(macho: bytes) -> tuple[list[tuple[int, int, int, int]], dict[str, tuple[int, int, int]]]:
    """Parse `LC_SEGMENT_64` segments and sections from a little-endian Mach-O64 slice."""
    if len(macho) < 32 or macho[:4] != b"\xcf\xfa\xed\xfe":
        return [], {}
    _magic, _cpu, _sub, _ft, ncmds, _scmds, _flg, _res = struct.unpack_from("<IIIIIIII", macho, 0)
    pos = 32
    segments: list[tuple[int, int, int, int]] = []  # (vmaddr, vmsize, fileoff, filesize)
    sections: dict[str, tuple[int, int, int]] = {}  # "SEG,SECT" -> (addr, size, fileoff)

    for _ in range(min(ncmds, 256)):
        if pos + 8 > len(macho):
            break
        cmd, cmdsize = struct.unpack_from("<II", macho, pos)
        if cmdsize < 8 or pos + cmdsize > len(macho):
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = macho[pos + 8 : pos + 24].split(b"\x00")[0].decode("ascii", errors="ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", macho, pos + 24)
            if filesize > 0:
                segments.append((vmaddr, vmsize, fileoff, filesize))
            nsects = struct.unpack_from("<I", macho, pos + 64)[0]
            spos = pos + 72
            for _s in range(min(nsects, 128)):
                if spos + 80 > pos + cmdsize:
                    break
                sectname = macho[spos : spos + 16].split(b"\x00")[0].decode("ascii", errors="ignore")
                s_addr, s_size, s_off = struct.unpack_from("<QQI", macho, spos + 32)
                sections[f"{segname},{sectname}"] = (s_addr, s_size, s_off)
                spos += 80
        pos += cmdsize
    return segments, sections


def _parse_gopclntab(pc: bytes) -> tuple[dict[int, str], dict[str, tuple[int, int]], list[str]]:
    """Parse Go 1.18–1.24 `__gopclntab` returning `(addr2name, funcs, source_files)`."""
    if len(pc) < 72 or pc[:6] not in GOPCLNTAB_MAGICS:
        return {}, {}, []
    try:
        nfunc, _nfiles, text_start, funcname_off, _cu_off, filetab_off, pctab_off, pcln_off = struct.unpack_from(
            "<8Q", pc, 8
        )
    except struct.error:
        return {}, {}, []

    if nfunc == 0 or nfunc > 250000:
        return {}, {}, []
    ftab = pcln_off
    if ftab + (nfunc + 1) * 8 > len(pc):
        return {}, {}, []

    addr2name: dict[int, str] = {}
    funcs: dict[str, tuple[int, int]] = {}
    for i in range(nfunc):
        entry_off, funcinfo_off = struct.unpack_from("<II", pc, ftab + i * 8)
        va = text_start + entry_off
        if ftab + funcinfo_off + 8 > len(pc):
            continue
        name_off = struct.unpack_from("<i", pc, ftab + funcinfo_off + 4)[0]
        ns = funcname_off + name_off
        if ns < 0 or ns >= len(pc):
            continue
        ne = pc.find(b"\x00", ns, min(len(pc), ns + 512))
        if ne == -1:
            continue
        fname = pc[ns:ne].decode("utf-8", errors="ignore")
        if not fname:
            continue
        addr2name[va] = fname
        next_entry_off = struct.unpack_from("<I", pc, ftab + (i + 1) * 8)[0]
        sz = max(0, next_entry_off - entry_off)
        if fname not in funcs:
            funcs[fname] = (va, sz)

    source_files: list[str] = []
    if 0 < filetab_off < len(pc):
        ft_end = pctab_off if filetab_off < pctab_off <= len(pc) else len(pc)
        for raw in pc[filetab_off:ft_end].split(b"\x00"):
            if len(raw) >= 4 and raw.endswith((b".go", b".s", b".c")):
                s = raw.decode("utf-8", errors="ignore")
                if all(32 <= ord(c) < 127 for c in s):
                    source_files.append(s)

    return addr2name, funcs, source_files


def _infer_root_module(funcs: dict[str, tuple[int, int]], source_files: list[str]) -> tuple[str | None, list[str]]:
    """Infer root Go module import path and list of internal packages from pclntab & filetab."""
    cmd_roots: Counter[str] = Counter()
    custom_roots: Counter[str] = Counter()
    internal_pkgs: set[str] = set()

    for path in source_files:
        norm = path.lstrip("/")
        if "/cmd/" in norm:
            root = norm.split("/cmd/", 1)[0]
            if root and "/" not in root and root not in _GO_STDLIB_ROOTS:
                cmd_roots[root] += 1
            elif root and not root.startswith(("usr/", "opt/", "Library/", "Users/", "home/")):
                # e.g. github.com/org/repo/cmd/agent
                cmd_roots[root] += 1
        elif "/" in norm and not norm.startswith(("usr/", "opt/", "Library/", "Users/", "home/", "src/")):
            first = norm.split("/", 1)[0]
            if first not in _GO_STDLIB_ROOTS and not norm.startswith(_THIRD_PARTY_PREFIXES):
                custom_roots[first] += 1

    for fname in funcs:
        if "/" not in fname or fname.startswith(("type:", "go:")):
            continue
        pkg = fname.rsplit(".", 1)[0]
        if pkg.startswith(_THIRD_PARTY_PREFIXES):
            continue
        first = pkg.split("/", 1)[0]
        if first in _GO_STDLIB_ROOTS:
            continue
        if "/cmd/" in pkg:
            root = pkg.split("/cmd/", 1)[0]
            cmd_roots[root] += 2
            internal_pkgs.add(pkg)
        elif not first.startswith("["):
            custom_roots[first] += 1
            internal_pkgs.add(pkg)

    root_mod: str | None = None
    if cmd_roots:
        root_mod = cmd_roots.most_common(1)[0][0]
    elif custom_roots:
        root_mod = custom_roots.most_common(1)[0][0]

    filtered_pkgs = sorted(
        p for p in internal_pkgs if (not root_mod or p.startswith(root_mod + "/"))
    )
    return root_mod, filtered_pkgs[:40]


def _read_go_abi_type_name(
    macho: bytes,
    va_to_off: Any,
    rtype_va: int,
    types_base: int,
    types_end: int,
) -> str | None:
    """Decode Go 1.18–1.24 `abi.Type` reflection name string from `__DATA_CONST,__rodata`."""
    if not (types_base <= rtype_va < types_end):
        return None
    fo = va_to_off(rtype_va)
    if fo is None or fo + 48 > len(macho):
        return None
    str_off = struct.unpack_from("<i", macho, fo + 40)[0]
    if str_off <= 0:
        return None
    no = va_to_off(types_base + str_off)
    if no is None or no + 3 > len(macho):
        return None
    idx = no + 1  # byte 0 = abi.Name flags
    ln, shift = 0, 0
    while idx < len(macho) and shift <= 21:
        b = macho[idx]
        idx += 1
        ln |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    if 1 <= ln <= 160 and idx + ln <= len(macho):
        s = macho[idx : idx + ln].decode("utf-8", errors="ignore")
        if s and all(32 <= ord(c) < 127 for c in s):
            return s
    return None


def _trace_arm64_function(
    md: Cs,
    macho: bytes,
    va: int,
    sz: int,
    va_to_off: Any,
    rodata_range: tuple[int, int],
    types_range: tuple[int, int],
    addr2name: dict[int, str],
    max_bytes: int = 16384,
) -> dict[str, Any]:
    """Static ARM64 Go register-ABI tracer for a single function.

    Returns structured calls, exact `(ptr, len)` string literals, 64-bit immediates,
    and conditional close-code/switch comparisons.
    """
    off = va_to_off(va)
    if off is None or sz <= 0:
        return {"calls": [], "strings": [], "immediates": [], "close_code_branches": {}}
    code = macho[off : off + min(sz, max_bytes)]
    ro_lo, ro_hi = rodata_range
    ty_lo, ty_hi = types_range

    def read_ro_str(ptr: int, length: int) -> str | None:
        if not (ro_lo <= ptr < ro_hi) or not (1 <= length <= 2048):
            return None
        fo = va_to_off(ptr)
        if fo is None or fo + length > len(macho):
            return None
        raw = macho[fo : fo + length]
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in s):
            return s
        return None

    insns = list(md.disasm(code, va))
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}

    regs: dict[str, int] = {}
    calls: list[dict[str, Any]] = []
    strings: list[tuple[int, str]] = []
    immediates: list[tuple[int, str, int]] = []
    cmp_branches: list[tuple[int, int, int]] = []  # (cmp_addr, imm, target_va)

    last_cmp_imm: tuple[int, int] | None = None

    for idx, ins in enumerate(insns):
        m = ins.mnemonic
        o = ins.op_str
        p = [x.strip() for x in o.split(",")] if o else []

        if m == "adrp" and len(p) == 2 and p[1].startswith("#"):
            try:
                regs[p[0]] = int(p[1].lstrip("#"), 0)
            except ValueError:
                pass
        elif m == "add" and len(p) == 3 and p[1] in regs and p[2].startswith("#"):
            try:
                regs[p[0]] = regs[p[1]] + int(p[2].lstrip("#"), 0)
            except ValueError:
                pass
        elif m in ("mov", "movz") and len(p) == 2:
            if p[1].startswith("#"):
                try:
                    val = int(p[1].lstrip("#"), 0)
                    regs[p[0]] = val
                    immediates.append((ins.address, p[0], val))
                    # Detect Go (ptr, len) string pair in adjacent registers (x{k}, x{k+1})
                    if p[0].startswith("x") and p[0][1:].isdigit():
                        rnum = int(p[0][1:])
                        if rnum > 0 and 1 <= val <= 2048:
                            prev_r = f"x{rnum - 1}"
                            if prev_r in regs:
                                s = read_ro_str(regs[prev_r], val)
                                if s:
                                    strings.append((ins.address, s))
                except ValueError:
                    pass
            elif p[1] in regs:
                regs[p[0]] = regs[p[1]]
            elif p[1] == "xzr":
                regs[p[0]] = 0
        elif m == "movk" and len(p) == 3 and p[0] in regs and p[1].startswith("#"):
            try:
                imm_v = int(p[1].lstrip("#"), 0)
                sh = int(p[2].split("#")[1], 0) if "#" in p[2] else 0
                regs[p[0]] = regs[p[0]] | (imm_v << sh)
                immediates.append((ins.address, p[0], regs[p[0]]))
            except ValueError:
                pass
        elif m == "cmp" and len(p) == 2 and p[1].startswith("#"):
            try:
                last_cmp_imm = (ins.address, int(p[1].lstrip("#"), 0))
            except ValueError:
                last_cmp_imm = None
        elif m in ("b.eq", "beq") and last_cmp_imm and o.startswith("#"):
            try:
                tgt = int(o.lstrip("#"), 0)
                cmp_branches.append((last_cmp_imm[0], last_cmp_imm[1], tgt))
            except ValueError:
                pass
            last_cmp_imm = None
        elif m in ("b.ne", "bne") and last_cmp_imm and idx + 1 < len(insns):
            # Equal case falls through directly to the next instruction
            cmp_branches.append((last_cmp_imm[0], last_cmp_imm[1], insns[idx + 1].address))
            last_cmp_imm = None
        elif m == "bl" and o.startswith("#"):
            try:
                tgt = int(o.lstrip("#"), 0)
            except ValueError:
                tgt = 0
            cname = addr2name.get(tgt, hex(tgt))
            str_args: dict[str, str] = {}
            for pr, lr in (("x0", "x1"), ("x1", "x2"), ("x2", "x3"), ("x4", "x5")):
                if pr in regs and lr in regs:
                    s = read_ro_str(regs[pr], regs[lr])
                    if s:
                        str_args[f"{pr},{lr}"] = s
            type_args: dict[str, str] = {}
            if ty_lo < ty_hi:
                for rn in ("x0", "x1", "x2", "x3", "x4"):
                    if rn in regs and ty_lo <= regs[rn] < ty_hi:
                        tname = _read_go_abi_type_name(macho, va_to_off, regs[rn], ty_lo, ty_hi)
                        if tname:
                            type_args[rn] = tname
            calls.append({
                "addr": ins.address,
                "target": cname,
                "regs": {k: regs[k] for k in ("x0", "x1", "x2", "x3", "x4") if k in regs},
                "str_args": str_args,
                "type_args": type_args,
            })

    # Resolve target basic blocks for WebSocket close-code switches (4000..4999)
    close_code_branches: dict[int, dict[str, Any]] = {}
    for _cmp_addr, imm_code, tgt_va in cmp_branches:
        if not (4000 <= imm_code <= 4999):
            continue
        tidx = addr_to_idx.get(tgt_va)
        if tidx is None:
            continue
        bb_regs: dict[str, int] = {}
        bb_call: str | None = None
        for bins in insns[tidx : min(len(insns), tidx + 12)]:
            bm, bo = bins.mnemonic, bins.op_str
            bp = [x.strip() for x in bo.split(",")] if bo else []
            if bm in ("mov", "movz") and len(bp) == 2 and bp[1].startswith("#"):
                try:
                    bb_regs[bp[0]] = int(bp[1].lstrip("#"), 0)
                except ValueError:
                    pass
            elif bm == "movk" and len(bp) == 3 and bp[0] in bb_regs and bp[1].startswith("#"):
                try:
                    sh = int(bp[2].split("#")[1], 0) if "#" in bp[2] else 0
                    bb_regs[bp[0]] = bb_regs[bp[0]] | (int(bp[1].lstrip("#"), 0) << sh)
                except ValueError:
                    pass
            elif bm == "bl" and bo.startswith("#"):
                try:
                    btgt = int(bo.lstrip("#"), 0)
                    bb_call = addr2name.get(btgt, hex(btgt))
                except ValueError:
                    pass
                break
            elif bm == "ret":
                break
        if "x0" in bb_regs and bb_regs["x0"] >= 1_000_000_000:
            ns = bb_regs["x0"]
            close_code_branches[imm_code] = {
                "ns": ns,
                "seconds": ns // 1_000_000_000,
                "block_va": hex(tgt_va),
            }
        elif bb_call:
            close_code_branches[imm_code] = {
                "delegate_call": bb_call,
                "block_va": hex(tgt_va),
            }

    return {
        "calls": calls,
        "strings": strings,
        "immediates": immediates,
        "close_code_branches": close_code_branches,
    }


def _extract_plist_templates(macho: bytes, candidate_strings: list[str]) -> list[dict[str, Any]]:
    """Extract and parse embedded macOS LaunchAgent / LaunchDaemon XML plist templates."""
    plists: list[dict[str, Any]] = []
    seen_labels: set[str] = set()

    # Check strings recovered from persistence functions first, then scan binary for plist XML
    raw_chunks: list[str] = [s for s in candidate_strings if "<plist" in s or "<!DOCTYPE plist" in s]
    for m in re.finditer(rb"<\?xml\s+version=[\s\S]{10,4096}?</plist>", macho):
        try:
            raw_chunks.append(m.group(0).decode("utf-8", errors="ignore"))
        except Exception:
            pass

    for chunk in raw_chunks:
        entry: dict[str, Any] = {}
        # Replace Go template placeholders `{{...}}` so plistlib parses cleanly
        sanitized = re.sub(r"\{\{[^}]+\}\}", "TEMPLATE_VAR", chunk)
        try:
            parsed = plistlib.loads(sanitized.encode("utf-8"))
            if isinstance(parsed, dict):
                if isinstance(parsed.get("Label"), str):
                    entry["label"] = parsed["Label"]
                if isinstance(parsed.get("StandardOutPath"), str):
                    entry["standard_out_path"] = parsed["StandardOutPath"]
                if isinstance(parsed.get("StandardErrorPath"), str):
                    entry["standard_error_path"] = parsed["StandardErrorPath"]
                if "RunAtLoad" in parsed:
                    entry["run_at_load"] = bool(parsed["RunAtLoad"])
                if "KeepAlive" in parsed:
                    entry["keep_alive"] = bool(parsed["KeepAlive"])
                if isinstance(parsed.get("ProgramArguments"), list):
                    entry["program_arguments"] = [str(x) for x in parsed["ProgramArguments"]]
        except Exception:
            # Regex fallback for partial templates
            lm = re.search(r"<key>Label</key>\s*<string>([^<]+)</string>", chunk)
            if lm:
                entry["label"] = lm.group(1).strip()
            om = re.search(r"<key>StandardOutPath</key>\s*<string>([^<]+)</string>", chunk)
            if om:
                entry["standard_out_path"] = om.group(1).strip()
            em = re.search(r"<key>StandardErrorPath</key>\s*<string>([^<]+)</string>", chunk)
            if em:
                entry["standard_error_path"] = em.group(1).strip()

        lbl = entry.get("label")
        if lbl and lbl not in seen_labels:
            seen_labels.add(lbl)
            plists.append(entry)

    return plists


def _extract_dispatcher_commands(
    md: Cs,
    macho: bytes,
    funcs: dict[str, tuple[int, int]],
    va_to_off: Any,
    rodata_range: tuple[int, int],
    addr2name: dict[int, str],
) -> tuple[list[str], dict[str, Any]]:
    """Extract RAT C2 dispatcher command strings and self-update handler metadata."""
    commands: set[str] = set()
    self_update: dict[str, Any] = {}
    ro_lo, ro_hi = rodata_range

    # 1. Inspect Command/Dispatch functions for `runtime.memequal` string switch arms
    dispatch_fns = [
        fn for fn in funcs
        if ("HandleCommand" in fn or "Dispatch" in fn) and not fn.startswith(("runtime.", "net/", "crypto/", "golang.org/"))
    ]
    for fn in dispatch_fns[:8]:
        va, sz = funcs[fn]
        off = va_to_off(va)
        if off is None or sz <= 0:
            continue
        code = macho[off : off + min(sz, 65536)]
        regs: dict[str, int] = {}
        last_len: int | None = None
        for ins in md.disasm(code, va):
            m, o = ins.mnemonic, ins.op_str
            p = [x.strip() for x in o.split(",")] if o else []
            if m == "adrp" and len(p) == 2 and p[1].startswith("#"):
                try:
                    regs[p[0]] = int(p[1].lstrip("#"), 0)
                except ValueError:
                    pass
            elif m == "add" and len(p) == 3 and p[1] in regs and p[2].startswith("#"):
                try:
                    regs[p[0]] = regs[p[1]] + int(p[2].lstrip("#"), 0)
                except ValueError:
                    pass
            elif m in ("mov", "movz") and len(p) == 2 and p[1].startswith("#"):
                try:
                    regs[p[0]] = int(p[1].lstrip("#"), 0)
                except ValueError:
                    pass
            elif m == "cmp" and len(p) == 2 and p[1].startswith("#"):
                try:
                    v = int(p[1].lstrip("#"), 0)
                    if 2 <= v <= 40:
                        last_len = v
                except ValueError:
                    pass
            elif m == "bl" and o.startswith("#"):
                try:
                    tgt = int(o.lstrip("#"), 0)
                except ValueError:
                    continue
                if addr2name.get(tgt) == "runtime.memequal":
                    ln = regs.get("x2", last_len)
                    if ln and 3 <= ln <= 40:
                        for pr in ("x1", "x0"):
                            ptr = regs.get(pr, 0)
                            if ro_lo <= ptr < ro_hi:
                                fo = va_to_off(ptr)
                                if fo is not None and fo + ln <= len(macho):
                                    s = macho[fo : fo + ln].decode("utf-8", errors="ignore")
                                    if re.fullmatch(r"[a-z][a-z0-9_]{2,39}", s):
                                        commands.add(s)

    # 2. Inspect Update handler functions (`*AgentUpdate*`, `*SelfUpdate*`, `*Update*`) for
    #    canonical snake_case dispatcher key (log prefix `<key>: %v`) and `os.CreateTemp` pattern.
    update_fns = [
        fn for fn in funcs
        if ("handlers." in fn or "agent" in fn.lower())
        and any(k in fn for k in ("AgentUpdate", "SelfUpdate", "runAgentUpdate", "stageUpdate", "replaceBinary"))
        and not fn.endswith(".Printf.func1")
    ]
    if update_fns:
        self_update["handler_functions"] = sorted(update_fns)[:10]
        # Also scan same-package helpers for `os.CreateTemp` staging pattern
        helper_fns = list(update_fns)
        for fn in funcs:
            if "/handlers." in fn and any(k in fn.lower() for k in ("update", "stage", "replace", "temp", "copy")):
                if fn not in helper_fns:
                    helper_fns.append(fn)
        for fn in helper_fns[:16]:
            va, sz = funcs[fn]
            tr = _trace_arm64_function(md, macho, va, sz, va_to_off, rodata_range, (0, 0), addr2name, max_bytes=8192)
            for _addr, s in tr["strings"]:
                pm = re.match(r"^([a-z][a-z0-9_]{3,32}):\s", s)
                if pm and "update" in pm.group(1):
                    self_update["command"] = pm.group(1)
                    commands.add(pm.group(1))
                if "*.tmp" in s and len(s) <= 48:
                    self_update["temp_file_pattern"] = s
            for c in tr["calls"]:
                if c["target"] == "os.CreateTemp":
                    # os.CreateTemp(dir, pattern) -> pattern in (x2, x3)
                    pat = c["str_args"].get("x2,x3") or c["str_args"].get("x0,x1")
                    if pat and ("*" in pat or ".tmp" in pat):
                        self_update["temp_file_pattern"] = pat

    # Fallback: check rodata for `<cmd>: %v` when handler functions exist
    if update_fns and "command" not in self_update:
        ro_off = va_to_off(ro_lo)
        if ro_off is not None:
            ro_slice = macho[ro_off : ro_off + (ro_hi - ro_lo)]
            cm = re.search(rb"([a-z][a-z0-9_]{2,24}_update):\s*%[vs]", ro_slice)
            if cm:
                cmd_str = cm.group(1).decode("ascii", errors="ignore")
                self_update["command"] = cmd_str
                commands.add(cmd_str)

    return sorted(commands), self_update


def analyze_go_macho(data: bytes, filename: str = "") -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze a macOS Mach-O64 Go binary (ARM64 / x86_64) via `__gopclntab` & Capstone."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    slices = _extract_macho64_slices(data)
    if not slices:
        return None, indicators, iocs

    chosen_arch = ""
    macho: bytes | None = None
    segments: list[tuple[int, int, int, int]] = []
    sections: dict[str, tuple[int, int, int]] = {}
    pc_bytes: bytes = b""

    for arch_name, _cputype, sl in slices:
        segs, sects = _parse_macho64_sections(sl)
        pc_entry = sects.get("__DATA_CONST,__gopclntab") or sects.get("__DATA,__gopclntab") or sects.get("__TEXT,__gopclntab")
        if pc_entry:
            _pa, ps, po = pc_entry
            if po + ps <= len(sl) and ps >= 72 and sl[po : po + 6] in GOPCLNTAB_MAGICS:
                chosen_arch = arch_name
                macho = sl
                segments = segs
                sections = sects
                pc_bytes = sl[po : po + ps]
                break

    if macho is None or not pc_bytes:
        return None, indicators, iocs

    addr2name, funcs, source_files = _parse_gopclntab(pc_bytes)
    if not funcs:
        return None, indicators, iocs

    def va_to_off(va: int) -> int | None:
        for vmaddr, _vmsize, fileoff, filesize in segments:
            if vmaddr <= va < vmaddr + filesize:
                return fileoff + (va - vmaddr)
        return None

    ro_entry = sections.get("__TEXT,__rodata")
    rodata_range = (ro_entry[0], ro_entry[0] + ro_entry[1]) if ro_entry else (0, 0)
    ty_entry = sections.get("__DATA_CONST,__rodata")
    types_range = (ty_entry[0], ty_entry[0] + ty_entry[1]) if ty_entry else (0, 0)

    # Go toolchain version detection
    go_version: str | None = None
    vm = re.search(rb"go1\.\d{1,2}(?:\.\d{1,2})?", macho)
    if vm:
        go_version = vm.group(0).decode("ascii", errors="ignore")

    root_module, internal_packages = _infer_root_module(funcs, source_files)
    main_funcs = sorted(fn for fn in funcs if fn.startswith("main.") and ".func" not in fn)
    wire_types = sorted({
        fn.split(".wire.", 1)[1] if ".wire." in fn else fn.rsplit(".", 1)[-1]
        for fn in funcs
        if fn.startswith("type:.eq.") and "/wire." in fn
    })

    result: dict[str, Any] = {
        "architecture": chosen_arch,
        "go_version": go_version,
        "total_functions": len(funcs),
        "total_source_files": len(source_files),
        "root_module": root_module,
        "internal_packages": internal_packages,
        "main_functions": main_funcs[:40],
        "wire_types": wire_types[:30],
    }

    # ARM64 Go register-ABI behavioral extraction
    if chosen_arch == "arm64":
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

        def trace(fn_name: str, max_bytes: int = 16384) -> dict[str, Any]:
            if fn_name not in funcs:
                return {"calls": [], "strings": [], "immediates": [], "close_code_branches": {}}
            fva, fsz = funcs[fn_name]
            return _trace_arm64_function(
                md, macho, fva, fsz, va_to_off, rodata_range, types_range, addr2name, max_bytes=max_bytes
            )

        # 1. Supervisor loop sleep in `main.main`
        if "main.main" in funcs:
            tr_main = trace("main.main")
            sleep_ns: list[int] = []
            for c in tr_main["calls"]:
                if c["target"] == "time.Sleep":
                    v = c["regs"].get("x0")
                    if isinstance(v, int) and 1_000_000 <= v <= 86_400_000_000_000:
                        sleep_ns.append(v)
            if sleep_ns:
                result["supervisor_sleep_ns"] = sleep_ns[0]
                result["supervisor_sleep_seconds"] = round(sleep_ns[0] / 1_000_000_000, 3)

        # 2. Anti-sandbox chunked sleep detection (any main.* calling time.Until + time.Sleep)
        for fn in main_funcs:
            if "sleep" not in fn.lower() and "delay" not in fn.lower():
                continue
            tr_sl = trace(fn)
            targets = {c["target"] for c in tr_sl["calls"]}
            if "time.Until" in targets and "time.Sleep" in targets:
                # Find the chunk clamp constant (typically 10ms..10s = 10^7..10^10 ns)
                caps = [
                    val for _addr, reg, val in tr_sl["immediates"]
                    if reg in ("x0", "x1", "x2") and 10_000_000 <= val <= 10_000_000_000
                ]
                # Prefer the value loaded immediately before `time.Sleep`
                sleep_cap = None
                for c in tr_sl["calls"]:
                    if c["target"] == "time.Sleep":
                        for r in ("x1", "x0"):
                            rv = c["regs"].get(r)
                            if isinstance(rv, int) and 10_000_000 <= rv <= 10_000_000_000:
                                sleep_cap = rv
                                break
                if sleep_cap is None and caps:
                    sleep_cap = Counter(caps).most_common(1)[0][0]
                if sleep_cap:
                    result["anti_sandbox_sleep"] = {
                        "function": fn,
                        "chunk_cap_ns": sleep_cap,
                        "chunk_cap_ms": sleep_cap // 1_000_000,
                    }
                    indicators.append({
                        "severity": "malicious",
                        "category": "Defense Evasion",
                        "title": f"Anti-Sandbox Chunked Sleep Obfuscation ({fn}: {sleep_cap // 1_000_000} ms chunks)",
                        "description": (
                            f"`{fn}` splits delays using `time.Until` and clamps each `time.Sleep` call "
                            f"to {sleep_cap:,} ns ({sleep_cap // 1_000_000} ms) to defeat sandbox time-acceleration."
                        ),
                        "mitre_tactic": "Defense Evasion",
                        "mitre_technique": "T1497.003",
                        "score_weight": 25,
                        "source": "static",
                        "evidence": result["anti_sandbox_sleep"],
                    })
                    break

        # 3. WebSocket C2 client setup (`main.runClient` / `main.buildDialOptions` / `main.enrollmentRetryDelay`)
        ws_c2: dict[str, Any] = {}
        if "main.runClient" in funcs:
            tr_rc = trace("main.runClient")
            for idx, c in enumerate(tr_rc["calls"]):
                if c["target"] == "fmt.Sprintf":
                    fmt_s = c["str_args"].get("x0,x1", "")
                    if any(tok in fmt_s for tok in ("/ws", "/stream", "/api/", "wss://", "ws://")):
                        ws_c2["url_format"] = fmt_s
                elif c["target"] == "sync/atomic.(*Value).Store":
                    # Look at preceding `runtime.convT64` for the stored 64-bit integer limit
                    for prev in reversed(tr_rc["calls"][max(0, idx - 3) : idx]):
                        if prev["target"] == "runtime.convT64":
                            lim = prev["regs"].get("x0")
                            if isinstance(lim, int) and lim >= 1024:
                                ws_c2["read_limit_bytes"] = lim
                                break

        if "main.buildDialOptions" in funcs:
            tr_bd = trace("main.buildDialOptions")
            headers: list[dict[str, str]] = []
            for c in tr_bd["calls"]:
                if c["target"] == "net/textproto.CanonicalMIMEHeaderKey":
                    raw_hdr = c["str_args"].get("x0,x1")
                    if raw_hdr:
                        headers.append({
                            "raw": raw_hdr,
                            "canonical": canonical_mime_header_key(raw_hdr),
                        })
            if headers:
                ws_c2["http_headers"] = headers
            raw_hdr_set = {h["raw"] for h in headers}
            subprotos = [
                s for _addr, s in tr_bd["strings"]
                if s not in raw_hdr_set and re.fullmatch(r"[A-Za-z0-9._-]{2,32}", s)
            ]
            if subprotos:
                ws_c2["subprotocols"] = list(dict.fromkeys(subprotos))

        # Close-code retry state machine (e.g. `main.enrollmentRetryDelay`)
        for fn in main_funcs:
            if any(k in fn.lower() for k in ("retry", "backoff", "delay", "close")):
                tr_rt = trace(fn)
                if tr_rt["close_code_branches"]:
                    ws_c2["close_code_retry_function"] = fn
                    ws_c2["close_code_delays"] = {
                        str(k): v for k, v in sorted(tr_rt["close_code_branches"].items())
                    }
                    break

        # Initial wire handshake message in `main.runSession`
        if "main.runSession" in funcs:
            tr_rs = trace("main.runSession")
            for c in tr_rs["calls"]:
                if c["target"].endswith(("WriteMsg", "WriteJSON", "SendHello")):
                    for _rn, tname in c["type_args"].items():
                        if "wire." in tname or tname.startswith("*"):
                            short = tname.rsplit(".", 1)[-1]
                            if short and short[0].isupper() and short != "string":
                                ws_c2["initial_wire_type"] = tname
                                ws_c2["initial_wire_message"] = short
                                break
                    if "initial_wire_message" in ws_c2:
                        break

        if ws_c2:
            result["websocket_c2"] = ws_c2
            indicators.append({
                "severity": "malicious",
                "category": "Command and Control",
                "title": "macOS Go WebSocket C2 Agent Protocol Recovered",
                "description": (
                    f"Recovered WebSocket C2 endpoint template `{ws_c2.get('url_format', 'unknown')}`, "
                    f"subprotocol `{ws_c2.get('subprotocols', [])}`, and initial handshake frame "
                    f"`{ws_c2.get('initial_wire_message', 'unknown')}`."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1071.001",
                "score_weight": 35,
                "source": "static",
                "evidence": ws_c2,
            })

        # 4. Config loader: persistent settings path & environment variables (incl. TLS skip verify)
        config_paths: list[str] = []
        env_vars: list[str] = []
        tls_skip_env: str | None = None

        config_fns = [
            fn for fn in funcs
            if ("/config." in fn or fn.startswith("main."))
            and any(k in fn for k in ("Load", "readSettings", "createHTTPTransport", "TLS", "Config"))
            and ".func" not in fn
        ]
        for fn in config_fns[:12]:
            tr_cfg = trace(fn)
            for c in tr_cfg["calls"]:
                if c["target"] == "os.ReadFile":
                    pstr = c["str_args"].get("x0,x1")
                    if pstr and ("/" in pstr or pstr.endswith((".json", ".yaml", ".yml", ".toml", ".conf", ".ini"))):
                        if pstr not in config_paths:
                            config_paths.append(pstr)
                elif c["target"] == "os.Getenv":
                    ev = c["str_args"].get("x0,x1")
                    if ev and re.fullmatch(r"[A-Z][A-Z0-9_]{2,64}", ev):
                        if ev not in env_vars:
                            env_vars.append(ev)
                        if "TLS" in ev and ("INSECURE" in ev or "SKIP_VERIFY" in ev):
                            tls_skip_env = ev

        if config_paths:
            result["config_paths"] = config_paths
        if env_vars:
            result["env_vars"] = env_vars
        if tls_skip_env:
            result["tls_skip_verify_env"] = tls_skip_env
            indicators.append({
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"TLS Certificate Verification Bypass Toggle ({tls_skip_env})",
                "description": (
                    f"Agent reads environment variable `{tls_skip_env}` to disable TLS certificate "
                    f"validation (`InsecureSkipVerify`) on C2 connections."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1573.002",
                "score_weight": 15,
                "source": "static",
                "evidence": {"env_var": tls_skip_env},
            })

        # 5. IOKit HWID host fingerprinting (`ioreg -c IOPlatformExpertDevice` -> `IOPlatformUUID`)
        hwid_info: dict[str, Any] = {}
        hwid_fns = [
            fn for fn in funcs
            if any(k in fn for k in ("platformMachineID", "deriveHWID", "MachineID", "HardwareID"))
            and ".func" not in fn
        ]
        for fn in hwid_fns[:6]:
            tr_hw = trace(fn)
            strs = [s for _addr, s in tr_hw["strings"]]
            if "ioreg" in strs or any("IOPlatform" in s for s in strs):
                hwid_info["function"] = fn
                if "ioreg" in strs:
                    hwid_info["command"] = "ioreg"
                for s in strs:
                    if s == "IOPlatformExpertDevice" or s.endswith("Device"):
                        hwid_info["iokit_class"] = s
                    elif s.startswith("IOPlatform") and s != "IOPlatformExpertDevice" and len(s) <= 32:
                        hwid_info["iokit_property"] = s
                if hwid_info.get("iokit_property"):
                    break
        if hwid_info:
            result["host_fingerprinting"] = hwid_info
            indicators.append({
                "severity": "suspicious",
                "category": "Discovery",
                "title": f"macOS IOKit Hardware Fingerprinting ({hwid_info.get('iokit_property', 'ioreg')})",
                "description": (
                    f"Extracts stable host HWID via `ioreg` class `{hwid_info.get('iokit_class', 'IOPlatformExpertDevice')}` "
                    f"property `{hwid_info.get('iokit_property', 'unknown')}`."
                ),
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1082",
                "score_weight": 15,
                "source": "static",
                "evidence": hwid_info,
            })

        # 6. Single-instance POSIX file lock (`mutex.Acquire` -> `flock` + `%s.lock`)
        mutex_info: dict[str, Any] = {}
        mutex_fns = [
            fn for fn in funcs
            if ("/mutex." in fn or (root_module and fn.startswith(root_module + "/") and ("Acquire" in fn or "Lock" in fn)))
            and ".func" not in fn
            and not fn.startswith(_THIRD_PARTY_PREFIXES)
        ]
        mutex_fns.sort(key=lambda fn: (0 if "/mutex." in fn else 1, 0 if "Acquire" in fn else 1, fn))
        for fn in mutex_fns[:8]:
            tr_mx = trace(fn)
            has_flock = any("Flock" in c["target"] or "flock" in c["target"].lower() for c in tr_mx["calls"])
            for c in tr_mx["calls"]:
                if c["target"] == "fmt.Sprintf":
                    pat = c["str_args"].get("x0,x1", "")
                    if ".lock" in pat or "%s" in pat:
                        mutex_info["function"] = fn
                        mutex_info["lockfile_pattern"] = pat
                        mutex_info["uses_flock"] = has_flock
                        break
            if mutex_info:
                break
        if mutex_info:
            result["single_instance_lock"] = mutex_info
            indicators.append({
                "severity": "informative",
                "category": "Execution Guardrails",
                "title": f"Single-Instance POSIX File Lock ({mutex_info['lockfile_pattern']})",
                "description": (
                    f"`{mutex_info['function']}` enforces single-instance execution using "
                    f"lockfile pattern `{mutex_info['lockfile_pattern']}` (flock={mutex_info['uses_flock']})."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1480",
                "score_weight": 5,
                "source": "static",
                "evidence": mutex_info,
            })

        # 7. macOS LaunchAgent persistence plist extraction
        persist_strs: list[str] = []
        persist_fns = [
            fn for fn in funcs
            if "/persistence." in fn and any(k in fn for k in ("install", "configure", "Setup")) and ".func" not in fn
        ]
        for fn in persist_fns[:6]:
            tr_ps = trace(fn)
            persist_strs.extend(s for _addr, s in tr_ps["strings"])

        plists = _extract_plist_templates(macho, persist_strs)
        if plists:
            result["launch_agent_plists"] = plists
            labels = [p["label"] for p in plists if p.get("label")]
            indicators.append({
                "severity": "malicious",
                "category": "Persistence",
                "title": f"macOS LaunchAgent Persistence Plist Embedded ({', '.join(labels[:3])})",
                "description": (
                    f"Embeds LaunchAgent plist template(s) with Label `{', '.join(labels[:3])}` "
                    f"(RunAtLoad={plists[0].get('run_at_load')}, KeepAlive={plists[0].get('keep_alive')})."
                ),
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1543.001",
                "score_weight": 30,
                "source": "static",
                "evidence": plists[0],
            })

        # 8. RAT command dispatcher & self-update mechanism
        commands, self_update = _extract_dispatcher_commands(md, macho, funcs, va_to_off, rodata_range, addr2name)
        if commands:
            result["dispatcher_commands"] = commands
            indicators.append({
                "severity": "malicious",
                "category": "Execution",
                "title": f"Go RAT Command Dispatcher Recovered ({len(commands)} commands)",
                "description": (
                    f"Recovered {len(commands)} C2 command handler keys from Go command dispatcher "
                    f"(sample: {', '.join(commands[:8])})."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1059",
                "score_weight": 25,
                "source": "static",
                "evidence": {"command_count": len(commands), "sample_commands": commands[:15]},
            })
        if self_update:
            result["self_update"] = self_update

    # Summary indicator for Go Mach-O symbol recovery
    if root_module:
        indicators.append({
            "severity": "informative",
            "category": "Binary Analysis",
            "title": f"Go Mach-O64 ({chosen_arch}) Module Recovered: {root_module}",
            "description": (
                f"Parsed Go `__gopclntab` ({go_version or 'Go 1.18+'}): recovered {len(funcs)} functions "
                f"and {len(internal_packages)} internal packages under module `{root_module}`."
            ),
            "mitre_tactic": "Execution",
            "mitre_technique": "T1059",
            "score_weight": 5,
            "source": "static",
            "evidence": {
                "architecture": chosen_arch,
                "go_version": go_version,
                "root_module": root_module,
                "internal_packages": internal_packages[:15],
            },
        })

    return result, indicators, iocs
