"""KacaBox Static Linux ELF Fileless (`memfd_create`/`fexecve`) Loader & Stager Analyzer.

Purely static ELF64 x86-64 analysis using pyelftools + Capstone (NEVER executes binaries).
Built for real-world Linux/cloud SOC detection of fileless in-memory ELF downloaders,
stagers, and kernel-thread masquerading implants:

1. **Fileless Execution Detection (`T1620`)**:
   Detects `syscall(319 / __NR_memfd_create)` or `memfd_create()` paired with
   `fexecve()` / `execveat()` / `/proc/self/fd/` execution.
2. **Process Masquerading (`T1036.004`)**:
   Traces `argv[0]` assigned to the stack array passed into `fexecve()` / `execve()`,
   detecting fake kernel worker thread names (`[kworker/...]`, `[kthread...]`,
   `[migration/...]`, `[watchdog/...]`, etc.).
3. **C2 Network Stager Recovery (`T1105`, `T1095`)**:
   Recovers C2 IPv4/domain targets (`gethostbyname`, `inet_addr`, `inet_pton`, or
   stack-copied literals), network-byte-order `sin_port`, `connect()` retry `sleep()`
   intervals, and initial `send()` C2 handshake strings.
4. **Payload Decryption Loop Analysis (`T1573.001`, `T1027`)**:
   Detects byte-wise XOR decryption loops (`xor byte ptr [reg], imm` / `xor r8, imm`)
   between `recv()` and `write()` into the anonymous `memfd` descriptor.
5. **Environment & Guard-Path Inspection (`T1497`, `T1480`)**:
   Extracts `access()` existence guard/kill-switch file paths and `setenv()` variables
   configured prior to in-memory payload execution.
"""

from __future__ import annotations

import io
import re
import socket
from typing import Any

LINUX_X64_SYSCALLS: dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    21: "access",
    35: "nanosleep",
    41: "socket",
    42: "connect",
    57: "fork",
    59: "execve",
    101: "ptrace",
    112: "setsid",
    157: "prctl",
    319: "memfd_create",
    322: "execveat",
}

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$"
)
_KTHREAD_MASQ_RE = re.compile(
    r"^\[(?:kworker|kthread|ksoftirqd|migration|watchdog|kauditd|kswapd|rcu_|bioset|irq/)[^\]]*\]$",
    re.IGNORECASE,
)


def _add_unique(lst: list[Any], val: Any) -> None:
    if val not in (None, "") and val not in lst:
        lst.append(val)


def _parse_int(tok: str) -> int | None:
    try:
        return int(tok.strip(), 0)
    except ValueError:
        return None


def _read_rodata_cstr(sections: list[tuple[int, bytes]], va: int, max_len: int = 256) -> str | None:
    for base, buf in sections:
        if base <= va < base + len(buf):
            off = va - base
            end = buf.find(b"\x00", off, min(len(buf), off + max_len))
            if end <= off:
                return None
            raw = buf[off:end]
            if raw and all(32 <= b < 127 for b in raw):
                return raw.decode("ascii", errors="ignore")
    return None


def _resolve_plt_map_x64(elf: Any) -> dict[int, str]:
    """Map x86-64 PLT stub VAs to dynamic libc symbol names."""
    plt_map: dict[int, str] = {}
    rela_plt = elf.get_section_by_name(".rela.plt")
    dynsym = elf.get_section_by_name(".dynsym")
    if not rela_plt or not dynsym:
        return plt_map

    # Prefer `.plt.sec` on CET/IBT binaries if present, else `.plt`
    plt_sec = elf.get_section_by_name(".plt.sec")
    plt = elf.get_section_by_name(".plt")
    if plt_sec is not None:
        base = plt_sec["sh_addr"]
        for idx, rel in enumerate(rela_plt.iter_relocations()):
            sym = dynsym.get_symbol(rel["r_info_sym"])
            if sym and sym.name:
                plt_map[base + 16 * idx] = sym.name
    if plt is not None:
        base = plt["sh_addr"]
        for idx, rel in enumerate(rela_plt.iter_relocations()):
            sym = dynsym.get_symbol(rel["r_info_sym"])
            if sym and sym.name:
                plt_map[base + 16 * (idx + 1)] = sym.name
    return plt_map


def _extract_va_str_from_insn(ins: Any, ro_sections: list[tuple[int, bytes]]) -> str | None:
    op = ins.op_str
    m_rip = re.search(r"\[rip\s*([+-])\s*0x([0-9a-fA-F]+)\]", op)
    if m_rip:
        disp = int(m_rip.group(2), 16)
        va = ins.address + ins.size + (disp if m_rip.group(1) == "+" else -disp)
        s = _read_rodata_cstr(ro_sections, va)
        if s is not None:
            return s
    for m in re.finditer(r"0x([0-9a-fA-F]+)", op):
        va = int(m.group(1), 16)
        s = _read_rodata_cstr(ro_sections, va)
        if s is not None:
            return s
    return None


def analyze_elf_memfd_loader(
    data: bytes,
    filename: str = "sample",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze Linux ELF64 fileless `memfd_create`/`fexecve` downloaders & stagers."""
    empty_iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}
    if not data or len(data) < 64 or not data.startswith(b"\x7fELF"):
        return None, [], empty_iocs

    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        from elftools.elf.elffile import ELFFile
    except Exception:
        return None, [], empty_iocs

    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception:
        return None, [], empty_iocs

    if elf.elfclass != 64 or elf["e_machine"] != "EM_X86_64":
        return None, [], empty_iocs

    plt_map = _resolve_plt_map_x64(elf)
    sym_by_addr: dict[int, str] = dict(plt_map)

    symtab = elf.get_section_by_name(".symtab")
    dynsym = elf.get_section_by_name(".dynsym")
    imported_names: set[str] = set(plt_map.values())
    if dynsym:
        for s in dynsym.iter_symbols():
            if s.name:
                imported_names.add(s.name)
    if symtab:
        for s in symtab.iter_symbols():
            if s["st_value"] and s.name:
                sym_by_addr.setdefault(s["st_value"], s.name)
                imported_names.add(s.name)

    # Relevance gate: must exhibit fileless execution (`fexecve`/`memfd_create`/`execveat`/`syscall`)
    # OR network stager (`socket` + `connect` + `recv` + `write`/`execve`)
    has_fileless_api = bool({"fexecve", "memfd_create", "execveat"} & imported_names)
    has_net_syscall = bool({"socket", "connect", "recv"} <= imported_names and ({"syscall", "fexecve", "execve"} & imported_names))
    if not (has_fileless_api or has_net_syscall):
        return None, [], empty_iocs

    text = elf.get_section_by_name(".text")
    if not text:
        return None, [], empty_iocs
    t_addr, t_bytes = text["sh_addr"], text.data()
    if not t_bytes or len(t_bytes) > 512 * 1024:
        return None, [], empty_iocs

    ro_sections: list[tuple[int, bytes]] = []
    for sec_name in (".rodata", ".data"):
        sec = elf.get_section_by_name(sec_name)
        if sec and sec["sh_addr"]:
            ro_sections.append((sec["sh_addr"], sec.data()))

    # Choose target code ranges: prioritize `main` if symbol exists, else scan whole `.text` (for stripped ELFs)
    ranges: list[tuple[int, bytes]] = []
    if symtab:
        for s in symtab.iter_symbols():
            if s.name == "main" and s["st_size"] > 0 and t_addr <= s["st_value"] < t_addr + len(t_bytes):
                off = s["st_value"] - t_addr
                ranges.append((s["st_value"], t_bytes[off : off + s["st_size"]]))
                break
    if not ranges:
        ranges.append((t_addr, t_bytes))

    md = Cs(CS_ARCH_X86, CS_MODE_64)

    guard_file_paths: list[str] = []
    c2_ips: list[str] = []
    c2_domains: list[str] = []
    c2_ports: list[int] = []
    syscalls: list[dict[str, Any]] = []
    initial_send_strings: list[str] = []
    initial_send_strings_raw: list[str] = []
    payload_xor_keys: list[dict[str, Any]] = []
    environment_variables: list[dict[str, Any]] = []
    exec_argv0: list[str] = []
    masqueraded_process_names: list[str] = []
    sleep_seconds: list[int] = []
    reconnect_sleep_seconds: int | None = None

    for base_va, code_bytes in ranges:
        insns = list(md.disasm(code_bytes, base_va))
        # Lightweight abstract register & stack state reset across calls
        reg_int: dict[str, int] = {}
        reg_str: dict[str, str] = {}
        reg_mem: dict[str, str] = {}
        stack_str: dict[str, str] = {}  # e.g. "[rsp + 8]" -> "[kworker/0:2]"
        last_api: str | None = None
        seen_recv = False

        def _set_reg(r: str, iv: int | None = None, sv: str | None = None, mv: str | None = None) -> None:
            canon = r
            if len(r) == 3 and r[0] == "e":
                canon = "r" + r[1:]
            elif r.endswith("d") and r.startswith("r"):
                canon = r[:-1]
            if iv is not None:
                reg_int[canon] = iv
            else:
                reg_int.pop(canon, None)
            if sv is not None:
                reg_str[canon] = sv
            else:
                reg_str.pop(canon, None)
            if mv is not None:
                reg_mem[canon] = mv
            else:
                reg_mem.pop(canon, None)

        for idx, ins in enumerate(insns):
            op = ins.op_str.strip()

            # Track `xor reg, reg` -> 0
            if ins.mnemonic == "xor" and "," in op:
                lhs, rhs = [p.strip() for p in op.split(",", 1)]
                if lhs == rhs:
                    _set_reg(lhs, iv=0)
                else:
                    # Detect byte-wise XOR decryption loop (`xor byte ptr [reg], imm` or `xor r8, imm`)
                    kv = _parse_int(rhs)
                    is_byte_op = lhs.startswith("byte ptr") or lhs in ("al", "bl", "cl", "dl", "sil", "dil", "r8b", "r9b")
                    if is_byte_op and kv is not None and 1 <= kv <= 255:
                        # Confirm backward branch (loop) within next 10 insns
                        is_loop = False
                        for j in range(idx + 1, min(len(insns), idx + 10)):
                            if insns[j].mnemonic in ("jl", "jb", "jne", "jnz", "jle", "jbe"):
                                tgt = _parse_int(insns[j].op_str)
                                if tgt is not None and tgt <= ins.address:
                                    is_loop = True
                                    break
                        if is_loop:
                            entry = {
                                "va": hex(ins.address),
                                "key": kv,
                                "key_hex": f"0x{kv:02x}",
                                "after_recv": seen_recv,
                            }
                            if entry not in payload_xor_keys:
                                payload_xor_keys.append(entry)

            # Track `mov` / `lea` into registers & stack slots
            if ins.mnemonic in ("mov", "movabs", "lea") and "," in op:
                lhs, rhs = [p.strip() for p in op.split(",", 1)]
                s_lit = _extract_va_str_from_insn(ins, ro_sections)

                # Store string pointer into stack slot: `mov qword ptr [rsp + 8], 0x400cf1`
                if "[" in lhs and "]" in lhs:
                    m_slot = re.search(r"(\[[^\]]+\])", lhs)
                    if m_slot:
                        slot = m_slot.group(1)
                        if s_lit is not None:
                            stack_str[slot] = s_lit
                        # Detect `sockaddr_in.sin_port` assignment immediately after `sin_family = AF_INET (2)`:
                        # `mov word ptr [rsp + 0x1c], 2` followed by `mov word ptr [rsp + 0x1e], 0x5000`
                        if lhs.startswith("word ptr"):
                            wv = _parse_int(rhs)
                            if wv is not None and wv > 2 and wv <= 0xFFFF and idx > 0:
                                prev = insns[idx - 1]
                                if prev.mnemonic == "mov" and "word ptr" in prev.op_str and prev.op_str.endswith(", 2"):
                                    port = socket.ntohs(wv)
                                    if 1 <= port <= 65535:
                                        _add_unique(c2_ports, port)
                else:
                    if ins.mnemonic == "lea":
                        m_slot = re.search(r"(\[[^\]]+\])", rhs)
                        if s_lit is not None:
                            _set_reg(lhs, sv=s_lit)
                        elif m_slot:
                            _set_reg(lhs, mv=m_slot.group(1))
                    else:
                        iv = _parse_int(rhs)
                        if s_lit is not None:
                            _set_reg(lhs, iv=iv, sv=s_lit)
                        elif iv is not None:
                            _set_reg(lhs, iv=iv)

            # Track `rep movsb` copying a string literal (e.g. IP address) into a stack buffer `[rdi]`
            if ins.mnemonic == "rep movsb" and "rsi" in reg_str and "rdi" in reg_mem:
                stack_str[reg_mem["rdi"]] = reg_str["rsi"]
                s_val = reg_str["rsi"].strip()
                if _IPV4_RE.match(s_val):
                    _add_unique(c2_ips, s_val)
                elif _DOMAIN_RE.match(s_val):
                    _add_unique(c2_domains, s_val)

            # Track PLT / direct calls
            if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                tgt = _parse_int(ins.op_str)
                callee = sym_by_addr.get(tgt, "") if tgt is not None else ""
                if callee:
                    cl = callee.lower()

                    if cl == "access":
                        p_str = reg_str.get("rdi") or (stack_str.get(reg_mem["rdi"]) if "rdi" in reg_mem else None)
                        if p_str:
                            _add_unique(guard_file_paths, p_str)

                    elif cl in ("gethostbyname", "inet_addr", "inet_pton"):
                        host_arg = "rsi" if cl == "inet_pton" else "rdi"
                        h_str = reg_str.get(host_arg) or (
                            stack_str.get(reg_mem[host_arg]) if host_arg in reg_mem else None
                        )
                        if h_str:
                            h_clean = h_str.strip()
                            if _IPV4_RE.match(h_clean):
                                _add_unique(c2_ips, h_clean)
                            elif _DOMAIN_RE.match(h_clean):
                                _add_unique(c2_domains, h_clean)

                    elif cl == "sleep":
                        secs = reg_int.get("rdi")
                        if secs is not None and secs > 0:
                            _add_unique(sleep_seconds, secs)
                            if last_api == "connect" and reconnect_sleep_seconds is None:
                                reconnect_sleep_seconds = secs

                    elif cl == "send":
                        s_buf = reg_str.get("rsi") or (stack_str.get(reg_mem["rsi"]) if "rsi" in reg_mem else None)
                        if s_buf:
                            _add_unique(initial_send_strings_raw, s_buf)
                            _add_unique(initial_send_strings, s_buf.strip())

                    elif cl == "recv":
                        seen_recv = True

                    elif cl == "syscall":
                        nr = reg_int.get("rdi")
                        if nr is not None:
                            entry = {
                                "va": hex(ins.address),
                                "number": nr,
                                "hex": hex(nr),
                                "name": LINUX_X64_SYSCALLS.get(nr, f"syscall_{nr}"),
                                "arg1": reg_str.get("rsi"),
                            }
                            if entry not in syscalls:
                                syscalls.append(entry)

                    elif cl == "memfd_create":
                        entry = {
                            "va": hex(ins.address),
                            "number": 319,
                            "hex": "0x13f",
                            "name": "memfd_create",
                            "arg1": reg_str.get("rdi"),
                        }
                        if entry not in syscalls:
                            syscalls.append(entry)

                    elif cl == "setenv":
                        env_name = reg_str.get("rdi")
                        env_val = reg_str.get("rsi")
                        if env_name:
                            environment_variables.append(
                                {
                                    "va": hex(ins.address),
                                    "name": env_name,
                                    "value": env_val,
                                    "overwrite": reg_int.get("rdx"),
                                }
                            )

                    elif cl in ("fexecve", "execve", "execveat"):
                        argv_slot = reg_mem.get("rsi") if cl != "execveat" else reg_mem.get("rdx")
                        argv0 = stack_str.get(argv_slot) if argv_slot else None
                        if not argv0:
                            # Fallback: check any `[rsp + ...]` slot assigned right before call
                            for sv in stack_str.values():
                                if _KTHREAD_MASQ_RE.match(sv):
                                    argv0 = sv
                                    break
                        if argv0:
                            _add_unique(exec_argv0, argv0)
                            if _KTHREAD_MASQ_RE.match(argv0):
                                _add_unique(masqueraded_process_names, argv0)

                    last_api = cl
                    # Caller-saved registers clobbered after call
                    for cr in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                        reg_int.pop(cr, None)
                        reg_str.pop(cr, None)
                        reg_mem.pop(cr, None)

    has_memfd = any(sc["number"] == 319 or sc["name"] == "memfd_create" for sc in syscalls)
    has_signal = bool(
        has_memfd
        or exec_argv0
        or (c2_ips and (payload_xor_keys or initial_send_strings or has_fileless_api))
    )
    if not has_signal:
        return None, [], empty_iocs

    indicators: list[dict[str, Any]] = []

    if has_memfd or has_fileless_api:
        sc_summary = [f"{sc['name']}({sc['number']})" for sc in syscalls]
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Fileless In-Memory ELF Execution via memfd_create + fexecve ({', '.join(sc_summary) or 'fexecve'})",
                "description": (
                    f"Allocates anonymous memory file descriptor via {', '.join(sc_summary) or 'memfd'} "
                    f"and executes downloaded payload in-memory via fexecve (argv[0]={exec_argv0})."
                ),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1620",
                "score_weight": 70,
                "source": "static",
                "evidence": {
                    "syscalls": syscalls,
                    "exec_argv0": exec_argv0,
                    "environment_variables": environment_variables,
                },
            }
        )

    if masqueraded_process_names:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Defense Evasion",
                "title": f"Linux Kernel Thread Process Masquerading ({masqueraded_process_names[0]})",
                "description": f"Disguises in-memory child process argv[0] as kernel worker thread: {masqueraded_process_names}.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1036.004",
                "score_weight": 55,
                "source": "static",
                "evidence": {"masqueraded_process_names": masqueraded_process_names},
            }
        )

    if c2_ips or c2_domains:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Command and Control",
                "title": f"Linux TCP Payload Stager ({(c2_ips or c2_domains)[0]}{f':{c2_ports[0]}' if c2_ports else ''})",
                "description": (
                    f"Connects to C2 {(c2_ips or c2_domains)} (ports={c2_ports}, retry_sleep={reconnect_sleep_seconds}s, "
                    f"handshake={initial_send_strings}, xor_keys={[k['key_hex'] for k in payload_xor_keys]})."
                ),
                "mitre_tactic": "Command and Control",
                "mitre_technique": "T1105",
                "score_weight": 50,
                "source": "static",
                "evidence": {
                    "c2_ips": c2_ips,
                    "c2_domains": c2_domains,
                    "c2_ports": c2_ports,
                    "initial_send_strings": initial_send_strings,
                    "payload_xor_keys": payload_xor_keys,
                    "reconnect_sleep_seconds": reconnect_sleep_seconds,
                },
            }
        )

    if guard_file_paths:
        indicators.append(
            {
                "severity": "suspicious",
                "category": "Defense Evasion",
                "title": f"Startup Guard / Kill-Switch File Check ({guard_file_paths[0]})",
                "description": f"Checks existence of {guard_file_paths} via access() at startup.",
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1480",
                "score_weight": 25,
                "source": "static",
                "evidence": {"guard_file_paths": guard_file_paths},
            }
        )

    meta: dict[str, Any] = {
        "filename": filename,
        "c2_ips": c2_ips,
        "c2_domains": c2_domains,
        "c2_ports": c2_ports,
        "guard_file_paths": guard_file_paths,
        "syscalls": syscalls,
        "primary_syscall_number": syscalls[0]["number"] if syscalls else None,
        "initial_send_strings": initial_send_strings,
        "initial_send_strings_raw": initial_send_strings_raw,
        "payload_xor_keys": payload_xor_keys,
        "primary_xor_key_hex": payload_xor_keys[0]["key_hex"] if payload_xor_keys else None,
        "environment_variables": environment_variables,
        "exec_argv0": exec_argv0,
        "masqueraded_process_names": masqueraded_process_names,
        "sleep_seconds": sleep_seconds,
        "reconnect_sleep_seconds": reconnect_sleep_seconds,
    }
    iocs = {
        "urls": [],
        "domains": list(c2_domains),
        "ips": list(c2_ips),
    }
    return meta, indicators, iocs
