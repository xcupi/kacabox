"""KacaBox ESP32 / FreeRTOS IoT Firmware & Embedded Exploit Shellcode Static Analyzer.

Purely static firmware image parser & safe Unicorn x86-32 shellcode emulator (NEVER executes firmware):
1. Detects ESP32 SPI flash dumps (`0xe9` image magic at 0x1000/0x10000 and/or `0xaa 0x50` partition
   table at `0x8000`) and enumerates partitions (`nvs`, `phy_init`, `factory`, `ota_*`).
2. Extracts WiFi STA SSID & password from NVS/app rodata, telemetry/sensor destination IPv4,
   and application FreeRTOS tasks created in `./main/` (count, names, and network-scanning/attack task).
3. Detects embedded network exploit payloads (e.g. FTP `USER BBBB...` buffer overflow), extracts
   the target protocol (`FTP`), EIP overwrite address (`0xXXXXXXXX`), and safely emulates the
   embedded x86-32 shellcode (`shikata_ga_nai` / msfvenom) in Unicorn to recover reverse-shell IP & port.
"""

from __future__ import annotations

import re
import struct
from typing import Any


def _emulate_x86_revshell_unicorn(sc: bytes) -> tuple[str | None, int | None]:
    """Safely emulate self-decoding x86-32 reverse_tcp shellcode in Unicorn to extract IPv4 & port."""
    for blob in (sc,):
        m_raw = re.search(rb"\x68(....)\x68\x02\x00(..)", blob, re.DOTALL)
        if m_raw:
            ip = ".".join(str(b) for b in m_raw.group(1))
            port = struct.unpack(">H", m_raw.group(2))[0]
            return ip, port
    try:
        from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP

        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        code_addr = 0x100000
        stack_addr = 0x200000
        mu.mem_map(code_addr, 0x10000)
        mu.mem_map(stack_addr, 0x10000)
        mu.mem_write(code_addr, sc[:0x4000])
        mu.reg_write(UC_X86_REG_ESP, stack_addr + 0x8000)
        mu.reg_write(UC_X86_REG_EBP, stack_addr + 0x8000)
        try:
            mu.emu_start(code_addr, code_addr + min(len(sc), 0x4000), count=50_000)
        except Exception:
            pass
        dec = bytes(mu.mem_read(code_addr, min(len(sc), 0x4000)))
        m_dec = re.search(rb"\x68(....)\x68\x02\x00(..)", dec, re.DOTALL)
        if m_dec:
            ip = ".".join(str(b) for b in m_dec.group(1))
            port = struct.unpack(">H", m_dec.group(2))[0]
            return ip, port
    except Exception:
        pass
    return None, None


def analyze_esp32_firmware(
    data: bytes, filename: str = "firmware.bin"
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, list[str]]]:
    """Statically analyze ESP32 FreeRTOS flash dumps for IoT C2, WiFi credentials & embedded exploits."""
    indicators: list[dict[str, Any]] = []
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": []}

    if len(data) < 0x11000:
        return None, indicators, iocs

    has_part_table = data[0x8000:0x8002] == b"\xaa\x50"
    has_esp_hdr = data[0x1000:0x1001] == b"\xe9" or data[0x10000:0x10001] == b"\xe9"
    if not (has_part_table and has_esp_hdr):
        return None, indicators, iocs

    # 1) Parse ESP32 partition table at 0x8000
    partitions: list[dict[str, Any]] = []
    nvs_off, nvs_size = 0x9000, 0x6000
    for off in range(0x8000, min(len(data), 0x8C00), 32):
        if data[off : off + 2] != b"\xaa\x50":
            break
        ptype, psub, poff, psize = struct.unpack_from("<BBII", data, off + 2)
        pname = data[off + 12 : off + 28].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        partitions.append(
            {
                "name": pname,
                "type": ptype,
                "subtype": psub,
                "offset": f"0x{poff:x}",
                "size": psize,
            }
        )
        if pname == "nvs":
            nvs_off, nvs_size = poff, psize

    # 2) Extract WiFi SSID & Password from NVS partition (and cross-check app .rodata)
    wifi_ssid: str | None = None
    wifi_password: str | None = None
    nvs_blob = data[nvs_off : min(len(data), nvs_off + nvs_size)]
    nvs_strs = [
        m.group(0).decode("ascii", errors="ignore")
        for m in re.finditer(rb"[ -~]{4,64}", nvs_blob)
    ]
    for idx_s, s in enumerate(nvs_strs):
        if "sta.ssid" in s:
            for nxt in nvs_strs[idx_s + 1 : idx_s + 4]:
                if not nxt.startswith(("sta.", "ap.", "bssid", "wifi")):
                    wifi_ssid = nxt
                    break
            if wifi_ssid:
                break
    # Password typically follows SSID in NVS or appears right after `esp_wifi_connect()` in ./main/wifi.c
    if wifi_ssid:
        for idx_s, s in enumerate(nvs_strs):
            if s == wifi_ssid and idx_s + 1 < len(nvs_strs):
                cand = nvs_strs[idx_s + 1]
                if not any(tok in cand.lower() for tok in ("sta.", "ap.", "bssid", "ssid")) and len(cand) >= 6:
                    wifi_password = cand
                    break
    if not wifi_password:
        m_wc = re.search(rb"esp_wifi_connect\(\)\x00+([ -~]{6,48})\x00", data)
        if m_wc:
            wifi_password = m_wc.group(1).decode("ascii", errors="ignore")

    # 3) Extract application FreeRTOS tasks created in `./main/` (between `./main/` and `WIFI_STA_DEF` / log tags)
    app_tasks: list[str] = []
    attack_task: str | None = None
    m_main = re.search(rb"\./main/[A-Za-z0-9_.-]+\.c\x00", data)
    if m_main:
        win = data[m_main.end() : m_main.end() + 0x400]
        for m_t in re.finditer(rb"\b([a-z][a-z0-9_]{2,28}_task)\b", win):
            tname = m_t.group(1).decode("ascii", errors="ignore")
            if tname not in app_tasks:
                app_tasks.append(tname)
        # Identify which task performs scanning/attack by matching log tag near `Scanning: %d.%d.%d.%d`
        m_scan = re.search(rb"Scanning:\s*%d\.%d\.%d\.%d", data[m_main.start() : m_main.start() + 0x800])
        if m_scan:
            before_scan = data[m_main.start() : m_main.start() + m_scan.start()]
            # Check short log tag (`report`, `attack`, `exploit`) matching `<tag>_task`
            for tname in app_tasks:
                prefix = tname.removesuffix("_task")
                if f"\x00{prefix}\x00".encode("ascii") in before_scan and prefix not in ("sensor", "udp_send", "main"):
                    attack_task = tname
                    break
        if not attack_task and app_tasks:
            attack_task = next(
                (t for t in app_tasks if any(k in t for k in ("report", "attack", "scan", "exploit"))),
                app_tasks[0],
            )

    # 4) Telemetry destination IPv4 (`Message sent to <IP>` or IPv4 near `Temperature:`)
    telemetry_ip: str | None = None
    m_msg = re.search(rb"Message sent to (\d{1,3}(?:\.\d{1,3}){3})", data)
    if m_msg:
        telemetry_ip = m_msg.group(1).decode("ascii")
        if telemetry_ip not in iocs["ips"]:
            iocs["ips"].append(telemetry_ip)

    # 5) Detect embedded Buffer Overflow exploit payload (e.g. FTP `USER BBBB...` + EIP + NOP sled + x86 shellcode)
    attack_protocol: str | None = None
    bof_eip: str | None = None
    revshell_ip: str | None = None
    revshell_port: int | None = None

    m_bof = re.search(rb"(USER|PASS|GET|POST|HELO|EHLO) ([A-Za-z])\2{127,}", data)
    if m_bof:
        cmd = m_bof.group(1).decode("ascii")
        if cmd in ("USER", "PASS"):
            attack_protocol = "FTP"
        elif cmd in ("GET", "POST"):
            attack_protocol = "HTTP"
        elif cmd in ("HELO", "EHLO"):
            attack_protocol = "SMTP"
        eip_off = m_bof.end()
        if eip_off + 8 <= len(data):
            eip_val = struct.unpack_from("<I", data, eip_off)[0]
            bof_eip = f"0x{eip_val:08x}"
            sc_off = eip_off + 4
            while sc_off < min(len(data), eip_off + 128) and data[sc_off] == 0x90:
                sc_off += 1
            revshell_ip, revshell_port = _emulate_x86_revshell_unicorn(data[sc_off : sc_off + 512])
            if revshell_ip and revshell_ip not in iocs["ips"]:
                iocs["ips"].append(revshell_ip)

    res = {
        "filename": filename,
        "architecture": "ESP32 (Xtensa/FreeRTOS)",
        "partitions": partitions,
        "wifi_ssid": wifi_ssid,
        "wifi_password": wifi_password,
        "telemetry_ip": telemetry_ip,
        "app_freertos_tasks": app_tasks,
        "app_freertos_task_count": len(app_tasks),
        "attack_freertos_task": attack_task,
        "attack_protocol": attack_protocol,
        "bof_eip": bof_eip,
        "reverse_shell_ip": revshell_ip,
        "reverse_shell_port": revshell_port,
    }
    if attack_protocol or bof_eip or revshell_ip:
        indicators.append(
            {
                "severity": "malicious",
                "category": "Lateral Movement / Exploitation",
                "title": "Trojanized ESP32 FreeRTOS IoT Firmware with Embedded Network Exploit",
                "description": (
                    f"WiFi={wifi_ssid} ({wifi_password}), telemetry={telemetry_ip}, "
                    f"tasks={app_tasks} (attack={attack_task}), protocol={attack_protocol}, "
                    f"EIP={bof_eip}, revshell={revshell_ip}:{revshell_port}."
                ),
                "mitre_tactic": "Lateral Movement",
                "mitre_technique": "T1210",
                "score_weight": 95,
                "source": "static",
                "evidence": res,
            }
        )
    return res, indicators, iocs
