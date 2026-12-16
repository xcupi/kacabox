# Static & Emulation Analyzers

All Stage 1 analyzers live under `backend/app/services/analyzers/` and are orchestrated by `backend/app/services/quickscan.py`. Analysis is strictly non-executing: binary inspection relies on format parsers (`pefile`, `dnfile`, `pyelftools`, `oletools`), disassembly (`capstone`), cryptographic decryption (`pycryptodome`, `cryptography`), and bounded CPU emulation (`unicorn`).

## Module Coverage

| Domain | Modules | Key Capabilities |
|---|---|---|
| **Windows Native PE** | `native_pe.py`, `pe_re_inspector.py`, `pe_loader_evasion.py`, `pe_crypto_unpacker.py`, `pe_ransomware_config.py`, `pe_native_backdoor.py`, `pe64_cpp_stealer.py`, `pe_winhttp_stager.py`, `pe_iat_dynamic_api.py`, `go_pe_analyzer.py`, `com_dotnet_interop.py` | Compiler/PDB/calling-convention metadata, dynamic API table & hash resolution (DJB2/CRC32/ROR13/Jenkins), `svchost` Service-DLL & P2P backdoors, PE32/PE64 ransomware config/kill-list/recovery inhibition, `.pdata` C++ infostealers & crypto clippers, WinHTTP module-stomping stagers, TLS/minifilter evasion, WMI Event Subscriptions, XTEA/RC4/ChaCha20/AES payload decryption, Go PE32/PE64 `.gopclntab` analysis, COM interop |
| **.NET & Managed Code** | `dotnet_pe.py`, `dotnet_reactor_unpacker.py`, `dotnet_stealer_il.py`, `dotnet_rat_deep.py`, `confuserex_ssss.py` | `#US` / `#Strings` / `MemberRef` / CIL inspection, `.NET Reactor` Stage-2 unpacking & bounded pure-Python CIL stack-machine string decryptor, `.cctor` config & TripleDES/Base64 string decryption, anti-analysis profiling, `.NET` RAT/reverse-shell configs, UUID-XOR & `FieldRva` loaders, ConfuserEx / Shamir recovery |
| **Linux & macOS** | `native_elf.py`, `elf_postex_agent.py`, `elf_ransomware.py`, `elf_memfd_loader.py`, `go_macho_analyzer.py`, `macos_dmg_macho.py`, `macos_applescript.py` | ELF32/ELF64 Linux & ESXi ransomware (PEM keys, `.onion`, VM-kill, XML configs, `.eh_frame`, RC4/AES keys & target dirs), UPX NRV2B unpacking, `memfd_create` loaders, `io_uring`/eBPF/ftrace implants, macOS DMG/Mach-O/ARM64 Go implants, compiled `.scpt` & plaintext AppleScript infostealers |
| **Java, Android & Firmware** | `java_bytecode.py`, `android_apk.py`, `android_dex_spyware.py`, `android_firmware.py`, `esp32_firmware.py`, `polyglot_media.py` | Pure-Python JVM `.class`/`.jar` bytecode walker, Tomcat/Javassist in-memory webshell & credential harvester analysis, Maven `pom.xml` forensics, JNA shellcode injection, Android APK/DEX spyware, Allwinner `IMAGEWTY` & ESP32 FreeRTOS firmware, PNG/JPEG polyglot extraction |
| **Documents, Email & Browser** | `msg_onenote_analyzer.py`, `ole_vba.py`, `ooxml_deep.py`, `xlm_macro.py`, `biff_xlm_parser.py`, `pdf_actions_deobf.py`, `rtf_exploit.py`, `eml_phishing.py`, `browser_exploit_html.py`, `disk_triage.py`, `vhdx_ads_ransomware.py`, `ransom_note_and_forensics.py` | Outlook `.msg` MAPI & OneNote `.one` MS-ONESTORE droppers, OLE2/VBA & OOXML deep inspection, Excel 4.0 XLM / BIFF8 (`VelvetSweatshop`), PDF actions/deobfuscation, RTF objects, RFC-5322 `.eml`, HTML/JS UAF & heap-spray browser exploits, `.lnk`, ZIP auto-unpack with Zip-Bomb & Zip-Slip guards, VHDX NTFS ADS |
| **Installers, Scripts & Supply Chain** | `nsis_electron_stealer.py`, `ps_aes_dropper.py`, `ps_encoded_script.py`, `vba_script.py`, `hta_deobfuscator.py`, `batch_script.py`, `bash_script.py`, `autoit_unpacker.py`, `pyinstaller_unpacker.py`, `browser_ext.py`, `python_package_implant.py`, `python_pth_backdoor.py`, `python_supply_chain.py`, `ek_swf_analyzer.py` | NSIS-3 + Electron `app.asar` + Bytenode `.jsc` stealers, PowerShell encoded/AES droppers & implants, VBScript/WSH APT telemetry profilers, HTA/Batch/Bash deobfuscators, AutoIt & PyInstaller unpacking, Chrome CRX2/CRX3 extensions, Python package & `.pth` supply-chain backdoors, SWF parsing |
| **Network & Memory** | `pcap_pdf.py`, `rat_2017_pcap.py`, `windows_minidump.py` | PCAP/PCAPNG HTTP/PDF/file carving, RFC-6455 WebSocket unmasking & VK keystroke reconstruction, ransom-key exfiltration recovery, Windows Minidump (`MDMP`) thread/pipe/RWX shellcode & Cobalt Strike Beacon config parsing |
| **Optional Legacy CTF Solvers** | `pe_wave4_solvers.py`–`pe_wave8_solvers.py`, `wave6_formats.py`–`wave8_formats.py` | Disabled by default in production SOC mode (`KACABOX_ENABLE_CTF_SOLVERS=1` opt-in). Shared real-world format parsers (WASM, JAR, Windows `regf` Registry hives, 16-bit bootsectors, Python AST static decoder) remain enabled by default. |

## Headless CLI Usage

Run Stage 1 analysis directly from the command line without starting the web stack:

```bash
cd backend
.venv/bin/python kacabox_cli.py /path/to/suspicious.bin
.venv/bin/python kacabox_cli.py /path/to/archive.zip --password infected --json
```
