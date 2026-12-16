# Static & Emulation Analyzers

All Stage 1 analyzers live under `backend/app/services/analyzers/` and are orchestrated by `backend/app/services/quickscan.py`. Analysis is strictly non-executing: binary inspection relies on format parsers (`pefile`, `dnfile`, `pyelftools`, `oletools`), disassembly (`capstone`), cryptographic decryption (`pycryptodome`, `cryptography`), and bounded CPU emulation (`unicorn`).

## Module Coverage

| Domain | Modules | Key Capabilities |
|---|---|---|
| **Windows Native PE** | `native_pe.py`, `pe_re_inspector.py`, `pe_loader_evasion.py`, `pe_crypto_unpacker.py`, `go_pe_analyzer.py`, `com_dotnet_interop.py` | Compiler/PDB/calling-convention metadata, DJB2/CRC32/ROR13/Jenkins API hash resolution, reflective loader & PEB/anti-VM inspection, TLS callback anti-breakpoint (`0xCC`) & minifilter evasion, WMI Event Subscription parsing, XTEA/RC4/ChaCha20/AES-CBC/AES-GCM payload & C2 extraction, Go `.gopclntab` analysis, COM interop GUID/vtable inspection |
| **.NET & Managed Code** | `dotnet_pe.py`, `confuserex_ssss.py` | `#US` / `#Strings` / `MemberRef` / CIL inspection, P/Invoke & keylogger hook detection, `.NET` TCP reverse-shell & RAT config extraction, UUID-XOR & env-chunked shellcode loaders, `FieldRva` PBKDF2-AES decryption, ConfuserEx / Shamir secret-sharing recovery |
| **Linux ELF** | `native_elf.py`, `elf_postex_agent.py` | `io_uring` / eBPF / ftrace implant detection, pure-Python UPX NRV2B ELF64 unpacking, `memfd_create` AES-CBC+zlib unpackers, repeating-XOR `.data` KPA, Garble-obfuscated Go ELF implants, Unicorn string decryption, Linux ransomware OpenSSL/RSA config extraction |
| **Documents & Archives** | `ole_vba.py`, `xlm_macro.py`, `rtf_exploit.py`, `eml_phishing.py`, `disk_triage.py`, `vhdx_ads_ransomware.py` | OLE2/VBA macro deobfuscation, Excel 4.0 XLM macro & `VelvetSweatshop` decryption, RTF Equation Editor/object parsing, RFC-5322 `.eml` attachment chains, `.lnk` ShellLink parsing, ZIP auto-unpack with Zip-Bomb & Zip-Slip guards, VHDX NTFS ADS & PS2EXE extraction |
| **Installers, Scripts & Extensions** | `nsis_electron_stealer.py`, `ps_aes_dropper.py`, `autoit_unpacker.py`, `pyinstaller_unpacker.py`, `browser_ext.py`, `ek_swf_analyzer.py` | NSIS-3 header & Electron `app.asar` extraction, multi-layer JS/Bytenode `.jsc` infostealers, PowerShell `AesManaged` droppers, AutoIt compiled script unpacking, PyInstaller CArchive/PYZ inspection, Chrome CRX2/CRX3 unpacking & inline WebGL VM-evasion / obfuscated JS deobfuscation, WSH/JScript comment-steganography loaders, SWF/exploit-kit parsing |
| **Network & Memory** | `pcap_pdf.py`, `rat_2017_pcap.py`, `windows_minidump.py` | PCAP/PCAPNG HTTP/PDF/file carving, RFC-6455 WebSocket unmasking & VK keystroke reconstruction, ransom-key exfiltration recovery, Windows Minidump (`MDMP`) thread/pipe/RWX shellcode & Cobalt Strike Beacon config parsing |
| **Mobile, Firmware & Media** | `android_apk.py`, `android_firmware.py`, `esp32_firmware.py`, `polyglot_media.py` | Android APK manifest/DEX inspection, Allwinner `IMAGEWTY` firmware header parsing, tampered `libandroid_runtime.so` Stage 1 DEX recovery, multi-stage Dalvik DEX/JAR C2/proxy/overlay analysis, ESP32 FreeRTOS SPI flash & Unicorn x86 shellcode emulation, PNG/JPEG polyglot & OCR extraction |
| **Specialized Unpackers & Formats** | `ctf_deobfuscator.py`, `pe_wave4_solvers.py`–`pe_wave8_solvers.py`, `wave6_formats.py`–`wave8_formats.py` | Custom VM bytecode & multi-stage binary unpackers, WASM, JAR, Tizen `.tpk`, Windows Registry hives (`regf`), 16-bit bootsectors/FAT12, BMP/NES steganography, Python AST static decoding & DPAPI/AES-GCM credential stealer analysis |

## Headless CLI Usage

Run Stage 1 analysis directly from the command line without starting the web stack:

```bash
cd backend
.venv/bin/python kacabox_cli.py /path/to/suspicious.bin
.venv/bin/python kacabox_cli.py /path/to/archive.zip --password infected --json
```
