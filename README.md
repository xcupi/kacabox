# KacaBox

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![Next.js](https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white)](frontend/package.json)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind%20CSS-4-06B6D4?logo=tailwindcss&logoColor=white)](frontend/README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/xcupi/kacabox/actions/workflows/ci.yml/badge.svg)](https://github.com/xcupi/kacabox/actions/workflows/ci.yml)
[![Analyzers](https://img.shields.io/badge/Static%20Analyzers-68-6366f1)](docs/analyzers.md)

**KacaBox** is a self-hosted malware triage and detonation sandbox designed for internal SOC and incident response teams. It pairs a fast, deterministic Stage 1 static analysis and CPU-emulation pipeline with a Stage 2 KVM/QEMU dynamic execution layer supporting both browser-based live interactive detonation (noVNC) and automated CAPEv2 batch runs — deployable on a single-NIC bare-metal Linux host without network switch reconfiguration.

Stage 1 analyzers never execute untrusted samples on the host OS. Binary dissection, config extraction, and unpacking run statically via format parsers, Capstone disassembly, cryptographic routines, and bounded Unicorn CPU emulation.

---

## Screenshots

### Stage 1 Triage Overview
Upload samples or password-protected archives for immediate static scoring. KPIs, the verdict mix and the threat-score distribution show what the sandbox has seen at a glance.

![KacaBox overview](docs/screenshots/dashboard.png)

### Sample Report: Why This Verdict
Each report explains its score indicator by indicator, next to hashes, file details and threat-intel lookups, with tabs for IOCs, MITRE ATT&CK, relations, analyzers, strings, runs and SOC notes.

![KacaBox sample report](docs/screenshots/sample-report.png)

### Deep Analyzer Inspection
Structured extraction panels for specialized static analyzers (PE/.NET, ELF, Office/XLM, PCAP, Android APK/DEX/Firmware, browser extensions, and unpackers) with STIX 2.1 export and SOC connector push.

![KacaBox deep analyzers](docs/screenshots/deep-analyzers.png)

### Cross-Sample Relations Graph
Interactive graph of the IOCs, YARA rules, extracted files and other samples linked to a report. Click a node to pivot.

![KacaBox relations graph](docs/screenshots/relations-graph.png)

### Live Interactive Cockpit
Browser-embedded noVNC guest desktop streamed through the authenticated WebSocket proxy, alongside a live process tree, guest CPU/RAM chart, per-type telemetry (detections, HTTP, connections, DNS, files, registry), the session countdown and controls. Panes are resizable, with layout presets and full keyboard access.

![KacaBox live interactive cockpit](docs/screenshots/live-cockpit.png)

### System Health
Live checks of KVM/libvirt, CAPEv2, YARA, ClamAV and the OpenCTI, MISP and ELK connectors, each naming the `.env` setting to change when something needs attention.

![KacaBox system health](docs/screenshots/system-health.png)

### Printable Report
A TLP-marked report for paper or PDF, with defanged IOCs, every finding and the analyst notes.

![KacaBox printable report](docs/screenshots/printable-report.png)

---

## Key Capabilities

- **Stage 1 Deep QuickScan (`< 10s`)**: Multi-hash fingerprinting (`SHA-256`, `SHA-1`, `MD5`, `Imphash`), Shannon entropy, 68 specialized static/emulation analyzer modules ([docs/analyzers.md](docs/analyzers.md)), hot-reloadable YARA-Forge rules, optional local ClamAV `INSTREAM` scanning, and Zip-Bomb / Zip-Slip protected child extraction.
- **Cross-Sample Intel Graph**: Interactive relationship graph pivoting across shared imphashes, C2 hosts, YARA rules, and unpacked child samples; click a node to open the related sample or search, and every node is also listed for keyboard and screen-reader users.
- **Stage 2 Hybrid Dynamic Detonation**:
  - **Interactive Cockpit**: `@novnc/novnc` desktop stream over authenticated WebSocket VNC proxy (auto-reconnect, view-only mode, Ctrl+Alt+Del, keyboard capture with Ctrl+Alt+Shift release), resizable panes with layout presets, live process tree with PID event filtering, guest CPU/RAM chart, per-type telemetry tabs (detections, HTTP, connections, DNS, files, registry) with an `Important only` filter (LOLBin override), session countdown and extension, manual screenshots, VM reboot, auto-MP4 session recording with in-browser playback, and artifact ZIP export.
  - **Automated Batch Mode**: CAPEv2 adapter + KVM/libvirt (`qemu:///system`) orchestrator with full behavioral ingestion (processes, files, registry, TCP/UDP/DNS/HTTP, Suricata alerts, dropped payloads, CAPE configs) and `/sync-cape` task polling.
- **Analyst Console (Web UI)**: Overview dashboard (KPIs, verdict mix, score distribution, top families), drag-and-drop multi-file submission, sample search with shareable filters, reports that explain every verdict point by point, a three-step detonation dialog, ⌘K / Ctrl+K command palette, live System Health checks for KVM, CAPEv2, YARA, ClamAV and connectors, API keys and user creation, and TLP-marked printable reports (PDF). Role-aware (admin, analyst, read-only) and targets WCAG 2.2 AA: keyboard operable, screen-reader landmarks, 24px targets, contrast-checked, reflows down to 320px. Details in [frontend/README.md](frontend/README.md).
- **Single-NIC Network Isolation**: Isolated `virbr-kacabox` bridge enforced by `nftables` (blocking RFC1918 corporate LAN and direct primary-NIC egress) with runtime switching between `inetsim_only`, `tor_and_inetsim`, and `wireguard_killswitch`.
- **SOC Integrations**: Bidirectional **OpenCTI** (STIX 2.1 bundles) and **MISP** (events/attributes) connectors, plus **ELK Stack** ECS indexing with ready-to-import Kibana detection rules (`infra/elk/kacabox-detection-rules.ndjson`).
- **Headless CLI (`kacabox_cli.py`)**: Run Stage 1 triage directly from terminal or IR pipelines with JSON output.

---

## Supported Formats & Artifacts

| Domain | Formats & Capabilities |
|---|---|
| **Windows Native PE** | x86/x64 PE metadata, compiler/PDB/calling conventions, dynamic API table & hash resolution (DJB2, CRC32, ROR13, Jenkins), `svchost` Service-DLL & P2P backdoors, PE32/PE64 ransomware config & recovery inhibition, `.pdata` C++ stealers/clippers, WinHTTP module-stomping stagers, TLS/minifilter evasion, WMI persistence, Go PE32/PE64 `.gopclntab`, COM interop |
| **.NET & Managed** | `#US` / `MemberRef` / CIL analysis, `.NET Reactor` Stage-2 unpacking & pure-Python CIL string decryption emulator, `.cctor` config & TripleDES/Base64 string decryption, anti-analysis profiling, `.NET` RAT/reverse-shell configs, UUID-XOR loaders, ConfuserEx / Shamir recovery |
| **Linux & macOS** | ELF32/ELF64 Linux & ESXi ransomware (PEM keys, `.onion`, VM-kill, `.eh_frame`, RC4/AES keys), UPX NRV2B unpacker, `memfd_create` loaders, `io_uring`/eBPF/ftrace implants, macOS DMG/Mach-O/ARM64 Go implants, compiled & plaintext AppleScript infostealers |
| **Java, Android & Firmware** | Pure-Python JVM `.class`/`.jar` bytecode walker, Tomcat/Javassist in-memory webshell & credential harvester analysis, Maven `pom.xml` forensics, JNA shellcode injection, Android APK/DEX spyware, Allwinner `IMAGEWTY` & ESP32 FreeRTOS firmware, WASM & 16-bit bootsectors |
| **Documents, Email & Browser** | Outlook `.msg` MAPI & OneNote `.one` MS-ONESTORE droppers, OLE2/VBA & OOXML macros, Excel 4.0 XLM / BIFF8 (`VelvetSweatshop`), PDF actions/deobfuscation, RTF objects, RFC-5322 `.eml`, HTML/JS browser exploits & heap-sprays, `.lnk`, VHDX NTFS ADS, password-protected ZIPs |
| **Scripts & Supply Chain** | PowerShell encoded/AES droppers & implants, VBScript/WSH APT profilers, HTA deobfuscators, Batch/Bash droppers, NSIS-3 + Electron `app.asar` + Bytenode `.jsc` stealers, AutoIt, PyInstaller, Chrome CRX2/CRX3 extensions, Python AST stealers, PyPI package implants & `.pth` backdoors |
| **Network, Memory & Triage** | PCAP/PCAPNG HTTP/PDF/WebSocket/keylog reconstruction, Windows Minidump (`MDMP`) & Cobalt Strike Beacon config, Windows Registry hives (`regf`), ransom-note & disk triage forensics, PNG/JPEG polyglots |

See [docs/analyzers.md](docs/analyzers.md) for the full module reference and [docs/architecture.md](docs/architecture.md) for system design details.

---

## Project Layout

```text
kacabox/
├── backend/                 # FastAPI control plane, SQLAlchemy 2.0, Celery, QuickScan & 68 analyzers, CLI, pytest
├── frontend/                # Next.js 15 + Tailwind CSS 4 + shadcn/ui analyst console: overview, reports, intel graph, noVNC cockpit, system health
├── infra/
│   ├── ansible/             # KVM/QEMU, libvirt bridge, INetSim, Suricata, nftables kill-switch provisioning
│   ├── packer/              # Golden VM builders (Windows 10/11 Autounattend + Ubuntu 24.04 Cloud-Init)
│   ├── network/             # mitmproxy HTTPS addon & single-NIC egress mode switcher
│   ├── telemetry/           # Suricata EVE forwarder & lightweight guest telemetry agent
│   ├── elk/                 # Kibana detection rules (NDJSON)
│   ├── scripts/             # Rule sync, isolation verification, retention cleanup, live detonation simulator
│   └── yara-rules/          # Baseline SOC YARA rules
├── docs/                    # Architecture, analyzer reference, deployment guide, screenshots
├── docker-compose.yml       # Control plane stack (PostgreSQL, Redis, MinIO, OpenSearch, ClamAV, API, Worker, UI)
├── install.sh               # Bare-metal Ubuntu 24.04 Tier 1 installer
└── .env.example             # Configuration & SOC connector template
```

---

## Quick Start

### Local Development & CLI

```bash
git clone https://github.com/xcupi/kacabox.git
cd kacabox

# 1. Backend setup & tests
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -v

# Run headless CLI triage on a single sample
python kacabox_cli.py /path/to/sample.bin --json

# Start API server (SQLite fallback when DATABASE_URL is unset)
uvicorn app.main:app --reload --port 8080
```

In a second terminal, start the frontend:

```bash
cd frontend
npm ci
npm run dev
```

Optional — populate a sample detonation stream into your local instance:

```bash
python3 infra/scripts/simulate_live_detonation.py --api http://127.0.0.1:8080
```

Open `http://localhost:3000` and sign in with the bootstrap credentials configured in `.env` (see `.env.example`). The UI reads the API address from `NEXT_PUBLIC_API_URL` (default `http://localhost:8080`); its structure, design tokens, accessibility conventions and keyboard shortcuts are described in [frontend/README.md](frontend/README.md).

### Docker Compose & Bare-Metal Tier 1

- **Control Plane (Docker Compose)**: `cp .env.example .env`, rotate secrets, then `docker compose up -d --build`.
- **Bare-Metal KVM Host (Ubuntu 24.04 LTS, Single NIC)**:
  ```bash
  sudo chmod +x install.sh
  sudo ./install.sh
  sudo ./install.sh --verify-isolation
  ```

Full provisioning, Packer VM build steps, and OpenCTI / MISP / ELK connector configuration are documented in [docs/deployment.md](docs/deployment.md).

---

## Security & License

- Operational isolation requirements and safe sample-handling guidelines are detailed in [SECURITY.md](SECURITY.md).
- Released under the [MIT License](LICENSE).
