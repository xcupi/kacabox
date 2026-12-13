# KacaBox

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![Next.js](https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white)](frontend/package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/xcupi/kacabox/actions/workflows/ci.yml/badge.svg)](https://github.com/xcupi/kacabox/actions/workflows/ci.yml)
[![Analyzers](https://img.shields.io/badge/Static%20Analyzers-38-6366f1)](docs/analyzers.md)

**KacaBox** is a self-hosted malware triage and detonation sandbox designed for internal SOC and incident response teams. It pairs a fast, deterministic Stage 1 static analysis and CPU-emulation pipeline with a Stage 2 KVM/QEMU dynamic execution layer supporting both browser-based live interactive detonation (noVNC) and automated CAPEv2 batch runs — deployable on a single-NIC bare-metal Linux host without network switch reconfiguration.

Stage 1 analyzers never execute untrusted samples on the host OS. Binary dissection, config extraction, and unpacking run statically via format parsers, Capstone disassembly, cryptographic routines, and bounded Unicorn CPU emulation.

---

## Screenshots

### Stage 1 Triage Dashboard & Verdict Feed
Upload samples or password-protected archives for immediate static scoring, MITRE ATT&CK tagging, YARA matching, and cross-sample search.

![KacaBox Dashboard](docs/screenshots/dashboard.png)

### Deep Analyzer Inspection
Structured extraction panels for specialized static analyzers (PE/.NET, ELF, Office/XLM, PCAP, Android APK/DEX/Firmware, browser extensions, and unpackers) with STIX 2.1 export and SOC connector push.

![KacaBox Deep Analyzers](docs/screenshots/deep-analyzers.png)

### 4-Pane Live Interactive Cockpit
Browser-embedded noVNC guest viewport streamed through an authenticated WebSocket proxy alongside a live process tree, guest CPU/RAM metrics, filtered network/file/registry tabs, and Suricata alert ticker.

![KacaBox Live Interactive Cockpit](docs/screenshots/live-cockpit.png)

---

## Key Capabilities

- **Stage 1 Deep QuickScan (`< 10s`)**: Multi-hash fingerprinting (`SHA-256`, `SHA-1`, `MD5`, `Imphash`), Shannon entropy, 38 specialized static/emulation analyzer modules ([docs/analyzers.md](docs/analyzers.md)), hot-reloadable YARA-Forge rules, optional local ClamAV `INSTREAM` scanning, and Zip-Bomb / Zip-Slip protected child extraction.
- **Cross-Sample Intel Graph**: Interactive SVG relationship view pivoting across shared imphashes, C2 hosts, YARA rules, and unpacked child samples.
- **Stage 2 Hybrid Dynamic Detonation**:
  - **Interactive Cockpit**: `@novnc/novnc` desktop stream over authenticated WebSocket VNC proxy, live process tree, `Only important` event filter, timer extension, manual screenshots, VM reboot, and artifact ZIP export.
  - **Automated Batch Mode**: CAPEv2 adapter + KVM orchestrator with live `mitmproxy` HTTPS inspection and Suricata EVE JSON forwarding.
- **Single-NIC Network Isolation**: Isolated `virbr-kacabox` bridge enforced by `nftables` (blocking RFC1918 corporate LAN and direct primary-NIC egress) with runtime switching between `inetsim_only`, `tor_and_inetsim`, and `wireguard_killswitch`.
- **SOC Integrations**: Bidirectional **OpenCTI** (STIX 2.1 bundles) and **MISP** (events/attributes) connectors, plus **ELK Stack** ECS indexing with ready-to-import Kibana detection rules (`infra/elk/kacabox-detection-rules.ndjson`).
- **Headless CLI (`kacabox_cli.py`)**: Run Stage 1 triage directly from terminal or IR pipelines with JSON output.

---

## Supported Formats & Artifacts

| Domain | Formats & Capabilities |
|---|---|
| **Windows Native PE** | x86/x64 PE metadata, compiler/PDB/calling conventions, API hash resolution (DJB2, CRC32, ROR13, Jenkins), TLS callback & minifilter evasion, reflective loaders, WMI Event Subscriptions, XTEA/RC4/ChaCha20/AES-CBC/AES-GCM config & payload decryption, Go `.gopclntab`, COM interop |
| **.NET & Managed** | `#US` / `MemberRef` / CIL analysis, P/Invoke & keylogger hooks, `.NET` reverse shells & RAT configs, UUID-XOR & env-chunked shellcode loaders, `FieldRva` PBKDF2-AES, ConfuserEx / Shamir recovery |
| **Linux ELF** | Pure-Python UPX NRV2B ELF64 unpacker, `memfd_create` AES-CBC+zlib unpackers, `io_uring` / eBPF / ftrace implants, repeating-XOR KPA, Unicorn string decryption, Garble Go ELF implants, Linux ransomware analysis |
| **Documents & Archives** | OLE2/VBA macros, Excel 4.0 XLM macros (`VelvetSweatshop`), RTF objects, PDF, RFC-5322 `.eml` chains, Windows `.lnk` ShellLinks, password-protected ZIPs, VHDX NTFS ADS, PS2EXE |
| **Scripts & Installers** | PowerShell `AesManaged` droppers, NSIS-3 + Electron `app.asar` + Bytenode `.jsc` stealers, AutoIt, PyInstaller, Chrome/Edge browser extensions, SWF |
| **Network, Memory & Firmware** | PCAP/PCAPNG HTTP/PDF/WebSocket/keylog reconstruction, Windows Minidump (`MDMP`) & Cobalt Strike Beacon config, Android APK/DEX/JAR, Allwinner `IMAGEWTY` & tampered `libandroid_runtime.so`, ESP32 FreeRTOS flash + Unicorn x86 shellcode, PNG/JPEG polyglots |

See [docs/analyzers.md](docs/analyzers.md) for the full module reference and [docs/architecture.md](docs/architecture.md) for system design details.

---

## Project Layout

```text
kacabox/
├── backend/                 # FastAPI control plane, SQLAlchemy 2.0, Celery, QuickScan & 38 analyzers, CLI, pytest
├── frontend/                # Next.js 15 + Tailwind CSS dashboard, Deep Analyzer panels, SVG Intel Graph, noVNC Cockpit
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

Open `http://localhost:3000` and sign in with the bootstrap credentials configured in `.env` (see `.env.example`).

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
