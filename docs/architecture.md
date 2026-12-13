# Architecture

KacaBox splits malware analysis into two deterministic stages behind a unified FastAPI control plane and Next.js operator UI.

## Pipeline Overview

```text
Sample Upload (Web UI / API / CLI)
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ Stage 1: QuickScan Static & Emulation Pipeline (< 10s)   │
│  • Hashing (SHA-256, SHA-1, MD5, Imphash) & entropy      │
│  • Format-aware deep parsers (PE, .NET, ELF, Office,     │
│    PDF, PCAP, Android APK/DEX/Firmware, Disk/Memory)     │
│  • Safe CPU emulation (Unicorn) & static unpacking       │
│  • YARA-Forge hot-reload rules + optional local ClamAV   │
│  • MITRE ATT&CK mapping, scoring, and cross-sample graph │
└─────────────────────────┬────────────────────────────────┘
                          │ (optional dynamic detonation)
                          ▼
┌──────────────────────────────────────────────────────────┐
│ Stage 2: Hybrid Dynamic Detonation (KVM / QEMU)          │
│  • Interactive Cockpit: browser noVNC via auth WS proxy, │
│    live process tree, CPU/RAM metrics, event timeline    │
│  • Batch Mode: CAPEv2 API adapter & report normalization │
│  • Telemetry: guest agent + Suricata EVE + mitmproxy     │
└─────────────────────────┬────────────────────────────────┘
                          │
                          ▼
┌──────────────────────────────────────────────────────────┐
│ SOC Connectors (TLS via system / Public CA)              │
│  • OpenCTI (STIX 2.1 bundle push + inbound enrichment)   │
│  • MISP (Event/Attribute push + IOC lookup)              │
│  • ELK Stack (ECS document indexing + Kibana rules)      │
└──────────────────────────────────────────────────────────┘
```

## Control Plane & Storage

- **API & Workers (`backend/app/`)**: FastAPI with SQLAlchemy 2.0 (PostgreSQL in production, SQLite fallback for local development), Celery + Redis for background runs, and MinIO S3 (or local filesystem) for quarantined samples and artifacts.
- **Interactive Telemetry Hub**: Authenticated WebSocket channels stream process, file, registry, DNS/HTTP, and Suricata alerts from `infra/telemetry/` to the Next.js cockpit (`frontend/src/app/run/[runId]/cockpit/`).
- **Intel Graph (`backend/app/services/intel_graph.py`)**: Correlates samples across shared imphashes, C2 domains/IPs, YARA hits, and extracted child archives without requiring an external graph database.

## Single-NIC Network Isolation

KacaBox is designed for bare-metal Tier 1 deployments with a single physical NIC (no managed switch VLAN reconfiguration required):

- Detonation guests attach to an isolated libvirt bridge (`virbr-kacabox`, default `192.168.100.0/24`).
- `infra/ansible/templates/nftables-kacabox.conf.j2` drops all traffic from the detonation subnet to RFC1918 LAN space and direct egress via the host primary NIC.
- `infra/network/switch-route.sh` switches between three egress modes:
  1. `inetsim_only` — all DNS/HTTP/HTTPS/SMTP/FTP redirected to local INetSim.
  2. `tor_and_inetsim` — controlled outbound routing through Tor with INetSim fallback.
  3. `wireguard_killswitch` — strict egress exclusively through `wg0`; if the tunnel drops, all guest outbound traffic is blocked.
