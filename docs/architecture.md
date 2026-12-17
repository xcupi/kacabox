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
- **Interactive Telemetry Hub**: Authenticated WebSocket channels stream process, file, registry, DNS/HTTP, and Suricata alerts from `infra/telemetry/` to the Next.js cockpit (route `frontend/src/app/(app)/run/[runId]/cockpit/`, components in `frontend/src/components/cockpit/`).
- **Intel Graph (`backend/app/services/intel_graph.py`)**: Correlates samples across shared imphashes, C2 domains/IPs, YARA hits, and extracted child archives without requiring an external graph database.

## Analyst UI (`frontend/`)

Next.js 15 (App Router) with React 19, Tailwind CSS 4 and shadcn/ui (Radix). The UI has no server-side state of its own: every screen reads the FastAPI REST API, and the session token (`localStorage` key `kacabox_token`) is sent as a Bearer header, or as `?token=` on WebSockets. Browser storage holds only the token, recently opened items and layout preferences.

- **App shell** (`src/components/shell/`): sidebar, top bar with breadcrumbs, ⌘K command palette (searches `/api/v1/search`), system status popover, and a session guard that sends expired sessions back to sign-in. Read-only accounts do not see analyst actions.
- **Overview, Samples, Report** (`src/components/{overview,samples,report}/`): KPIs from `/health`, sample search with filters kept in the URL, and the sample report built from `GET /api/v1/samples/{sha256}/overview`, including the printable version at `/sample/{sha256}/print`.
- **Live cockpit** (`src/components/cockpit/`): loads `GET /api/v1/runs/{id}/cockpit`, then refreshes on each event from the telemetry WebSocket, reconnecting with backoff and polling every 10 s while the socket is down. The guest desktop is noVNC over the authenticated VNC WebSocket proxy.
- **System health and Settings** (`src/components/{system,settings}/`): live checks from `/api/v1/integrations/health`, YARA reload, API keys and user creation.
- All UI text lives in `src/content/strings.ts`; design tokens and print styles are in `src/app/globals.css`. See [frontend/README.md](../frontend/README.md).

## Single-NIC Network Isolation

KacaBox is designed for bare-metal Tier 1 deployments with a single physical NIC (no managed switch VLAN reconfiguration required):

- Detonation guests attach to an isolated libvirt bridge (`virbr-kacabox`, default `192.168.100.0/24`).
- `infra/ansible/templates/nftables-kacabox.conf.j2` drops all traffic from the detonation subnet to RFC1918 LAN space and direct egress via the host primary NIC.
- `infra/network/switch-route.sh` switches between three egress modes:
  1. `inetsim_only` — all DNS/HTTP/HTTPS/SMTP/FTP redirected to local INetSim.
  2. `tor_and_inetsim` — controlled outbound routing through Tor with INetSim fallback.
  3. `wireguard_killswitch` — strict egress exclusively through `wg0`; if the tunnel drops, all guest outbound traffic is blocked.
