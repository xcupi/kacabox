# Deployment & Integrations

## 1. Docker Compose (Control Plane)

Copy `.env.example` to `.env`, set strong credentials, and start the control plane:

```bash
cp .env.example .env
# Edit SECRET_KEY, BOOTSTRAP_ADMIN_PASSWORD, POSTGRES_PASSWORD, MINIO_SECRET_KEY
docker compose up -d --build
```

Default endpoints:
- **Web UI**: `http://localhost:3000`
- **API / OpenAPI**: `http://localhost:8080/docs`
- **MinIO Console**: `http://localhost:9001`

The Web UI calls the API directly from the analyst's browser at `NEXT_PUBLIC_API_URL` (default `http://localhost:8080`). The value is built into the frontend image, so when analysts reach KacaBox through another host name or IP, set it in `.env` and rebuild the UI with `docker compose up -d --build frontend`.

## 2. Bare-Metal Tier 1 Host (Ubuntu 24.04 LTS, Single NIC)

For full KVM/QEMU interactive detonation with `nftables` kill-switch isolation, INetSim, and Suricata:

```bash
sudo chmod +x install.sh
sudo ./install.sh
sudo ./install.sh --verify-isolation
sudo ./install.sh --sync-rules
```

Build golden guest VM images from your licensed OS ISOs using Packer:

```bash
sudo ./infra/packer/build-guests.sh win10 /path/to/Win10_Enterprise_Eval.iso
sudo ./infra/packer/build-guests.sh ubuntu24 /path/to/ubuntu-24.04-live-server-amd64.iso
```

Switch detonation network routing at runtime:

```bash
sudo ./infra/network/switch-route.sh inetsim_only
sudo ./infra/network/switch-route.sh tor_and_inetsim
sudo ./infra/network/switch-route.sh wireguard_killswitch
```

## 3. SOC Connectors (OpenCTI, MISP, ELK)

Enable connectors in `.env` (TLS verification is enabled by default for public CA endpoints):

- **OpenCTI**: Set `OPENCTI_ENABLED=true`, `OPENCTI_URL`, and `OPENCTI_TOKEN`. Supports inbound hash/IOC enrichment and outbound STIX 2.1 bundle export.
- **MISP**: Set `MISP_ENABLED=true`, `MISP_URL`, and `MISP_API_KEY`. Supports inbound attribute lookup and outbound event creation.
- **ELK Stack**: Set `ELK_ENABLED=true`, `ELK_URL`, and `ELK_API_KEY` (or basic auth). Publishes ECS-formatted documents to `${ELK_INDEX_PREFIX}-*`. Import ready-made Kibana detection rules from `infra/elk/kacabox-detection-rules.ndjson`.

After restarting the API, open **System health** in the Web UI (`/system`) to check each connector, the KVM host, CAPEv2, YARA and ClamAV. Anything that needs attention names the `.env` setting to change. The ELK check sends only `ELK_API_KEY`, so a basic-auth setup can show HTTP 401 there while pushes still work.
