# Security Policy

## Scope & Defensive Use

KacaBox is built for internal SOC triage, malware reverse engineering, and incident response. Stage 1 static analyzers operate strictly on file bytes using parsers, disassemblers, and isolated CPU emulation (`unicorn`) — samples are never executed on the host operating system.

Stage 2 dynamic detonation is intended **only** on dedicated bare-metal KVM hosts with verified network isolation.

## Operational Safety Checklist

Before detonating live samples in Stage 2:

1. Verify `nftables` egress isolation on the detonation bridge (`virbr-kacabox`) blocks all RFC1918 corporate LAN ranges and host-primary NIC routing:
   ```bash
   sudo ./install.sh --verify-isolation
   ```
2. Confirm the active egress mode (`inetsim_only`, `tor_and_inetsim`, or `wireguard_killswitch`) matches your SOC handling policy.
3. Rotate all default secrets in `.env` (`SECRET_KEY`, `BOOTSTRAP_ADMIN_PASSWORD`, `POSTGRES_PASSWORD`, `MINIO_SECRET_KEY`).
4. Never commit raw malware samples, `.pcap`/`.dmp` captures, or `.env` files to version control.

## Reporting a Vulnerability

If you discover a security issue in KacaBox (such as parser escape, archive traversal, SSRF, or isolation bypass), please open a private security advisory on GitHub or contact the maintainer directly before public disclosure.
