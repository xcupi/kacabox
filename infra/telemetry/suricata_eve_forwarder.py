#!/usr/bin/env python3
"""KacaBox Suricata EVE JSON Real-Time Forwarder.

Tails /var/log/suricata/eve.json on the Tier 1 bare-metal host and streams alerts,
DNS queries, and TLS SNI events originating from virbr-kacabox (192.168.100.0/24)
directly into the active KacaBox Live Interactive Cockpit via REST/WebSocket.
"""

import argparse
import json
import time
import urllib.request
from pathlib import Path


def post_event(api_url: str, run_id: str, api_key: str, payload: dict) -> None:
    req = urllib.request.Request(
        f"{api_url.rstrip('/')}/api/v1/runs/{run_id}/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=3.0)
    except Exception:
        pass


def translate_eve_record(rec: dict, start_ts: float, subnet_prefix: str = "192.168.100.") -> dict | None:
    src_ip = str(rec.get("src_ip", ""))
    dst_ip = str(rec.get("dest_ip", ""))
    if not (src_ip.startswith(subnet_prefix) or dst_ip.startswith(subnet_prefix)):
        return None

    etype = rec.get("event_type")
    timeshift_ms = int((time.monotonic() - start_ts) * 1000)

    if etype == "alert":
        alert = rec.get("alert", {})
        sev_num = int(alert.get("severity", 2))
        return {
            "event_type": "threat",
            "timeshift_ms": timeshift_ms,
            "severity": "malicious" if sev_num <= 2 else "suspicious",
            "is_important": True,
            "payload": {
                "signature": alert.get("signature", "Suricata Alert"),
                "sid": alert.get("signature_id"),
                "category": alert.get("category", "Network Threat"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": rec.get("dest_port"),
                "proto": rec.get("proto"),
            },
        }

    if etype == "dns":
        dns = rec.get("dns", {})
        if dns.get("type") != "query":
            return None
        return {
            "event_type": "dns",
            "timeshift_ms": timeshift_ms,
            "severity": "info",
            "payload": {
                "domain": dns.get("rrname", ""),
                "rrtype": dns.get("rrtype", "A"),
                "src_ip": src_ip,
            },
        }

    if etype == "tls":
        tls = rec.get("tls", {})
        return {
            "event_type": "connection",
            "timeshift_ms": timeshift_ms,
            "severity": "info",
            "payload": {
                "proto": "TLS",
                "sni": tls.get("sni", ""),
                "dst_ip": dst_ip,
                "dst_port": rec.get("dest_port"),
                "ja3": (tls.get("ja3") or {}).get("hash", ""),
            },
        }

    return None


def tail_eve(eve_path: Path, api_url: str, run_id: str, api_key: str) -> None:
    start_ts = time.monotonic()
    while not eve_path.exists():
        time.sleep(1.0)
    with eve_path.open("r", encoding="utf-8", errors="ignore") as fh:
        fh.seek(0, 2)  # Jump to end of file
        while True:
            line = fh.readline()
            if not line:
                time.sleep(0.25)
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = translate_eve_record(rec, start_ts)
            if ev:
                post_event(api_url, run_id, api_key, ev)


def main() -> None:
    parser = argparse.ArgumentParser(description="KacaBox Suricata EVE JSON Forwarder")
    parser.add_argument("--eve", default="/var/log/suricata/eve.json")
    parser.add_argument("--api", default="http://127.0.0.1:8080")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--api-key", required=True)
    args = parser.parse_args()
    tail_eve(Path(args.eve), args.api, args.run_id, args.api_key)


if __name__ == "__main__":
    main()
