"""KacaBox mitmproxy Addon — Real-time Decrypted HTTP/HTTPS Telemetry Forwarder.

Usage on bare-metal detonation gateway:
    mitmdump --mode transparent --listen-host 192.168.100.1 --listen-port 8081 \
        -s infra/network/kacabox_mitm_addon.py \
        --set kacabox_api=http://127.0.0.1:8080 \
        --set kacabox_run_id=<RUN_ID> \
        --set kacabox_api_key=<API_KEY>
"""

import time
import urllib.request
import json
from mitmproxy import ctx, http


class KacaBoxTelemetryAddon:
    def __init__(self) -> None:
        self.start_ts = time.monotonic()

    def load(self, loader) -> None:
        loader.add_option("kacabox_api", str, "http://127.0.0.1:8080", "KacaBox Control Plane API URL")
        loader.add_option("kacabox_run_id", str, "", "Active KacaBox AnalysisRun ID")
        loader.add_option("kacabox_api_key", str, "", "KacaBox X-API-Key for telemetry ingestion")

    def response(self, flow: http.HTTPFlow) -> None:
        run_id = ctx.options.kacabox_run_id
        api_key = ctx.options.kacabox_api_key
        if not run_id or not api_key:
            return

        timeshift_ms = int((time.monotonic() - self.start_ts) * 1000)
        event = {
            "event_type": "http",
            "timeshift_ms": timeshift_ms,
            "severity": "info",
            "payload": {
                "method": flow.request.method,
                "host": flow.request.pretty_host,
                "url": flow.request.pretty_url,
                "status": flow.response.status_code if flow.response else 0,
                "content_type": flow.response.headers.get("content-type", "") if flow.response else "",
                "req_bytes": len(flow.request.raw_content or b""),
                "resp_bytes": len(flow.response.raw_content or b"") if flow.response else 0,
                "decrypted_tls": flow.request.scheme == "https",
            },
        }
        req = urllib.request.Request(
            f"{ctx.options.kacabox_api.rstrip('/')}/api/v1/runs/{run_id}/events",
            data=json.dumps(event).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-API-Key": api_key},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=2.0)
        except Exception:
            pass


addons = [KacaBoxTelemetryAddon()]
