/**
 * Human-readable summaries for live telemetry events, so tables show
 * "GET https://host/path · HTTP 200" instead of a raw JSON blob.
 * Unknown event types or payload shapes fall back to a compact key=value line.
 */

export interface EventSummary {
  title: string;
  detail?: string;
}

type Payload = Record<string, unknown>;

const str = (value: unknown): string | undefined =>
  value === null || value === undefined || value === "" ? undefined : String(value);

export function summarizeEvent(type: string, payload: Payload): EventSummary {
  switch (type) {
    case "http": {
      const target = str(payload.url) ?? str(payload.host) ?? "request";
      const detail = [
        str(payload.status) && `HTTP ${payload.status}`,
        payload.decrypted_tls === true && "TLS decrypted",
        str(payload.user_agent),
      ]
        .filter(Boolean)
        .join(" · ");
      return { title: `${str(payload.method) ?? "HTTP"} ${target}`, detail: detail || undefined };
    }
    case "dns": {
      const answers = Array.isArray(payload.answers) ? payload.answers.join(", ") : str(payload.answer);
      return {
        title: str(payload.domain) ?? str(payload.query) ?? "DNS query",
        detail: [str(payload.rrtype) && `${payload.rrtype} record`, answers && `→ ${answers}`].filter(Boolean).join(" ") || undefined,
      };
    }
    case "connection": {
      const dst = [str(payload.dst_ip) ?? str(payload.dest_ip) ?? str(payload.remote_ip), str(payload.dst_port) ?? str(payload.dest_port) ?? str(payload.remote_port)]
        .filter(Boolean)
        .join(":");
      return {
        title: dst || "Network connection",
        detail: [str(payload.proto) ?? str(payload.protocol), str(payload.state)].filter(Boolean).join(" · ") || undefined,
      };
    }
    case "file":
      return { title: str(payload.path) ?? "File activity", detail: str(payload.action) };
    case "registry": {
      const value = str(payload.value);
      return {
        title: str(payload.key) ?? "Registry activity",
        detail: [str(payload.action), value && `→ ${value}`].filter(Boolean).join(" ") || undefined,
      };
    }
    case "threat":
    case "alert":
      return {
        title: str(payload.signature) ?? str(payload.rule) ?? "Detection",
        detail: [str(payload.sid) && `SID ${payload.sid}`, str(payload.category)].filter(Boolean).join(" · ") || undefined,
      };
    case "process":
      return { title: str(payload.cmdline) ?? str(payload.name) ?? "Process", detail: str(payload.username) };
    case "debug":
      return { title: str(payload.message) ?? str(payload.text) ?? "Debug output" };
    default:
      return { title: fallbackLine(payload) };
  }
}

function fallbackLine(payload: Payload): string {
  const parts = Object.entries(payload)
    .filter(([, v]) => v !== null && v !== undefined && typeof v !== "object")
    .slice(0, 4)
    .map(([k, v]) => `${k}=${String(v)}`);
  return parts.join("  ") || "Event";
}
