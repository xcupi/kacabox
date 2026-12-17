import type { LiveEvent, TelemetryKind } from "./types";

type Payload = Record<string, unknown>;

const str = (value: unknown): string | undefined => {
  if (value === null || value === undefined || value === "") return undefined;
  if (typeof value === "object") return undefined;
  return String(value);
};

/** Offset from detonation start as a fixed-width clock: 3400 -> "+00:03.4", 3_725_000 -> "+1:02:05". */
export function formatClock(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  const total = Math.max(0, ms);
  const h = Math.floor(total / 3_600_000);
  const m = Math.floor((total % 3_600_000) / 60_000);
  const s = Math.floor((total % 60_000) / 1000);
  const tenth = Math.floor((total % 1000) / 100);
  if (h > 0) return `+${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  return `+${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${tenth}`;
}

/** Countdown: 161 -> "02:41", 3725 -> "1:02:05". */
export function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
  return `${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
}

/** 30 -> "30 s", 60 -> "1 min", 300 -> "5 min". */
export function formatExtend(seconds: number): string {
  return seconds < 60 ? `${seconds} s` : `${Math.round(seconds / 60)} min`;
}

function joinHostPort(host: unknown, port: unknown): string | undefined {
  const h = str(host);
  const p = str(port);
  if (!h) return undefined;
  if (!p || p === "0") return h;
  return h.includes(":") && !h.startsWith("[") ? `[${h}]:${p}` : `${h}:${p}`;
}

function answersText(value: unknown): string | undefined {
  if (!Array.isArray(value)) return str(value);
  const parts = value
    .map((a) => (a && typeof a === "object" ? (str((a as Payload).data) ?? str((a as Payload).value)) : str(a)))
    .filter(Boolean);
  return parts.length ? parts.join(", ") : undefined;
}

export interface Column {
  key: string;
  label: string;
  /** Monospace value (paths, URLs, hosts). */
  mono?: boolean;
  /** Tailwind width/flex hints for the cell. */
  className?: string;
  get: (payload: Payload, ev: LiveEvent) => string | undefined;
}

/** Event-specific columns per telemetry tab (Time, severity and process are shared). */
export const COLUMNS: Record<TelemetryKind, Column[]> = {
  detections: [
    {
      key: "title",
      label: "Detection",
      className: "min-w-56",
      get: (p, ev) =>
        str(p.signature) ??
        str(p.title) ??
        str(p.rule) ??
        str(p.name) ??
        (ev.event_type === "threat" ? "Network threat" : "Detection"),
    },
    {
      key: "detail",
      label: "Details",
      className: "min-w-48",
      get: (p) =>
        [
          str(p.category),
          str(p.sid) && `SID ${str(p.sid)}`,
          joinHostPort(p.dst_ip ?? p.dstip ?? p.dest_ip, p.dst_port ?? p.dstport ?? p.dest_port) &&
            `→ ${joinHostPort(p.dst_ip ?? p.dstip ?? p.dest_ip, p.dst_port ?? p.dstport ?? p.dest_port)}`,
          str(p.description),
          str(p.source) && `via ${str(p.source)}`,
        ]
          .filter(Boolean)
          .join(" · ") || undefined,
    },
  ],
  http: [
    { key: "method", label: "Method", mono: true, className: "w-16", get: (p) => str(p.method) ?? "GET" },
    {
      key: "url",
      label: "URL",
      mono: true,
      className: "min-w-64",
      get: (p) => str(p.url) ?? ([str(p.host), str(p.path)].filter(Boolean).join("") || undefined),
    },
    { key: "status", label: "Status", mono: true, className: "w-14", get: (p) => str(p.status) ?? str(p.status_code) },
    {
      key: "detail",
      label: "Details",
      className: "min-w-32",
      get: (p) =>
        [p.decrypted_tls === true ? "TLS decrypted" : undefined, str(p.user_agent)].filter(Boolean).join(" · ") ||
        undefined,
    },
  ],
  connections: [
    {
      key: "proto",
      label: "Protocol",
      className: "w-20",
      get: (p) => (str(p.proto) ?? str(p.protocol))?.toUpperCase(),
    },
    {
      key: "dst",
      label: "Destination",
      mono: true,
      className: "min-w-44",
      get: (p) =>
        joinHostPort(
          p.dst_ip ?? p.dst ?? p.dest_ip ?? p.remote_ip,
          p.dst_port ?? p.dport ?? p.dest_port ?? p.remote_port,
        ),
    },
    {
      key: "detail",
      label: "Details",
      className: "min-w-48",
      get: (p) =>
        [
          str(p.sni) && `SNI ${str(p.sni)}`,
          str(p.ja3) && `JA3 ${str(p.ja3)}`,
          joinHostPort(p.src_ip ?? p.src, p.src_port ?? p.sport) &&
            `from ${joinHostPort(p.src_ip ?? p.src, p.src_port ?? p.sport)}`,
          str(p.state),
        ]
          .filter(Boolean)
          .join(" · ") || undefined,
    },
  ],
  dns: [
    {
      key: "domain",
      label: "Query",
      mono: true,
      className: "min-w-52",
      get: (p) => str(p.domain) ?? str(p.query) ?? str(p.rrname),
    },
    { key: "type", label: "Type", mono: true, className: "w-16", get: (p) => str(p.rrtype) ?? str(p.type) },
    {
      key: "answers",
      label: "Answers",
      mono: true,
      className: "min-w-40",
      get: (p) => answersText(p.answers) ?? str(p.answer),
    },
  ],
  files: [
    { key: "action", label: "Action", className: "w-24", get: (p) => str(p.action) },
    {
      key: "path",
      label: "Path",
      mono: true,
      className: "min-w-72",
      get: (p) => str(p.path) ?? str(p.name) ?? str(p.filename),
    },
    {
      key: "detail",
      label: "Details",
      className: "min-w-32",
      get: (p) =>
        [str(p.type), str(p.size) && `${str(p.size)} bytes`, str(p.sha256) && `SHA-256 ${str(p.sha256)?.slice(0, 16)}…`]
          .filter(Boolean)
          .join(" · ") || undefined,
    },
  ],
  registry: [
    { key: "action", label: "Action", className: "w-24", get: (p) => str(p.action) },
    { key: "key", label: "Key", mono: true, className: "min-w-72", get: (p) => str(p.key) ?? str(p.path) },
    { key: "value", label: "Value", mono: true, className: "min-w-40", get: (p) => str(p.value) ?? str(p.data) },
  ],
  debug: [
    {
      key: "message",
      label: "Message",
      mono: true,
      className: "min-w-80",
      get: (p) => str(p.message) ?? str(p.text) ?? str(p.line) ?? str(p.output) ?? fallbackLine(p),
    },
  ],
};

function fallbackLine(payload: Payload): string | undefined {
  const parts = Object.entries(payload)
    .filter(([, v]) => v !== null && v !== undefined && typeof v !== "object")
    .slice(0, 4)
    .map(([k, v]) => `${k}=${String(v)}`);
  return parts.join("  ") || undefined;
}

export function processLabel(ev: LiveEvent): string | undefined {
  if (!ev.process_name && (ev.pid === null || ev.pid === undefined)) return undefined;
  if (!ev.process_name) return `PID ${ev.pid}`;
  return ev.pid !== null && ev.pid !== undefined ? `${ev.process_name} (${ev.pid})` : ev.process_name;
}

/** Lower-case text of everything visible in a row, for the client-side filter. */
export function rowSearchText(kind: TelemetryKind, ev: LiveEvent): string {
  const cells = COLUMNS[kind].map((c) => c.get(ev.payload ?? {}, ev) ?? "");
  return [processLabel(ev) ?? "", ev.severity, ...cells].join(" ").toLowerCase();
}
