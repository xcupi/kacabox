import type { StatusKind } from "@/components/kb";
import { strings } from "@/content/strings";
import type { ClamavHealth, ConnectorHealth, IntegrationsHealth, KvmHealth, PublicHealth, YaraStats } from "@/lib/api";
import { describeEgressMode } from "@/lib/egress";

const S = strings.system;

/** ok = working, warn = works but needs a look, down = failing, off = turned off on purpose. */
export type HealthState = "ok" | "warn" | "down" | "off";
export type HealthGroup = "sandbox" | "detection" | "intel";

export interface HealthFact {
  label: string;
  value: string;
  mono?: boolean;
}

export interface HealthCheck {
  label: string;
  ok: boolean;
  detail?: string | null;
}

export interface HealthItem {
  id: string;
  name: string;
  role: string;
  group: HealthGroup;
  state: HealthState;
  /** Status text next to the dot ("Operational", "Simulated", …). */
  label: string;
  summary: string;
  facts?: HealthFact[];
  checks?: HealthCheck[];
  /** Raw error text from the probe. */
  detail?: string;
  /** How to change it (environment variables). */
  hint?: string;
}

export const STATE_DOT: Record<HealthState, StatusKind> = {
  ok: "live",
  warn: "warning",
  down: "down",
  off: "idle",
};

interface ConnectorEnv {
  flag: string;
  url: string;
  token: string;
  /** Replaces the default "Check <token>" hint for 4xx answers. */
  authHint?: string;
}

function connector(
  id: string,
  name: string,
  role: string,
  group: HealthGroup,
  h: ConnectorHealth | undefined,
  env: ConnectorEnv,
  offSummary: string = S.connectorOff,
): HealthItem {
  const base = { id, name, role, group };
  if (!h || !h.enabled) {
    return { ...base, state: "off", label: S.stateOff, summary: offSummary, hint: S.enableHint(env.flag, env.url) };
  }
  if (h.ok === undefined) {
    return { ...base, state: "warn", label: S.stateNotConfigured, summary: S.connectorNoUrl, hint: S.urlHint(env.url) };
  }
  const facts: HealthFact[] = h.http_status ? [{ label: S.httpStatus, value: String(h.http_status), mono: true }] : [];
  if (h.ok && h.http_status && h.http_status >= 400) {
    // The backend counts any answer below 500 as reachable; 401/403 usually means a bad token.
    return {
      ...base,
      state: "warn",
      label: S.stateWarn,
      summary: S.connectorAuth(h.http_status),
      hint: env.authHint ?? S.tokenHint(env.token),
      facts,
    };
  }
  if (h.ok) {
    return { ...base, state: "ok", label: S.stateOk, summary: S.connectorOk(h.http_status ?? 200), facts };
  }
  return {
    ...base,
    state: "down",
    label: S.stateDown,
    summary: h.http_status ? S.connectorDownStatus(h.http_status) : S.connectorDown,
    detail: h.error,
    facts,
  };
}

function kvmItem(h: KvmHealth | undefined): HealthItem | null {
  if (!h) return null;
  const simulated = h.dry_run || !h.enabled;
  const checks: HealthCheck[] = [
    { label: S.devKvm, ok: h.dev_kvm_exists },
    { label: S.devKvmAccess, ok: h.dev_kvm_accessible },
    { label: S.libvirtSocket, ok: h.libvirt_socket_accessible },
    { label: S.virsh, ok: !!h.virsh, detail: h.virsh },
    { label: S.qemu, ok: !!h.qemu_x86_64, detail: h.qemu_x86_64 },
    { label: S.ffmpeg, ok: !!h.ffmpeg, detail: h.ffmpeg },
  ];
  const base = {
    id: "kvm",
    name: S.kvm,
    role: S.kvmRole,
    group: "sandbox" as const,
    checks,
    facts: [{ label: S.libvirtUri, value: h.libvirt_uri, mono: true }],
  };
  if (simulated) return { ...base, state: "warn", label: S.stateDryRun, summary: S.kvmSimulated, hint: S.kvmHint };
  if (h.ready_for_live_kvm && !h.ffmpeg) {
    return { ...base, state: "warn", label: S.stateWarn, summary: `${S.kvmReady} ${S.kvmNoFfmpeg}` };
  }
  if (h.ready_for_live_kvm) return { ...base, state: "ok", label: S.stateOk, summary: S.kvmReady };
  return { ...base, state: "down", label: S.stateNotReady, summary: S.kvmNotReady, hint: S.kvmHint };
}

function clamavItem(h: ClamavHealth | undefined): HealthItem | null {
  if (!h) return null;
  const base = { id: "clamav", name: S.clamav, role: S.clamavRole, group: "detection" as const };
  if (!h.enabled) return { ...base, state: "off", label: S.stateOff, summary: S.connectorOff, hint: S.clamavHint };
  if (h.ok) return { ...base, state: "ok", label: S.stateOk, summary: S.clamavOk };
  return { ...base, state: "down", label: S.stateDown, summary: S.connectorDown, detail: h.status, hint: S.clamavHint };
}

/**
 * Number of rule files that failed. With one bad file the backend logs the combined
 * compile error plus one "<file>.yar: …" line per failing file; count the files.
 */
export function yaraFailures(h: YaraStats): number {
  const perFile = h.compile_errors.filter((e) => /^[^:\s]+\.yara?:/i.test(e)).length;
  return perFile || h.compile_errors.length;
}

export function yaraItem(h: YaraStats | undefined, formatTime: (iso: string | null) => string): HealthItem | null {
  if (!h) return null;
  const facts: HealthFact[] = [
    { label: S.engine, value: h.engine, mono: true },
    { label: S.ruleFiles, value: String(h.rule_file_count) },
    { label: S.rulesDir, value: h.rules_dir, mono: true },
    { label: S.lastReload, value: formatTime(h.last_loaded_at) },
  ];
  const base = { id: "yara", name: S.yara, role: S.yaraRole, group: "detection" as const, facts, hint: S.yaraHint };
  if (h.compile_errors.length > 0) {
    return {
      ...base,
      state: "warn",
      label: S.stateWarn,
      summary: S.yaraErrors(yaraFailures(h)),
      detail: h.compile_errors.join("\n"),
    };
  }
  if (h.rule_file_count === 0) return { ...base, state: "warn", label: S.stateWarn, summary: S.yaraNoRules };
  if (h.engine !== "yara-python") return { ...base, state: "warn", label: S.stateWarn, summary: S.yaraFallback };
  return { ...base, state: "ok", label: S.stateOk, summary: S.yaraOk(h.rule_file_count) };
}

/** Items that only need the public GET /health (shown before the live probes return). */
export function publicItems(health: PublicHealth | null, offline: boolean, apiBase: string): HealthItem[] {
  const items: HealthItem[] = [];
  items.push(
    health && !offline
      ? {
          id: "api",
          name: S.api,
          role: S.apiRole,
          group: "sandbox",
          state: health.status === "ok" ? "ok" : "warn",
          label: health.status === "ok" ? S.stateOk : S.stateWarn,
          summary: S.apiOk(health.app || "KacaBox"),
          facts: [
            { label: S.application, value: health.app || "KacaBox" },
            { label: S.endpoint, value: apiBase, mono: true },
          ],
        }
      : {
          id: "api",
          name: S.api,
          role: S.apiRole,
          group: "sandbox",
          state: "down",
          label: S.stateDown,
          summary: S.apiDown,
          facts: [{ label: S.endpoint, value: apiBase, mono: true }],
        },
  );
  if (health) {
    const egress = describeEgressMode(health.network_mode);
    items.push({
      id: "egress",
      name: S.egress,
      role: S.egressRole,
      group: "sandbox",
      state: "ok",
      label: S.stateActive,
      summary: egress.label,
      facts: [{ label: S.egressMode, value: health.network_mode, mono: true }],
      hint: egress.realInternet ? strings.shell.realInternetWarning : egress.description,
    });
    const queued = health.stats.queued_detonations;
    const stuck = queued > 0 && !health.cape_enabled;
    items.push({
      id: "queue",
      name: S.queue,
      role: S.queueRole,
      group: "sandbox",
      state: stuck ? "warn" : "ok",
      label: stuck ? S.stateWarn : S.stateOk,
      summary: queued === 0 ? S.queueEmpty : S.queueWaiting(queued),
      facts: [
        { label: S.queued, value: String(queued) },
        { label: S.samples, value: String(health.stats.total_samples) },
        { label: S.malicious, value: String(health.stats.malicious_samples) },
      ],
      hint: stuck ? S.queueStuck : undefined,
    });
  }
  return items;
}

/** Items from the live probes of GET /api/v1/integrations/health. */
export function probeItems(h: IntegrationsHealth, formatTime: (iso: string | null) => string): HealthItem[] {
  return [
    kvmItem(h.kvm),
    connector(
      "cape",
      S.cape,
      S.capeRole,
      "sandbox",
      h.cape,
      {
        flag: "CAPE_ENABLED",
        url: "CAPE_API_URL",
        token: "CAPE_API_TOKEN",
      },
      S.capeOff,
    ),
    yaraItem(h.yara, formatTime),
    clamavItem(h.clamav),
    connector("opencti", S.opencti, S.openctiRole, "intel", h.opencti, {
      flag: "OPENCTI_ENABLED",
      url: "OPENCTI_URL",
      token: "OPENCTI_TOKEN",
    }),
    connector("misp", S.misp, S.mispRole, "intel", h.misp, {
      flag: "MISP_ENABLED",
      url: "MISP_URL",
      token: "MISP_API_KEY",
    }),
    connector("elk", S.elk, S.elkRole, "intel", h.elk, {
      flag: "ELK_ENABLED",
      url: "ELK_URL",
      token: "ELK_API_KEY",
      // The probe sends only ELK_API_KEY, while pushes can also use ELK_USERNAME/ELK_PASSWORD.
      authHint: S.elkAuthHint,
    }),
  ].filter((x): x is HealthItem => x !== null);
}

/** Placeholders shown while the probes run (same order as probeItems). */
export const PROBE_SLOTS: Array<{ id: string; name: string; role: string; group: HealthGroup }> = [
  { id: "kvm", name: S.kvm, role: S.kvmRole, group: "sandbox" },
  { id: "cape", name: S.cape, role: S.capeRole, group: "sandbox" },
  { id: "yara", name: S.yara, role: S.yaraRole, group: "detection" },
  { id: "clamav", name: S.clamav, role: S.clamavRole, group: "detection" },
  { id: "opencti", name: S.opencti, role: S.openctiRole, group: "intel" },
  { id: "misp", name: S.misp, role: S.mispRole, group: "intel" },
  { id: "elk", name: S.elk, role: S.elkRole, group: "intel" },
];

export function tally(items: HealthItem[]): Record<HealthState, number> {
  const out: Record<HealthState, number> = { ok: 0, warn: 0, down: 0, off: 0 };
  for (const i of items) out[i.state] += 1;
  return out;
}
