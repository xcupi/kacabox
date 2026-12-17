/**
 * Stage 2 detonation options, mirroring DetonationRequest
 * (POST /api/v1/submissions/samples/{sha256}/detonate) in backend/app/schemas/sample.py.
 * Option values must stay in sync with the backend's regex patterns.
 */

export interface Option {
  value: string;
  label: string;
}

export const OS_OPTIONS: Option[] = [
  { value: "win10_x64", label: "Windows 10 64-bit (Enterprise Eval)" },
  { value: "win11_x64", label: "Windows 11 64-bit (Enterprise Eval)" },
  { value: "ubuntu24_x64", label: "Ubuntu 24.04 64-bit" },
];

export const NETWORK_OPTIONS: Array<Option & { realInternet: boolean }> = [
  { value: "inetsim", label: "Simulated network (INetSim)", realInternet: false },
  { value: "tor", label: "Route via Tor", realInternet: true },
  { value: "wireguard_vpn", label: "Controlled internet (WireGuard kill-switch)", realInternet: true },
];

export const START_OPTIONS: Option[] = [
  { value: "temp", label: "Temp directory (%TEMP%)" },
  { value: "desktop", label: "Desktop" },
  { value: "appdata", label: "AppData (%APPDATA%)" },
];

export const LOCALE_OPTIONS: Option[] = [
  { value: "en-US", label: "United States (en-US)" },
  { value: "id-ID", label: "Indonesia (id-ID)" },
  { value: "ru-RU", label: "Russia (ru-RU)" },
  { value: "zh-CN", label: "China (zh-CN)" },
  { value: "ja-JP", label: "Japan (ja-JP)" },
  { value: "de-DE", label: "Germany (de-DE)" },
];

export const ACTION_OPTIONS: Option[] = [
  { value: "default", label: "Default analysis" },
  { value: "heavy_anti_evasion", label: "Heavy anti-evasion" },
  { value: "random_desktop_files", label: "Random desktop files" },
  { value: "simulate_human", label: "Simulate human interaction" },
];

export const DURATION_MIN = 30;
export const DURATION_MAX = 360;
export const DURATION_STEP = 30;

export type ExecutionMode = "interactive" | "batch";

export interface DetonationForm {
  execution_mode: ExecutionMode;
  os_profile: string;
  network_mode: string;
  duration_sec: number;
  action_script: string;
  auto_confirm_uac: boolean;
  elevate_privileges: boolean;
  change_extension_to_valid: boolean;
  start_directory: string;
  os_locale: string;
  enable_script_logging: boolean;
  enable_ssl_mitm: boolean;
  capture_memory_dump: boolean;
  record_video_mp4: boolean;
  /** Advanced overrides; empty strings are left out of the request. */
  custom_filename: string;
  custom_cmdline: string;
  document_password: string;
  /** Value of a datetime-local input, read as UTC ("YYYY-MM-DDTHH:MM[:SS]"). */
  custom_utc_datetime: string;
}

/** Same defaults as the previous dashboard (and the backend). */
export const DETONATION_DEFAULTS: DetonationForm = {
  execution_mode: "interactive",
  os_profile: "win10_x64",
  network_mode: "inetsim",
  duration_sec: 180,
  action_script: "default",
  auto_confirm_uac: true,
  elevate_privileges: false,
  change_extension_to_valid: true,
  start_directory: "temp",
  os_locale: "en-US",
  enable_script_logging: true,
  enable_ssl_mitm: true,
  capture_memory_dump: false,
  record_video_mp4: true,
  custom_filename: "",
  custom_cmdline: "",
  document_password: "",
  custom_utc_datetime: "",
};

export const ADVANCED_KEYS = ["custom_filename", "custom_cmdline", "document_password", "custom_utc_datetime"] as const;
export type AdvancedKey = (typeof ADVANCED_KEYS)[number];

/** "2026-12-17T08:30" (datetime-local, read as UTC) -> "2026-12-17T08:30:00Z". */
export function toUtcIso(value: string): string | null {
  const v = value.trim();
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(:\d{2})?/.exec(v);
  if (!m) return null;
  const iso = `${m[1]}T${m[2]}${m[3] ?? ":00"}Z`;
  return Number.isNaN(Date.parse(iso)) ? null : iso;
}

export interface FieldProblem {
  field: AdvancedKey;
  message: string;
}

/** Client-side checks for the free-text overrides (the backend accepts any string). */
export function validateAdvanced(form: DetonationForm): FieldProblem[] {
  const problems: FieldProblem[] = [];
  const name = form.custom_filename.trim();
  if (name) {
    if (/[\\/]/.test(name)) problems.push({ field: "custom_filename", message: "Use a file name, not a path." });
    else if (/[\u0000-\u001f<>:"|?*]/.test(name))
      problems.push({ field: "custom_filename", message: 'Remove characters Windows does not allow: < > : " | ? *' });
    else if (name.length > 200) problems.push({ field: "custom_filename", message: "Keep it under 200 characters." });
  }
  if (form.custom_cmdline.length > 1000)
    problems.push({ field: "custom_cmdline", message: "Keep it under 1,000 characters." });
  if (form.document_password.length > 128)
    problems.push({ field: "document_password", message: "Keep it under 128 characters." });
  if (form.custom_utc_datetime.trim() && !toUtcIso(form.custom_utc_datetime))
    problems.push({ field: "custom_utc_datetime", message: "Enter a valid date and time." });
  return problems;
}

/**
 * Request body for the detonate endpoint. With no overrides filled in it is
 * exactly what the previous dashboard sent (13 options + record_video_mp4).
 */
export function buildDetonationPayload(form: DetonationForm): Record<string, unknown> {
  const body: Record<string, unknown> = {
    execution_mode: form.execution_mode,
    os_profile: form.os_profile,
    network_mode: form.network_mode,
    duration_sec: form.duration_sec,
    action_script: form.action_script,
    auto_confirm_uac: form.auto_confirm_uac,
    elevate_privileges: form.elevate_privileges,
    change_extension_to_valid: form.change_extension_to_valid,
    start_directory: form.start_directory,
    os_locale: form.os_locale,
    enable_script_logging: form.enable_script_logging,
    enable_ssl_mitm: form.enable_ssl_mitm,
    capture_memory_dump: form.capture_memory_dump,
    record_video_mp4: form.record_video_mp4,
  };
  const filename = form.custom_filename.trim();
  const cmdline = form.custom_cmdline.trim();
  const utc = form.custom_utc_datetime.trim() ? toUtcIso(form.custom_utc_datetime) : null;
  if (filename) body.custom_filename = filename;
  if (cmdline) body.custom_cmdline = cmdline;
  if (form.document_password) body.document_password = form.document_password;
  if (utc) body.custom_utc_datetime = utc;
  return body;
}

export function optionLabel(options: ReadonlyArray<Option>, value: unknown): string {
  const v = typeof value === "string" ? value : String(value ?? "");
  return options.find((o) => o.value === v)?.label ?? (v || "—");
}

export function isRealInternet(network: string | null | undefined): boolean {
  return NETWORK_OPTIONS.some((n) => n.value === network && n.realInternet);
}
