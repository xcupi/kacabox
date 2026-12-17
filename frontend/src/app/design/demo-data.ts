/**
 * Static demo data for the style guide only (based on the repository's own
 * detonation simulator, infra/scripts/simulate_live_detonation.py).
 * Nothing here is fetched from the API.
 */

/** Fixed "now" so relative times render identically on every visit. */
export const DEMO_NOW = new Date("2026-12-16T09:40:00Z");

export const demoSample = {
  filename: "Q4_Invoice_Bundle.zip",
  fileType: "ZIP Archive",
  sizeBytes: 428,
  entropy: 6.09921,
  verdict: "malicious",
  score: 70,
  sha256: "b83d9f160d1c4e2c84ef26f0cad12e76cac82c54ba6f1a021d43b93b81c74c93",
  sha1: "a62857d17b97faa9b1a100d479ff850a866a2fb6",
  md5: "525b6c7fa0f796f039d74d51b81b9ec7",
  firstSeen: "2026-12-16T09:35:38Z",
  child: { filename: "invoice_loader.ps1", verdict: "malicious", score: 70 },
} as const;

export interface DemoRow {
  verdict: string;
  score: number;
  filename: string;
  sha256: string;
  fileType: string;
  tags: string[];
  lastAnalyzed: string;
}

export const demoRows: DemoRow[] = [
  {
    verdict: "malicious",
    score: 70,
    filename: "Q4_Invoice_Bundle.zip",
    sha256: "b83d9f160d1c4e2c84ef26f0cad12e76cac82c54ba6f1a021d43b93b81c74c93",
    fileType: "ZIP Archive",
    tags: ["archive"],
    lastAnalyzed: "2026-12-16T09:35:38Z",
  },
  {
    verdict: "malicious",
    score: 70,
    filename: "invoice_loader.ps1",
    sha256: "0a77da85f3ae85b1b579522c546887ed6c50ca4800bd12b8fde31726aca586f5",
    fileType: "Script (PS1)",
    tags: ["T1059.001", "T1071", "T1547.001", "script"],
    lastAnalyzed: "2026-12-16T09:35:38Z",
  },
  {
    verdict: "suspicious",
    score: 35,
    filename: "fake_extension.zip",
    sha256: "886eee7e084fbea8728573584609fb556c28a8d85d53a29c9797398c99bcd25b",
    fileType: "ZIP Archive",
    tags: ["T1071", "T1497", "archive"],
    lastAnalyzed: "2026-12-16T08:06:00Z",
  },
  {
    verdict: "clean",
    score: 0,
    filename: "manifest.json",
    sha256: "ebad2040cff584d6dd219e660baea9b06dc5e7505c0943012a6a1e0e7c0dc7a4",
    fileType: "ASCII Text / Script",
    tags: ["script"],
    lastAnalyzed: "2026-12-15T14:21:00Z",
  },
];

export type DemoEventKind = "dns" | "http" | "file" | "registry" | "threat";

export interface DemoEvent {
  id: string;
  kind: DemoEventKind;
  timeshiftMs: number;
  pid: number;
  process: string;
  severity: string;
  payload: Record<string, string | number | boolean>;
}

export const demoEvents: DemoEvent[] = [
  {
    id: "e1",
    kind: "dns",
    timeshiftMs: 2800,
    pid: 4120,
    process: "powershell.exe",
    severity: "info",
    payload: { domain: "c2-stage2.kacabox-demo.xyz", rrtype: "A" },
  },
  {
    id: "e2",
    kind: "http",
    timeshiftMs: 3400,
    pid: 4120,
    process: "powershell.exe",
    severity: "malicious",
    payload: {
      method: "GET",
      host: "c2-stage2.kacabox-demo.xyz",
      url: "https://c2-stage2.kacabox-demo.xyz/payload.bin",
      status: 200,
      decrypted_tls: true,
    },
  },
  {
    id: "e3",
    kind: "file",
    timeshiftMs: 4100,
    pid: 4120,
    process: "powershell.exe",
    severity: "suspicious",
    payload: { action: "write", path: "C:\\Users\\Analyst\\AppData\\Local\\Temp\\svchost_upd.exe" },
  },
  {
    id: "e4",
    kind: "registry",
    timeshiftMs: 4600,
    pid: 4120,
    process: "powershell.exe",
    severity: "malicious",
    payload: {
      action: "set_value",
      key: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
      value: "C:\\Users\\Analyst\\AppData\\Local\\Temp\\svchost_upd.exe",
    },
  },
  {
    id: "e5",
    kind: "threat",
    timeshiftMs: 5100,
    pid: 4120,
    process: "powershell.exe",
    severity: "malicious",
    payload: { signature: "ET MALWARE PowerShell Stage2 C2 Download", sid: 2099001 },
  },
];

export const demoIocs = [
  "https://c2-stage2.kacabox-demo.xyz/payload.bin",
  "c2-stage2.kacabox-demo.xyz",
  "203.0.113.47",
  "billing@kacabox-demo.xyz",
  "0a77da85f3ae85b1b579522c546887ed6c50ca4800bd12b8fde31726aca586f5",
];
