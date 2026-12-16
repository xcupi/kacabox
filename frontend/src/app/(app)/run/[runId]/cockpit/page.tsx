"use client";

import { useEffect, useMemo, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { API_BASE, apiFetch, getStoredToken, verdictBadgeClass } from "@/lib/api";
import { recordRecentRun } from "@/lib/recent";
import { useSession } from "@/lib/session";
import VncViewer from "@/components/VncViewer";

interface LiveEvent {
  id: string;
  event_type: string;
  timeshift_ms: number;
  pid?: number | null;
  ppid?: number | null;
  process_name?: string | null;
  severity: string;
  is_important: boolean;
  payload: Record<string, unknown>;
}

interface ProcessNode {
  pid: number;
  ppid?: number | null;
  name: string;
  cmdline: string;
  username: string;
  integrity_level: string;
  start_ms: number;
  exit_ms?: number | null;
  severity: string;
  threat_score: number;
  badges: string[];
  counts: { files: number; registry: number; network: number };
  is_important: boolean;
}

interface CockpitSnapshot {
  run: {
    id: string;
    stage: string;
    execution_mode: string;
    os_profile: string;
    network_mode: string;
    duration_sec: number;
    vnc_port?: number | null;
    video_uri?: string | null;
    status: string;
    expires_at?: string | null;
  };
  sample_sha256: string;
  sample_filename: string;
  verdict: string;
  threat_score: number;
  malware_family?: string | null;
  tags: string[];
  vnc_ws_path?: string | null;
  telemetry_ws_path: string;
  only_important: boolean;
  metrics: Array<{ timeshift_ms: number; cpu_percent: number; ram_percent: number }>;
  processes: ProcessNode[];
  http_requests: LiveEvent[];
  connections: LiveEvent[];
  dns_requests: LiveEvent[];
  network_threats: LiveEvent[];
  files_modified: LiveEvent[];
  registry_events: LiveEvent[];
  debug_output: LiveEvent[];
  alerts: LiveEvent[];
}

type BottomTab = "http" | "connections" | "dns" | "threats" | "files" | "registry" | "debug";

export default function LiveCockpitPage() {
  const params = useParams<{ runId: string }>();
  const runId = params.runId;

  const [snap, setSnap] = useState<CockpitSnapshot | null>(null);
  const [onlyImportant, setOnlyImportant] = useState(true);
  const [bottomTab, setBottomTab] = useState<BottomTab>("http");
  const [procFilter, setProcFilter] = useState("");
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [filterBySelectedPid, setFilterBySelectedPid] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const { canAnalyze } = useSession();

  async function loadSnapshot(filterImportant = onlyImportant) {
    try {
      const res = await apiFetch<CockpitSnapshot>(
        `/api/v1/runs/${runId}/cockpit?only_important=${filterImportant ? "true" : "false"}`
      );
      setSnap(res);
      recordRecentRun({ runId: String(runId), sha256: res.sample_sha256, filename: res.sample_filename, status: res.run.status });
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Gagal memuat cockpit");
    }
  }

  useEffect(() => {
    if (!runId) return;
    loadSnapshot(onlyImportant);

    const token = getStoredToken();
    if (!token) return;

    let cancelled = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let refreshTimer: ReturnType<typeof setTimeout> | null = null;
    let retryDelay = 1500;

    const scheduleRefresh = () => {
      if (refreshTimer) return;
      refreshTimer = setTimeout(() => {
        refreshTimer = null;
        if (!cancelled) loadSnapshot(onlyImportant);
      }, 250);
    };

    const connectWs = () => {
      if (cancelled) return;
      const wsBase = API_BASE.replace(/^http/, "ws");
      ws = new WebSocket(`${wsBase}/api/v1/runs/${runId}/ws/telemetry?token=${encodeURIComponent(token)}`);
      ws.onopen = () => {
        setWsConnected(true);
        retryDelay = 1500;
      };
      ws.onclose = () => {
        setWsConnected(false);
        if (!cancelled) {
          reconnectTimer = setTimeout(connectWs, retryDelay);
          retryDelay = Math.min(10000, retryDelay * 2);
        }
      };
      ws.onmessage = () => {
        scheduleRefresh();
      };
    };

    connectWs();
    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (refreshTimer) clearTimeout(refreshTimer);
      ws?.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId, onlyImportant]);

  async function downloadBundleZip() {
    try {
      const token = getStoredToken();
      const resp = await fetch(`${API_BASE}/api/v1/runs/${runId}/export/bundle`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!resp.ok) throw new Error(`${resp.status}: Gagal mengunduh bundle ZIP`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `kacabox_run_${runId.slice(0, 12)}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setToast("Export Data Bundle ZIP berhasil diunduh.");
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Gagal mengunduh bundle");
    }
  }

  async function sessionAction(action: "extend" | "reboot" | "stop") {
    try {
      const body = action === "extend" ? JSON.stringify({ extra_seconds: 60 }) : undefined;
      await apiFetch(`/api/v1/runs/${runId}/${action}`, { method: "POST", body });
      setToast(
        action === "extend"
          ? "Timer diperpanjang +60 detik."
          : action === "reboot"
          ? "Sinyal reboot VM dikirim."
          : "Sesi dihentikan & difinalisasi."
      );
      loadSnapshot(onlyImportant);
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Aksi gagal");
    }
  }

  const filteredProcesses = useMemo(() => {
    if (!snap) return [];
    const q = procFilter.trim().toLowerCase();
    if (!q) return snap.processes;
    return snap.processes.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        p.cmdline.toLowerCase().includes(q)
    );
  }, [snap, procFilter]);

  const selectedProcess = useMemo(
    () => snap?.processes.find((p) => p.pid === selectedPid) || null,
    [snap, selectedPid]
  );

  // SVG Sparkline helper for CPU & RAM
  const cpuPoints = useMemo(() => {
    const pts = snap?.metrics || [];
    if (pts.length < 2) return "0,34 220,34";
    return pts
      .map((m, i) => `${(i / (pts.length - 1)) * 220},${36 - Math.min(100, m.cpu_percent) * 0.34}`)
      .join(" ");
  }, [snap]);

  const ramPoints = useMemo(() => {
    const pts = snap?.metrics || [];
    if (pts.length < 2) return "0,34 220,34";
    return pts
      .map((m, i) => `${(i / (pts.length - 1)) * 220},${36 - Math.min(100, m.ram_percent) * 0.34}`)
      .join(" ");
  }, [snap]);

  if (!snap) {
    return <div className="text-sm text-slate-400">Menghubungkan ke KacaBox Live SOC Cockpit...</div>;
  }

  const rawActiveRows: LiveEvent[] =
    bottomTab === "http"
      ? snap.http_requests
      : bottomTab === "connections"
      ? snap.connections
      : bottomTab === "dns"
      ? snap.dns_requests
      : bottomTab === "threats"
      ? snap.network_threats
      : bottomTab === "files"
      ? snap.files_modified
      : bottomTab === "registry"
      ? snap.registry_events
      : snap.debug_output;

  const activeRows: LiveEvent[] =
    filterBySelectedPid && selectedPid !== null
      ? rawActiveRows.filter((ev) => ev.pid === selectedPid)
      : rawActiveRows;

  const latestMetric = snap.metrics[snap.metrics.length - 1];
  const latestAlert = snap.alerts[snap.alerts.length - 1];

  return (
    <div className="space-y-3">
      {/* Top Interactive Session Bar */}
      <div className="rounded-xl border border-slate-800 bg-[#11192e] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <Link href={`/sample/${snap.sample_sha256}`} className="text-cyan-300 hover:underline font-medium">
            ← Unified Overview
          </Link>
          <span className="text-slate-500">|</span>
          <span className="font-semibold text-white">{snap.sample_filename}</span>
          <span className="px-2 py-0.5 rounded-sm bg-slate-800 border border-slate-700 text-cyan-300 uppercase text-[10px]">
            {snap.run.os_profile} · {snap.run.network_mode}
          </span>
          <span
            className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
              wsConnected
                ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                : "bg-slate-800 text-slate-400 border border-slate-700"
            }`}
          >
            {wsConnected ? "● LIVE WS" : "○ OFFLINE / REPLAY"}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-mono text-slate-300 bg-slate-900 border border-slate-700 px-2.5 py-1 rounded-sm">
            Duration: {snap.run.duration_sec}s · Status: {snap.run.status.toUpperCase()}
          </span>
          {canAnalyze && (
            <>
              <button
                onClick={() => sessionAction("extend")}
                className="rounded-sm bg-slate-800 hover:bg-slate-700 border border-slate-700 px-2.5 py-1 text-cyan-300"
              >
                +60s Extend
              </button>
              <button
                onClick={() => sessionAction("reboot")}
                className="rounded-sm bg-slate-800 hover:bg-slate-700 border border-slate-700 px-2.5 py-1 text-amber-300"
              >
                Reboot VM
              </button>
            </>
          )}
          <button
            onClick={downloadBundleZip}
            className="rounded-sm bg-slate-800 hover:bg-slate-700 border border-slate-700 px-2.5 py-1 text-emerald-300"
          >
            Export Bundle ZIP
          </button>
          {canAnalyze && (
            <button
              onClick={() => sessionAction("stop")}
              className="rounded-sm bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 px-2.5 py-1 text-rose-300 font-semibold"
            >
              Stop &amp; Finalize
            </button>
          )}
        </div>
      </div>

      {toast && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200 flex justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)}>✕</button>
        </div>
      )}

      {/* 4-Pane ANY.RUN-Style SOC Cockpit Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* LEFT 8 COLS: Top VM Viewport + Bottom Live Telemetry Drawer */}
        <div className="lg:col-span-8 space-y-3">
          {/* Pane 1: Live Interactive VM Viewport (@novnc/novnc / MP4 Replay) */}
          <VncViewer
            vncWsPath={snap.vnc_ws_path}
            vncPort={snap.run.vnc_port}
            executionMode={snap.run.execution_mode}
            videoUrl={snap.run.video_uri ? `${API_BASE}/api/v1/runs/${runId}/artifacts/video` : null}
            onCaptureScreenshot={!canAnalyze ? undefined : async () => {
              try {
                await apiFetch(`/api/v1/runs/${runId}/screenshot`, { method: "POST" });
                setToast("Screenshot berhasil diambil.");
                loadSnapshot(onlyImportant);
              } catch (err) {
                setToast(err instanceof Error ? err.message : "Gagal ambil screenshot");
              }
            }}
          />

          {/* Pane 2: Bottom Multi-Mode Live Telemetry Drawer */}
          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
              <div className="flex flex-wrap gap-1.5 text-xs">
                {(
                  [
                    ["http", `HTTP (${snap.http_requests.length})`],
                    ["connections", `Connections (${snap.connections.length})`],
                    ["dns", `DNS (${snap.dns_requests.length})`],
                    ["threats", `Threats (${snap.network_threats.length})`],
                    ["files", `Files (${snap.files_modified.length})`],
                    ["registry", `Registry (${snap.registry_events.length})`],
                    ["debug", `Debug (${snap.debug_output.length})`],
                  ] as [BottomTab, string][]
                ).map(([k, label]) => (
                  <button
                    key={k}
                    onClick={() => setBottomTab(k)}
                    className={`px-2.5 py-1 rounded text-[11px] font-medium transition ${
                      bottomTab === k
                        ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-3">
                {selectedPid !== null && (
                  <label className="flex items-center gap-1.5 text-[11px] text-cyan-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={filterBySelectedPid}
                      onChange={(e) => setFilterBySelectedPid(e.target.checked)}
                    />
                    PID [{selectedPid}] only
                  </label>
                )}
                <label htmlFor="cockpit-only-important" className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
                  <input
                    id="cockpit-only-important"
                    name="only_important"
                    type="checkbox"
                    checked={onlyImportant}
                    onChange={(e) => setOnlyImportant(e.target.checked)}
                  />
                  Only important
                </label>
              </div>
            </div>

            <div className="mt-2 max-h-56 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="text-[10px] uppercase text-slate-400 border-b border-slate-800">
                    <th className="py-1.5 pr-2">Time</th>
                    <th className="py-1.5 pr-2">PID / Process</th>
                    <th className="py-1.5 pr-2">Severity</th>
                    <th className="py-1.5">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                  {activeRows.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-slate-500 font-sans">
                        Belum ada event pada tab ini (atau terfilter oleh &quot;Only important&quot;).
                      </td>
                    </tr>
                  ) : (
                    activeRows.map((ev) => (
                      <tr key={ev.id} className="hover:bg-slate-800/40">
                        <td className="py-1.5 pr-2 text-slate-400 whitespace-nowrap">+{ev.timeshift_ms}ms</td>
                        <td className="py-1.5 pr-2 text-cyan-300 whitespace-nowrap">
                          {ev.pid ? `[${ev.pid}] ` : ""}
                          {ev.process_name || "-"}
                        </td>
                        <td className="py-1.5 pr-2">
                          <span className={`px-1.5 py-0.5 rounded-sm border text-[10px] uppercase ${verdictBadgeClass(ev.severity)}`}>
                            {ev.severity}
                          </span>
                        </td>
                        <td className="py-1.5 text-slate-200 truncate max-w-md">{JSON.stringify(ev.payload)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* RIGHT 4 COLS: Verdict + Live CPU/RAM Sparkline + Live Process Tree */}
        <div className="lg:col-span-4 rounded-xl border border-slate-800 bg-[#11192e] flex flex-col overflow-hidden">
          <div className={`px-4 py-2.5 border-b border-slate-800 flex items-center justify-between ${verdictBadgeClass(snap.verdict)}`}>
            <span className="text-xs font-bold uppercase">{snap.verdict} activity</span>
            <span className="text-xs font-mono font-bold">{snap.threat_score}/100</span>
          </div>

          {/* Live CPU & RAM Sparkline */}
          <div className="px-4 py-2.5 border-b border-slate-800 bg-slate-950/40">
            <div className="flex justify-between text-[10px] text-slate-400 mb-1">
              <span>Live Guest Resources</span>
              <span className="font-mono">
                <span className="text-cyan-400">CPU {latestMetric ? `${latestMetric.cpu_percent}%` : "-"}</span> ·{" "}
                <span className="text-amber-400">RAM {latestMetric ? `${latestMetric.ram_percent}%` : "-"}</span>
              </span>
            </div>
            <svg viewBox="0 0 220 38" className="w-full h-10 bg-slate-950/70 rounded-sm border border-slate-800">
              <polyline fill="none" stroke="#22d3ee" strokeWidth="1.5" points={cpuPoints} />
              <polyline fill="none" stroke="#f59e0b" strokeWidth="1.5" points={ramPoints} />
            </svg>
          </div>

          {/* Process Tree Search */}
          <div className="p-3 border-b border-slate-800">
            <input
              id="cockpit-process-filter"
              name="process_filter"
              aria-label="Filter processes by PID, name, or command line"
              type="text"
              value={procFilter}
              onChange={(e) => setProcFilter(e.target.value)}
              placeholder="Filter process by PID, name, or cmdline..."
              className="w-full rounded-sm border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white focus:border-cyan-400 focus:outline-hidden"
            />
          </div>

          {/* Hierarchical Process Tree */}
          <div className="flex-1 overflow-y-auto p-3 space-y-2 max-h-[430px]">
            {filteredProcesses.length === 0 ? (
              <p className="text-xs text-slate-500 text-center py-8">Menunggu proses dari Guest VM...</p>
            ) : (
              filteredProcesses.map((proc) => (
                <button
                  key={proc.pid}
                  type="button"
                  onClick={() => setSelectedPid(proc.pid)}
                  className={`w-full text-left rounded-lg border p-2.5 transition ${
                    selectedPid === proc.pid
                      ? "border-cyan-400 bg-cyan-500/10"
                      : "border-slate-800 bg-slate-900/70 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 truncate">
                      <span className="font-mono text-[10px] text-slate-400">[{proc.pid}]</span>
                      <span className="text-xs font-semibold text-white truncate">{proc.name}</span>
                      {proc.badges.map((b) => (
                        <span
                          key={b}
                          className="px-1 py-0.2 rounded-sm bg-indigo-500/20 border border-indigo-400/40 text-indigo-300 text-[9px] font-bold"
                        >
                          {b}
                        </span>
                      ))}
                    </div>
                    <div className="flex gap-1.5 text-[10px] font-mono text-slate-400 shrink-0">
                      <span title="Files">F:{proc.counts.files}</span>
                      <span title="Registry">R:{proc.counts.registry}</span>
                      <span title="Network">N:{proc.counts.network}</span>
                    </div>
                  </div>
                  {proc.cmdline && (
                    <div className="font-mono text-[10px] text-slate-400 truncate mt-1">{proc.cmdline}</div>
                  )}
                </button>
              ))
            )}
          </div>

          {/* Selected Process Details Drawer (with Lifetime Timeline) */}
          {selectedProcess && (
            <div className="border-t border-slate-700 bg-slate-950/90 p-3 text-xs space-y-1.5">
              <div className="flex justify-between items-center">
                <span className="font-semibold text-cyan-300">
                  [{selectedProcess.pid}] {selectedProcess.name}
                </span>
                <button onClick={() => setSelectedPid(null)} className="text-slate-400 hover:text-white text-[10px]">
                  Close ✕
                </button>
              </div>
              <div className="text-[11px] text-slate-400">
                User: <strong className="text-slate-200">{selectedProcess.username}</strong> · IL:{" "}
                <strong className="text-slate-200">{selectedProcess.integrity_level}</strong> · Start:{" "}
                <strong className="text-slate-200">+{selectedProcess.start_ms}ms</strong>
                {selectedProcess.exit_ms != null ? ` → Exit: +${selectedProcess.exit_ms}ms` : " (Running)"}
              </div>
              <div className="font-mono text-[10px] bg-slate-900 border border-slate-800 rounded-sm p-2 text-slate-300 break-all">
                {selectedProcess.cmdline || "(no command line)"}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Pane 4: Live Detection Alert Ticker Bar */}
      <div className="rounded-lg border border-slate-800 bg-[#0f1629] px-4 py-2 flex items-center justify-between text-xs">
        <div className="flex items-center gap-2 truncate">
          <span className="px-1.5 py-0.5 rounded-sm bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10px] font-bold uppercase">
            Live Ticker
          </span>
          <span className="text-slate-300 truncate">
            {latestAlert
              ? `[+${latestAlert.timeshift_ms}ms] ${latestAlert.process_name || "Network"} — ${JSON.stringify(latestAlert.payload)}`
              : "Menunggu alert YARA / Suricata / Behavioral real-time..."}
          </span>
        </div>
        <span className="text-[11px] text-slate-500 shrink-0">{snap.alerts.length} alert(s)</span>
      </div>
    </div>
  );
}
